defmodule AshVault.UniqueOnEtsTest do
  @moduledoc """
  `unique?: true` on a data layer that cannot enforce an identity itself.

  PostgreSQL enforces `<field>_lookup` uniqueness with a real unique index and needs
  nothing else. On Mnesia and ETS outside a transaction group, Ash rejects an identity
  there without `pre_check_with`
  (`deps/ash/lib/ash/data_layer/verifiers/require_pre_check_with.ex:26-40`), and AshVault
  will not set it silently, because it is a read action on every write
  (`deps/ash/lib/ash/changeset/changeset.ex:3261-3330`).
  """

  use ExUnit.Case, async: false

  alias AshVault.KeyProviders.Memory

  defmodule Domain do
    @moduledoc false
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      allow_unregistered? true
    end
  end

  defmodule EtsUniqueUser do
    @moduledoc false
    use Ash.Resource,
      domain: AshVault.UniqueOnEtsTest.Domain,
      data_layer: Ash.DataLayer.Ets,
      extensions: [AshVault]

    ets do
      private? true
    end

    ash_vault do
      vault AshVault.Test.Support.GlobalVault
      scope :global

      encrypt :email,
        searchable?: true,
        unique?: true,
        normalize: :downcase_trim,
        pre_check_with: AshVault.UniqueOnEtsTest.Domain
    end

    attributes do
      uuid_primary_key :id
      attribute :email, :string, public?: true
    end

    actions do
      default_accept :*
      defaults [:read, :destroy, create: :*, update: :*]
    end
  end

  defmodule RequiredUser do
    @moduledoc false
    use Ash.Resource,
      domain: AshVault.UniqueOnEtsTest.Domain,
      data_layer: Ash.DataLayer.Ets,
      extensions: [AshVault]

    ets do
      private? true
    end

    ash_vault do
      vault AshVault.Test.Support.GlobalVault
      scope :global
      encrypt :email, searchable?: true, normalize: {__MODULE__, :normalize, []}
      encrypt :handle, searchable?: true
    end

    def normalize("bad"), do: nil
    def normalize(email), do: email

    attributes do
      attribute :id, :integer, primary_key?: true, allow_nil?: false, public?: true
      attribute :email, :string, allow_nil?: false, public?: true
      attribute :handle, :string, public?: true
    end

    actions do
      default_accept :*
      defaults [:read, create: :*]

      create :upsert do
        upsert? true
        upsert_fields [:encrypted_email]
      end

      update :update do
        primary? true
        require_atomic? false
      end
    end
  end

  setup do
    start_supervised!({Memory, name: Memory})
    :ok
  end

  defp create(email) do
    EtsUniqueUser
    |> Ash.Changeset.for_create(:create, %{email: email})
    |> Ash.create()
  end

  describe "required searchable values" do
    setup do
      user = Ash.create!(RequiredUser, %{id: 1, email: "original", handle: "handle"})
      {:ok, user: user}
    end

    test "omission is a no-op but explicit nil fails for ordinary and atomic changes", %{
      user: user
    } do
      assert {:ok, _} = Ash.update(user, %{})
      change = Ash.Changeset.for_update(user, :update, %{email: nil})

      assert {:error, %Ash.Error.Invalid{errors: [%Ash.Error.Changes.Required{field: :email}]}} =
               Ash.update(change)

      assert {:error, %Ash.Error.Changes.Required{field: :email}} =
               AshVault.Changes.Encrypt.atomic(
                 change,
                 [field: :email],
                 %Ash.Resource.Change.Context{}
               )

      assert Ash.read_one!(RequiredUser, load: [:email]).email == "original"
    end

    test "a nil normalization result cannot erase a non-nil value", %{user: user} do
      assert {:error, %Ash.Error.Invalid{errors: [%AshVault.Errors.LookupNormalizationFailed{}]}} =
               Ash.update(user, %{email: "bad"})

      assert Ash.read_one!(RequiredUser, load: [:email]).email == "original"
    end

    test "primary-key upsert keeps the lookup in sync and rejects split overrides" do
      action = Ash.Resource.Info.action(RequiredUser, :upsert)
      assert action.upsert_fields == [:encrypted_email, :email_lookup]

      for fields <- [
            [:email_lookup],
            [:encrypted_email],
            [:encrypted_handle],
            {:replace_all_except, [:email_lookup]}
          ] do
        assert {:error, %Ash.Error.Invalid{}} =
                 Ash.create(RequiredUser, %{id: 1, email: "new"},
                   action: :upsert,
                   upsert_fields: fields
                 )
      end

      Ash.create!(RequiredUser, %{id: 1, email: "new"}, action: :upsert)
      assert [] = RequiredUser |> AshVault.Query.filter_by(:email, "original") |> Ash.read!()
      assert [%{id: 1}] = RequiredUser |> AshVault.Query.filter_by(:email, "new") |> Ash.read!()
    end
  end

  describe "with pre_check_with" do
    test "storage is isolated between test processes" do
      task = Task.async(fn -> create("isolated@example.com") end)
      assert {:ok, _} = Task.await(task)

      assert [] = Ash.read!(EtsUniqueUser)
      assert {:ok, _} = create("isolated@example.com")
      assert {:error, %Ash.Error.Invalid{}} = create("isolated@example.com")
    end

    test "the option lands on the generated identity" do
      assert %Ash.Resource.Identity{keys: [:email_lookup], pre_check_with: Domain} =
               Ash.Resource.Info.identity(EtsUniqueUser, :email_lookup_unique)
    end

    test "a duplicate is actually rejected" do
      assert {:ok, _first} = create("dup@example.com")
      assert {:error, %Ash.Error.Invalid{}} = create("dup@example.com")

      assert 1 == length(Ash.read!(EtsUniqueUser))
    end

    test "the pre-check sees the token, not a nil" do
      # This is the property the whole thing rests on: the pre-check hook runs *after*
      # `AshVault.Changes.Encrypt`, so `email_lookup` is populated when the check queries
      # for it. If it ran first the token would be nil, `nils_distinct?: true` would skip
      # the check entirely, and duplicates would land with nothing raised — which is why
      # this asserts the duplicate is rejected through the *normalization*, something only
      # a real token comparison can do.
      assert {:ok, _first} = create("norm@example.com")
      assert {:error, %Ash.Error.Invalid{}} = create("  Norm@Example.COM  ")

      assert 1 == length(Ash.read!(EtsUniqueUser))
    end

    test "a different value is fine, and nils never conflict" do
      assert {:ok, _} = create("a@example.com")
      assert {:ok, _} = create("b@example.com")
      assert {:ok, _} = create(nil)
      assert {:ok, _} = create(nil)

      assert 4 == length(Ash.read!(EtsUniqueUser))
    end
  end

  if Code.ensure_loaded?(Ash.DataLayer.Ets.Verifiers.RequirePreCheckWith) do
    defmodule GroupedUser do
      use Ash.Resource,
        domain: AshVault.UniqueOnEtsTest.Domain,
        data_layer: Ash.DataLayer.Ets,
        extensions: [AshVault]

      ets do
        transaction_group(__MODULE__)
      end

      ash_vault do
        vault AshVault.Test.Support.GlobalVault
        scope :global
        encrypt :email, searchable?: true, unique?: true, normalize: :downcase_trim
      end

      attributes do
        uuid_primary_key :id
        attribute :email, :string, public?: true
      end

      actions do
        default_accept :*
        defaults [:read, create: :*]
      end
    end

    test "ETS transaction groups enforce the lookup identity without a pre-check" do
      assert {:ok, _} = Ash.create(GroupedUser, %{email: "group@example.com"})

      assert {:error, %Ash.Error.Invalid{}} =
               Ash.create(GroupedUser, %{email: " Group@Example.com "})

      assert 1 == length(Ash.read!(GroupedUser))
    end
  end

  describe "without pre_check_with" do
    test "unique?: true is a DSL error naming the option, not an Ash internals message" do
      error =
        assert_raise Spark.Error.DslError, fn ->
          Code.compile_string("""
          defmodule AshVault.UniqueOnEtsTest.NoPreCheck do
            use Ash.Resource,
              domain: AshVault.UniqueOnEtsTest.Domain,
              data_layer: Ash.DataLayer.Ets,
              extensions: [AshVault]

            ash_vault do
              vault AshVault.Test.Support.GlobalVault
              scope :global

              encrypt :email, searchable?: true, unique?: true
            end

            attributes do
              uuid_primary_key :id
              attribute :email, :string, public?: true
            end

            actions do
              default_accept :*
              defaults [:read, create: :*]
            end
          end
          """)
        end

      message = Exception.message(error)

      assert message =~ "needs `pre_check_with:`"
      assert message =~ "Ash.DataLayer.Ets"
      assert message =~ "pre_check_with: MyApp.Domain"
      assert message =~ "query per write"
      assert message =~ "not race-free"

      # It must NOT be Ash's own message, which names an identity the user never wrote.
      refute message =~ "The data layer does not support native checking of identities"
    end

    test "searchable?: true alone still compiles on ETS" do
      Code.compile_string("""
               defmodule AshVault.UniqueOnEtsTest.SearchableOnly do
                 use Ash.Resource,
                   domain: AshVault.UniqueOnEtsTest.Domain,
                   data_layer: Ash.DataLayer.Ets,
                   extensions: [AshVault]

                 ash_vault do
                   vault AshVault.Test.Support.GlobalVault
                   scope :global

                   encrypt :email, searchable?: true, normalize: :downcase_trim
                 end

                 attributes do
                   uuid_primary_key :id
                   attribute :email, :string, public?: true
                 end

                 actions do
                   default_accept :*
                   defaults [:read, create: :*]
                 end
      end
      """)

      module = AshVault.UniqueOnEtsTest.SearchableOnly

      assert [] == Ash.Resource.Info.identities(module)
      assert Ash.Resource.Info.attribute(module, :email_lookup)
      assert Ash.Resource.Info.action(module, :by_email)
    end
  end

  describe "postgres needs none of it" do
    test "the generated identity has no pre_check_with, so no read is added per write" do
      assert %Ash.Resource.Identity{pre_check_with: nil, eager_check_with: nil} =
               Ash.Resource.Info.identity(AshVault.Test.SearchUser, :email_lookup_unique)
    end
  end
end
