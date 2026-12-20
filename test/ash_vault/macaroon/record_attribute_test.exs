defmodule AshVault.Macaroon.RecordAttributeTest do
  use ExUnit.Case, async: false

  alias AshVault.Errors.InvalidMacaroon
  alias AshVault.KeyProviders.Memory
  alias AshVault.Macaroon
  alias AshVault.Macaroon.Caveats.RecordAttribute
  alias AshVault.Test.GlobalApiClient

  defmodule Domain do
    use Ash.Domain, validate_config_inclusion?: false

    resources do
      resource AshVault.Macaroon.RecordAttributeTest.Pass
      resource AshVault.Macaroon.RecordAttributeTest.Organization
    end
  end

  defmodule Organization do
    use Ash.Resource, domain: Domain, data_layer: AshPostgres.DataLayer, extensions: [AshVault]

    postgres do
      repo AshVault.Test.Repo
      table "organizations"
    end

    ash_vault do
      vault AshVault.Test.GlobalVault
      scope :global

      macaroon :api do
        prefix "org"
        identity :id
        default_ttl 60
        caveat :name, :string, check: {RecordAttribute, attribute: :name}
      end
    end

    attributes do
      uuid_primary_key :id
      attribute :name, :string, public?: true, select_by_default?: false
    end

    actions do
      defaults [:read, create: [:name]]
    end
  end

  defmodule Pass do
    use Ash.Resource, domain: Domain, data_layer: Ash.DataLayer.Ets, extensions: [AshVault]

    ash_vault do
      vault AshVault.Test.GlobalVault
      scope :global

      macaroon :api do
        prefix "pass"
        identity :id
        default_ttl 60
        max_ttl 60

        caveat :region, :string,
          constraints: [trim?: false],
          check: {RecordAttribute, attribute: :home_region}

        caveat :deadline, :utc_datetime_usec,
          check: {RecordAttribute, attribute: :ends_at, deadline?: true}

        caveat :ip, :string, check: AshVault.Test.Support.RemoteIp
      end
    end

    ets do
      private? true
    end

    attributes do
      uuid_primary_key :id
      attribute :home_region, :string, public?: true, constraints: [trim?: false]
      attribute :ends_at, :utc_datetime_usec, public?: true
    end

    calculations do
      calculate :slow_calc, :boolean, fn records, _ ->
        Application.put_env(
          :ash_vault,
          :macaroon_clock,
          {DateTime, :add, [hd(records).ends_at, 0]}
        )

        Enum.map(records, fn _ -> true end)
      end
    end

    actions do
      defaults [:read]

      create :issue do
        accept [:home_region, :ends_at]
        validate {AshVault.Macaroon.Validations.EncodableCaveats, macaroon: :api}
      end

      read :sign_in do
        argument :token, :string, allow_nil?: false, sensitive?: true
        get? true
        prepare {AshVault.Macaroon.Preparations.Verify, macaroon: :api, mode: :sign_in}
      end
    end

    code_interface do
      define :issue
      define :sign_in, args: [:token], not_found_error?: false
    end
  end

  @now ~U[2026-01-01 00:00:00.123456Z]
  @deadline DateTime.add(@now, 30)

  setup do
    start_supervised!({Memory, name: Memory})
    Application.put_env(:ash_vault, :macaroon_clock, {DateTime, :add, [@now, 0]})
    on_exit(fn -> Application.delete_env(:ash_vault, :macaroon_clock) end)
  end

  test "checks encoded bytes using the caveat name and reports the attribute" do
    limit = Macaroon.CaveatCodec.max_caveat_bytes() - byte_size("region") - 4
    region = String.duplicate("é", div(limit, 2))

    assert {:error, %Ash.Error.Invalid{errors: [%{field: :home_region}]}} =
             Pass.issue(%{home_region: region <> "x", ends_at: @deadline})

    pass = Pass.issue!(%{home_region: region, ends_at: @deadline})
    token = mint(pass)
    assert {:ok, _} = Pass.api_by_token(token)
  end

  test "every signed value must match, including the deadline's microseconds" do
    token = mint(issue())
    assert {:ok, _} = Pass.api_by_token(token)

    for {name, value} <- [region: "west", deadline: DateTime.add(@deadline, 1, :microsecond)] do
      {:ok, changed} = Macaroon.attenuate(token, [{name, value}])

      assert {:error,
              %Ash.Error.Invalid{errors: [%InvalidMacaroon{reason: {:caveat_failed, ^name}}]}} =
               Pass.api_by_token(changed)
    end
  end

  test "the read checks expiry after requested calculations, including sign-in" do
    token = mint(issue())

    assert {:error, %Ash.Error.Invalid{errors: [%InvalidMacaroon{reason: :expired}]}} =
             Pass.api_by_token(token, load: [:slow_calc])

    Application.put_env(:ash_vault, :macaroon_clock, {DateTime, :add, [@now, 0]})
    assert {:ok, nil} = Pass.sign_in(token, load: [:slow_calc])
  end

  test "a macaroon without record bindings still supports late action selection" do
    client = Ash.create!(GlobalApiClient, %{name: "worker"})
    token = GlobalApiClient.mint_svc!(client.id)
    query = GlobalApiClient |> Ash.Query.new() |> Ash.Query.set_argument(:token, token)
    assert {:ok, %GlobalApiClient{}} = Ash.read_one(query, action: :svc_by_token)
  end

  test "a late action cannot skip the expiry check" do
    token = mint(issue())
    query = Pass |> Ash.Query.new() |> Ash.Query.set_argument(:token, token)

    assert {:error, %Ash.Error.Invalid{errors: [%Ash.Error.Query.InvalidQuery{}]}} =
             Ash.read_one(query, action: :api_by_token, load: [:slow_calc])

    assert {:ok, %Pass{}} = Pass.api_by_token(token)

    assert {:ok, %Pass{}} =
             Pass |> Ash.Query.for_read(:api_by_token, %{token: token}) |> Ash.read_one()
  end

  @tag :postgres
  test "a binding on an unselected attribute works without exposing it" do
    org = Ash.create!(Organization, %{name: "acme"})
    token = Organization.mint_api!(org.id, %{caveats: %{name: "acme"}})
    assert {:ok, verified} = Organization.api_by_token(token)
    refute Ash.Resource.selected?(verified, :name)
    assert {:ok, changed} = Macaroon.attenuate(token, name: "other")

    assert {:error,
            %Ash.Error.Invalid{errors: [%InvalidMacaroon{reason: {:caveat_failed, :name}}]}} =
             Organization.api_by_token(changed)
  end

  test "a query returned after verification cannot skip the outer hook on replay" do
    token = mint(issue())
    query = Ash.Query.for_read(Pass, :api_by_token, %{token: token})
    assert {:ok, [_], ran} = Ash.read(query, return_query?: true)

    assert {:error, %Ash.Error.Invalid{errors: [%Ash.Error.Query.InvalidQuery{}]}} =
             Ash.read_one(ran, load: [:slow_calc])
  end

  test "checking a projected record keeps the requested projection" do
    token = mint(issue())
    query = Pass |> Ash.Query.select([:id]) |> Ash.Query.for_read(:api_by_token, %{token: token})

    assert {:ok, pass} = Ash.read_one(query)
    refute Ash.Resource.selected?(pass, :home_region)
    refute Ash.Resource.selected?(pass, :ends_at)
    assert pass.__metadata__.macaroon
    assert {:ok, [^pass], ran} = Ash.read(query, return_query?: true)
    assert ran.select == [:id]

    {:ok, changed} = Macaroon.attenuate(token, region: "elsewhere")

    mismatch =
      Pass |> Ash.Query.select([:id]) |> Ash.Query.for_read(:api_by_token, %{token: changed})

    assert {:error,
            %Ash.Error.Invalid{errors: [%InvalidMacaroon{reason: {:caveat_failed, :region}}]}} =
             Ash.read_one(mismatch)
  end

  test "a finite deadline-bound pass requires a signed expiry even on an older token" do
    pass = issue()
    old = %{AshVault.Info.macaroon(Pass, :api) | default_ttl: :infinity, max_ttl: :infinity}
    {:ok, token} = Macaroon.Runtime.mint(Pass, old, pass.id, [deadline: @deadline], [])
    assert_expired(token)
  end

  test "expiry after the caveat checks respects the record, signed TTL and attenuation" do
    pass = issue()
    token = mint(pass)
    short = mint(pass, 20)
    earlier = DateTime.add(@now, 10)
    {:ok, narrowed} = Macaroon.attenuate(token, expires_at: earlier, expires_at: @deadline)

    for {token, expiry} <- [
          {token, @deadline},
          {short, DateTime.add(@now, 20)},
          {narrowed, earlier}
        ] do
      advance_after_load(expiry)
      assert_expired(token)
      advance_after_load(expiry)
      assert {:ok, nil} = Pass.sign_in(token)
    end
  end

  defp issue, do: Pass.issue!(%{home_region: "east", ends_at: @deadline})

  defp mint(pass, ttl \\ 60) do
    Pass.mint_api!(pass.id, %{
      ttl: ttl,
      caveats: %{region: pass.home_region, deadline: pass.ends_at}
    })
  end

  defp assert_expired(token) do
    assert {:error, %Ash.Error.Invalid{errors: [%InvalidMacaroon{reason: :expired}]}} =
             Pass.api_by_token(token)
  end

  defp advance_after_load(expiry) do
    clock = {__MODULE__, :now, [:atomics.new(1, []), expiry]}
    Application.put_env(:ash_vault, :macaroon_clock, clock)
  end

  # Signature verification and the loaded record both see a live token.
  def now(counter, expiry) do
    if :atomics.add_get(counter, 1, 1) <= 2,
      do: DateTime.add(expiry, -1, :microsecond),
      else: expiry
  end
end
