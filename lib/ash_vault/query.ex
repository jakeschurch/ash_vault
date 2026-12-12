defmodule AshVault.Query do
  @moduledoc """
  Query helpers for searchable encrypted fields.

  Use `filter_by/4` or the generated read action to search by plaintext. Both
  apply the same normalization and HMAC as a write. If you build the token by
  hand, a difference as small as letter case can make a lookup miss an existing row.

  ## `filter_by/4`

      AshVault.Query.filter_by(MyApp.User, :email, "Jake@Example.com", tenant: "acme")
      |> Ash.read!()

  This sets the tenant and filters on `email_lookup`. You can also pass an
  existing `Ash.Query` to add a lookup to its filters.

      MyApp.User
      |> Ash.Query.filter(active == true)
      |> AshVault.Query.filter_by(:email, "jake@example.com", tenant: "acme")

  ## The generated `:by_<field>` read action

  `encrypt :email, searchable?: true` generates a `:by_email` read action with
  a sensitive plaintext argument. To expose it through your code interface,
  add a definition to your domain.

      # in your domain
      resource MyApp.User do
        define :get_user_by_email, action: :by_email, args: [:email], get?: true
      end

      MyApp.Accounts.get_user_by_email!("jake@example.com", tenant: "acme")

  ## A missing tenant is an error, never an empty result

  Both paths resolve the scope just as a write does. On a tenant-scoped
  resource, a missing tenant would make an empty result misleading. An email
  availability check could accept an address that's already taken.

    * `filter_by/4` raises `AshVault.Errors.MissingScope`.
    * The read action adds the error to the query with `Ash.Query.add_error/2`.
      `Ash.read/2` returns `{:error, _}` and `Ash.read!/2` raises.
  """

  alias AshVault.Context.Builder

  @doc """
  Filter a resource or query on a searchable field's value.

  `context` may be:

    * a keyword list or map carrying `:tenant` (and optionally `:actor`) —
      `[tenant: "acme"]`
    * any Ash callback context struct, which carries `:tenant` already
    * `nil`, for a `scope :global` resource
    * any other term, which is taken to be the tenant itself

  Raises `AshVault.Errors.MissingScope` when the scope cannot be resolved,
  `AshVault.Errors.KeyDestroyed` when the scope has been crypto-erased, and
  `ArgumentError` when `field` is not a searchable field of the resource.
  """
  @spec filter_by(module() | Ash.Query.t(), atom(), term(), term()) :: Ash.Query.t()
  def filter_by(resource_or_query, field, value, context \\ nil) do
    query = Ash.Query.new(resource_or_query)
    resource = query.resource

    ash_context = normalize_context(context)
    query = maybe_set_tenant(query, ash_context)

    ensure_searchable!(resource, field)

    token =
      AshVault.Lookup.token_for!(
        resource,
        field,
        value,
        Builder.from_query(query, field, ash_context)
      )

    apply_filter(query, AshVault.lookup_field_name(field), token)
  end

  @doc """
  The filter clause `filter_by/4` applies, for a token already in hand.

  A `nil` token — from a `nil` plaintext — becomes `is_nil`, not `== nil`, so the query
  means what it says on every data layer.
  """
  @spec apply_filter(Ash.Query.t(), atom(), binary() | nil) :: Ash.Query.t()
  def apply_filter(query, lookup_field, nil),
    do: Ash.Query.do_filter(query, [{lookup_field, [is_nil: true]}])

  def apply_filter(query, lookup_field, token) when is_binary(token),
    do: Ash.Query.do_filter(query, [{lookup_field, token}])

  @doc """
  Normalize the `context` argument of `filter_by/4` into the map
  `AshVault.Context.Builder` expects.
  """
  @spec normalize_context(term()) :: map()
  def normalize_context(nil), do: %{tenant: nil, actor: nil, source_context: %{}}

  def normalize_context(context) when is_list(context) do
    if Keyword.keyword?(context) do
      context |> Map.new() |> normalize_context()
    else
      %{tenant: context, actor: nil, source_context: %{}}
    end
  end

  def normalize_context(%{} = context) do
    if Map.has_key?(context, :tenant) do
      %{
        tenant: Map.get(context, :tenant),
        actor: Map.get(context, :actor),
        source_context: Map.get(context, :source_context) || %{}
      }
    else
      # A bare tenant that happens to be a struct or a map — a loaded `%Organization{}`
      # is the normal case, and it has no `:tenant` key.
      %{tenant: context, actor: nil, source_context: %{}}
    end
  end

  def normalize_context(tenant), do: %{tenant: tenant, actor: nil, source_context: %{}}

  # Only when the caller supplied one. Overwriting a tenant already on the query with
  # `nil` would turn a perfectly good composed query into a MissingScope.
  defp maybe_set_tenant(query, %{tenant: nil}), do: query
  defp maybe_set_tenant(query, %{tenant: tenant}), do: Ash.Query.set_tenant(query, tenant)

  defp ensure_searchable!(resource, field) do
    unless AshVault.Info.searchable?(resource, field) do
      raise ArgumentError, """
      #{inspect(resource)}.#{field} is not a searchable encrypted field.

      Searchable fields on #{inspect(resource)}: \
      #{inspect(resource |> AshVault.Info.searchable_fields() |> Enum.map(& &1.name))}

      Add `searchable?: true` to its `encrypt` entity to give it a lookup token — and
      read `AshVault.Lookup` first: a token publishes the equality relation on that
      column into every backup you will ever take.
      """
    end

    :ok
  end
end
