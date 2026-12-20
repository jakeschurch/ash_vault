defmodule AshVault.Lease.Postgres do
  @moduledoc """
  Exclusive leases backed by a dedicated AshPostgres resource.

      defmodule MyApp.Lease do
        use Ash.Resource,
          domain: MyApp.Storage,
          data_layer: AshPostgres.DataLayer,
          fragments: [AshVault.Lease.Postgres.Resource]

        postgres do
          repo MyApp.Repo
          table "leases"
        end
      end

  Register the resource in the domain, run `mix ash.codegen add_leases` and
  migrate. Use `strategy {AshVault.Lease.Postgres, resource: MyApp.Lease}`.
  The key and holder are opaque digests. Keep this resource internal and
  authorize operations on the resource declaring the lease.

  For transactional ownership, check the current handle inside the same
  `Ash.transact/2` process and primary repo as the protected write. The
  shared lock excludes takeover and revocation until the transaction ends.
  The check establishes validity at observation time. It cannot extend a
  deadline or fence a write in another database. Recheck any required
  wall-clock deadline on the protected write itself.
  """

  @behaviour AshVault.Lease.Strategy

  alias Ash.Resource.Info

  @internal [actor: %{strategy: __MODULE__}]
  @interfaces [
    ensure_row: 2,
    lock_lease: 2,
    share_lease: 2,
    observe_lease: 2,
    assign_lease: 3,
    remove_lease: 2
  ]

  @doc "A shared lock held in the caller's transaction fences concurrent changes."
  @impl true
  def capabilities, do: [:exclusive, :transactional]

  @doc "Check that the host configured the dedicated lease resource."
  @impl true
  def validate(resource: resource) when is_atom(resource) and not is_nil(resource) do
    if match?({:module, _}, Code.ensure_compiled(resource)) and Info.resource?(resource) and
         Info.data_layer(resource) == AshPostgres.DataLayer and
         Info.primary_key(resource) == [:key] and
         Enum.all?(@interfaces, fn {name, arity} -> function_exported?(resource, name, arity) end) do
      :ok
    else
      {:error,
       "expected an AshPostgres resource with the AshVault.Lease.Postgres.Resource fragment"}
    end
  end

  def validate(_), do: {:error, "expected resource: MyApp.Lease"}

  @doc false
  @impl true
  def execute(operation, request, resource: resource) do
    if operation == :held and request[:requires] == :transactional and
         not Ash.DataLayer.in_transaction?(resource) do
      {:error, :denied}
    else
      transact(resource, operation, request)
    end
  rescue
    # A missing Ecto repo and checkout failures can raise before the action runs.
    error ->
      if error.__struct__ in [RuntimeError, DBConnection.ConnectionError, Postgrex.Error],
        do: {:error, :unavailable},
        else: reraise(error, __STACKTRACE__)
  end

  defp transact(resource, operation, request) do
    case Ash.transact(resource, fn -> locked(resource, operation, request) end) do
      {:ok, :ok} -> :ok
      {:ok, reason} when reason in [:busy, :denied, :expired] -> {:error, reason}
      {:error, _} -> {:error, :unavailable}
    end
  end

  defp locked(resource, operation, request) do
    with {:ok, row} when not is_nil(row) <- lock(resource, operation, request),
         {:ok, lease} <- resource.observe_lease(row.key, @internal) do
      check(resource, operation, request, lease)
    else
      {:ok, nil} -> :expired
      {:error, error} -> {:error, error}
    end
  end

  defp lock(resource, :acquire, request), do: resource.ensure_row(identity(request), @internal)
  defp lock(resource, :held, request), do: resource.share_lease(request.key, @internal)
  defp lock(resource, _, request), do: resource.lock_lease(request.key, @internal)

  defp identity(request), do: %{key: request.key, holder: request.holder, lease_id: request.id}

  defp check(resource, :acquire, request, lease) do
    if DateTime.before?(lease.database_time, lease.expires_at),
      do: :busy,
      else: assign(resource, lease, request, :acquire)
  end

  defp check(resource, operation, request, lease) do
    cond do
      not DateTime.before?(lease.database_time, lease.expires_at) -> :expired
      lease.lease_id != request.id -> :denied
      operation == :revoke -> resource.remove_lease(lease, @internal)
      lease.holder != request.holder -> :denied
      operation == :release -> resource.remove_lease(lease, @internal)
      operation == :renew -> assign(resource, lease, request, operation)
      operation == :held -> :ok
    end
  end

  defp assign(resource, lease, request, operation) do
    attrs = %{
      holder: request.holder,
      lease_id: request.id,
      deadline: DateTime.add(lease.database_time, request.ttl, :second),
      renewal: operation == :renew
    }

    case resource.assign_lease(lease, attrs, @internal) do
      {:ok, _} -> :ok
      {:error, %Ash.Error.Invalid{errors: [%Ash.Error.Changes.StaleRecord{}]}} -> :expired
      {:error, error} -> {:error, error}
    end
  end
end
