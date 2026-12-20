defmodule AshVault.Test.LeaseProbe do
  @moduledoc false
  @behaviour AshVault.Lease.Strategy

  @impl true
  def capabilities, do: [:exclusive]
  @impl true
  def validate([]), do: :ok
  def validate(_), do: {:error, "unknown option"}

  @impl true
  def execute(operation, request, []) do
    send(self(), {operation, request})
    key = {__MODULE__, request.key}
    state = Process.get(key)

    case {operation, state} do
      {:acquire, nil} -> Process.put(key, request)
      {:acquire, _} -> :busy
      {:revoke, %{id: id}} when id == request.id -> Process.delete(key)
      {:release, ^request} -> Process.delete(key)
      {_, ^request} -> :ok
      _ -> :expired
    end
    |> case do
      reason when reason in [:busy, :expired] -> {:error, reason}
      _ -> :ok
    end
  end
end

defmodule AshVault.Test.LeaseOutputDomain do
  use Ash.Domain, validate_config_inclusion?: false

  resources do
    resource AshVault.Test.LeaseOutput
  end
end

defmodule AshVault.Test.LeaseOutput do
  use Ash.Resource,
    domain: AshVault.Test.LeaseOutputDomain,
    authorizers: [Ash.Policy.Authorizer],
    extensions: [AshVault]

  attributes do
    uuid_primary_key :id
  end

  ash_vault do
    vault AshVault.Test.Vault

    lease :commit do
      strategy {AshVault.Lease.Postgres, resource: AshVault.Test.LeasePostgres}
      requires :transactional
      scope [:id]
      holder [:id, :pod_uid]
      ttl 60
    end

    lease :publication do
      strategy {AshVault.Test.LeaseProbe, []}
      requires :exclusive
      scope [:id]
      holder [:id, :pod_uid]
      ttl 60
      renewable? true
    end
  end

  actions do
    action :commit, :boolean do
      argument :id, :uuid, allow_nil?: false
      error_handler {AshVault.Lease, :redact_argument, []}
      argument :lease_id, :uuid, allow_nil?: false, sensitive?: true
      run fn _, _ -> {:ok, true} end
    end

    action :publish, :boolean do
      argument :id, :uuid, allow_nil?: false
      error_handler {AshVault.Lease, :redact_argument, []}
      argument :lease_id, :uuid, allow_nil?: false, sensitive?: true
      run fn _, _ -> {:ok, true} end
    end
  end

  code_interface do
    define :commit, args: [:id, :lease_id]
    define :publish, args: [:id, :lease_id]
  end

  policies do
    policy action([:acquire_publication, :release_publication, :renew_publication]) do
      authorize_if actor_attribute_equals(:writer, true)
    end

    policy action(:revoke_publication) do
      authorize_if actor_attribute_equals(:admin, true)
    end

    policy action([:acquire_commit, :release_commit]) do
      authorize_if actor_attribute_equals(:writer, true)
    end

    policy action(:commit) do
      authorize_if {AshVault.Checks.HoldsLease, lease: :commit}
    end

    policy action(:publish) do
      forbid_unless actor_attribute_equals(:writer, true)
      authorize_if {AshVault.Checks.HoldsLease, lease: :publication}
    end
  end
end
