defmodule AshVault.Test.LeaseReplica do
  @moduledoc false
  use AshPostgres.Repo, otp_app: :ash_vault

  @impl true
  defdelegate installed_extensions(), to: AshVault.Test.Repo
  @impl true
  defdelegate min_pg_version(), to: AshVault.Test.Repo
end

defmodule AshVault.Test.LeasePostgres do
  @moduledoc false
  use Ash.Resource,
    domain: AshVault.Test.LeaseDomain,
    data_layer: AshPostgres.DataLayer,
    fragments: [AshVault.Lease.Postgres.Resource]

  postgres do
    table "ash_vault_leases"

    repo fn
      _, :read -> AshVault.Test.LeaseReplica
      _, :mutate -> AshVault.Test.Repo
    end

    migrate? false
  end
end

defmodule AshVault.Test.LeaseDomain do
  @moduledoc false
  use Ash.Domain, validate_config_inclusion?: false

  authorization do
    authorize :always
  end

  resources do
    resource AshVault.Test.LeasePostgres
  end
end
