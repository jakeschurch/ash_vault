defmodule AshVault.Lease.Postgres.Resource do
  @moduledoc """
  Internal lease storage for `AshVault.Lease.Postgres`. Add this fragment to
  a dedicated AshPostgres resource. Keep its actions off external APIs.
  """

  use Spark.Dsl.Fragment, of: Ash.Resource, authorizers: [Ash.Policy.Authorizer]

  attributes do
    attribute :key, :string, primary_key?: true, allow_nil?: false
    attribute :holder, :string, allow_nil?: false
    attribute :lease_id, :uuid, allow_nil?: false
    attribute :expires_at, :utc_datetime_usec, allow_nil?: false
  end

  calculations do
    # AshSql evaluates now() on the client. PostgreSQL now() freezes at BEGIN.
    calculate :database_time,
              :utc_datetime_usec,
              expr(fragment("timezone('UTC', clock_timestamp())"))
  end

  actions do
    defaults [:read, :destroy]

    create :ensure_row do
      description "Insert an expired row to serialize contenders on a previously unseen key."
      accept [:key, :holder, :lease_id]
      change set_attribute(:expires_at, ~U[1970-01-01 00:00:00.000000Z])
      upsert? true
      # Return the locked row on the writer. Skipping the upsert can reload from a replica.
      upsert_fields [:key]
    end

    read :lock_lease do
      prepare build(lock: :for_update)
    end

    read :share_lease do
      prepare build(lock: "FOR SHARE")
    end

    read :observe_lease do
      # A lock keeps the post-wait clock and ownership read on the write repo.
      prepare build(lock: "FOR SHARE", load: [:database_time])
    end

    update :assign_lease do
      accept [:holder, :lease_id]
      argument :deadline, :utc_datetime_usec, allow_nil?: false
      argument :renewal, :boolean, allow_nil?: false

      change filter(
               expr(
                 if(^arg(:renewal),
                   do: expires_at > database_time,
                   else: expires_at <= database_time
                 )
               )
             )

      change filter(expr(database_time < ^arg(:deadline)))
      change set_attribute(:expires_at, arg(:deadline))
    end
  end

  code_interface do
    define :ensure_row
    define :lock_lease, get_by: [:key], not_found_error?: false
    define :share_lease, get_by: [:key], not_found_error?: false
    define :observe_lease, get_by: [:key]
    define :assign_lease
    define :remove_lease, action: :destroy
  end

  policies do
    policy always() do
      authorize_if actor_attribute_equals(:strategy, AshVault.Lease.Postgres)
    end
  end
end
