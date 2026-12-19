defmodule AshVault.Lease.Strategy do
  @moduledoc """
  Storage contract for a scoped lease. A strategy may also implement these
  callbacks without depending on AshVault.

  Each acquire receives a new UUID. Test the key, UUID, live expiry and holder
  on every subsequent operation. Only an authorized revoke may ignore the
  holder. Compare and mutate atomically. A credential engine can acknowledge
  repeated revocation of the same retired credential. Never treat an outage as absence.
  The key and holder are stable digests. They are identifiers, not secrets.

  A coordination lease permits leader election. An exclusive lease requires
  serialized acquisition. A transactional provider must also support checking
  ownership under a lock in the transaction performing the protected write.
  A credential lease controls the lifetime of a provider-issued secret.
  """
  @type capability :: :coordination | :exclusive | :transactional | :credential
  @type operation :: :acquire | :renew | :release | :revoke | :held
  @type request :: %{
          optional(:requires) => capability(),
          key: binary(),
          holder: binary(),
          id: String.t(),
          ttl: pos_integer()
        }
  @type reason :: :busy | :expired | :unavailable | :denied

  @callback capabilities() :: [capability()]
  @callback validate(keyword()) :: :ok | {:error, String.t()}
  @callback execute(operation(), request(), keyword()) :: :ok | {:error, reason()}
end
