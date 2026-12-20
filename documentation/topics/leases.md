# Leases

Use a lease to check time-limited ownership of a particular object. Keep the
application's permission check in place. A grant can allow publishing to a
tenant while a lease identifies which pod currently owns an attempt.

## Declare ownership

Add this to an Ash resource with the AshVault extension, an `:id` UUID
attribute and `Ash.Policy.Authorizer`. Configure a dedicated storage resource
as shown in `AshVault.Lease.Postgres`.

```elixir
ash_vault do
  vault MyApp.Vault
  scope :tenant

  lease :publication do
    strategy {AshVault.Lease.Postgres, resource: MyApp.Lease}
    requires :transactional
    scope [:id]
    holder [:id, :pod_uid]
    ttl 60
    renewable? true
  end
end
```

The scope inside the lease selects the resource attributes used as action
arguments. Ash casts each argument using the attribute type and constraints.
The holder comes from authenticated actor fields. The example distinguishes
pods using the same service account. Supply the verified tenant through Ash.
Refuse a missing identity or tenant. Selecting a known ID does not load a
record or prove the actor can access it. Authorize the exact scope on every
generated action, including renewal.

The code interfaces take the scoped fields in order. Acquire returns a fresh
UUID. Renew, release and revoke take that additional argument and return
`{:ok, true}` on success. Omit `renewable?` to omit renewal. TTL is in seconds
per successful acquisition or renewal. Applications must enforce any overall
deadline through policy. A renewal never extends an underlying grant.

```elixir
opts = [actor: verified_pod, tenant: tenant]
{:ok, lease_id} = MyApp.Output.acquire_publication(id, opts)
{:ok, true} = MyApp.Output.renew_publication(id, lease_id, opts)
{:ok, true} = MyApp.Output.release_publication(id, lease_id, opts)
```

Authorize `revoke_publication` separately for administrators. It can end
another holder's lease for the same object and acquisition. The administrator
also needs the configured actor fields. Revoking one acquisition leaves the
underlying grant unchanged.

## Protect an action

A protected generic action must take the same typed scope arguments and a
required sensitive UUID argument named `:lease_id`. Use those same arguments
for the protected operation. Ash can include a malformed value in a cast
error before the policy runs. Generated lease actions install a handler for
this. Add the same handler to the protected action. It discards invalid
values and replaces their messages for every argument.

```elixir
actions do
  action :publish, :boolean do
    argument :id, :uuid, allow_nil?: false
    argument :lease_id, :uuid, allow_nil?: false, sensitive?: true
    error_handler {AshVault.Lease, :redact_argument, []}
    run MyApp.Publish
  end
end

code_interface do
  define :publish, args: [:id, :lease_id]
end
```

Keep the application's existing permission checks. Add this requirement
inside the resource’s `policies` block. The application supplies `MyApp.Publish`
and the code interface above. AshVault generates only the lease operations.

```elixir
policy action(:publish) do
  authorize_if {AshVault.Checks.HoldsLease, lease: :publication}
end
```

For transactional checks, start an outer transaction before the policy runs.

```elixir
Ash.transact(MyApp.Lease, fn ->
  MyApp.Output.publish(id, lease_id, actor: verified_pod, tenant: tenant)
end)
```

The PostgreSQL strategy refuses a transactional check outside the transaction.
Use the same process and primary repository for the protected write. A row
lock keeps ownership changes ordered with the write. Wall time keeps moving.
Check a hard publication deadline at the write itself. A different database
or external service must enforce its own generation and revocation conditions.

## Choose the guarantee

- PostgreSQL provides `:exclusive` and `:transactional`. The former checks
  at observation time. The latter requires the caller's transaction.
- `AshAuthenticationKubernetes.Lease` in the Kubernetes authentication
  extension provides `:coordination`. Configure a dedicated namespace and
  API options. Stop work when the lease expires or cannot be confirmed.
  A delayed former holder could still reach an external system.
- `AshVault.Lease.OpenBao` provides `:credential` for issued dynamic secrets.
  Supply a trusted credential source. Its staging and delivery protocol must
  handle lost replies. The engine may grant a shorter lifetime than requested.

Spark rejects unsupported strategies and capabilities. Treat a provider
outage as an unknown outcome. Reconcile before retrying a mutation. A fresh
acquire always creates a new handle. Changing resource names, scope fields,
holder fields or providers changes the ownership boundary. Drain existing
leases before switching.

Subscribe to `[:ash_vault, :lease, :stop]` for duration and bounded metadata
about the operation, strategy, lease name and result. Keep identifiers and
credential material out of logs and telemetry. Use the event’s result class
for diagnostics. Ash can retain the action input in a policy refusal, including
the scope and lease UUID. Never log an inspected error or use a credential
as a scope field.
