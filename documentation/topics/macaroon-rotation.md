# Macaroon rotation

Add a `rotation` to a `macaroon` to replace credentials in CI or Kubernetes
Secrets. AshVault mints a successor, delivers it to each consumer and keeps
both credentials valid during the handoff. It waits for the old credential
to go quiet before revoking it early.

Each cycle creates a new record and token. To rotate the `:mac` key that signs
those tokens, see [Key rotation](rotation.md).

## Declaring it

```elixir
defmodule MyApp.ServiceCredential do
  use Ash.Resource, extensions: [AshVault, AshOban]

  ash_vault do
    vault MyApp.Vault
    scope :global

    macaroon :svc do
      prefix "myapp"
      identity :id
      default_ttl 86_400
      max_ttl 7_776_000
      revoked_when expr(not is_nil(revoked_at) or expires_at <= now())

      rotation do
        source MyApp.Credentials.RotationSource
        delivery AshVault.Macaroon.Rotation.OpenBaoKV
        issue_action :issue_rotated
        revoke_action :revoke
        rotate_action :rotate
      end
    end
  end

  oban do
    scheduled_actions do
      schedule :rotate, "* * * * *" do
        action :rotate
        default_actor %MyApp.Operator{}
        max_attempts 1
      end
    end
  end

  attributes do
    uuid_primary_key :id
    attribute :expires_at, :utc_datetime_usec, allow_nil?: false
    attribute :revoked_at, :utc_datetime_usec
    attribute :last_used_at, :utc_datetime_usec
    # ... whatever the credential grants
  end

  actions do
    create :issue_rotated do
      # Add the other attributes supplied by your rotation source.
      accept [:expires_at]
    end

    update :revoke do
      change set_attribute(:revoked_at, &DateTime.utc_now/0)
    end
  end
end
```

The DSL names the source, delivery module and actions. At runtime the source
returns an `AshVault.Macaroon.Rotation.Spec` for each credential. Credentials can
have different grants, lifetimes, quiet periods and consumers.

- `source` — an `AshVault.Macaroon.Rotation.Source`: lists the credentials to rotate and
  stores each one's `AshVault.Macaroon.Rotation.State` (ids and times only). A
  Kubernetes custom resource's status is a good home.
- `delivery` — an `AshVault.Macaroon.Rotation.Delivery`: stages each new token, then
  hands it to every consumer.
- `issue_action` — a create action that only writes the row. Rotation sets the expiry
  attribute and mints the token itself, through the macaroon's mint action, with the
  spec's caveats.
- `revoke_action` — an update after which `revoked_when` holds.
- `expires_at_attribute` (`:expires_at`) and `last_used_at_attribute`
  (`:last_used_at`) — the expiry, and when the credential was last used. **Your
  application keeps `last_used_at` current** when it verifies a token (off the request
  path and at most once per verification-cache turnover is plenty); it is the only
  evidence rotation trusts that consumers moved on.
- `quiet_period` (3600) — the default; a spec may set its own.

Run the generated generic action on one node at a time. You can use AshOban
as shown above or your own scheduler. Allow the scheduler's actor to run the
rotation action and the issue, mint, read and revoke actions it calls.

## The cycle

Each time the action runs, it checks each credential.

1. **Mint** if nothing is pending and the current credential is missing, revoked,
   expired or two thirds of the way through its lifetime. AshVault stages the
   token and marks the row `pending`. The alerts below assume this timing.
2. **Distribute** the pending token to consumers that still need it. Once they
   all have it, the pending credential becomes current and the old one becomes
   `previous`. A consumer added later gets the current token.
3. **Retire** the previous credential after a full quiet period since the
   handoff or its last use, whichever was later. If consumers still use it,
   the status is `in_use` and it can expire naturally.

| Failure | Effect |
|---|---|
| the current credential cannot be read | keep the schedule, report unhealthy and retry on the next reconcile (`Read`) |
| issue or mint fails | nothing changes; the current credential stays (`Mint`) |
| staging fails | the new row is revoked at once: nobody holds it (`Staging`) |
| a delivery fails | retried next reconcile, for that consumer only (`Distribution`) |
| staging lost the token | the pending row is revoked and minted again (`StagingLost`) |
| the state cannot be saved | reported (`Status`); the next reconcile starts from the last saved state |
| the spec is invalid | reported (`InvalidSpec`), never acted on |

A predecessor still in use is never revoked early, whatever else fails.

## Delivering through OpenBao and External Secrets

`AshVault.Macaroon.Rotation.OpenBaoKV` writes each token to OpenBao KV v2, reusing an
already-configured OpenBao key provider's connection:

```elixir
config :my_app, AshVault.Macaroon.Rotation.OpenBaoKV,
  provider: AshVault.KeyProviders.OpenBaoTransit,
  mount: "my-app-credentials"
```

A consumer is `%{name: "ns/secret", path: "consumers/ns/secret"}`. Staging lives at
`staging/<ref>` and must be readable by the minting service only. Each consumer
namespace declares an `ExternalSecret` (`property: token`) through its own
`SecretStore`, whose OpenBao policy reads only its path. The minting service never
touches consumer Secrets and needs no Kubernetes RBAC in their namespaces.

Two timing rules:

- keep the `ExternalSecret`'s `refreshInterval` well under the quiet period (5 minutes
  against an hour). Otherwise an idle consumer can have its old token revoked before
  its Secret changes.
- a consumer that reads the token only at start needs a restart when its Secret
  changes. Annotate it for Stakater Reloader
  (`secret.reloader.stakater.com/reload: <secret>`). Rotation does not restart
  workloads: the restart must follow the Secret change, which only the syncer sees.

## Metrics and alerts

`AshVault.Macaroon.Rotation` emits a status event for each credential.
Use the source's reference as the `:rotation` tag in `Telemetry.Metrics`.

```elixir
import Telemetry.Metrics

status = [:ash_vault, :macaroon, :rotation, :status]

[
  last_value("my_app.rotation.expires_in.seconds",
    event_name: status, measurement: :expires_in, tags: [:rotation]),
  last_value("my_app.rotation.rotate_in.seconds",
    event_name: status, measurement: :rotate_in, tags: [:rotation]),
  last_value("my_app.rotation.pending",
    event_name: status, measurement: :pending, tags: [:rotation]),
  last_value("my_app.rotation.predecessor_in_use",
    event_name: status, measurement: :predecessor_in_use, tags: [:rotation]),
  last_value("my_app.rotation.healthy",
    event_name: status, measurement: :healthy, tags: [:rotation]),
  counter("my_app.rotation.failure.total",
    event_name: [:ash_vault, :macaroon, :rotation, :failure], tags: [:rotation, :reason]),
  last_value("my_app.rotation.reconciled.timestamp.seconds",
    event_name: [:ash_vault, :macaroon, :rotation, :reconciled], measurement: :timestamp)
]
```

These PromQL alerts use the metric names above.

| Alert | Expression |
|---|---|
| reconcile stalled | `time() - max(my_app_rotation_reconciled_timestamp_seconds) > 900` |
| rotation overdue | `min by (rotation) (my_app_rotation_rotate_in_seconds) < -3600` |
| expiring with no successor | `min by (rotation) (my_app_rotation_expires_in_seconds) < 259200` |
| repeated failures | `sum by (rotation, reason) (increase(my_app_rotation_failure_total[30m])) > 5` |
| predecessor still used | `max by (rotation) (my_app_rotation_predecessor_in_use) == 1` for 3d |

## What never leaves the library

Tokens travel only inside `AshVault.Macaroon.Rotation.Secret`, which inspects as
`<redacted>` and has no JSON encoder; a delivery calls `Secret.reveal/1` at the moment
it writes. No log line, telemetry event, stored state or failure message carries a
token, and failure messages never inspect errors (a source or delivery may describe its
own errors with `describe_error/1`).
