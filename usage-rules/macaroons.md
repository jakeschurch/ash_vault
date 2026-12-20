# Macaroons (attenuable API tokens)

Use a `macaroon` for a bearer token tied to one record, such as an API key.
The scope's `:mac` keyring signs it. Holders can add restrictions offline.
They can't remove existing restrictions or grant themselves more access.

```elixir
ash_vault do
  vault MyApp.Vault

  macaroon :api do
    prefix "myapp"                                  # 2-32 chars [a-z][a-z0-9]*, no "_"
    identity :id                                    # PK or one-key identity: string/ci_string/uuid/integer
    revoked_when expr(not is_nil(revoked_at))
    default_ttl 30 * 86_400                         # seconds, :infinity, or fn input -> ... end
    accepted_key_versions 1                         # default; see Revocation

    caveat :ip, :string, check: MyApp.Caveats.RemoteIp
    caveat :actions, {:array, :string},
      phase: :authorize,
      check: AshVault.Macaroon.Caveats.ActionIn
  end
end
```

Generated: a `:mint_api` generic action and an `:api_by_token` read (`get? true`, sensitive
`:token` argument), both with code interfaces. Rename them with `mint_action` / `read_action`.

```elixir
{:ok, token} = ApiKey.mint_api(key.id, %{caveats: %{ip: "203.0.113.7"}, ttl: 3600},
                               tenant: org.id, actor: admin)
{:ok, key} = ApiKey.api_by_token(token, context: %{remote_ip: "203.0.113.7"})
key.__metadata__.macaroon   #=> %AshVault.Macaroon.Verified{}

{:ok, narrower} = AshVault.Macaroon.attenuate(token, actions: ["read"])  # no key needed
```

## Rules

- Recompile vaults built with `use AshVault.Vault` to use one current-key
  lookup per mint. The handle stays inside that operation. Hand-written
  vaults keep using `mac_key_version!/1` and `mac_at!/3`. Verification still
  reads the stated version before checking the active version window.

- **`revoked_when` must be exactly `false` for a live token.** `true`, `nil` and errors all
  revoke. `revoked_at <= now()` is `nil` while `revoked_at` is unset, so it revokes every
  key. Write `not is_nil(revoked_at) and revoked_at <= now()`.
- **Verifying needs no tenant.** The token carries its scope. A request that already has a
  tenant must match it, or the read fails with `:scope_mismatch`. A token reveals its
  tenant id.
- **The verifying read obeys policies.** It usually runs with no actor, so add a `bypass`
  for `:api_by_token` (and any sign-in read). The token is the credential.
- **Caveat checks may only narrow.** A check decides from its own value and the request.
  Never write one that grants more for some value, such as an `admin: true` caveat. That
  breaks attenuation for every token of the macaroon.
- **Undeclared caveats or wrong value types are rejected** (`:unknown_caveat`,
  `:caveat_type`). Supported types: `:string`, `:integer`, `:boolean`, `:utc_datetime`,
  `:utc_datetime_usec`, `{:array, :string}`, `{:array, :integer}`.
- **`phase: :authorize` caveats are enforced only by `AshVault.Checks.MacaroonAllows`.**
  Put it on every resource a macaroon actor can reach, or in a shared policy:

  ```elixir
  policy always() do
    forbid_unless {AshVault.Checks.MacaroonAllows, macaroon: :api, when_absent: true}
    authorize_if actor_present()
  end
  ```

  The compiler only sees the declaring resource's policies. Set
  `require_authorize_enforcement? true` to refuse such tokens unless the caller passes
  `context: %{ash_vault: %{authorize_caveats_enforced?: true}}`.
- **Use the actor the verifying read returned.** The verified macaroon lives in
  `__metadata__`. `Ash.reload/2`, `Ash.get/3` or a per-request reload drops it, and with
  `when_absent: true` every authorize-phase caveat then silently stops applying.
- **Computed options.** Only three options can be computed:
  - `default_ttl` as a function or module must have a finite `max_ttl` (compile error
    otherwise), and its result is clamped to `max_ttl`. A `:ttl` argument above `max_ttl` is
    refused, not clamped.
  - `accepted_key_versions` takes a module or MFA, never an inline fn. If it fails, it
    falls back to `1`.
  - A caveat `check:` may be an inline fn.
- **Renaming the resource module or the macaroon invalidates every outstanding token.**

## Match signed values to a record

Use `AshVault.Macaroon.Caveats.RecordAttribute` in the verifying read.
The token name can differ from the attribute name.

```elixir
caveat :region, :string,
  check: {AshVault.Macaroon.Caveats.RecordAttribute, attribute: :home_region}

caveat :deadline, :utc_datetime_usec,
  check: {AshVault.Macaroon.Caveats.RecordAttribute, attribute: :ends_at, deadline?: true}
```

Use the generated interface or build a fresh query with `Ash.Query.for_read/3`.
A read that sets only `action:` at execution time, or reuses the query from
`return_query?: true`, misses the final expiry hook. AshVault refuses both
with `Ash.Error.Query.InvalidQuery`.

Require the expected caveats in the mint policy. The read checks every
signed value against the row. It selects bound attributes internally
and keeps the caller's projection on the returned record. It rechecks
the earliest signed expiry and each stored deadline after all requested
loads and calculations finish. With a stored deadline and finite `max_ttl`, a
token without a signed expiry is also refused.

If creating a row consumes a unique ID, put
`validate {AshVault.Macaroon.Validations.EncodableCaveats, macaroon: :api}`
after setting the attributes. It checks each bound value against the
encoded byte limit before the insert.

## Plug sign-in

For a plug, use a read with `prepare {AshVault.Macaroon.Preparations.Verify, macaroon: :api,
argument: :api_key, mode: :sign_in}`. In `:sign_in` mode, an invalid or revoked token returns
`[]` (send 401). Any `{:error, _}` is an outage or config fault (send 503). Never turn an error
into a 401.

## Revocation

| Scope of revocation | How | Error |
|---|---|---|
| One record | make `revoked_when` true | `MacaroonRevoked`, `:record` |
| All tokens in the scope | `AshVault.rotate_key!(MyApp.Vault, scope, nil, purpose: :mac)` | `MacaroonRevoked`, `:key_retired` |
| Everything the scope issued | `AshVault.destroy_keys!/3` (erasure) | `InvalidMacaroon`, `:bad_signature` |

- With `accepted_key_versions 1` (default), **any** `:mac` rotation logs out every token of
  that macaroon in the scope. Use `2` so scheduled rotations do not cut off live clients.
- The `:mac` keyring is shared per scope with every other macaroon and every `Vault.mac!`
  user. Rotating `:data` never affects macaroons.
- Erased-scope tokens report as forgeries on purpose. Do not try to tell them apart for the
  caller. Use telemetry instead.

## Errors

- `AshVault.Errors.InvalidMacaroon`: the token is bad. Reject it.
- `AshVault.Errors.MacaroonRevoked`: the token was valid but is revoked. Reject it.
- Retry `AshVault.Errors.ProviderUnavailable`, including local `:crypto` failures with reason
  `:low_entropy`. **Never** report it as an invalid token.
- `AshVault.Errors.ProviderForbidden`: the key store refused (`403`); a configuration
  fault. Alert, do not retry, and **never** report it as an invalid token.

Never log tokens. Never return the precise rejection reason to the holder. For operators,
attach a handler to `[:ash_vault, :macaroon, :rejected]` telemetry, which carries the
precise `:reason`.

## Automatic rotation

For tokens placed in consumers' configuration, add a `rotation` inside the `macaroon`
instead of rotating by hand or writing a scheduler. See
[Macaroon rotation](../documentation/topics/macaroon-rotation.md).

- The DSL holds wiring (`source`, `delivery`, `issue_action`, `revoke_action`). Lifetime,
  grant, caveats and consumers are per credential, from the source's `Spec`.
- `issue_action` must only write the row. Rotation mints the token through the macaroon.
- The macaroon needs a finite `max_ttl`. A credential's `lifetime` is held to it.
- Keep the `last_used_at` attribute current on verification. Rotation revokes a
  superseded credential only after it has gone unused for the quiet period.
- A failed current credential read reports `Read` and `healthy: 0`. Reconcile again after
  recovery. On a second early rotation, a predecessor still in use expires naturally.
- Schedule the generated rotate action (AshOban `scheduled_actions`, one node at a time).
- With `AshVault.Macaroon.Rotation.OpenBaoKV` and External Secrets, keep
  `refreshInterval` well under the quiet period. Restart start-only consumers with
  Reloader on the synced Secret; rotation never restarts workloads.
- Never log or inspect `Secret.reveal/1`'s result. Deliveries call it only to write.
