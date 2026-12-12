defmodule AshVault.Errors do
  @moduledoc """
  Error structs raised and returned by the AshVault crypto core.

  Every error is a [Splode](https://hex.pm/packages/splode) error struct, which means it
  is a regular `Exception` that can be raised, but also carries a `:class` (always
  `:invalid` here) so it can be aggregated by Ash's error handling.

  The modules are:

    * `AshVault.Errors.MissingScope` — the encryption scope could not be resolved
    * `AshVault.Errors.KeyNotFound` — the provider has no such key and no tombstone
    * `AshVault.Errors.KeyDestroyed` — the key was deliberately destroyed (crypto-erasure)
    * `AshVault.Errors.ProviderUnavailable` — transport/backend failure, retryable
    * `AshVault.Errors.ProviderForbidden` — the key store answered and refused the
      request (`403`): a policy, credential or addressing fault, **not** an outage and not
      fixed by retrying the same request
    * `AshVault.Errors.CiphertextIntegrityFailed` — AEAD tag mismatch; the stored
      bytes do not verify. A ciphertext-integrity failure, **not** an access-control one
    * `AshVault.Errors.UnsupportedEnvelope` — envelope version this build cannot parse
    * `AshVault.Errors.UnsupportedCipher` — cipher id not in the registry
    * `AshVault.Errors.InvalidCiphertext` — malformed, truncated or foreign bytes
    * `AshVault.Errors.KeySizeMismatch` — the provider's keys are the wrong size for
      the cipher; a configuration fault, **not** retryable and not tampering
    * `AshVault.Errors.InvalidScope` — an `AshVault.Scope` returned a non-binary key
    * `AshVault.Errors.OpaqueKeyUnsupported` — the provider returned an opaque
      `AshVault.Key` handle and the cipher can only use raw bytes; a configuration
      fault, not retryable and not tampering
    * `AshVault.Errors.LookupUnsupported` — a `searchable?: true` field needs a lookup
      token and the key provider has no `lookup_key/1`; a configuration fault, and
      normally caught at compile time by `AshVault.Verifiers.VerifyVault`
    * `AshVault.Errors.LookupNormalizationFailed` — a searchable field's `normalize:`
      strategy returned something that is not a binary
    * `AshVault.Errors.InvalidMac` — a MAC tag does not verify for this data, context
      and key version. Not an outage, not erasure
    * `AshVault.Errors.PurposeUnsupported` — the key provider cannot serve keys for a
      purpose (such as `:mac`); a configuration fault, not retryable
    * `AshVault.Errors.InvalidMacaroon` — a macaroon is malformed, forged, tampered,
      expired, fails a caveat, or names a record that does not exist
    * `AshVault.Errors.MacaroonRevoked` — a macaroon was valid once and has been revoked:
      by its record, by retiring its `:mac` key version, or by destroying its scope

  For MACs the taxonomy reads: `KeyDestroyed` — the scope was erased, so every tag it
  ever issued is revoked; `KeyNotFound` — the tag names a key version that does not exist;
  `ProviderUnavailable` — retry, nothing was decided; `InvalidMac` — the tag is wrong.

  A destroyed key must never surface as `AshVault.Errors.CiphertextIntegrityFailed`:
  destruction is checked before any decryption is attempted.
  """
end

defmodule AshVault.Errors.MissingScope do
  @moduledoc """
  Raised when the encryption scope for a field could not be resolved.

  The most common cause is executing an Ash action without a tenant against a resource
  that uses tenant-scoped encryption.
  """

  use Splode.Error,
    fields: [:resource, :field, :scope_module, :reason, :tenant, :operation],
    class: :invalid

  def message(%{reason: :unsupported_tenant_shape} = error) do
    """
    Cannot #{verb(error)} #{inspect(error.resource)}.#{error.field} because the tenant is \
    of a shape #{inspect(error.scope_module)} cannot turn into a stable scope key.

    Received: #{error.tenant || "(not recorded)"}

    A tenant was present — this is not a missing-tenant error. Accepted shapes are:

      * a binary, used as-is
      * an atom or an integer, stringified
      * a struct with a non-nil `:id`, reduced to the stringified id

    To support another shape, implement `to_scope_key/2` in your own
    `AshVault.Scope` module (see `#{inspect(error.scope_module)}.to_scope_key/2`) and
    configure it as the vault's `:scope`.
    """
  end

  def message(%{reason: reason} = error) when reason not in [nil, :no_tenant] do
    """
    Cannot #{verb(error)} #{inspect(error.resource)}.#{error.field}: \
    #{inspect(error.scope_module)} could not resolve a scope (#{inspect(reason)}).
    """
  end

  def message(%{resource: resource, field: field} = error) do
    """
    Cannot #{verb(error)} #{inspect(resource)}.#{field} because no Ash tenant was present.

    This resource uses tenant-scoped encryption.
    Pass a tenant when executing the Ash action or configure another AshVault scope.
    """
  end

  defp verb(%{operation: :decrypt}), do: "decrypt"
  defp verb(%{operation: :mac}), do: "compute a MAC for"
  defp verb(%{operation: :verify_mac}), do: "verify a MAC for"
  defp verb(_error), do: "encrypt"
end

defmodule AshVault.Errors.KeySizeMismatch do
  @moduledoc """
  Raised when the key material a provider supplies is not the size the cipher requires.

  This is a **configuration** fault — a `key_bytes:` that disagrees with the cipher, an
  OpenBao `key_type:` of `aes128-gcm96` under a 256-bit cipher, a truncated key file.
  It is deliberately neither `AshVault.Errors.CiphertextIntegrityFailed` (which would tell
  an operator their data had been tampered with) nor
  `AshVault.Errors.ProviderUnavailable` (which would tell them to retry a permanent
  misconfiguration forever). Fix the configuration; retrying cannot help.
  """

  use Splode.Error, fields: [:provider, :cipher, :expected, :actual], class: :invalid

  def message(%{provider: provider, cipher: cipher, expected: expected, actual: actual}) do
    """
    Key size mismatch: #{inspect(cipher)} requires #{inspect(expected)}-byte keys, but \
    #{inspect(provider)} supplied #{inspect(actual)} bytes.

    This is a configuration fault, not tampering and not an outage. Retrying will not
    help. Check the provider's `:key_bytes` (or OpenBao's `:key_type`) against the
    vault's `:cipher`.
    """
  end
end

defmodule AshVault.Errors.InvalidScope do
  @moduledoc """
  Raised when an `AshVault.Scope` implementation returns something other than a binary.

  Scope keys address key material in the provider and are baked into the AAD of every
  ciphertext, so they must be stable across processes, releases and OTP upgrades. A
  non-binary term is not: `:erlang.term_to_binary/1` is explicitly not stable, and an
  encoding change would relocate a tenant's tombstone and key name at once.

  The `:scope` field holds a **description** of the offending term, never the term
  itself — see `AshVault.Scope.describe/1`. A scope term is usually a tenant, and a
  loaded tenant record carries customer PII into every log line and APM trace this error
  reaches. The shape is the entire diagnosis.
  """

  use Splode.Error, fields: [:scope_module, :scope, :resource, :field], class: :invalid

  def message(%{scope_module: scope_module, scope: scope}) do
    """
    #{inspect(scope_module)}.resolve!/1 returned #{scope}, which is not a binary.

    AshVault scope keys must be binaries: they name key material in the provider and are
    bound into every ciphertext's associated data, so they have to be stable across
    processes, releases and OTP upgrades.
    """
  end
end

defmodule AshVault.Errors.KeyNotFound do
  @moduledoc """
  Raised when the key provider has no key for the requested scope and version,
  and no tombstone recording that it was destroyed.
  """

  use Splode.Error, fields: [:scope, :key_version], class: :invalid

  def message(%{scope: scope, key_version: version}) do
    """
    No encryption key found for scope #{inspect(scope)} (version #{inspect(version)}).
    """
  end
end

defmodule AshVault.Errors.KeyDestroyed do
  @moduledoc """
  Raised when the key needed to decrypt a value was deliberately destroyed.

  This is crypto-erasure: the data is unrecoverable by design.
  """

  use Splode.Error, fields: [:scope, :key_version, :resource, :field], class: :invalid

  def message(%{scope: scope, key_version: v}) do
    """
    Encryption key for scope #{inspect(scope)} (version #{inspect(v)}) has been destroyed.

    This data was cryptographically erased and cannot be recovered.
    """
  end
end

defmodule AshVault.Errors.ProviderUnavailable do
  @moduledoc """
  Raised when the key provider could not be reached or failed for a transient reason.

  Unlike the other errors in this namespace, this one is generally retryable.

  A lost response to rotation (`{:rotation_unconfirmed, reason}`) requires checking
  the current version before attempting another rotation.

  Another reason that is **not** retryable is `{:not_started, app}`: an OTP application
  the provider needs is not running. That is a deployment fault in the *host*
  application, the backend was never contacted, and no amount of retrying will start an
  application. It is reported here, rather than as a bare transport failure, because the
  two are otherwise indistinguishable — see `message/1`.
  """

  use Splode.Error, fields: [:provider, :reason], class: :invalid

  def message(%{provider: provider, reason: {:rotation_unconfirmed, _}}) do
    "Key provider #{inspect(provider)} could not confirm rotation. Check the current key version before retrying."
  end

  def message(%{provider: provider, reason: {:not_started, app}}) do
    """
    Key provider #{inspect(provider)} cannot run: the #{inspect(app)} application is not started.

    This is not an outage. No request was made and the backend was never contacted — it
    may well be perfectly healthy. Retrying will not help; start the application.

      * In an application, add it to `:extra_applications` in `mix.exs`, or depend on it
        directly so it starts with your release:

            def application do
              [extra_applications: [:logger, #{inspect(app)}]]
            end

      * In a `mix` task, a script or a release command — which configure the application
        but do not start it — start it yourself first:

            {:ok, _apps} = Application.ensure_all_started(#{inspect(app)})
    """
  end

  def message(%{provider: provider, reason: {:kubernetes_auth, reason}}) do
    """
    Key provider #{inspect(provider)} could not log in to OpenBao with Kubernetes auth: \
    #{inspect(reason)}.

    Retryable: the token holder backs off and logs in again. If it persists, check the
    `auth: {:kubernetes, ...}` role and mount, that the service-account token file is
    mounted at `:jwt_path`, and that the role binds this pod's service account and
    namespace.
    """
  end

  def message(%{provider: provider, reason: {:cacertfile_unreadable, path}}) do
    """
    Key provider #{inspect(provider)} cannot reach OpenBao: :cacertfile #{inspect(path)} is \
    not a readable file.

    No connection was attempted. Mount the CA bundle that signed the OpenBao server
    certificate at that path, or correct `:cacertfile`.
    """
  end

  def message(%{provider: provider, reason: reason}) do
    """
    Key provider #{inspect(provider)} is unavailable: #{inspect(reason)}.
    """
  end
end

defmodule AshVault.Errors.ProviderForbidden do
  @moduledoc """
  Raised when the key store answered and **refused** the request: OpenBao's `403
  permission denied`.

  This is not `AshVault.Errors.ProviderUnavailable`. The backend is up and made a
  decision; retrying the same request with the same credential gets the same answer. It
  is a configuration fault an operator must fix — the policy, the token, or the address —
  so alert on it rather than retry it.

  `:operation` names the request that was refused (`:encrypt`, `:hmac`, `:create_key`,
  `:read_key`, `:read_tombstone`, ...) so the missing grant can be found without a
  server audit log. It is `nil` when the request is not known. The transit key name is
  deliberately absent: it is a reversible encoding of the tenant id.

  A tombstone read refused with `403` is this error, which still fails closed: nothing
  that cannot read the tombstone ever reports a scope as intact.
  """

  use Splode.Error, fields: [:provider, :operation], class: :invalid

  def message(%{provider: provider, operation: :encrypt}) do
    """
    Key provider #{inspect(provider)} was refused by OpenBao (403) on encrypt.

    Not an outage, and retrying will not help. OpenBao treats an encrypt against a key it
    cannot see as a request to create that key, which needs `create` on the encrypt path.
    AshVault creates keys explicitly first, so this usually means one of:

      * The key was created moments ago and `:address` reaches HA standby nodes, which
        serve reads and policy checks from their own, briefly lagging, copy of the data.
        Point `:address` at the active node only (the chart's `<release>-active` Service).
      * The key was deleted out from under the application.
      * The token's policy lacks `update` on the encrypt path.
    """
  end

  def message(%{provider: provider, operation: operation}) do
    """
    Key provider #{inspect(provider)} was refused by OpenBao (403)#{describe(operation)}.

    Not an outage, and retrying will not help. Check that the token's policy grants the
    path, that the token has not been revoked, and that `:address` points at the server the
    token was issued by.
    """
  end

  defp describe(nil), do: ""
  defp describe(operation), do: " on #{operation}"
end

defmodule AshVault.Errors.CiphertextIntegrityFailed do
  @moduledoc """
  Raised when the AEAD authentication tag does not verify.

  The "authentication" here is the *authenticated* in authenticated encryption: a
  cryptographic check that the stored bytes are the bytes AshVault wrote, under the key
  and the associated data it wrote them with. Causes are tampering with the stored
  ciphertext, decrypting with the wrong key, or decrypting under different associated
  data (a different scope, resource or field).

  It is **not** an authorization or sign-in failure, and has nothing to do with
  `AshAuthentication` or `Ash.Policy.Authorizer`. AshVault performs no authorization at
  all; by the time a value reaches the crypto layer Ash has already decided the caller
  may have it. This error is named for ciphertext integrity for exactly that reason: an
  earlier name borrowed the word "authentication", and read as an access-control error it
  gets triaged as a routine permissions problem, when it in fact means someone or
  something is writing to your ciphertext columns.

  A destroyed key must never surface here: destruction is checked before any decryption
  is attempted, and reports `AshVault.Errors.KeyDestroyed`.
  """

  use Splode.Error, fields: [:resource, :field, :key_version], class: :invalid

  def message(%{resource: resource, field: field, key_version: version}) do
    """
    Ciphertext for #{inspect(resource)}.#{field} failed its integrity check (key version #{inspect(version)}).

    The stored bytes were modified, were encrypted for a different tenant, resource or
    field, or were encrypted with a different key.

    This is not an authorization error. AshVault performs no authorization; if this
    operation reached the crypto layer, Ash had already authorized it.
    """
  end
end

defmodule AshVault.Errors.UnsupportedEnvelope do
  @moduledoc """
  Raised when an envelope carries a version byte this build does not know how to parse.
  """

  use Splode.Error, fields: [:version], class: :invalid

  def message(%{version: version}) do
    """
    Unsupported AshVault envelope version: #{inspect(version)}.
    """
  end
end

defmodule AshVault.Errors.UnsupportedCipher do
  @moduledoc """
  Raised when an envelope names a cipher that is not present in the cipher registry.
  """

  use Splode.Error, fields: [:cipher_id], class: :invalid

  def message(%{cipher_id: cipher_id}) do
    """
    Unsupported cipher: #{inspect(cipher_id)}.

    Register it under `config :ash_vault, :ciphers, %{...}` if this build should support it.
    """
  end
end

defmodule AshVault.Errors.InvalidCiphertext do
  @moduledoc """
  Raised when a stored value is not a well-formed AshVault envelope.
  """

  use Splode.Error, fields: [:reason], class: :invalid

  def message(%{reason: reason}) do
    """
    Value is not a valid AshVault envelope: #{inspect(reason)}.
    """
  end
end

defmodule AshVault.Errors.OpaqueKeyUnsupported do
  @moduledoc """
  Raised when a key provider returned an opaque `AshVault.Key` handle to a cipher that
  can only work on raw key bytes.

  This is a configuration fault, not a transport failure and emphatically not tampering:
  the pairing of provider and cipher is wrong and will be wrong on every retry. The
  alternative — silently fetching the bytes out of the handle and carrying on — would
  put the key back on the BEAM heap, which is the exact thing the handle exists to
  prevent, so AshVault refuses instead.
  """

  use Splode.Error,
    fields: [:cipher, :provider, :resource, :field, :operation],
    class: :invalid

  def message(%{cipher: cipher, provider: provider} = error) do
    """
    #{inspect(cipher)} cannot use the opaque key handle returned by #{inspect(provider)}#{at(error)}.

    #{inspect(provider)} returned an `%AshVault.Key{}` handle, which keeps key material
    outside the BEAM heap, but #{inspect(cipher)} only accepts raw key bytes.

    Either configure a cipher that understands handles (for example
    `AshVaultRustler.Cipher`), or configure a provider that returns binaries.
    AshVault will not unwrap the handle for you: doing so would copy the key onto the
    BEAM heap, which is the one thing the handle exists to prevent.
    """
  end

  defp at(%{resource: nil}), do: ""

  # The verb follows the operation: reporting a failed decrypt as "encrypting" sends
  # the operator looking at the wrong half of the system.
  defp at(%{resource: resource, field: field, operation: operation}) do
    ", #{verb(operation)} #{inspect(resource)}.#{field}"
  end

  defp verb(:decrypt), do: "decrypting"
  defp verb(:mac), do: "computing a MAC for"
  defp verb(:verify_mac), do: "verifying a MAC for"
  defp verb(_operation), do: "encrypting"
end

defmodule AshVault.Errors.InvalidMac do
  @moduledoc """
  Raised by `verify_mac!` when a tag does not verify.

  The key version was found, the scope is not destroyed and the provider answered: the
  tag is simply not the tag for this data, under this context (scope, resource, field)
  and this key version. Causes are a forged or tampered tag, tampered data, a tag
  replayed from another scope, resource or field, or a tag paired with the wrong key
  version.

  It is deliberately distinct from the three answers that are *not* "the tag is wrong":

    * `AshVault.Errors.KeyDestroyed` — the scope was crypto-erased; every tag it issued is
      revoked, permanently
    * `AshVault.Errors.KeyNotFound` — the claimed key version does not exist
    * `AshVault.Errors.ProviderUnavailable` — the provider could not answer; retry

  The struct carries neither the tag nor the data. A tag is a bearer credential, and Ash
  logs and reports errors verbatim.
  """

  use Splode.Error, fields: [:resource, :field, :key_version], class: :invalid

  def message(%{resource: resource, field: field, key_version: version}) do
    """
    MAC verification failed for #{inspect(resource)}.#{field} (key version #{inspect(version)}).

    The tag does not match the data under this scope, resource, field and key version.
    This is not an outage and not erasure: the tag, the data or the key version presented
    with it is wrong.
    """
  end
end

defmodule AshVault.Errors.PurposeUnsupported do
  @moduledoc """
  Raised when the key provider cannot serve keys for a purpose — typically a vault asked
  to `mac!` over a provider whose `c:AshVault.KeyProvider.purposes/0` does not list
  `:mac`, or a third-party provider written before purposes existed.

  A configuration fault: retrying cannot help, and it is never reported as
  `AshVault.Errors.ProviderUnavailable`. `use AshVault.Vault` catches it at compile time
  whenever a `mac:` is configured explicitly and the provider module is already
  compiled; this is the runtime backstop.
  """

  use Splode.Error, fields: [:provider, :purpose], class: :invalid

  def message(%{provider: provider, purpose: purpose}) do
    """
    #{inspect(provider)} cannot serve #{inspect(purpose)} keys: its \
    `purposes/0` does not list #{inspect(purpose)}.

    Implement the optional `AshVault.KeyProvider` callbacks `purposes/0`,
    `current_key/2`, `get_key/3` and `rotate/2` for it — see "Writing a key provider" —
    or use a provider that ships them (`Memory`, `Local`, `OpenBao`, `OpenBaoTransit`).
    """
  end
end

defmodule AshVault.Errors.InvalidMacaroon do
  @moduledoc """
  Raised or returned when a macaroon does not verify, and the reason is the token itself.

  `:reason` says which check failed, and is safe to log:

    * `:bad_signature` — the token did not verify. This is the **only** reason given for
      any failure before the signature has verified: malformed bytes, an unknown envelope
      version, a token for another macaroon, a scope with no key, a crypto-erased scope,
      or a forged, tampered, reordered, truncated or appended-without-signature chain. A
      forged token must not learn which tenants exist or were erased; the precise reason
      is on the `[:ash_vault, :macaroon, :rejected]` telemetry event instead
    * `:scope_mismatch` — a genuine token for a different tenant than the request's
    * `:unknown_key_version` — a genuine token whose keyring the provider can no longer
      find (an inconsistent key store)
    * `:unenforced_caveats` — the token carries `phase: :authorize` caveats and the
      verifying read requires the caller to assert they are enforced
    * `:unknown_caveat` — a caveat this macaroon does not declare
    * `:caveat_type` — a caveat value whose encoded type disagrees with the declaration
    * `:expired` — an `expires_at` caveat has passed
    * `{:caveat_failed, name}` — a declared caveat's check refused the request
    * `:not_found` — the signature is good but no record has the token's identity

  It is deliberately distinct from `AshVault.Errors.MacaroonRevoked` (the token was good
  and has been withdrawn) and from `AshVault.Errors.ProviderUnavailable` (nothing was
  decided; retry). An outage is never reported as an invalid token.

  The struct carries no token bytes, no identity and no signature: a macaroon is a bearer
  credential, and Ash logs errors verbatim.
  """

  use Splode.Error, fields: [:resource, :macaroon, :reason], class: :invalid

  def message(%{resource: resource, macaroon: macaroon, reason: reason}) do
    """
    Invalid #{inspect(macaroon)} macaroon for #{inspect(resource)}: #{describe(reason)}.
    """
  end

  defp describe(:unenforced_caveats),
    do: "it carries authorize-phase caveats and their enforcement was not asserted"

  defp describe(:scope_mismatch), do: "the token belongs to a different tenant"
  defp describe(:unknown_key_version), do: "the token names an unknown key version"
  defp describe(:bad_signature), do: "the signature does not verify"
  defp describe(:unknown_caveat), do: "the token carries an undeclared caveat"
  defp describe(:caveat_type), do: "a caveat value has the wrong type"
  defp describe(:expired), do: "the token has expired"
  defp describe({:caveat_failed, name}), do: "caveat #{inspect(name)} refused the request"
  defp describe(:not_found), do: "no record has this token's identity"
  defp describe(other), do: inspect(other)
end

defmodule AshVault.Errors.MacaroonRevoked do
  @moduledoc """
  Returned when a macaroon verified once and has since been revoked. `:reason` names the
  level that revoked it:

    * `:record` — the record's `revoked_when` expression is not `false`
    * `:key_retired` — the token's `:mac` key version has fallen outside the macaroon's
      `accepted_key_versions` window after the scope's `:mac` keyring was rotated
    * `:scope_destroyed` — the scope was crypto-erased between the signature check and the
      key-window check. A token presented *after* erasure cannot have its signature
      checked at all, and is reported as `AshVault.Errors.InvalidMacaroon`
      (`:bad_signature`) like any other unverifiable token — telling it apart would tell
      a forger which tenants were erased

  Not an outage and not a forgery. Like `AshVault.Errors.InvalidMacaroon` it carries no
  token material.
  """

  use Splode.Error, fields: [:resource, :macaroon, :reason], class: :invalid

  def message(%{resource: resource, macaroon: macaroon, reason: reason}) do
    """
    The #{inspect(macaroon)} macaroon for #{inspect(resource)} has been revoked \
    (#{describe(reason)}).
    """
  end

  defp describe(:record), do: "its record is revoked"
  defp describe(:key_retired), do: "its key version was retired by rotation"
  defp describe(:scope_destroyed), do: "its scope was crypto-erased"
  defp describe(other), do: inspect(other)
end
