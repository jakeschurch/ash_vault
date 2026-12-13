# ADR 0002 — AshVault distinguishes its crypto failures instead of returning a generic error

Status: accepted
Date: 2026-09-21

## Context

[`ash_cloak`'s security considerations][ash_cloak] recommend reporting
"decryption failed" to avoid disclosing why a read failed. That's the
message we recommend for a public API too.

Operators need more detail. AshVault returns distinct `Ash.Error` structs
and checks the tombstone before attempting decryption. This follows
[the threat model](../../documentation/topics/threat-model.md).

> A provider outage never looks like erasure; erasure never looks like an outage or like
> tampering; a configuration typo is never reported as either.

## What the distinguishable errors actually disclose

A caller who sees a raw error can learn something about a scope. That can
happen when they read a field through your application or when they write
bytes to the database and trigger a read. AshVault relies on your application
to authorize access, for example through `Ash.Policy.Authorizer`.

| Error | What the attacker learns |
|---|---|
| `KeyDestroyed` | this scope has been crypto-erased |
| `KeyNotFound` | the envelope names a key version the provider does not have |
| `ProviderUnavailable` | the provider couldn't complete the request |
| `CiphertextIntegrityFailed` | the AEAD tag did not verify under this scope/resource/field |
| `KeySizeMismatch` | the deployment's key size disagrees with its cipher |

The envelope already contains the cipher id and key version. **Erasure is
observable** to someone who can see the error. The stored bytes alone don't
say whether the provider still has the key. We accept that disclosure to
operators who need to confirm erasure.

AES-256-GCM has no padding. A wrong key, a change to the scope, resource or
field, and a modified ciphertext or tag all produce the same authentication
failure. `AshVault.Ciphers.AES.GCM.decrypt/3` also checks for a 16-byte tag
and a 12-byte nonce before calling `:crypto`.

## Why the operational requirement wins

Imagine OpenBao goes down. If every read returns "decryption failed",
you have to check the key store by hand before you can tell a customer
whether their data was erased.

- For `ProviderUnavailable`, investigate the provider and retry once it recovers.
- For `KeyDestroyed`, check the erasure request. Retrying won't bring the key back.
- For `KeySizeMismatch`, check `key_bytes:` against the cipher. Before this error
  existed, a mismatch surfaced as `CiphertextIntegrityFailed` on reads and
  `ProviderUnavailable` on writes. Neither pointed to the configuration.

## Mitigation

Keep the detailed errors in your operator tools and runbooks. Map them to a
generic response in `AshJsonApi`, `AshGraphql` or Phoenix, where you know
who's asking.

```elixir
defp to_public_error(%module{})
     when module in [
            AshVault.Errors.KeyDestroyed,
            AshVault.Errors.KeyNotFound,
            AshVault.Errors.CiphertextIntegrityFailed,
            AshVault.Errors.ProviderUnavailable,
            AshVault.Errors.KeySizeMismatch,
            AshVault.Errors.InvalidCiphertext,
            AshVault.Errors.UnsupportedCipher,
            AshVault.Errors.UnsupportedEnvelope
          ] do
  # Log the real one. Return the generic one.
  %{status: 422, code: "unprocessable", message: "This field could not be read."}
end
```

Confirm deletion only after the authorized destroy succeeds. A `KeyDestroyed`
read can also follow an interrupted destroy that left keys behind.

Keep plaintext out of the error structs too. `AshVault.Errors.SerializationFailed`
redacts the value in `:reason`. `AshVault.Scopes.AshTenant.describe_tenant/1`
gives `AshVault.Errors.MissingScope` a description of the tenant's shape.

## Consequences

* Operators can distinguish an outage, erasure and misconfiguration. Anyone
  who sees `KeyDestroyed` can also tell that a scope was erased.
* Your application controls which errors reach callers. See
  [Operations](../../documentation/topics/operations.md) and the threat model.
* Review error disclosure for each new cipher. The `AshVault.Cipher` behaviour
  alone can't guarantee the same properties as GCM.

## Related

* [Threat model §8 — Operational distinguishability](../../documentation/topics/threat-model.md)
* [Operations — the error taxonomy](../../documentation/topics/operations.md)
* `AshVault.Errors`
* [ash_cloak security considerations][ash_cloak]

[ash_cloak]: https://deepwiki.com/ash-project/ash_cloak/6.2-security-considerations
