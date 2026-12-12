# Architecture

The Ash extension handles reads and writes on your resource. The vault coordinates
five behaviours that decide how to scope, encrypt, store and rotate keys and values.

```
Ash resource
  └─ AshVault (Spark extension)          transformers rewrite the resource
       ├─ AshVault.Changes.Encrypt       write path  (before_action / atomic)
       └─ AshVault.Calculations.Decrypt  read path   (calculation)
            │
            ▼
       AshVault.Vault                    bundles the five components below
            ├─ AshVault.Scope            operation → scope key  (a binary)
            ├─ AshVault.KeyProvider      scope → key material, rotation, erasure
            ├─ AshVault.Cipher           (plaintext, key, aad) → (ciphertext, nonce, tag)
            ├─ AshVault.Envelope         payload → the bytes stored in the column
            └─ AshVault.RotationPolicy   should this write rotate first?
```

You can also call the vault directly. For example, `MyApp.Vault.encrypt!/2` takes
a binary and an `AshVault.Context` without going through an Ash action.

## The extension layer

`use Ash.Resource, extensions: [AshVault]` plus an `ash_vault` section replaces every
encrypted attribute at compile time. For `encrypt :email`,
`AshVault.Transformers.SetupEncryption`:

1. **removes** the `:email` attribute entity from the resource,
2. adds an `encrypted_email` `:binary` attribute — `sensitive?: true`, `public?: false`,
   `allow_nil?: true`,
3. adds an `:email` calculation of the original type, running
   `AshVault.Calculations.Decrypt`, `filterable?: false, sortable?: false`,
4. rewrites every `:create`/`:update`/`:destroy` action that accepted `:email` so it takes
   an `:email` *argument* of the original type (`sensitive?: true`) plus an
   `AshVault.Changes.Encrypt` change, and drops `:email` from `accept`.

With the original attribute gone, the data layer has no plaintext field to persist.
Marking a field private or sensitive alone wouldn't prevent the write.

> #### The backing column is always nullable {: .info}
>
> The `encrypted_<field>` attribute is `allow_nil?: true` regardless of the original
> attribute's nullability. With `encrypt_nil?: false` a `nil` value legitimately stores SQL
> NULL, and an `allow_nil?: false` column would reject it. Real nullability is enforced by
> the calculation's `allow_nil?` and the action argument's `allow_nil?` instead.

### Write path

`AshVault.Changes.Encrypt` reads the action argument in a `before_action` hook.
Omit the argument on a partial update to leave the ciphertext alone.

`AshVault.encrypt_and_set/4` sets the backing attribute and removes the plaintext
from `changeset.arguments` and `changeset.params`. An atomic write returns
`{:atomic, changeset, %{encrypted_email => blob}}` so Ash gets the scrubbed
changeset on both paths.

The change calls `Ash.Changeset.add_error/2` on failure. Your action can handle
`MissingScope`, `KeyDestroyed` and `ProviderUnavailable` like other Ash errors.

### Read path

`AshVault.Calculations.Decrypt` declares `[:encrypted_email]` as a dependency.
Ash selects the private column, tracks it in `query.context[:private][:depended_on_fields]`
and removes it from the result unless you requested it.

After erasure the calculation returns `{:error, %AshVault.Errors.KeyDestroyed{}}`.
This lets `Ash.read/2` report the error. Returning `:unknown` would tell Ash to
fall back to the data layer, which only has ciphertext or nil.

Ash handles authorization. If a field policy hides the backing attribute, the
calculation passes `%Ash.ForbiddenField{}` through unchanged.

## The plaintext format (AVP)

Before anything is encrypted, the value is serialized by `AshVault.Serializer`:

```
<<"AVP", 1::8, :erlang.term_to_binary(dumped)::binary>>
```

`Ash.Type.dump_to_embedded/3` produces `dumped` for scalars, arrays, embedded
resources and unions. The transformer removed the attribute, so the serializer
reads the type and constraints from `Ash.Resource.Info.calculation(resource, field)`.

The decoder checks the magic bytes and version, then rejects compressed external
terms (`<<131, 80, ...>>`). The `:safe` option alone can't limit decompression.
Ash's `non_executable_binary_to_term/2` with `:safe` prevents new atoms, functions,
references and ports.

## The envelope, and why it carries the key version

`AshVault.Envelope.V1` is the wire format written to the column:

```
<<"AV",                              # magic
  1          :: 8,                   # envelope version
  cid_len    :: 8,
  cipher_id  :: binary-size(cid_len),  # e.g. "aes_256_gcm_v1"
  key_version:: 32-unsigned-big,
  nonce_len  :: 8,
  nonce      :: binary-size(nonce_len),
  tag_len    :: 8,
  tag        :: binary-size(tag_len),
  ciphertext :: binary>>
```

The header tells the reader how to open an old value.

* **Cipher ID.** `AshVault.Cipher.fetch/1` looks up the binary ID stored in the
  envelope. This keeps older values readable after you change the default cipher.
* **Envelope version.** `AshVault.Envelope.decode/1` uses the version byte to pick
  the decoder.
* **Key version.** Rotation creates version *n+1*. Each row still names the
  version it needs. Erasing the scope destroys all versions at once.

Malformed, empty or truncated input returns
`{:error, %AshVault.Errors.InvalidCiphertext{}}`. An unknown version returns
`{:error, %AshVault.Errors.UnsupportedEnvelope{}}`.

## The AAD, and what it binds

```elixir
"ashvault:v1|" <> scope <> "|" <> inspect(resource) <> "|" <> to_string(field)
```

This format is frozen. It is a stable, human-inspectable binary rather than
`:erlang.term_to_binary/1`, because term encoding is not guaranteed stable across OTP
releases and ciphertext has to outlive OTP upgrades.

Binding scope, resource and field into the authentication tag means a ciphertext cannot be
relocated: pasting tenant A's `encrypted_email` into tenant B's row, or `encrypted_ssn`
into `encrypted_email`, or a `users` blob into `contacts`, fails authentication with
`AshVault.Errors.CiphertextIntegrityFailed` rather than silently decrypting into the wrong
place.

The `inspect(resource)` in there is a deliberate tradeoff: renaming a resource module
invalidates its existing ciphertext. If you rename, re-encrypt first.

## `AshVault.Context` — what it is and is not

```elixir
%AshVault.Context{resource: module(), field: atom(), ash_context: map() | struct() | nil}
```

It **is** the non-secret identity of one encrypt-or-decrypt operation: which resource,
which field, and an opaque bag of Ash-supplied information from which the scope is
resolved.

It **is not**:

* a carrier of key material, plaintext or ciphertext — it never holds any of the three;
* `Ash.Scope`. The `scope` option in the `ash_vault` DSL names an `AshVault.Scope`
  *module* — the **key** scope. That is a different thing from `Ash.Scope`/`Ash.Scope.ToOpts`,
  which is Ash's mechanism for forwarding actor/tenant to nested calls. They share a word
  and nothing else.
* something you build by hand. `AshVault.Context.Builder` is the only place contexts are
  constructed — `from_changeset/3` on the write path, `from_calculation/3` on the read
  path, `from_action_input/2` for the `key_lifecycle` generic actions. Each normalizes its
  Ash callback struct into one plain map:

```elixir
%{tenant: tenant, actor: actor, source_context: source_context, phase: :write | :read}
```

That normalization exists because the two Ash callback structs are different shapes, and
because of three traps:

1. `source_context` is **stale** inside a change — it is snapshotted during
   `for_create`/`for_update`, so anything a caller sets with `Ash.Changeset.set_context/2`
   afterwards never reaches `change/3`. The encrypt change rebuilds it from
   `changeset.context` inside the hook.
2. On the write path `changeset.tenant` wins (authoritative and current); on the read path
   the calculation context's `:tenant` wins, falling back to
   `source_context[:private][:tenant]`.
3. The tenant here is the **raw** tenant, never `Ash.ToTenant`-normalized — it may be a
   whole `%Organization{}` struct. Normalizing it to a stable binary is
   `AshVault.Scopes.AshTenant`'s job. See
   [Tenant-scoped encryption](tenant-scoped-encryption.md).

There is no `context \\ nil` default anywhere in AshVault. A missing tenant is not a
fallback to a global key; it is `AshVault.Errors.MissingScope`.

## Where errors come from

| Layer | Errors it can produce |
|---|---|
| Serializer | `SerializationFailed`, `UnsupportedEnvelope` (`layer: :plaintext`), `InvalidCiphertext` |
| Scope | `MissingScope`, `InvalidScope` |
| Key provider | `KeyDestroyed`, `KeyNotFound`, `ProviderUnavailable` |
| Cipher | `CiphertextIntegrityFailed`, `KeySizeMismatch` |
| Envelope | `InvalidCiphertext`, `UnsupportedEnvelope`, `UnsupportedCipher` |

`AshVault.Vault.Runtime` is the single place raw provider error terms are mapped onto those
structs, which is how `:destroyed`, `:not_found` and a transport failure stay three
distinguishable things. See [Operations](operations.md) for what to do about each.

## Related

* [Tenant-scoped encryption](tenant-scoped-encryption.md)
* [Rotation](rotation.md)
* [Crypto-erasure](crypto-erasure.md)
* [Threat model](threat-model.md)
