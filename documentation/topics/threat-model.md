# Threat model

AshVault encrypts individual Ash attributes and stores the keys outside the
database. Each key belongs to a scope, usually an Ash tenant. Start with what
a database backup contains, then consider who can also access the application,
provider or key backups.

## The property we are actually buying

After you destroy a customer's keys, restoring an old database backup restores
the encrypted rows. It can't restore access to those values unless you also
recover the keys. Copies of plaintext and copies of keys need their own
retention policies.

## In scope — attacks AshVault defends against

### 1. Historical PostgreSQL backups, snapshots, and logical dumps

An encrypted column contains an AshVault envelope with magic bytes, envelope
version, cipher ID, key version, nonce, authentication tag and ciphertext.
The transformer removes the original attribute for ordinary encrypted fields.
A `pg_dump`, snapshot, WAL archive or replica therefore has the encrypted
values without the keys. A plaintext column kept during migration is still
visible in backups.

### 2. Accidental restoration after a deletion request

The provider records a **tombstone** for a destroyed scope. Restoring a database
backup leaves that tombstone in place. Reads that need the key return
`AshVault.Errors.KeyDestroyed`, and later writes can't recreate the scope.

### 3. Database compromise without key-provider compromise

Reading PostgreSQL alone doesn't reveal the plaintext of an encrypted field.
Row structure, value lengths and any equality tokens remain visible.

### 4. Ciphertext moved between tenants

AEAD additional authenticated data binds every ciphertext to its scope. Pasting tenant A's
`encrypted_email` into tenant B's row fails authentication, and the two tenants use
different keys besides.

### 5. Ciphertext moved between resources or fields

The same AAD binds resource module and field name:
`"ashvault:v1|<scope>|<Resource>|<field>"`. Copying `users.encrypted_ssn` into
`users.encrypted_email`, or into `contacts.encrypted_phone`, fails authentication rather
than silently decrypting into the wrong field.

### 6. Tampered ciphertext

AES-256-GCM authenticates the ciphertext. Any modified byte — in the ciphertext, the
nonce, or the tag — fails with `AshVault.Errors.CiphertextIntegrityFailed`. AshVault never
returns partially-decrypted or unauthenticated data.

This includes a **truncated tag**, which is a real attack and not an edge case: OTP's
`:crypto.crypto_one_time_aead/7` accepts 1-, 2-, 4-, 8- and 12-byte GCM tags and compares
only their leading bytes, and the envelope carries `tag_len` as a byte read straight from
the database. GCM is CTR mode, so an attacker with database *write* access could XOR the
ciphertext to any chosen plaintext, store `tag_len: 1`, and forge successfully within 256
read attempts. `AshVault.Ciphers.AES.GCM.decrypt/3` therefore requires exactly a 16-byte
tag and a 12-byte nonce before the key reaches `:crypto`, which restores the 2^-128
forgery bound.

### 7. Key rotation without re-encryption

Each envelope carries the key version that produced it, so rotating a scope's key changes
what new writes use without touching, or endangering, existing rows.

### 8. Operational distinguishability

Operators need to distinguish `KeyDestroyed`, `KeyNotFound`,
`ProviderUnavailable`, `CiphertextIntegrityFailed`, `KeySizeMismatch` and
`InvalidScope`. For example, a confirmed erasure can close a deletion request.
An unavailable provider leaves the request unresolved.
See [Operations](operations.md) for how to handle each error.

Exposing these distinctions to callers can reveal which scopes were erased.
Before returning errors through a public API, read
[the decision on distinguishable errors](../adr/0002-distinguishable-crypto-errors.md).

### 9. Unstable identifiers silently relocating key material

Scope keys are binaries derived by stringification, never
`:erlang.term_to_binary/1`, and the AAD format is a frozen, human-inspectable string for
the same reason. The external term format is not guaranteed stable across OTP releases;
an encoding change would relocate a tenant's tombstone (resurrecting the scope with a
fresh key) and its key name (making every existing ciphertext unreadable) in one upgrade.
`AshVault.Vault.Runtime` rejects a non-binary scope with `AshVault.Errors.InvalidScope`,
and every provider rejects one with an `ArgumentError`.

### 10. Untrusted bytes in the decode path

`AshVault.Envelope.decode/1` is total: any binary — truncated, foreign, empty — produces a
tagged error rather than an exception, with no atom interning, no decompression and no
length-driven allocation. The plaintext decoder additionally refuses a compressed external
term (`<<131, 80, ...>>`) outright, because `:safe` does not stop a decompression bomb, and
goes through Ash's `non_executable_binary_to_term/2` helper with `:safe`, which blocks
atom interning and funs/refs/ports.

## Out of scope — non-goals

Account for these risks separately in your application and deployment.

### A compromised application process

Plaintext reaches the BEAM during encryption and decryption. Anyone able to
run code in your application, open a remote console or attach `:observer` can
access that plaintext. Code running as the application can also make the same
provider requests as the application.

### An attacker controlling both the app and the provider

If one credential or host grants access to both systems, whoever controls it
can read the encrypted values and use the provider to decrypt them. Protect
provider credentials separately from database credentials.

### Plaintext that escapes through other doors

* logs, exception reports, and APM traces that capture parameters or structs
* analytics pipelines, data warehouses, and CDC streams fed from the app layer
* external integrations (email, billing, support tooling) that receive plaintext
  legitimately
* caches and search indexes built from decrypted values

Crypto-erasure only erases what the ciphertext held. Everything copied out of AshVault
before erasure is out of its reach — inventory those paths before you promise deletion to
anyone.

### Endpoint and client compromise

A compromised browser, laptop, or operator account sees whatever that user is authorized
to see.

### Traffic analysis and metadata

Row counts, row existence, timestamps, ciphertext length (which leaks plaintext length
within a block), and access patterns are not hidden. AshVault does not pad.

### Authorization

AshVault performs no authorization. `Ash.Policy.Authorizer` and field policies decide who
may read or write; AshVault assumes any operation that reaches it was already authorized.
Adding a second, crypto-layer authorization check would create two sources of truth that
drift.

One constraint comes with that: field policies must use **filter or simple checks only**.
Anything else raises `Ash.Error.Forbidden` with "Field policies must currently use only
filter checks or simple checks". A denied field arrives at the decrypt calculation as
`%Ash.ForbiddenField{}` and is passed through untouched — not decrypted, and not turned
into an error.

### Sorting, ordering and prefix-matching encrypted values

The decrypt calculation is `filterable?: false, sortable?: false`, because randomized AEAD
ciphertext supports neither. This is not a limitation AshVault can configure away.

**Equality** matching is available, as an opt-in, through lookup tokens
(`encrypt :email, searchable?: true`) — at the cost of publishing the equality relation on
that column. See [Searchable fields](searchable-fields.md), and the residual-risk entry
below. Ordering and prefix matching remain impossible by construction, for every field,
searchable or not.

## Residual risks worth writing down

These are known, accepted, and in some cases unfixable. They are here because dropping
them quietly would be the dishonest thing to do.

### The OpenBao token is in the `x-vault-token` header, and telemetry can record it

AshVault never logs the token, never puts it in an error struct, and never puts it in an
exception message — the transport failures it reports carry only the exception *kind* and
reason, never the request.

It cannot promise more than that. The token is sent as the `x-vault-token` header, so the
raw value necessarily sits in the `Req.Request` and `Finch.Request` structs for the life of
the call. `Req`'s own `Inspect` implementation redacts only `authorization`, and Finch's
`[:finch, :request, :start | :stop | :exception]` telemetry metadata carries the request
headers verbatim — which APM handlers routinely record. **If you attach handlers to those
events, filter `x-vault-token` out of the metadata yourself.** Nothing inside AshVault can
do it for you.

This is documented rather than fixed because the fix is not AshVault's to make.

### Exportable transit keys

`AshVault.KeyProviders.OpenBao` uses `exportable: true` transit keys and exports raw key
material to the app; that is what lets the envelope stay self-contained and keeps all
wrapped key material out of the database. The consequence is that anything holding a
`transit/export` capability on those keys can read raw key material. The AshVault
application needs exactly that capability; nothing else should have it.

The residual risk is smaller than it sounds and larger than it looks. Smaller, because an
attacker who can call `transit/export` can almost always call `transit/decrypt` too —
having the key and being able to use the key are close to the same capability. Larger,
because an exported key *stays* in your process: it is a refcounted binary on some
process heap, the BEAM will not zero it, and it shows up in a crash dump, a core file, or
anything that reads `/proc/<pid>/mem`.

`AshVault.KeyProviders.OpenBaoTransit` is the answer to the second half, and is described
below.

## Choosing between the two OpenBao providers

Choose based on where the data encryption key (DEK) may be used, which fields
need equality searches and how many values you read per request. Both providers
use OpenBao Transit.

| | `AshVault.KeyProviders.OpenBao` | `AshVault.KeyProviders.OpenBaoTransit` |
|---|---|---|
| Where the AEAD runs | in your BEAM, `:crypto` | inside OpenBao |
| Raw DEK in process memory | yes, for the life of the call and beyond | **never** |
| Network cost per value (measured) | encrypt 3, **decrypt 2** | encrypt 3, **decrypt 3** |
| `AshVault.KeyProviders.Cached` helps | yes — both drop to **0** on a hit | no — it caches a key only when `is_binary/1`, so handles pass through uncached |
| Searchable fields (`searchable?: true`) | yes | **no**, and it is a compile-time error |
| Key size check at compile time | yes (`key_bytes/0`) | not applicable |
| Envelope | `aes_256_gcm_v1`, nonce + tag + ciphertext | `openbao_transit_v1`, transit's `vault:vN:` string verbatim |
| AAD binds scope, resource, field | yes | yes — `associated_data`, verified live |

### What the transit provider actually buys

`OpenBaoTransit` keeps the DEK inside OpenBao. The application receives a
handle, so dumping the application's memory doesn't expose the raw key. The
Rust NIF (`ash_vault_rustler`) can keep keys off the BEAM heap, but those keys
still live in the application process.

An attacker running code in your application could still use its token to
call `transit/encrypt` or `transit/decrypt`. They'd need continuing access to
OpenBao to decrypt more data after losing access to the application.

### What it costs, stated plainly

Budget **three HTTP round trips per encrypted value** with stock Transit and
an existing key. On decrypt, the provider checks the scope tombstone, reads
`transit/keys/<name>` to verify the key is non-exportable, then calls
`transit/decrypt`. The first write in a scope also needs to create the key.

`test/ash_vault/ciphers/open_bao_transit_test.exs` measures requests with a
`[:finch, :request, :stop]` counter. The numbers in the table assume no
retries or extra retirement checks.

`AshVault.KeyProviders.Cached` caches binary keys. A Transit handle passes
through uncached, so each operation still checks the tombstone. The exporting
provider can skip network requests on a cache hit.

For a 50-row page with two encrypted columns, expect about 300 calls. At a
1 ms round trip, that's roughly 300 ms of network time if you make them
serially. The cipher handles one value at a time, so it can't use Transit's
batch endpoints. Measure with your own workload. You can point just the
resources that need Transit at a separate vault, as shown in
[Two vaults in one application](two-vaults.md).

### Choose the transit provider when

* the threat you are actually modelling is **key material recovered from process memory**
  — crash dumps shipped to a vendor, core files on a shared host, a hostile co-tenant on
  the same box, or a compliance regime that asks where the key was at rest *and in use*;
* the encrypted fields are few, read rarely, and never in a list view;
* you can afford the latency, and you have measured it rather than assumed it.

### Choose the exporting provider when

* you have searchable fields — the transit provider cannot serve a lookup key, by
  definition, and says so at compile time;
* encrypted fields appear in lists, exports, or anything that reads many rows;
* OpenBao is a network hop away rather than a sidecar;
* you are not certain which you need. It is the default for a reason.

### The OpenBao policy the transit provider needs

Verified against openbao 2.6.2: `POST /v1/transit/encrypt/<name>` **creates the key** if
it is absent, and pinning `key_version` does not prevent it. Withholding the `create`
capability on the encrypt path makes OpenBao refuse that with `403` while still allowing
encryption of existing keys:

```hcl
path "transit/keys/*"             { capabilities = ["read"] }
path "transit/keys/+/rotate"      { capabilities = ["update"] }
path "transit/keys/+/config"      { capabilities = ["update"] }
path "transit/encrypt/*"          { capabilities = ["update"] }
path "transit/decrypt/*"          { capabilities = ["update"] }
path "ashvault/data/tombstones/*" { capabilities = ["create", "read", "update"] }
```

There is deliberately **no** `transit/export/*` grant. Give key creation and destruction
to a separate, more privileged token.

Without that policy the guarantee still holds for reads, because `destroy/1` writes its
tombstone first and every read path checks it — but a write racing a `destroy/1` can
recreate the deleted transit key with fresh material. The recreated key is orphaned and
unreadable, not a resurrection; it is simply key material that should not exist.

### The one thing the transit provider checks that you cannot see

Creating a transit key that already exists is a silent no-op on OpenBao 2.6.2: the server
returns the existing metadata and ignores the `exportable` flag in your request. So
posting `exportable: false` proves nothing. `AshVault.KeyProviders.OpenBaoTransit` reads
`data.exportable` back on every metadata fetch and refuses with
`AshVault.Errors.ProviderUnavailable` if it is true, rather than quietly operating on
exportable key material while promising it does not exist.

This is also why the two providers use **different transit key names**
(`ashvault_<scope>` versus `ashvault_nx_<scope>`): sharing a name would mean whichever
provider touched a scope first silently decided whether its key is exportable. The
consequence is that they hold separate key material and separate tombstones for the same
scope, so erasing a subject with data under both means destroying under both vaults.

### Overwrite-before-unlink guarantees nothing about the media

`AshVault.KeyProviders.Local` overwrites key files with random bytes before unlinking, and
that is best-effort only. On copy-on-write and log-structured filesystems (btrfs, ZFS,
APFS, any SSD behind an FTL, any snapshotted or thinly-provisioned volume) the overwrite
lands elsewhere and the original blocks survive until reclaimed, if ever. The tombstone and
the AEAD are the mechanism that makes data unreadable, not the overwrite.

### Directory fsync is impossible in OTP

`Local` fsyncs every key file and every `meta.json` before renaming it into place, but OTP
offers no way to open a directory for `:file.sync/1` (`:file.open/2` on a directory returns
`{:error, :eisdir}`), so the containing directory is never fsynced. Durability of the
*directory entry* is left to the filesystem's own ordering guarantees. The load-bearing
property — a key file durably written before the metadata that names it — does not depend
on it.

### AshVault's own telemetry, and what a handler can put back in

`AshVault.Telemetry` emits spans around every encrypt, decrypt, rotation and erasure. Their
metadata is held to the rule that nothing in it would matter if an APM recorded it
verbatim, because an APM will: no plaintext, no ciphertext, no key material, no actor
struct — only an `:actor_id`, a resource, a field, and for the key-lifecycle events a
scope. There is a test that deep-walks the emitted metadata and asserts none of the
forbidden values appear anywhere in it.

Two residuals:

* **The `:exception` event carries the raised error struct** in `:reason`, because that is
  `:telemetry.span/3`'s contract, not AshVault's choice. Those structs hold no plaintext,
  but they do hold a scope (a tenant id) and a provider-supplied reason. Treat an
  `:exception` handler as an exception reporter.
* **Your handler runs with your data in scope.** Nothing stops a handler enriching an
  audit row with the record it was called about. Do not.

The scope on the key-lifecycle events is a tenant identifier: not a secret, frequently
customer PII. An audit log built from these events survives the erasure it records — which
is the point of it — so it is one more place a destroyed subject's identifiers live on.
See [Operations](operations.md#telemetry-and-the-compliance-audit-log).

### Error messages are held to the same rule as ciphertext

Two error paths carry values that AshVault does not control, and both are redacted at
construction rather than at render time, because `inspect/1` on the struct reaches logs
just as readily as `Exception.message/1` does:

* `AshVault.Errors.SerializationFailed` carries the raw return of `Ash.Type.dump_to_embedded/3`
  or `cast_from_embedded/3`. Built-in Ash types return `:error` or `{:error, index: 0}`, but
  the `Ash.Type` contract permits `{:error, message: ..., value: value}` — where `value` is
  the plaintext. The shape and the keys survive; every leaf that is not an atom or an
  integer becomes `{:redacted, kind}`, `:message` included, since a type is free to
  interpolate the value into its message and truncating a short secret still yields the
  secret.
* `AshVault.Errors.MissingScope` describes the tenant it could not reduce to a scope key
  (`AshVault.Scopes.AshTenant.describe_tenant/1`) rather than inspecting it. A tenant is
  routinely a loaded record full of customer PII, and this error is raised precisely when
  something is already going wrong and being logged.

This closes the path AshVault controls. It does not close the general one — see *Plaintext
that escapes through other doors*, above.

### Key backups versus erasure

A backup taken before erasure can restore access to a destroyed scope.
Keeping no backups makes losing the key store permanent. Document your
retention window and test recovery. See [Operations](operations.md#what-to-back-up-and-what-never-to-back-up).

### Key caching

Caching is off by default. If you enable `cache:`, route erasure through the
running application's vault. By default, `AshVault.KeyProviders.Cached` evicts
the scope from every connected node and waits for acknowledgement. If a node
fails to acknowledge, the operation reports an error.

A disconnected node can still hold a cached key. So can the running app if
you destroy a key from a separate, unclustered Mix process. Those copies can
remain usable until they expire. Allow time for in-flight reads to finish,
then add the longer of `ttl` and `historical_ttl`. Both default to 30 seconds
from insertion. With `cluster: false`, eviction only reaches the local node.

### Lookup tokens leak equality within a scope, by construction

With `encrypt :email, searchable?: true`, AshVault stores
`email_lookup = HMAC-SHA256(k, normalize(plaintext))` alongside the ciphertext.

* Anyone with a database copy can group rows by normalized value and count
  how often each value appears. A common token might identify the most common
  country in your data.
* Someone with the lookup key can also check guesses. That can reveal values
  from small or predictable sets, such as dates of birth or phone numbers.
  Avoid searchable fields for booleans, blood types and other small sets.
* Per-scope lookup keys keep the same value from producing a shared token
  across tenants. HKDF separates resources and fields within each scope.

The lookup secret comes from `c:AshVault.KeyProvider.lookup_key/1`, independently
of the data encryption key. `AshVault.rotate_key!/2` leaves the lookup secret
alone so existing logins and unique indexes keep working.
`test/ash_vault/lookup_rotation_test.exs` covers this. `AshVault.destroy_keys!/2`
destroys both kinds of key under the same tombstone.

Keep encryption randomized. A separate HMAC supports equality searches without
reusing an AES-GCM nonce or giving the holder of a lookup key the ability to
decrypt the ciphertext.

See [Searchable fields](searchable-fields.md).

### Length leakage

AshVault doesn't pad values. Even with the envelope and serialization overhead,
ciphertext length can reveal differences in the length of the original values.
If that matters for a field, pad values before encrypting them.

### Erasure is per scope, not per row

Destroying a tenant's key erases every encrypted field of every resource in that tenant. If
you need row-level erasure, the scope must be row-level — that is what the pluggable
`AshVault.Scope` behaviour is for, at the cost of one provider key per row. See
[Writing a scope](../how-to/writing-a-scope.md).

### Renaming a resource invalidates its ciphertext

The AAD includes `inspect(resource)`. Renaming `MyApp.User` to
`MyApp.Accounts.User` changes the AAD, so existing rows fail authentication
with `CiphertextIntegrityFailed`. Keep the old module name for encrypted
fields or plan a migration that decrypts under the old name and encrypts
under the new one.

## Related

* [Crypto-erasure](crypto-erasure.md) — the guarantee, in detail, with the checklist
* [Operations](operations.md) — the error taxonomy and how to respond to each
* `AshVault.Telemetry` — the audit events, and the rules on their metadata
* `documentation/adr/0001-no-cloak-vault.md` — why AshVault does not build on `Cloak.Vault`, and
  why a fixed AAD makes ciphertext freely relocatable
* `documentation/adr/0002-distinguishable-crypto-errors.md` — why §8 above diverges from
  `ash_cloak`'s generic-error advice, and what that costs
