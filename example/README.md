# AshVault example

Run `mix example.demo` to see what happens when you restore a database backup
after erasing one tenant's keys. You'll create two organizations, register users,
rotate a key, take a PostgreSQL dump and restore it. After the restore you can
still read organization B's records. Organization A's rows are back, but trying
to decrypt them returns `AshVault.Errors.KeyDestroyed`.

**Use a disposable database.** Step 8 drops and recreates `ash_vault_example`
on the configured PostgreSQL server. Check your connection settings before
running the demo.

## Prerequisites

* Elixir 1.17+ / OTP 26+
* PostgreSQL 16+ reachable on `localhost:5432` as `postgres`/`postgres`
* `pg_dump` and `psql` on PATH. Run `nix develop` from the project root for both.
  Set `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD` together for a different server.
* An OpenBao (or Vault) dev server at `http://127.0.0.1:8200` with token
  `ashvault-root`, if you run with the default provider:

  ```sh
  docker run -d --name ashvault-bao -p 8200:8200 \
    -e BAO_DEV_ROOT_TOKEN_ID=ashvault-root \
    openbao/openbao:2.6.2 server -dev -dev-listen-address=0.0.0.0:8200
  ```

  Once the dev server is ready, enable Transit on it. Setup prepares the KV mount
  and checks that it can read Transit metadata.

  ```sh
  docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=ashvault-root ashvault-bao bao secrets enable transit
  ```

  Skip the OpenBao steps if you run with `ASHVAULT_PROVIDER=local`.

## Run the demo

```sh
cd example
mix deps.get
mix compile

# create ash_vault_example, run the migrations, prepare the key provider
mix example.setup

# the eight-step walkthrough
mix example.demo
```

To drop and recreate the example database before another run, use `--reset`.

```sh
mix example.setup --reset
mix example.demo
```

Each run generates new organization IDs. Resetting PostgreSQL leaves the
provider's tombstones in place, so you can't reuse an erased tenant ID.

## Switching key providers

```sh
ASHVAULT_PROVIDER=openbao mix example.setup && ASHVAULT_PROVIDER=openbao mix example.demo  # default
ASHVAULT_PROVIDER=local   mix example.setup && ASHVAULT_PROVIDER=local   mix example.demo
```

| Provider | Key material | Erasure primitive |
|---|---|---|
| `AshVault.KeyProviders.OpenBao` | An exportable transit key per tenant, versioned 1:1 with AshVault key versions. | `DELETE` the transit key (every version at once) plus a tombstone in a KV-v2 mount. |
| `AshVault.KeyProviders.Local` | `<root>/<scope>/vN.key` files, mode 0600. Root at `ASHVAULT_LOCAL_ROOT`, default `/tmp/ash_vault_example_keys`. | Tombstone **first**, then shred and unlink the key files. |

Keep the Local key directory on a separate volume and out of database backups.
If a restore brings back the keys too, it can undo erasure. A lost key directory
also makes all encrypted data unreadable. Plan for both cases when you choose
how long to keep separate key backups. Use OpenBao for multiple nodes. Local
can't coordinate writes over a shared filesystem.

`mix example.setup` prepares the selected provider once.

* `Local.init_root!/1` creates a directory with mode `0700` and a sentinel file.
  Local refuses to start without the sentinel. This catches a missing volume
  before a write creates keys on the wrong disk.
* `OpenBao.setup/0` mounts KV v2 for tombstones. Reads never create the mount.
  A missing mount and a missing tombstone can both return `404`. Creating an
  empty mount on demand would hide previous erasures.

## Follow the eight steps

| Step | What to check |
|---|---|
| 1. Seed | Each organization has users and contacts. |
| 2. Inspect PostgreSQL | SQL returns `encrypted_email` and `encrypted_phone` as `bytea`. There are no plaintext columns for those fields. |
| 3. Read through Ash | `decrypt_by_default` loads the plaintext for an authorized reader. |
| 4. Check policies | A non-admin sees `%Ash.ForbiddenField{}` for the email and can't rotate the key. |
| 5. Rotate | New writes for A use version 2. Existing ciphertext still names version 1. B keeps its own keys. |
| 6. Sign in | The same email gives different lookup tokens in each organization. Try the normalized address, a bad password and an upsert. |
| 7. Back up and erase | The dump contains both organizations. Destroying A's keys leaves the rows in place and blocks decryption for users and contacts. |
| 8. Restore | Compare Ada's ciphertext before and after the restore. The bytes match. A's reads still fail and B's still succeed. |

Step 7 stops if either organization ID is missing from the dump. It also reports
whether it found any test plaintext or either current key in raw, hex or base64
form. Check those results before interpreting the restore.

## Where to look in the code

* `lib/example/accounts/organization.ex` owns the tenant scope. `key_lifecycle`
  requires `scope_owner? true`. Both `User.email` and `Contact.phone` share that
  scope, so rotating or erasing its keys affects both resources. The authenticated
  data binds each ciphertext to its scope, resource and field. Copying an email
  into the phone column fails authentication.
* `lib/example/accounts/user.ex` and `contact.ex` show the field policy and
  encryption declarations. Compare them with `priv/repo/migrations/` to see what
  AshPostgres stores.
* `lib/example/accounts/auth_user.ex` and `password.ex` show how to look up an
  encrypted email, upsert by email and verify a password with
  `AshAuthentication.BcryptProvider`.
* `lib/example/accounts/api_key.ex` shows a macaroon with IP and action caveats.
  Follow `mint_api`, `api_by_token` and `sign_in_with_api_key` to see how the
  resource verifies a token and `AshVault.Checks.MacaroonAllows` limits its use.
* `lib/example/vault.ex` selects the provider. `lib/example/backup.ex` runs
  `pg_dump` and `psql` with the example repo's connection settings.
* `lib/mix/tasks/example.setup.ex` prepares the database and provider.
  `lib/mix/tasks/example.demo.ex` runs the steps above.
