defmodule AshVault.KeyProviders.OpenBaoTransit do
  @moduledoc """
  An `AshVault.KeyProvider` that keeps keys inside OpenBao. Transit handles
  encryption and decryption, so the application never receives the key bytes.

  > #### Three network round trips per value {: .warning}
  >
  > For an existing key, the provider checks the tombstone and reads metadata
  > from `transit/keys`. The cipher then calls `transit/encrypt` or
  > `transit/decrypt`. The first write also creates the key.
  >
  > `AshVault.Cipher` processes one value at a time. Reading two encrypted
  > fields on 50 rows takes about 300 requests. At 1 ms per round trip,
  > that's about 300 ms if the requests run serially.
  >
  > The exporting `AshVault.KeyProviders.OpenBao` uses three requests to
  > encrypt and two to decrypt. A cache hit skips those requests.
  > `AshVault.KeyProviders.Cached` only caches binary keys, so handles from
  > this provider pass through uncached.
  >
  > See `test/ash_vault/ciphers/open_bao_transit_test.exs` for the request
  > counts measured with `[:finch, :request, :stop]`.

  ## How it works

  The provider returns an opaque `AshVault.Key` handle with the Transit key
  name and version.

      %AshVault.Key{ref: {"ashvault_nx_dGVuYW50XzQy", 3}, owner: AshVault.KeyProviders.OpenBaoTransit}

  The handle contains no secret. The same scope and version always produce
  the same handle. Pair this provider with `AshVault.Ciphers.OpenBaoTransit`.
  Incompatible ciphers return `{:error, :opaque_key_unsupported}`, and
  `AshVault.Vault.Runtime` raises `AshVault.Errors.OpaqueKeyUnsupported`
  naming both modules. The handle can't be converted into key bytes.

      defmodule MyApp.Vault do
        use AshVault.Vault,
          key_provider: AshVault.KeyProviders.OpenBaoTransit,
          cipher: AshVault.Ciphers.OpenBaoTransit
      end

  ## Configuration

      config :ash_vault, AshVault.KeyProviders.OpenBaoTransit,
        address: "http://127.0.0.1:8200",
        token: {:system, "BAO_TOKEN"},
        transit_mount: "transit",
        kv_mount: "ashvault",
        key_type: "aes256-gcm96",
        receive_timeout: 5_000,
        max_retries: 2,
        reuse_connections: false,
        server_retirement: false

  Stock Transit remains the default. `server_retirement: true` requires the initialized
  AshVault retirement plugin and transactional server storage. It fences every Transit
  operation at the server, including operations using a handle acquired before erasure,
  and prevents delayed creates from committing after retirement even if their client
  crashes. It never falls back to stock deletion. Live-scope checks add a server-retirement
  status request to the round-trip counts above. See
  [Server-enforced retirement](openbao-in-kubernetes.md#server-enforced-retirement).

  Instead of `:token`, `auth: {:kubernetes, role: "..."}` logs in with the pod's
  service account through a supervised token holder, and `:cacertfile` (or
  `:connect_options`) trusts a private CA. See
  [Running against OpenBao in Kubernetes](openbao-in-kubernetes.md).

  `AshVault.Ciphers.OpenBaoTransit` reads this same configuration block — address and
  token are looked up under *this* module's key, never carried in the handle.

  ## The key is verified non-exportable on every metadata read

  On OpenBao 2.6.2, creating a key that already exists returns the existing
  metadata and ignores the requested `exportable` setting. A request with
  `exportable: false` can therefore return an exportable key.

  `current_key/1` and `get_key/2` check `data.exportable` before issuing a
  handle. If it's true, they return `AshVault.Errors.ProviderUnavailable`
  with `reason: {:exportable_key, name}`. This check can't catch a change to
  the key's export policy after the handle has been issued.

  ## Transit key names are deliberately distinct from the exporting provider's

  `AshVault.KeyProviders.OpenBao` uses `ashvault_<base64url(scope)>`; this provider uses
  `ashvault_nx_<base64url(scope)>` (`nx` for non-exportable). Sharing a name would mean
  the first provider to touch a scope decides whether its key is exportable, and the
  other one silently inherits that decision.

  The consequence is that the two providers hold **separate key material and separate
  tombstones** for the same scope, exactly as `AshVault.KeyProviders.Local` and
  `AshVault.KeyProviders.OpenBao` do. Migrating between them means re-encrypting, and
  erasing a subject who has data under both means destroying under both vaults. See
  [Two vaults in one application](two-vaults.md).

  The exporting provider escapes ambiguous binary scopes into a versioned prefix.
  Before destruction this provider also checks that legacy data and MAC keys are
  non-exportable and no exporting-provider lookup key is present. Conflicting or
  ambiguous ownership is `ProviderUnavailable`, before writing any tombstone. With
  server retirement, the plugin repeats that check inside the retirement transaction.

  ## The OpenBao policy this provider needs

  Verified against openbao 2.6.2. `POST /v1/transit/encrypt/<name>` **creates the key**
  if it does not exist, and pinning `key_version` does not stop it. That matters here
  because the cipher issues the encrypt from a handle, and the tombstone check lives in
  the provider: a handle obtained microseconds before a `destroy/1` would recreate the
  deleted transit key on its next encrypt. The recreated key is orphaned — the tombstone
  still fails every read closed — but it is key material that should not exist.

  Withhold the `create` capability on the encrypt path and OpenBao refuses the
  auto-creation with `403` while still allowing encryption of existing keys (verified).
  The provider never relies on that auto-creation: `current_key/1` and `current_key/2`
  create a missing key explicitly through `transit/keys` before handing out a handle, so
  the application token needs `create` there and nowhere else:

      path "transit/keys/ashvault_*"    { capabilities = ["create", "read", "update", "delete"] }
      path "transit/encrypt/ashvault_*" { capabilities = ["update"] }
      path "transit/decrypt/ashvault_*" { capabilities = ["update"] }
      path "ashvault/data/tombstones/*" { capabilities = ["create", "read", "update"] }

  (`update` on `transit/keys` covers `rotate` and `config`; `delete` is for `destroy/1`.)
  Note there is **no** `transit/export/*` grant, and there must not be one.

  A `403` from any of these is `AshVault.Errors.ProviderForbidden`, naming the refused
  operation — a configuration fault, not the retryable `ProviderUnavailable`.

  > #### Address the active node {: .warning}
  >
  > Against an HA cluster, `:address` must reach the **active** node only (the Helm
  > chart's `<release>-active` Service). Standbys serve reads and policy checks from a
  > copy that lags the active node, so an encrypt issued right after the explicit create
  > can reach a standby that has not seen the key yet, which treats it as an implicit
  > create and, under the policy above, answers `403`. Verified against openbao 2.6.3.
  >
  > A pooled keep-alive connection would quietly break that precondition: one opened
  > while a node was active stays on it after it is demoted, for as long as traffic keeps
  > it busy. So by default (`reuse_connections: false`) every request carries
  > `connection: close` and opens a new connection, which the `-active` Service routes to
  > the current leader. `node_status/0` reports the HA role a request lands on, for a
  > boot probe or a gauge. See `AshVault.KeyProviders.OpenBao.Transport.reuse_connections?/1`.

  ## The `:mac` keyring

  The `:mac` purpose (see *Purposes* in `AshVault.KeyProvider`) is a second transit key
  per scope, `mac_key_name/1`, created `exportable: false` and verified non-exportable on
  every metadata read exactly like the data key. Only its per-version HMAC key is used,
  through `transit/hmac` and `transit/verify`; like the exporting provider it is an
  `aes256-gcm96` key rather than transit's `hmac` type, because an `hmac`-type key's
  metadata carries no creation times (see `AshVault.KeyProviders.OpenBao`). Its handle is
  a different shape from a data key handle:

      %AshVault.Key{ref: {:mac, "ashvault_nx_dGVuYW50XzQy.mac", 1}, owner: AshVault.KeyProviders.OpenBaoTransit}

  `AshVault.Ciphers.OpenBaoTransit` matches only the two-element data shape, so it refuses
  a MAC handle; `AshVault.Macs.OpenBaoTransit` matches only this one, so it refuses a
  data handle. The separation of the two keyrings is enforced at the handle, not left to
  the caller's discipline. Pair them:

      use AshVault.Vault,
        key_provider: AshVault.KeyProviders.OpenBaoTransit,
        cipher: AshVault.Ciphers.OpenBaoTransit,
        mac: AshVault.Macs.OpenBaoTransit

  The application token then also needs:

      path "transit/hmac/*"            { capabilities = ["update"] }
      path "transit/verify/*"          { capabilities = ["update"] }

  `transit/hmac` does **not** create a missing key (verified against openbao 2.6.2: it
  answers `"encryption key not found"`), so the race described above for
  `transit/encrypt` has no MAC counterpart.

  ## Searchable fields are not supported

  This provider deliberately does not implement `c:AshVault.KeyProvider.lookup_key/1`. A
  lookup key must be raw bytes in the application process — `AshVault.Lookup` runs HKDF
  and HMAC locally — and transit cannot hand out raw bytes by definition. Implementing it
  through a second, *exportable* transit key would make the provider's one promise false
  for the sake of a feature the exporting provider already does well.

  The consequence is loud, not silent: `AshVault.Verifiers.VerifyVault` turns
  `searchable?: true` under this provider into a compile-time DSL error naming the
  provider, and `AshVault.Errors.LookupUnsupported` is the runtime backstop. Use
  `AshVault.KeyProviders.OpenBao` for vaults with searchable fields, or split the
  resource across two vaults.

  A future provider could compute tokens with `transit/hmac/<key>` and skip local HKDF
  entirely, at one more round trip per searchable field per query. That is not built.

  ## Tombstones and fail-closed behaviour

  Identical to `AshVault.KeyProviders.OpenBao`, through the shared
  `AshVault.KeyProviders.OpenBao.Transport`: `destroy/1` writes the tombstone *before*
  deleting the transit key; a missing KV mount on a read path is
  `AshVault.Errors.ProviderUnavailable` and never "not destroyed"; `destroy/1` returns
  `:ok` only once the transit key is confirmed absent by a fresh read. An outage is never
  reported as erasure, and erasure is never reported as an outage.
  """

  @behaviour AshVault.KeyProvider

  alias AshVault.KeyProviders.OpenBao.Transport

  @prefix "ashvault_nx_"
  @default_key_type "aes256-gcm96"

  @doc """
  The transit key name a scope maps to.

  Note the `_nx_` infix: this provider's keys are a different namespace from
  `AshVault.KeyProviders.OpenBao`'s, on purpose.

      iex> AshVault.KeyProviders.OpenBaoTransit.key_name("tenant_42")
      "ashvault_nx_dGVuYW50XzQy"
  """
  @spec key_name(AshVault.KeyProvider.scope()) :: String.t()
  def key_name(scope), do: Transport.key_name(__MODULE__, @prefix, scope)

  @doc """
  Mount the KV-v2 engine that holds tombstones, if it is not already mounted.

  The operator setup step, and the only place the mount is created: the tombstone read
  path treats a missing mount as an outage and never provisions it, because a freshly
  created, empty tombstone store reports every erased scope as intact.
  """
  @impl AshVault.KeyProvider
  @spec setup() :: :ok | {:error, Exception.t()}
  def setup, do: Transport.setup(__MODULE__)

  @doc """
  The HA role of the node a request lands on: `:active`, `:standby`, `:sealed` or
  `:uninitialized`. See `AshVault.KeyProviders.OpenBao.Transport.node_status/1`.
  """
  @spec node_status() ::
          {:ok, :active | :standby | :sealed | :uninitialized} | {:error, Exception.t()}
  def node_status, do: Transport.node_status(__MODULE__)

  @doc """
  The purposes this provider serves: `[:data, :mac]`.
  """
  @impl AshVault.KeyProvider
  @spec purposes() :: [AshVault.KeyProvider.purpose()]
  def purposes, do: [:data, :mac]

  @doc """
  The transit key name holding a scope's `:mac` keyring.

      iex> AshVault.KeyProviders.OpenBaoTransit.mac_key_name("tenant_42")
      "ashvault_nx_dGVuYW50XzQy.mac"

  `.` is outside the base64url alphabet and the prefix, so no data key name can equal
  any MAC key name — see `AshVault.KeyProviders.OpenBao.mac_key_name/1`.
  """
  @spec mac_key_name(AshVault.KeyProvider.scope()) :: String.t()
  def mac_key_name(scope), do: key_name(scope) <> ".mac"

  @doc """
  Read the latest MAC version without creating a key or returning a handle.

  Returns `{:error, :not_found}` for an absent key and `{:error, :destroyed}`
  for a retired scope. Provider errors leave the version unknown. This is
  a snapshot. A subsequent rotation or retirement can invalidate it.
  """
  @spec read_mac_version(AshVault.KeyProvider.scope()) ::
          {:ok, AshVault.KeyProvider.version()} | {:error, term()}
  def read_mac_version(scope) do
    with :absent <- check_tombstone(key_name(scope)),
         {:ok, meta} <- read_mac_meta(mac_key_name(scope)),
         {:ok, version, _} <- current_mac_metadata(meta) do
      {:ok, version}
    end
  end

  defp current_mac_metadata(meta) do
    latest = meta["latest_version"]
    floor = Map.get(meta, "min_decryption_version", 1)

    if is_integer(latest) and is_integer(floor) and latest >= floor and floor > 0 do
      with {:ok, created_at} <- Transport.created_at(__MODULE__, meta, latest),
           do: {:ok, latest, created_at}
    else
      {:error, Transport.unavailable(__MODULE__, :malformed_key_metadata)}
    end
  end

  @doc """
  The current handle for a scope and purpose. `:data` is `current_key/1`; `:mac` creates
  the scope's non-exportable `hmac` transit key on first use.
  """
  @impl AshVault.KeyProvider
  @spec current_key(AshVault.KeyProvider.scope(), AshVault.KeyProvider.purpose()) ::
          {:ok, AshVault.KeyProvider.key_info()} | {:error, term()}
  def current_key(scope, :data), do: current_key(scope)

  def current_key(scope, :mac) do
    name = mac_key_name(scope)

    # The tombstone is the DATA key name's: one tombstone per scope, covering every
    # purpose.
    with :absent <- check_tombstone(key_name(scope)),
         {:ok, meta} <- mac_meta_or_create(name, key_name(scope)),
         {:ok, version, created_at} <- current_mac_metadata(meta) do
      {:ok, %{version: version, key: mac_handle(name, version), created_at: created_at}}
    end
  end

  @doc """
  A handle to one version of a scope's keyring for a purpose, validated against the
  server first — see `get_key/2`.
  """
  @impl AshVault.KeyProvider
  @spec get_key(
          AshVault.KeyProvider.scope(),
          AshVault.KeyProvider.version(),
          AshVault.KeyProvider.purpose()
        ) :: {:ok, AshVault.Key.opaque()} | {:error, term()}
  def get_key(scope, version, :data), do: get_key(scope, version)

  def get_key(scope, version, :mac) do
    name = mac_key_name(scope)

    with :absent <- check_tombstone(key_name(scope)) do
      if is_integer(version) and version > 0 do
        fetch_mac_version(name, version)
      else
        {:error, :not_found}
      end
    end
  end

  @doc """
  Mint the next key version for a scope and purpose. The `:data` and `:mac` keyrings
  are different transit keys and rotate independently.
  """
  @impl AshVault.KeyProvider
  @spec rotate(AshVault.KeyProvider.scope(), AshVault.KeyProvider.purpose()) ::
          {:ok, AshVault.KeyProvider.version()} | {:error, term()}
  def rotate(scope, :data), do: rotate(scope)

  def rotate(scope, :mac) do
    name = mac_key_name(scope)

    with :absent <- check_tombstone(key_name(scope)),
         {:ok, meta} <- Transport.read_meta(__MODULE__, name) do
      case meta do
        :missing ->
          with {:ok, created} <- create_mac_key(name, key_name(scope)),
               do: {:ok, created["latest_version"]}

        _ ->
          with :ok <- check_mac_meta(name, meta),
               {:ok, response} <-
                 Transport.post(__MODULE__, path("/keys/#{name}/rotate"), %{}),
               {:ok, data} <- transit_ok(response) do
            {:ok, data["latest_version"]}
          end
      end
    end
  end

  @doc """
  The current key handle for a scope, creating the transit key (version 1) on first use.

  The `:key` is an `AshVault.Key` handle, never bytes. `created_at` comes from the
  server's own key metadata — never fabricated, because a key that is always "created
  now" is never older than a `max_age` and silently disables every age-based
  `AshVault.RotationPolicy`.
  """
  @impl AshVault.KeyProvider
  @spec current_key(AshVault.KeyProvider.scope()) ::
          {:ok, AshVault.KeyProvider.key_info()} | {:error, term()}
  def current_key(scope) do
    name = key_name(scope)

    with :absent <- check_tombstone(name),
         {:ok, meta} <- meta_or_create(name, key_name(scope)),
         :ok <- refuse_exportable(name, meta),
         version = meta["latest_version"],
         {:ok, created_at} <- Transport.created_at(__MODULE__, meta, version) do
      {:ok, %{version: version, key: handle(name, version), created_at: created_at}}
    end
  end

  @doc """
  A handle to one specific key version of a scope.

  The version is validated against the server's `latest_version` and
  `min_decryption_version` **before** a handle is returned. Handing back a handle for a
  version that does not exist would push the failure into
  `AshVault.Ciphers.OpenBaoTransit`, where a transit `400` becomes
  `AshVault.Errors.CiphertextIntegrityFailed` — telling an operator their data was
  tampered with, over a key version that was simply never minted.
  """
  @impl AshVault.KeyProvider
  @spec get_key(AshVault.KeyProvider.scope(), AshVault.KeyProvider.version()) ::
          {:ok, AshVault.Key.opaque()}
          | {:error, :not_found}
          | {:error, :destroyed}
          | {:error, term()}
  def get_key(scope, version) do
    name = key_name(scope)

    with :absent <- check_tombstone(name) do
      if is_integer(version) and version > 0 do
        fetch_version(name, version)
      else
        {:error, :not_found}
      end
    end
  end

  defp fetch_version(name, version) do
    case Transport.read_meta(__MODULE__, name) do
      {:ok, :missing} ->
        {:error, :not_found}

      {:ok, meta} ->
        with :ok <- refuse_exportable(name, meta) do
          if usable_version?(meta, version) do
            {:ok, handle(name, version)}
          else
            {:error, :not_found}
          end
        end

      {:error, error} ->
        {:error, error}
    end
  end

  # `min_decryption_version` is an operator-set floor: versions below it are refused by
  # transit itself, so reporting them as `:not_found` here matches what the exporting
  # provider reports for the same key and keeps the two interchangeable.
  defp usable_version?(meta, version) do
    latest = meta["latest_version"]
    minimum = meta["min_decryption_version"] || 1

    is_integer(latest) and version <= latest and version >= minimum and
      Map.has_key?(Map.get(meta, "keys") || %{}, to_string(version))
  end

  @doc """
  Mint the next key version for a scope. Previous versions stay decryptable.
  """
  @impl AshVault.KeyProvider
  @spec rotate(AshVault.KeyProvider.scope()) ::
          {:ok, AshVault.KeyProvider.version()} | {:error, term()}
  def rotate(scope) do
    name = key_name(scope)

    with :absent <- check_tombstone(name),
         {:ok, meta} <- Transport.read_meta(__MODULE__, name) do
      case meta do
        :missing ->
          # No key yet: creating it mints version 1, which is the rotation. Matches
          # `AshVault.KeyProviders.Memory` and `AshVault.KeyProviders.OpenBao`.
          with {:ok, created} <- create_key(name, key_name(scope)),
               do: {:ok, created["latest_version"]}

        _ ->
          with :ok <- refuse_exportable(name, meta),
               {:ok, response} <-
                 Transport.post(__MODULE__, path("/keys/#{name}/rotate"), %{}),
               {:ok, data} <- transit_ok(response) do
            {:ok, data["latest_version"]}
          end
      end
    end
  end

  @doc """
  Tombstone a scope, then irreversibly destroy every key version for it.

  The tombstone is committed first, so an interrupted destroy fails closed: a later
  `current_key/1` cannot mint a fresh v1 for ciphertext whose key is already gone.
  Returns `:ok` only once the transit key is confirmed absent by a fresh read, and a
  repeated call resumes cleanup behind an existing tombstone.

  Both keyrings go: the data key and the `:mac` key, behind the one tombstone. There is
  no lookup key to delete — this provider has none.
  """
  @impl AshVault.KeyProvider
  @spec destroy(AshVault.KeyProvider.scope()) :: :ok | {:error, term()}
  def destroy(scope) do
    name = key_name(scope)

    with :ok <- Transport.verify_native_namespace(__MODULE__, name),
         :ok <- ensure_tombstone(name) do
      if Transport.server_retirement?(__MODULE__) do
        Transport.retire_scope(__MODULE__, name)
      else
        with :ok <- Transport.delete_transit_key(__MODULE__, name) do
          Transport.delete_transit_key(__MODULE__, mac_key_name(scope))
        end
      end
    end
  end

  defp ensure_tombstone(name) do
    case Transport.check_legacy_tombstone(__MODULE__, name) do
      :absent -> Transport.write_tombstone(__MODULE__, name)
      {:error, :destroyed} -> :ok
      other -> other
    end
  end

  # ── handles ────────────────────────────────────────────────────────────────────

  @doc """
  The opaque handle this provider serves for a transit key name and version.

  Deterministic and secret-free: `{name, version}`. `AshVault.Key` derives a redacted
  `Inspect` that shows only `:owner`, which matters because the name is
  `Base.url_encode64/2` of the tenant id and therefore reversible.
  """
  @spec handle(String.t(), AshVault.KeyProvider.version()) :: AshVault.Key.opaque()
  def handle(name, version) when is_binary(name) and is_integer(version) do
    %AshVault.Key{ref: {name, version}, owner: __MODULE__}
  end

  @doc """
  The transit key name and version a handle refers to, for
  `AshVault.Ciphers.OpenBaoTransit`.
  """
  @spec unwrap(AshVault.Key.t()) :: {:ok, {String.t(), pos_integer()}} | :error
  def unwrap(%AshVault.Key{ref: {name, version}, owner: __MODULE__})
      when is_binary(name) and is_integer(version) and version > 0 do
    {:ok, {name, version}}
  end

  def unwrap(_key), do: :error

  @doc """
  The opaque handle this provider serves for a `:mac` key version.

  Tagged `{:mac, name, version}` so it cannot be mistaken for a data key handle by
  `unwrap/1` — or by `AshVault.Ciphers.OpenBaoTransit`, which goes through it.
  """
  @spec mac_handle(String.t(), AshVault.KeyProvider.version()) :: AshVault.Key.opaque()
  def mac_handle(name, version) when is_binary(name) and is_integer(version) do
    %AshVault.Key{ref: {:mac, name, version}, owner: __MODULE__}
  end

  @doc """
  The transit key name and version a `:mac` handle refers to, for
  `AshVault.Macs.OpenBaoTransit`. `:error` for anything else, a data handle included.
  """
  @spec unwrap_mac(AshVault.Key.t()) :: {:ok, {String.t(), pos_integer()}} | :error
  def unwrap_mac(%AshVault.Key{ref: {:mac, name, version}, owner: __MODULE__})
      when is_binary(name) and is_integer(version) and version > 0 do
    {:ok, {name, version}}
  end

  def unwrap_mac(_key), do: :error

  # ── transit ────────────────────────────────────────────────────────────────────

  defp check_tombstone(name), do: Transport.check_tombstone(__MODULE__, name)

  defp meta_or_create(name, tombstone_name) do
    case Transport.read_meta(__MODULE__, name) do
      {:ok, :missing} -> create_key(name, tombstone_name)
      {:ok, meta} -> {:ok, meta}
      {:error, error} -> {:error, error}
    end
  end

  defp create_key(name, tombstone_name) do
    body = %{
      type: key_type(),
      exportable: false,
      allow_plaintext_backup: false
    }

    with {:ok, response} <- Transport.create_transit_key(__MODULE__, tombstone_name, name, body),
         {:ok, meta} <- transit_ok(response),
         :ok <- refuse_exportable(name, meta) do
      {:ok, meta}
    end
  end

  defp fetch_mac_version(name, version) do
    with {:ok, meta} <- read_mac_meta(name) do
      if usable_version?(meta, version),
        do: {:ok, mac_handle(name, version)},
        else: {:error, :not_found}
    end
  end

  defp mac_meta_or_create(name, tombstone_name) do
    case read_mac_meta(name) do
      {:error, :not_found} -> create_mac_key(name, tombstone_name)
      result -> result
    end
  end

  defp read_mac_meta(name) do
    case Transport.read_meta(__MODULE__, name) do
      {:ok, :missing} ->
        {:error, :not_found}

      {:ok, meta} ->
        with :ok <- check_mac_meta(name, meta), do: {:ok, meta}

      {:error, error} ->
        {:error, error}
    end
  end

  defp create_mac_key(name, tombstone_name) do
    body = %{type: "aes256-gcm96", exportable: false, allow_plaintext_backup: false}

    with {:ok, response} <- Transport.create_transit_key(__MODULE__, tombstone_name, name, body),
         {:ok, meta} <- transit_ok(response),
         :ok <- check_mac_meta(name, meta) do
      {:ok, meta}
    end
  end

  # The same read-back as the data key: creating an existing key is a silent no-op, so a
  # `.mac` key created exportable elsewhere must be refused, not quietly used.
  defp check_mac_meta(name, meta), do: refuse_exportable(name, meta)

  # The invariant that makes this provider's name true. Creating an existing key is a
  # silent no-op on OpenBao 2.6.2 — the `exportable: false` we send is ignored and the
  # existing metadata comes back — so the flag has to be READ, not assumed.
  defp refuse_exportable(name, meta) do
    case Map.get(meta, "exportable") do
      false -> :ok
      nil -> {:error, Transport.unavailable(__MODULE__, {:malformed_key_metadata, name})}
      _true -> {:error, Transport.unavailable(__MODULE__, {:exportable_key, name})}
    end
  end

  defp transit_ok(%{status: 200, body: body}), do: {:ok, Transport.data(body)}
  defp transit_ok(response), do: Transport.unavailable!(__MODULE__, response)

  defp path(suffix), do: Transport.transit_path(__MODULE__, suffix)

  defp key_type do
    Keyword.get(AshVault.KeyProvider.config(__MODULE__), :key_type) || @default_key_type
  end
end
