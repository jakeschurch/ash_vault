defmodule AshVault.KeyProviders.Cached do
  @moduledoc """
  Wrap a key provider with a bounded cache for data keys.

  Caching is off by default. If you destroy a key outside the cluster, the
  cache can keep serving it until the entry expires. Choose a TTL that fits
  your erasure requirements.

  ## Using it

  Enable caching on the vault with `:cache`.

      use AshVault.Vault, key_provider: MyApp.Keys, cache: true

      use AshVault.Vault,
        key_provider: MyApp.Keys,
        cache: [ttl: :timer.seconds(30), max_entries: 4_096,
                backend: AshVaultRustler.KeyCache]

  To share a cache across vaults, name the wrapper explicitly.

      defmodule MyApp.CachedKeys do
        use AshVault.KeyProviders.Cached,
          provider: AshVault.KeyProviders.OpenBao,
          ttl: :timer.seconds(60)
      end

      use AshVault.Vault, key_provider: MyApp.CachedKeys

  Start the generated provider in your supervision tree. It owns the cache.

      children = [MyApp.Vault.CachedKeyProvider]   # or MyApp.CachedKeys

  If the cache isn't running, reads go straight to the wrapped provider.

  ## What the cache stores

  A cache hit skips the provider request. The default `AshVault.KeyCaches.ETS`
  backend drops its reference on eviction. The BEAM decides when to collect
  the bytes. `AshVaultRustler.KeyCache` stores the cached copy in native
  memory and zeroes that copy on eviction.

  > #### Copies on the BEAM heap {: .warning}
  >
  > Both backends still return a binary from `get_key/2`. Eviction can't
  > clear copies already held by callers. To keep key bytes off the BEAM
  > heap, choose a provider and cipher that support opaque `AshVault.Key`
  > handles. The wrapper passes those handles through uncached.

  ## How long an erased key can stay cached

  With cluster eviction enabled, `destroy/1` waits for **every connected node** to acknowledge eviction and
  fails if any node doesn't respond. This applies to `AshVault.destroy_keys!/2`,
  the generic action and `mix ash_vault.destroy_keys` when they call this
  provider in the running cluster.

  A Mix task on a disconnected node, a manual deletion in OpenBao or another
  service revoking the key won't notify this cache. In those cases, a cached
  key can still decrypt data until the entry expires.

  The default TTL is **30 seconds** for current and historical keys.
  Older key versions are immutable, but they can still be destroyed.
  The TTL starts on insertion. Allow for any provider read still in flight
  at erasure, plus `max(ttl, historical_ttl)` after the result is cached.

  Upgrade every node before switching cache backends. Each peer evicts
  through its own generated provider. Older peers lack the local eviction
  callback, so a destroy initiated here reports failure until they upgrade.
  Retry failed erasures after the rollout.

  ## Tombstones

    * Cache `{:error, :destroyed}` without expiry. A destroyed scope stays
      destroyed, even if the provider later becomes unavailable.
    * Never cache the absence of a tombstone or a `{:error, :not_found}`
      response. The next request may find a new tombstone or key version.
    * Never cache other errors, including provider outages.

  A cached key lets a caller skip the tombstone check. Synchronous eviction
  and the TTL limit how long that can happen after erasure.

  ## The generation fence

  A cache miss can start before erasure and finish after eviction. To stop
  the late result from refilling the cache, each `fetch` returns the scope's
  generation. `evict_scope/1` advances it and `put` rejects stale generations.
  `destroy/1` evicts both before and after the wrapped provider destroys the keys.

  ## `:mac` keys pass through uncached

  Only the `:data` keyring is cached. MAC requests check the local tombstone,
  then go to the wrapped provider if the scope hasn't been marked destroyed.
  The cache remembers `{:error, :destroyed}` for the whole scope.

  ## Options

    * `:provider` — **required**, the wrapped `AshVault.KeyProvider`.
    * `:backend` — an `AshVault.KeyCache`, default `AshVault.KeyCaches.ETS`.
    * `:ttl` — milliseconds for the current key, default `30_000`.
    * `:historical_ttl` — milliseconds for a specific version, default `:ttl`.
    * `:max_entries` — default `1_024`. With `AshVaultRustler.KeyCache` this is the bound
      that matters operationally: that backend spends one **locked page** per cached key,
      so size it against `RLIMIT_MEMLOCK`, not against `:max_bytes`.
    * `:max_bytes` — default `1_048_576`. Counts key *bytes*, not pages.
    * `:cluster` — fan `evict_scope/1` out to `Node.list(:connected)`, default `true`.
    * `:evict_timeout` — milliseconds to wait for each node, default `5_000`.
  """

  require Logger

  @default_ttl 30_000
  @default_max_entries 1_024
  @default_max_bytes 1_048_576
  @default_evict_timeout 5_000

  @type opts :: %{
          provider: module(),
          backend: module(),
          cache_name: atom(),
          ttl: non_neg_integer(),
          historical_ttl: non_neg_integer(),
          max_entries: pos_integer(),
          max_bytes: pos_integer(),
          cluster: boolean(),
          evict_timeout: timeout()
        }

  @doc """
  The default TTL in milliseconds, `30_000`.

  This bounds the lifetime of an entry after insertion.
  """
  @spec default_ttl() :: pos_integer()
  def default_ttl, do: @default_ttl

  @doc """
  Normalise and validate the wrapper's options into the map the runtime functions take.

  Raises `ArgumentError` with a message in the same voice as the vault's own option
  errors when the shape is wrong.
  """
  @spec build_opts!(module(), keyword()) :: opts()
  def build_opts!(cache_name, opts) when is_list(opts) do
    provider =
      Keyword.get(opts, :provider) ||
        raise ArgumentError, """
        `use AshVault.KeyProviders.Cached` requires a `:provider` to wrap.

            defmodule #{inspect(cache_name)} do
              use AshVault.KeyProviders.Cached, provider: MyApp.Keys
            end
        """

    unless is_atom(provider) do
      raise ArgumentError,
            "AshVault.KeyProviders.Cached `:provider` must be a module, got: #{inspect(provider)}"
    end

    ttl = positive_integer!(opts, :ttl, @default_ttl, cache_name)

    %{
      provider: provider,
      backend: Keyword.get(opts, :backend) || AshVault.KeyCaches.ETS,
      cache_name: cache_name,
      ttl: ttl,
      historical_ttl: positive_integer!(opts, :historical_ttl, ttl, cache_name),
      max_entries: positive_integer!(opts, :max_entries, @default_max_entries, cache_name),
      max_bytes: positive_integer!(opts, :max_bytes, @default_max_bytes, cache_name),
      cluster: Keyword.get(opts, :cluster, true),
      evict_timeout: positive_integer!(opts, :evict_timeout, @default_evict_timeout, cache_name)
    }
  end

  defp positive_integer!(opts, key, default, cache_name) do
    case Keyword.get(opts, key, default) do
      value when is_integer(value) and value > 0 ->
        value

      other ->
        raise ArgumentError, """
        #{inspect(cache_name)}: AshVault.KeyProviders.Cached `#{inspect(key)}` must be a
        positive integer of milliseconds, got: #{inspect(other)}
        """
    end
  end

  @doc false
  @spec child_spec_for(opts()) :: Supervisor.child_spec()
  def child_spec_for(opts) do
    opts.backend.child_spec(
      name: opts.cache_name,
      max_entries: opts.max_entries,
      max_bytes: opts.max_bytes
    )
  end

  @doc false
  @spec start_link(opts()) :: GenServer.on_start()
  def start_link(opts) do
    unless opts.backend.zeroes_on_evict?() do
      Logger.info(
        "AshVault: #{inspect(opts.cache_name)} is caching keys in " <>
          "#{inspect(opts.backend)}, which cannot zero key material on eviction — it " <>
          "drops a reference and the garbage collector decides the rest. Eviction is " <>
          "still synchronous and observable. Use AshVaultRustler.KeyCache for a backend " <>
          "that zeroes."
      )
    end

    opts.backend.start_link(
      name: opts.cache_name,
      max_entries: opts.max_entries,
      max_bytes: opts.max_bytes
    )
  end

  @doc """
  Fetch the current key for a scope, serving a live cache entry when there is one.
  """
  @spec current_key(AshVault.KeyProvider.scope(), opts()) ::
          {:ok, AshVault.KeyProvider.key_info()} | {:error, term()}
  def current_key(scope, opts) do
    scope = validate_scope!(scope)

    with :absent <- cached_tombstone(scope, opts),
         {:miss, generation} <- fetch(scope, :current, opts) do
      case opts.provider.current_key(scope) do
        {:ok, key_info} = ok ->
          cache_key_info(scope, key_info, generation, opts)
          ok

        {:error, :destroyed} = destroyed ->
          remember_tombstone(scope, opts)
          destroyed

        other ->
          other
      end
    else
      :destroyed -> {:error, :destroyed}
      {:ok, {:key_info, key_info}, _generation} -> {:ok, key_info}
    end
  end

  @doc """
  Fetch the current key for a scope and purpose. `:data` is `current_key/2`; any other
  purpose passes through to the wrapped provider uncached (see the moduledoc).
  """
  @spec current_key(AshVault.KeyProvider.scope(), AshVault.KeyProvider.purpose(), opts()) ::
          {:ok, AshVault.KeyProvider.key_info()} | {:error, term()}
  def current_key(scope, :data, opts), do: current_key(scope, opts)

  def current_key(scope, purpose, opts) do
    scope = validate_scope!(scope)

    pass_through(scope, opts, fn ->
      AshVault.KeyProvider.current_key(opts.provider, scope, purpose)
    end)
  end

  @doc """
  Fetch one key version for a scope and purpose. `:data` is `get_key/3`; any other
  purpose passes through uncached.
  """
  @spec get_key(
          AshVault.KeyProvider.scope(),
          AshVault.KeyProvider.version(),
          AshVault.KeyProvider.purpose(),
          opts()
        ) :: {:ok, AshVault.Key.t()} | {:error, term()}
  def get_key(scope, version, :data, opts), do: get_key(scope, version, opts)

  def get_key(scope, version, purpose, opts) do
    scope = validate_scope!(scope)

    pass_through(scope, opts, fn ->
      AshVault.KeyProvider.get_key(opts.provider, scope, version, purpose)
    end)
  end

  @doc """
  Rotate a scope's keyring for a purpose. `:data` is `rotate/2`; any other purpose has
  nothing cached to evict.
  """
  @spec rotate(AshVault.KeyProvider.scope(), AshVault.KeyProvider.purpose(), opts()) ::
          {:ok, AshVault.KeyProvider.version()} | {:error, term()}
  def rotate(scope, :data, opts), do: rotate(scope, opts)

  def rotate(scope, purpose, opts) do
    scope = validate_scope!(scope)

    pass_through(scope, opts, fn ->
      AshVault.KeyProvider.rotate(opts.provider, scope, purpose)
    end)
  end

  @doc """
  The purposes the wrapped provider serves.
  """
  @spec purposes(opts()) :: [AshVault.KeyProvider.purpose()]
  def purposes(opts), do: AshVault.KeyProvider.purposes(opts.provider)

  # A cached tombstone is always right, so it answers without a round trip. Anything else
  # is the wrapped provider's answer, uncached — except `:destroyed`, which is remembered.
  defp pass_through(scope, opts, fun) do
    case cached_tombstone(scope, opts) do
      :destroyed ->
        {:error, :destroyed}

      :absent ->
        case fun.() do
          {:error, :destroyed} = destroyed ->
            remember_tombstone(scope, opts)
            destroyed

          other ->
            other
        end
    end
  end

  @doc """
  Fetch a specific key version for a scope.
  """
  @spec get_key(AshVault.KeyProvider.scope(), AshVault.KeyProvider.version(), opts()) ::
          {:ok, binary()} | {:error, term()}
  def get_key(scope, version, opts) do
    scope = validate_scope!(scope)

    if cacheable_version?(version) do
      do_get_key(scope, version, opts)
    else
      # Never cached, in either direction: a bogus version is a caller bug, and the
      # wrapped provider owns the answer.
      opts.provider.get_key(scope, version)
    end
  end

  defp do_get_key(scope, version, opts) do
    with :absent <- cached_tombstone(scope, opts),
         {:miss, generation} <- fetch(scope, version, opts) do
      case opts.provider.get_key(scope, version) do
        {:ok, key} = ok when is_binary(key) ->
          put(scope, version, {:key, key}, opts.historical_ttl, generation, opts)
          ok

        {:error, :destroyed} = destroyed ->
          remember_tombstone(scope, opts)
          destroyed

        # `:not_found` is deliberately absent from this list. Caching "there is no key
        # at this version" is the same fail-open shape as caching "there is no
        # tombstone", one size down.
        other ->
          other
      end
    else
      :destroyed -> {:error, :destroyed}
      {:ok, {:key, key}, _generation} -> {:ok, key}
    end
  end

  @doc """
  Rotate the wrapped provider's key for a scope, then drop the scope from the cache.

  Rotation logs eviction failures. A late provider read may still insert
  the previous key for another TTL. Erasure requires acknowledgement.
  """
  @spec rotate(AshVault.KeyProvider.scope(), opts()) ::
          {:ok, AshVault.KeyProvider.version()} | {:error, term()}
  def rotate(scope, opts) do
    scope = validate_scope!(scope)

    case opts.provider.rotate(scope) do
      {:ok, version} ->
        case evict_scope(scope, opts) do
          :ok ->
            :ok

          {:error, {:nodes_failed, failures}} ->
            Logger.warning(
              "AshVault: #{inspect(opts.cache_name)} could not evict scope " <>
                "#{AshVault.Scope.fingerprint(scope)} on #{length(failures)} node(s) after rotation. " <>
                "The previous key may remain cached for #{opts.ttl}ms after insertion."
            )
        end

        {:ok, version}

      {:error, :destroyed} = destroyed ->
        remember_tombstone(scope, opts)
        destroyed

      other ->
        other
    end
  end

  @doc """
  Destroy the scope at the wrapped provider and evict it from every node's cache.

  Ordering, and why:

  1. Evict everywhere. Bumps the generation, so any read already in flight cannot write
     its result back.
  2. `provider.destroy/1`. If it fails, propagate the failure. The provider
     may have already recorded a tombstone before cleanup failed.
  3. Evict everywhere **again**, and require every node to acknowledge. A read that
     started between steps 1 and 2 saw a live key; this is what removes it. Returning
     `:ok` while a peer still holds the key is the worst outcome available, so a node
     that does not answer makes this return `{:error, {:cache_evict_failed, _}}` and
     `AshVault.Vault.Runtime.destroy!/2` raises.
  4. Only then record the tombstone locally, after the last eviction that would have
     wiped it. Peers have an empty cache and will read `:destroyed` from the provider.
  """
  @spec destroy(AshVault.KeyProvider.scope(), opts()) :: :ok | {:error, term()}
  def destroy(scope, opts) do
    scope = validate_scope!(scope)

    _ = evict_scope(scope, opts)

    case opts.provider.destroy(scope) do
      :ok ->
        case evict_scope(scope, opts) do
          :ok ->
            remember_tombstone(scope, opts)
            :ok

          {:error, reason} ->
            {:error, {:cache_evict_failed, reason}}
        end

      other ->
        other
    end
  end

  @doc """
  Synchronously drop a scope from this cache on every connected node.

  Returns `{:error, {:nodes_failed, [{node, reason}]}}` if any node does not
  acknowledge. Disconnected nodes can rejoin with stale entries. Flush their
  caches before returning them to service.
  """
  @spec evict_scope(AshVault.KeyProvider.scope(), opts()) :: :ok | {:error, term()}
  def evict_scope(scope, opts) do
    scope = validate_scope!(scope)

    local = opts.backend.evict_scope(opts.cache_name, scope)

    remote =
      if opts.cluster do
        evict_remote(scope, opts)
      else
        []
      end

    failures =
      case local do
        :ok -> remote
        {:error, reason} -> [{node(), reason} | remote]
      end

    if failures == [], do: :ok, else: {:error, {:nodes_failed, failures}}
  end

  # `Node.list(:connected)` rather than `Node.list/0`: the latter omits hidden nodes,
  # and a hidden node running the same release holds exactly the same cache.
  defp evict_remote(scope, opts) do
    nodes = Node.list(:connected)

    if nodes == [] do
      []
    else
      results =
        :erpc.multicall(
          nodes,
          opts.cache_name,
          :__ash_vault_evict_local__,
          [scope],
          opts.evict_timeout
        )

      {failures, _} = Enum.flat_map_reduce(nodes, results, &classify_next/2)
      failures
    end
  end

  @doc """
  Turn `:erpc.multicall/5` results into a list of `{node, reason}` failures.

  This public batch API shares the per-node classifier with `evict_scope/1`.
  It also lets a single-node test exercise remote failures with synthetic results.

  **Anything that is not a positive `{:ok, :ok}` is a failure.** Not "probably fine", not
  "the node is probably down anyway": a node that did not say it evicted the key is a node
  that may still be serving it.
  """
  @spec classify_evictions([term()], [node()]) :: [{node(), term()}]
  def classify_evictions(results, nodes) do
    {failures, _} = Enum.flat_map_reduce(nodes, results, &classify_next/2)
    failures
  end

  defp classify_next(node, []), do: {[{node, :missing_reply}], []}
  defp classify_next(node, [reply | rest]), do: {classify_eviction({reply, node}), rest}

  defp classify_eviction({{:ok, :ok}, _node}), do: []
  defp classify_eviction({{:ok, {:error, reason}}, node}), do: [{node, reason}]
  defp classify_eviction({{:ok, other}, node}), do: [{node, {:unexpected, other}}]
  defp classify_eviction({{kind, reason}, node}), do: [{node, {kind, reason}}]
  defp classify_eviction({{kind, reason, _stack}, node}), do: [{node, {kind, reason}}]
  defp classify_eviction({other, node}), do: [{node, {:unexpected, other}}]

  @doc """
  The key size the wrapped provider mints.
  """
  @spec key_bytes(opts()) :: pos_integer()
  def key_bytes(opts), do: AshVault.KeyProvider.key_bytes(opts.provider)

  @doc """
  Fetch the wrapped provider's lookup key, **uncached**.

  A lookup key never rotates, so caching it would save a round trip on a value the
  wrapped provider can already keep as long as it likes — and would add a second thing
  `destroy/1` has to evict before erasure is true. Passing straight through removes that
  question entirely.

  Returns `{:error, :lookup_unsupported}` when the wrapped provider has no
  `c:AshVault.KeyProvider.lookup_key/1`, which is also what
  `AshVault.KeyProvider.supports_lookup?/1` reports for this wrapper: it unwraps to the
  provider underneath rather than believing this delegation.
  """
  @spec lookup_key(AshVault.KeyProvider.scope(), opts()) :: {:ok, binary()} | {:error, term()}
  def lookup_key(scope, opts) do
    AshVault.KeyProvider.lookup_key(opts.provider, validate_scope!(scope))
  end

  defp fetch(scope, slot, opts), do: opts.backend.fetch(opts.cache_name, scope, slot)

  defp put(scope, slot, entry, ttl, generation, opts) do
    opts.backend.put(opts.cache_name, scope, slot, entry, ttl, generation)
  end

  # Returns `:destroyed` for a cached tombstone and `:absent` otherwise. `:absent` means
  # "this cache has nothing to say", never "this scope is not destroyed" — the wrapped
  # provider is always consulted.
  defp cached_tombstone(scope, opts) do
    case fetch(scope, :tombstone, opts) do
      {:ok, :destroyed, _generation} -> :destroyed
      _other -> :absent
    end
  end

  defp remember_tombstone(scope, opts) do
    {_result, generation} =
      case fetch(scope, :tombstone, opts) do
        {:ok, entry, generation} -> {entry, generation}
        {:miss, generation} -> {nil, generation}
      end

    # `:infinity`: destruction is monotonic, so this entry can only ever be right, and
    # keeping it means reads stay fail-closed even if the provider goes away.
    put(scope, :tombstone, :destroyed, :infinity, generation, opts)
    :ok
  end

  defp cache_key_info(scope, key_info, generation, opts) do
    if is_binary(Map.get(key_info, :key)) do
      put(scope, :current, {:key_info, key_info}, opts.ttl, generation, opts)

      # The same bytes are also the answer to `get_key(scope, version)`, so seed that
      # slot too rather than making the next decrypt pay a round trip for a key the
      # cache already holds.
      #
      # It is seeded under the generation of the `fetch` that MISSED, not a freshly
      # re-read one. Generations are per scope, so the two are the same number right up
      # until an eviction lands between the miss and here — which is exactly the case
      # the fence exists for. Re-reading the generation would defeat it: a re-read
      # generation is never stale, so the `put` would always land, and a `destroy/2`
      # that has already evicted this scope and returned `:ok` would leave the key
      # readable again through the version slot for a full `historical_ttl`.
      case key_info do
        %{version: version, key: key} when is_integer(version) and version > 0 ->
          put(scope, version, {:key, key}, opts.historical_ttl, generation, opts)

        _other ->
          :ok
      end
    end

    :ok
  end

  defp cacheable_version?(version), do: is_integer(version) and version > 0

  defp validate_scope!(scope) when is_binary(scope), do: scope

  defp validate_scope!(scope) do
    raise ArgumentError, """
    #{inspect(__MODULE__)} scopes must be binaries, got: #{inspect(scope)}.

    Scopes reach a key provider already normalised to a binary by the vault's
    `AshVault.Scope` implementation.
    """
  end

  @doc false
  defmacro __using__(opts) do
    quote bind_quoted: [opts: opts] do
      @behaviour AshVault.KeyProvider

      @ash_vault_cached_opts AshVault.KeyProviders.Cached.build_opts!(__MODULE__, opts)

      @doc "Start this provider's key cache."
      @spec start_link(keyword()) :: GenServer.on_start()
      def start_link(_opts \\ []),
        do: AshVault.KeyProviders.Cached.start_link(@ash_vault_cached_opts)

      @doc false
      @impl AshVault.KeyProvider
      @spec child_spec(term()) :: Supervisor.child_spec()
      def child_spec(_opts \\ []),
        do: AshVault.KeyProviders.Cached.child_spec_for(@ash_vault_cached_opts)

      @doc "Fetch the current key for a scope, through the cache."
      @impl AshVault.KeyProvider
      @spec current_key(AshVault.KeyProvider.scope()) ::
              {:ok, AshVault.KeyProvider.key_info()} | {:error, term()}
      def current_key(scope),
        do: AshVault.KeyProviders.Cached.current_key(scope, @ash_vault_cached_opts)

      @doc "The purposes the wrapped provider serves."
      @impl AshVault.KeyProvider
      @spec purposes() :: [AshVault.KeyProvider.purpose()]
      def purposes, do: AshVault.KeyProviders.Cached.purposes(@ash_vault_cached_opts)

      @doc "Fetch the current key for a scope and purpose; `:mac` passes through uncached."
      @impl AshVault.KeyProvider
      @spec current_key(AshVault.KeyProvider.scope(), AshVault.KeyProvider.purpose()) ::
              {:ok, AshVault.KeyProvider.key_info()} | {:error, term()}
      def current_key(scope, purpose),
        do: AshVault.KeyProviders.Cached.current_key(scope, purpose, @ash_vault_cached_opts)

      @doc "Fetch one key version for a scope and purpose; `:mac` passes through uncached."
      @impl AshVault.KeyProvider
      @spec get_key(
              AshVault.KeyProvider.scope(),
              AshVault.KeyProvider.version(),
              AshVault.KeyProvider.purpose()
            ) :: {:ok, AshVault.Key.t()} | {:error, term()}
      def get_key(scope, version, purpose),
        do: AshVault.KeyProviders.Cached.get_key(scope, version, purpose, @ash_vault_cached_opts)

      @doc "Rotate a scope's keyring for a purpose."
      @impl AshVault.KeyProvider
      @spec rotate(AshVault.KeyProvider.scope(), AshVault.KeyProvider.purpose()) ::
              {:ok, AshVault.KeyProvider.version()} | {:error, term()}
      def rotate(scope, purpose),
        do: AshVault.KeyProviders.Cached.rotate(scope, purpose, @ash_vault_cached_opts)

      @doc "Fetch a specific key version for a scope, through the cache."
      @impl AshVault.KeyProvider
      @spec get_key(AshVault.KeyProvider.scope(), AshVault.KeyProvider.version()) ::
              {:ok, binary()} | {:error, term()}
      def get_key(scope, version),
        do: AshVault.KeyProviders.Cached.get_key(scope, version, @ash_vault_cached_opts)

      @doc "Rotate the wrapped provider's key and evict the scope."
      @impl AshVault.KeyProvider
      @spec rotate(AshVault.KeyProvider.scope()) ::
              {:ok, AshVault.KeyProvider.version()} | {:error, term()}
      def rotate(scope), do: AshVault.KeyProviders.Cached.rotate(scope, @ash_vault_cached_opts)

      @doc """
      Destroy the scope, evicting it cluster-wide before reporting success.
      """
      @impl AshVault.KeyProvider
      @spec destroy(AshVault.KeyProvider.scope()) :: :ok | {:error, term()}
      def destroy(scope), do: AshVault.KeyProviders.Cached.destroy(scope, @ash_vault_cached_opts)

      @doc "The key size the wrapped provider mints."
      @impl AshVault.KeyProvider
      @spec key_bytes() :: pos_integer()
      def key_bytes, do: AshVault.KeyProviders.Cached.key_bytes(@ash_vault_cached_opts)

      @doc "The wrapped provider's lookup key, passed straight through uncached."
      @impl AshVault.KeyProvider
      @spec lookup_key(AshVault.KeyProvider.scope()) :: {:ok, binary()} | {:error, term()}
      def lookup_key(scope),
        do: AshVault.KeyProviders.Cached.lookup_key(scope, @ash_vault_cached_opts)

      @doc """
      Synchronously evict a scope from this cache on every connected node.
      """
      @spec evict_scope(AshVault.KeyProvider.scope()) :: :ok | {:error, term()}
      def evict_scope(scope),
        do: AshVault.KeyProviders.Cached.evict_scope(scope, @ash_vault_cached_opts)

      # A peer may be running a different backend during a rolling deployment.
      @doc false
      def __ash_vault_evict_local__(scope),
        do: @ash_vault_cached_opts.backend.evict_scope(__MODULE__, scope)

      @doc "This provider's resolved cache configuration."
      @spec __ash_vault_cached__() :: map()
      def __ash_vault_cached__, do: @ash_vault_cached_opts
    end
  end
end
