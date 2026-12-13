defmodule AshVaultRustler.KeyCache do
  @moduledoc """
  An `AshVault.KeyCache` backend that holds key material outside the BEAM heap.

  To use it in place of `AshVault.KeyCaches.ETS`, set the cache backend on the vault.

      use AshVault.Vault,
        key_provider: MyApp.Keys,
        cache: [backend: AshVaultRustler.KeyCache, ttl: :timer.seconds(30)]

  `AshVault.KeyProviders.Cached` decides what to cache, how long to keep it and
  which nodes to contact on eviction.

  ## What eviction clears

  `zeroes_on_evict?/0` returns `true`. The native cache overwrites its own copy
  of each key before freeing the allocation. `AshVault.KeyProviders.Cached.evict_scope/2`
  waits for those writes to finish.

  Each `AshVault.KeyProviders.Cached.get_key/3` call still returns a binary to
  the BEAM. The garbage collector controls that copy's lifetime. The Opaque
  provider imports the binary into a fresh handle on each read. The native
  cipher can use the handle directly.

  ## Locked memory

  Each key has its own page so unlocking it can't affect another allocation.
  With 4 KiB pages, 1,024 keys of 32 bytes each can lock 4 MiB of RAM while
  `:max_bytes` accounts for only 32 KiB. Size `:max_entries` against the
  process's `RLIMIT_MEMLOCK`.

  If `mlock` fails, the cache logs a warning once and continues. Monitor the
  `:failed` count from `AshVaultRustler.mlock_status/0`.

  ## Storage

  A `GenServer` owns the Rust `DashMap` resource and evicts all keys on shutdown.
  Readers get the resource from `:persistent_term` and call the NIF directly.
  """

  @behaviour AshVault.KeyCache

  use GenServer

  require Logger

  alias AshVaultRustler.Native

  @default_max_entries 1_024
  @default_max_bytes 1_048_576

  # Mirrors `cache.rs`. Kept as literals rather than computed so that a change on either
  # side of the boundary shows up as a diff on both.
  @slot_current -1
  @slot_tombstone -2

  @meta_key <<0>>
  @meta_key_info <<1>>
  @meta_destroyed <<2>>

  @doc """
  Start the cache. Options: `:name` (required), `:max_entries`, `:max_bytes`.
  """
  @impl AshVault.KeyCache
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    name = Keyword.fetch!(opts, :name)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @doc false
  @impl AshVault.KeyCache
  def child_spec(opts) do
    %{
      id: Keyword.fetch!(opts, :name),
      start: {__MODULE__, :start_link, [opts]},
      type: :worker,
      restart: :permanent,
      shutdown: 5_000
    }
  end

  @doc """
  Eviction here overwrites the bytes before freeing them. Always `true`.
  """
  @impl AshVault.KeyCache
  @spec zeroes_on_evict?() :: boolean()
  def zeroes_on_evict?, do: true

  @doc """
  Read a slot, returning the generation observed so a later `put/6` can be fenced.
  """
  @impl AshVault.KeyCache
  @spec fetch(AshVault.KeyCache.name(), AshVault.KeyCache.scope(), AshVault.KeyCache.slot()) ::
          {:ok, AshVault.KeyCache.entry(), AshVault.KeyCache.generation()}
          | {:miss, AshVault.KeyCache.generation()}
  def fetch(name, scope, slot) when is_binary(scope) do
    case instance(name) do
      nil ->
        # Let the provider decide whether the scope is live.
        {:miss, 0}

      {epoch, cache} ->
        case Native.cache_fetch(cache, scope, encode_slot(slot)) do
          {:ok, secret, meta, generation} ->
            {:ok, decode_entry(secret, meta), {epoch, generation}}

          {:miss, generation} ->
            {:miss, {epoch, generation}}
        end
    end
  end

  @doc """
  Write a slot unless the scope's generation has advanced since `fetch/3` read it.
  """
  @impl AshVault.KeyCache
  @spec put(
          AshVault.KeyCache.name(),
          AshVault.KeyCache.scope(),
          AshVault.KeyCache.slot(),
          AshVault.KeyCache.entry(),
          AshVault.KeyCache.ttl(),
          AshVault.KeyCache.generation()
        ) :: :ok | :stale
  def put(name, scope, slot, entry, ttl, generation) when is_binary(scope) do
    case {instance(name), generation} do
      {nil, _} ->
        :ok

      {{epoch, cache}, {epoch, counter}} when is_reference(epoch) ->
        {secret, meta} = encode_entry(entry)

        result =
          Native.cache_put(
            cache,
            scope,
            encode_slot(slot),
            secret,
            meta,
            encode_ttl(ttl),
            counter
          )

        warn_if_mlock_unavailable(name)

        result

      _ ->
        :stale
    end
  end

  @doc """
  Synchronously drop and **zero** every entry for a scope, bumping its generation.

  On success, the native cache has overwritten its copy of each key.
  """
  @impl AshVault.KeyCache
  @spec evict_scope(AshVault.KeyCache.name(), AshVault.KeyCache.scope()) :: :ok | {:error, term()}
  def evict_scope(name, scope) when is_binary(scope) do
    case published_cache(name) do
      nil -> :ok
      cache -> Native.cache_evict_scope(cache, scope)
    end
  rescue
    error -> {:error, {:cache_unavailable, error}}
  end

  @doc """
  Drop and zero everything.
  """
  @impl AshVault.KeyCache
  @spec evict_all(AshVault.KeyCache.name()) :: :ok | {:error, term()}
  def evict_all(name) do
    case published_cache(name) do
      nil -> :ok
      cache -> Native.cache_evict_all(cache)
    end
  rescue
    error -> {:error, {:cache_unavailable, error}}
  end

  @doc """
  Entry count and total cached key bytes. Tombstones count as entries in these
  statistics and consume no key slots, so the count can exceed `:max_entries`.
  """
  @impl AshVault.KeyCache
  @spec stats(AshVault.KeyCache.name()) :: %{entries: non_neg_integer(), bytes: non_neg_integer()}
  def stats(name) do
    case cache(name) do
      nil ->
        %{entries: 0, bytes: 0}

      cache ->
        {entries, bytes} = Native.cache_stats(cache)
        %{entries: entries, bytes: bytes}
    end
  end

  @doc """
  The eviction count for this scope, including full cache flushes.

  This counter is not a write token. Pass the opaque token from `fetch/3` to `put/6`.
  """
  @spec generation(AshVault.KeyCache.name(), AshVault.KeyCache.scope()) :: non_neg_integer()
  def generation(name, scope) do
    case cache(name) do
      nil -> 0
      cache -> Native.cache_generation(cache, scope)
    end
  end

  @doc """
  An opaque `AshVault.Key` handle to a cached key, or `:miss`.

  The bytes are copied from the cache's allocation into the handle's own `mlock`ed,
  zero-on-drop allocation. That copy is native-to-native: the key still never becomes an
  Elixir term.
  """
  @spec key_handle(AshVault.KeyCache.name(), AshVault.KeyCache.scope(), AshVault.KeyCache.slot()) ::
          {:ok, AshVault.Key.opaque()} | :miss
  def key_handle(name, scope, slot) do
    case cache(name) do
      nil ->
        :miss

      cache ->
        case Native.cache_key_handle(cache, scope, encode_slot(slot)) do
          {:ok, ref} -> {:ok, %AshVault.Key{ref: ref, owner: __MODULE__}}
          :miss -> :miss
        end
    end
  end

  @doc """
  The raw NIF cache resource for a running instance, or `nil`.

  Public because `AshVaultRustler.Cipher` needs it to run the AEAD against a cached key
  without materialising it. Not useful otherwise.
  """
  @spec cache(AshVault.KeyCache.name()) :: reference() | nil
  def cache(name) do
    case instance(name) do
      nil -> nil
      {_epoch, cache} -> cache
    end
  end

  # An exiting owner may already look dead while its native monitor is still wiping keys.
  defp published_cache(name) do
    case :persistent_term.get({__MODULE__, name}, nil) do
      {_epoch, cache} -> cache
      cache -> cache
    end
  end

  defp instance(name) do
    case :persistent_term.get({__MODULE__, name}, nil) do
      nil ->
        nil

      {{owner, epoch}, cache} when is_pid(owner) ->
        if Process.alive?(owner), do: {epoch, cache}

      {epoch, cache} ->
        {epoch, cache}

      # A cache started before this code was loaded must still be evicted on destroy.
      # Its unfenced writes are refused until it is restarted with a fresh epoch.
      cache ->
        {:legacy, cache}
    end
  end

  # --- encoding -------------------------------------------------------------

  defp encode_slot(:current), do: @slot_current
  defp encode_slot(:tombstone), do: @slot_tombstone
  defp encode_slot(version) when is_integer(version) and version > 0, do: version

  defp encode_ttl(:infinity), do: -1
  defp encode_ttl(ms) when is_integer(ms) and ms >= 0, do: ms

  # Only the secret goes into the zeroing allocation. The metadata stays local
  # to this cache and never needs to survive an OTP upgrade.
  defp encode_entry({:key, key}) when is_binary(key), do: {key, @meta_key}

  defp encode_entry({:key_info, %{key: key} = info}) when is_binary(key) do
    {key, @meta_key_info <> :erlang.term_to_binary(Map.delete(info, :key))}
  end

  defp encode_entry(:destroyed), do: {<<>>, @meta_destroyed}

  defp decode_entry(secret, @meta_key), do: {:key, secret}

  defp decode_entry(secret, @meta_key_info <> rest) do
    {:key_info, Map.put(:erlang.binary_to_term(rest, [:safe]), :key, secret)}
  end

  defp decode_entry(_secret, @meta_destroyed), do: :destroyed

  # --- GenServer ------------------------------------------------------------

  @impl GenServer
  def init(opts) do
    Process.flag(:trap_exit, true)

    name = Keyword.fetch!(opts, :name)

    cache =
      Native.cache_new(
        Keyword.get(opts, :max_entries, @default_max_entries),
        Keyword.get(opts, :max_bytes, @default_max_bytes)
      )

    # Finish any interrupted shutdown before replacing the published resource.
    :ok = evict_all(name)
    :persistent_term.put({__MODULE__, name}, {{self(), make_ref()}, cache})

    {:ok, %{name: name, cache: cache}}
  end

  @impl GenServer
  def terminate(_reason, state) do
    # The native process monitor covers abrupt exits.
    Native.cache_evict_all(state.cache)
    :persistent_term.erase({__MODULE__, state.name})
    :ok
  end

  # Key material never reaches this GenServer's state — only the resource reference does —
  # so a crash report from here carries no secrets.
  @impl GenServer
  def format_status(status), do: status

  # Lock failures only show up after allocation. Callers write directly, so
  # they share the warning flag through :persistent_term.
  defp warn_if_mlock_unavailable(name) do
    flag = {__MODULE__, :mlock_warned, name}

    with false <- :persistent_term.get(flag, false),
         {_locked, failed} when failed > 0 <- Native.mlock_status() do
      :persistent_term.put(flag, true)

      Logger.warning(
        "AshVault: #{inspect(name)} could not mlock #{failed} key allocation(s), so key " <>
          "material may be written to swap or a hibernation image. This backend spends " <>
          "one locked PAGE per cached key, so RLIMIT_MEMLOCK has to cover " <>
          "`max_entries` pages, not `max_bytes`. Raise it with `ulimit -l`, or " <>
          "LimitMEMLOCK= in a systemd unit. Caching continues either way."
      )
    end

    :ok
  end
end
