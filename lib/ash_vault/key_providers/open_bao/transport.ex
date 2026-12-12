defmodule AshVault.KeyProviders.OpenBao.Transport do
  @moduledoc """
  The HTTP, configuration, tombstone and error-classification layer shared by the two
  OpenBao-backed key providers.

  `AshVault.KeyProviders.OpenBao` (which exports raw key material) and
  `AshVault.KeyProviders.OpenBaoTransit` (which never does) differ only in what they do
  with a transit key once they have one. Everything underneath — resolving a token
  without ever logging it, turning a raised `Req` step into
  `AshVault.Errors.ProviderUnavailable`, deciding whether a `404` at a tombstone path
  means "not destroyed" or "your KV mount is gone" — is identical, and is therefore
  written once, here.

  Every function takes the **calling provider module** as its first argument. That
  module is both the configuration key (`AshVault.KeyProvider.config/1`) and the
  `:provider` recorded on every `AshVault.Errors.ProviderUnavailable`, so an operator
  reading an error is told which provider failed, not that "the transport" did.

  This module is public because its classification rules are security controls that are
  tested directly against the exact bodies a live server returns. It is not a stable
  API for anything outside AshVault.
  """

  alias AshVault.Errors.ProviderForbidden
  alias AshVault.Errors.ProviderUnavailable
  alias AshVault.KeyProviders.OpenBao.KubernetesAuth

  @default_address "http://127.0.0.1:8200"
  @default_transit_mount "transit"
  @default_kv_mount "ashvault"
  @default_receive_timeout 5_000
  @default_max_retries 2
  @close_header {"connection", "close"}
  @health_params [standbyok: true, perfstandbyok: true, sealedcode: 200, uninitcode: 200]
  @retirement_protocol "ashvault-retirement/v1"

  @doc "Whether this provider requires transactional server retirement (default: false)."
  @spec server_retirement?(module()) :: boolean()
  def server_retirement?(provider) do
    case Keyword.get(config(provider), :server_retirement, false) do
      value when is_boolean(value) -> value
      _ -> raise ArgumentError, "#{inspect(provider)} :server_retirement must be a boolean"
    end
  end

  @doc "Prepare the tombstone store and validate the opted-in retirement backend."
  @spec setup(module()) :: :ok | {:error, Exception.t()}
  def setup(provider) do
    with :ok <- ensure_kv_mount(provider) do
      if server_retirement?(provider), do: retirement_protocol(provider, true), else: :ok
    end
  end

  @doc "Require a compatible transactional plugin, optionally already initialized."
  @spec retirement_protocol(module(), boolean()) :: :ok | {:error, term()}
  def retirement_protocol(provider, initialized?) do
    case get(provider, transit_path(provider, "/ashvault/protocol")) do
      {:ok,
       %{
         status: 200,
         body: %{
           "data" => %{
             "protocol" => @retirement_protocol,
             "transactional" => true,
             "initialized" => initialized
           }
         }
       }}
      when is_boolean(initialized) and (not initialized? or initialized) ->
        :ok

      {:error, error} ->
        {:error, error}

      {:ok, response} ->
        retirement_failure(provider, response, :retirement_protocol_unavailable)
    end
  end

  @doc "Atomically retire all purposes of a data key at the server. Never falls back to deletion."
  @spec retire_scope(module(), String.t()) :: :ok | {:error, term()}
  def retire_scope(provider, name, profile \\ :configured) do
    body =
      if profile == :configured and provider == AshVault.KeyProviders.OpenBaoTransit,
        do: %{key_profile: "native"},
        else: %{}

    case post(provider, transit_path(provider, "/ashvault/retire/#{name}"), body) do
      {:ok,
       %{status: 200, body: %{"data" => %{"protocol" => @retirement_protocol, "retired" => true}}}} ->
        :ok

      {:error, error} ->
        {:error, error}

      {:ok, response} ->
        retirement_failure(provider, response, :retirement_unconfirmed)
    end
  end

  @doc "Import existing KV tombstones before activating a transactional retirement mount."
  @spec initialize_retirement(module()) :: :ok | {:error, term()}
  def initialize_retirement(provider) do
    with :ok <- retirement_protocol(provider, false),
         :ok <- verify_legacy_mount(provider),
         {:ok, names} <- legacy_tombstone_names(provider),
         :ok <-
           Enum.reduce_while(names, :ok, fn name, :ok -> import_retirement(provider, name) end) do
      case post(provider, transit_path(provider, "/ashvault/initialize")) do
        {:ok,
         %{
           status: 200,
           body: %{"data" => %{"protocol" => @retirement_protocol, "initialized" => true}}
         }} ->
          :ok

        {:error, error} ->
          {:error, error}

        {:ok, response} ->
          retirement_failure(provider, response, :retirement_initialization_unconfirmed)
      end
    end
  end

  defp verify_legacy_mount(provider) do
    mount = String.trim_trailing(kv_mount(provider), "/") <> "/"

    case get(provider, "/v1/sys/mounts") do
      {:ok, %{status: 200, body: %{"data" => mounts}}} when is_map(mounts) ->
        case Map.get(mounts, mount) do
          %{"type" => "kv", "options" => %{"version" => "2"}} -> :ok
          _ -> {:error, unavailable(provider, :legacy_kv_v2_mount_unconfirmed)}
        end

      {:error, error} ->
        {:error, error}

      {:ok, response} ->
        retirement_failure(provider, response, :legacy_kv_v2_mount_unconfirmed)
    end
  end

  defp legacy_tombstone_names(provider) do
    # GET ?list=true is OpenBao's ACL-protected LIST operation, expressed using
    # a standard HTTP method accepted by Req and Mint.
    case get(provider, kv_path(provider, "/metadata/tombstones?list=true")) do
      {:ok, %{status: 200, body: %{"data" => %{"keys" => names}}}} when is_list(names) ->
        if Enum.all?(names, &data_key_name?/1),
          do: {:ok, names},
          else: {:error, unavailable(provider, :invalid_tombstone_listing)}

      {:ok, %{status: 404, body: %{"errors" => []}}} ->
        {:ok, []}

      {:error, error} ->
        {:error, error}

      {:ok, response} ->
        retirement_failure(provider, response, :tombstone_listing_unavailable)
    end
  end

  defp data_key_name?(name) when is_binary(name) do
    Enum.any?(["ashvault.v2.export.", "ashvault_nx_", "ashvault_"], fn prefix ->
      if String.starts_with?(name, prefix) do
        encoded = String.replace_prefix(name, prefix, "")

        case Base.url_decode64(encoded, padding: false) do
          {:ok, raw} -> Base.url_encode64(raw, padding: false) == encoded
          :error -> false
        end
      else
        false
      end
    end)
  end

  defp data_key_name?(_), do: false

  @doc "Require explicit migration/provisioning before using the escaped binary namespace."
  @spec ensure_namespace(module(), String.t()) :: :ok | {:error, term()}
  def ensure_namespace(provider, "ashvault.v2.export." <> _ = name) do
    case get(provider, kv_path(provider, "/data/namespaces/#{name}")) do
      {:ok,
       %{
         status: 200,
         body: %{"data" => %{"data" => %{"protocol" => "ashvault-namespace/v2", "ready" => true}}}
       }} ->
        :ok

      {:error, error} ->
        {:error, error}

      {:ok, response} ->
        retirement_failure(provider, response, :binary_scope_namespace_migration_required)
    end
  end

  def ensure_namespace(_provider, _name), do: :ok

  @doc "Refuse native destruction when legacy keys belong to the exporting provider."
  @spec verify_native_namespace(module(), String.t()) :: :ok | {:error, term()}
  def verify_native_namespace(provider, name) do
    Enum.reduce_while([name, name <> ".mac", name <> "_lookup"], :ok, fn key, :ok ->
      case read_meta(provider, key) do
        {:ok, :missing} -> {:cont, :ok}
        {:ok, %{"exportable" => false}} when key != name <> "_lookup" -> {:cont, :ok}
        {:ok, _} -> {:halt, {:error, unavailable(provider, :scope_namespace_conflict)}}
        error -> {:halt, error}
      end
    end)
  end

  @doc "Move an ambiguous exportable scope without exporting key material to the client."
  @spec migrate_binary_namespace(module(), binary(), boolean()) :: :ok | {:error, term()}
  def migrate_binary_namespace(provider, scope, rollback? \\ false) do
    encoded = Base.url_encode64(validate_scope!(provider, scope), padding: false)

    if not String.starts_with?(encoded, "nx_"),
      do: raise(ArgumentError, "scope does not require namespace migration")

    name = "ashvault.v2.export." <> encoded
    legacy = "ashvault_" <> encoded

    with :ok <- verify_legacy_mount(provider),
         {:ok, retired?} <- legacy_erasure(provider, legacy),
         {:ok, response} <-
           post(provider, transit_path(provider, "/ashvault/namespace/#{name}"), %{
             legacy_retired: retired?,
             rollback: rollback?
           }) do
      case response do
        %{
          status: 200,
          body: %{
            "data" => %{
              "protocol" => @retirement_protocol,
              "namespace" => 2,
              "ready" => ready,
              "retired" => retired
            }
          }
        }
        when is_boolean(retired) and ready == not rollback? ->
          finish_namespace_migration(provider, name, ready, retired)

        _ ->
          retirement_failure(provider, response, :namespace_migration_unconfirmed)
      end
    end
  end

  defp legacy_erasure(provider, name) do
    case check_legacy_tombstone(provider, name) do
      :absent -> {:ok, false}
      {:error, :destroyed} -> {:ok, true}
      other -> other
    end
  end

  defp finish_namespace_migration(provider, name, ready, retired) do
    with :ok <- maybe_namespace_tombstone(provider, name, retired) do
      case post(provider, kv_path(provider, "/data/namespaces/#{name}"), %{
             data: %{protocol: "ashvault-namespace/v2", ready: ready}
           }) do
        {:ok, %{status: status}} when status in 200..299 -> :ok
        {:error, error} -> {:error, error}
        {:ok, response} -> unavailable!(provider, response)
      end
    end
  end

  defp maybe_namespace_tombstone(provider, name, true), do: write_tombstone(provider, name)
  defp maybe_namespace_tombstone(_provider, _name, false), do: :ok

  defp import_retirement(provider, name) do
    case check_legacy_tombstone(provider, name) do
      {:error, :destroyed} ->
        case retire_scope(provider, name, :historical) do
          :ok -> {:cont, :ok}
          error -> {:halt, error}
        end

      {:error, error} ->
        {:halt, {:error, error}}

      :absent ->
        {:halt, {:error, unavailable(provider, :tombstone_disappeared_during_migration)}}
    end
  end

  # ── scope encoding ─────────────────────────────────────────────────────────────

  @doc """
  The transit key name a scope maps to, under `prefix`.

  Transit key names are restricted to `[a-zA-Z0-9_.-]`, so the scope is base64url
  encoded. The encoding is total and **injective** — the padding-free alphabet is used
  verbatim, because rewriting `-` to `_` (as an earlier spec said) collapses
  `Base.url_encode64("ab>") == "YWI-"` and `Base.url_encode64("ab?") == "YWI_"` onto one
  name, which would let destroying one tenant crypto-erase another.

  Tombstone paths use the same name, so a scope containing `/` cannot reshape the KV
  hierarchy.
  """
  @spec key_name(module(), String.t(), AshVault.KeyProvider.scope()) :: String.t()
  def key_name(provider, prefix, scope) do
    prefix <> Base.url_encode64(validate_scope!(provider, scope), padding: false)
  end

  @doc """
  Assert that a scope is a binary, raising `ArgumentError` naming `provider` if not.

  Deliberately **not** `:erlang.term_to_binary/1`. The external term format is not
  guaranteed stable across OTP releases, and it feeds BOTH the transit key name and the
  tombstone path: an encoding change would relocate the tombstone (the scope resurrects
  with a fresh key) and the key name (every existing ciphertext becomes
  `AshVault.Errors.KeyNotFound`). CORE_SPEC §6 requires scope keys stable across
  releases.
  """
  @spec validate_scope!(module(), AshVault.KeyProvider.scope()) :: binary()
  def validate_scope!(_provider, scope) when is_binary(scope), do: scope

  def validate_scope!(provider, scope) do
    raise ArgumentError, """
    #{inspect(provider)} scopes must be binaries, got: #{inspect(scope)}.

    Scopes reach a key provider already normalised to a binary by the vault's
    `AshVault.Scope` implementation.
    """
  end

  # ── transit metadata ───────────────────────────────────────────────────────────

  @doc """
  Classify a raw transit key metadata read into `:present`, `:absent` or
  `{:unavailable, reason}`.

  Public because this is the state check `destroy/1` requires before it will write a
  tombstone and report success, and because a status code alone decides nothing here.
  """
  @spec classify_transit_key(integer(), term()) :: :present | :absent | {:unavailable, term()}
  def classify_transit_key(200, body) do
    if is_map(body) and is_map(Map.get(body, "data")) do
      :present
    else
      {:unavailable, {:ambiguous_transit_response, 200}}
    end
  end

  def classify_transit_key(404, body) do
    cond do
      route_missing_body?(body) -> {:unavailable, :transit_mount_unavailable}
      is_map(body) and Map.has_key?(body, "errors") and Map.get(body, "errors") == [] -> :absent
      true -> {:unavailable, {:ambiguous_transit_response, 404}}
    end
  end

  def classify_transit_key(status, _body) when is_integer(status),
    do: {:unavailable, {:http_status, status}}

  @doc """
  Read a transit key's metadata, or `{:ok, :missing}` when it does not exist.
  """
  @spec read_meta(module(), String.t()) :: {:ok, map() | :missing} | {:error, Exception.t()}
  def read_meta(provider, name) do
    case get(provider, transit_path(provider, "/keys/#{name}")) do
      {:ok, %{status: status, body: body}} ->
        case classify_transit_key(status, body) do
          :present -> {:ok, data(body)}
          :absent -> {:ok, :missing}
          {:unavailable, reason} -> {:error, unavailable(provider, reason, :read_key)}
        end

      {:error, error} ->
        {:error, error}
    end
  end

  @doc """
  Read a transit key's presence only: `{:ok, :present}` or `{:ok, :absent}`.
  """
  @spec read_transit_key(module(), String.t()) ::
          {:ok, :present | :absent} | {:error, Exception.t()}
  def read_transit_key(provider, name) do
    case read_meta(provider, name) do
      {:ok, :missing} -> {:ok, :absent}
      {:ok, _meta} -> {:ok, :present}
      {:error, error} -> {:error, error}
    end
  end

  @doc """
  Create a transit key, then recheck the scope's tombstone before releasing the response.

  The caller checks the tombstone before reading key metadata. That check alone cannot
  fence a create request delayed until after `destroy/1` finishes deleting keys. If
  erasure won the race, delete this key and confirm absence before reporting `:destroyed`.
  The recheck also runs on failed requests: the server may have committed a create even
  when its response was lost. An unavailable tombstone or failed cleanup stays an error.

  `tombstone_name` is always the data key's name, including for MAC and lookup keys.
  With server retirement enabled, the transaction fences creation independently of this
  client. A late legacy tombstone triggers idempotent server retirement, never separate
  key deletion.
  """
  @spec create_transit_key(module(), String.t(), String.t(), map()) ::
          {:ok, term()} | {:error, term()}
  def create_transit_key(provider, tombstone_name, name, body) do
    result = post(provider, transit_path(provider, "/keys/#{name}"), body)

    case check_tombstone(provider, tombstone_name) do
      :absent ->
        result

      {:error, :destroyed} ->
        if server_retirement?(provider) do
          # Server transactions fence creation even when this client never resumes.
          with :ok <- retire_scope(provider, tombstone_name), do: {:error, :destroyed}
        else
          with :ok <- delete_transit_key(provider, name), do: {:error, :destroyed}
        end

      {:error, error} ->
        {:error, error}
    end
  end

  @doc """
  Delete a transit key, returning `:ok` only once it is **confirmed absent** by a fresh
  read.

  An operator who closes a deletion ticket on the strength of an `:ok` deserves the key
  to actually be gone. Erasure is decided by state, never by parsing an error message:
  `"not found"` also appears in policy denials, and a denied `deletion_allowed` call
  once reported a successful destroy while the key stayed present and exportable.
  """
  @spec delete_transit_key(module(), String.t()) :: :ok | {:error, Exception.t()}
  def delete_transit_key(provider, name) do
    case read_transit_key(provider, name) do
      # Nothing to delete. `destroy/1` is still meaningful: the tombstone is what stops
      # `current_key/1` minting a fresh v1 for this scope later.
      {:ok, :absent} ->
        :ok

      {:ok, :present} ->
        with :ok <- allow_deletion(provider, name),
             :ok <- issue_delete(provider, name) do
          confirm_absent(provider, name)
        end

      {:error, error} ->
        {:error, error}
    end
  end

  defp allow_deletion(provider, name) do
    case post(provider, transit_path(provider, "/keys/#{name}/config"), %{deletion_allowed: true}) do
      {:ok, %{status: 200}} -> :ok
      {:ok, response} -> unavailable!(provider, response)
      {:error, error} -> {:error, error}
    end
  end

  defp issue_delete(provider, name) do
    case request(provider, :delete, transit_path(provider, "/keys/#{name}")) do
      {:ok, %{status: status}} when status in 200..299 -> :ok
      {:ok, response} -> unavailable!(provider, response)
      {:error, error} -> {:error, error}
    end
  end

  defp confirm_absent(provider, name) do
    case read_transit_key(provider, name) do
      {:ok, :absent} -> :ok
      {:ok, :present} -> {:error, unavailable(provider, {:transit_key_still_present, name})}
      {:error, error} -> {:error, error}
    end
  end

  @doc """
  Extract a key version's creation time from transit key metadata.

  Returns `{:error, %AshVault.Errors.ProviderUnavailable{}}` rather than fabricating a
  timestamp. A key whose `created_at` is always `DateTime.utc_now()` is never older than
  a `max_age`, so every age-based `AshVault.RotationPolicy` silently never fires and
  nothing anywhere logs a reason.
  """
  @spec created_at(module(), map(), term()) :: {:ok, DateTime.t()} | {:error, Exception.t()}
  def created_at(provider, meta, version) do
    meta
    |> key_entry(version)
    |> to_datetime()
    |> case do
      {:ok, datetime} -> {:ok, datetime}
      :error -> {:error, unavailable(provider, {:malformed_key_metadata, version})}
    end
  end

  defp key_entry(meta, version) when is_map(meta) do
    case Map.get(meta, "keys") do
      keys when is_map(keys) -> Map.get(keys, to_string(version))
      _ -> nil
    end
  end

  defp key_entry(_meta, _version), do: nil

  defp to_datetime(seconds) when is_integer(seconds) do
    case DateTime.from_unix(seconds) do
      {:ok, datetime} -> {:ok, datetime}
      {:error, _reason} -> :error
    end
  end

  defp to_datetime(%{"creation_time" => time}) when is_binary(time) do
    case DateTime.from_iso8601(time) do
      {:ok, datetime, _offset} -> {:ok, datetime}
      _ -> :error
    end
  end

  defp to_datetime(_), do: :error

  # ── tombstones ─────────────────────────────────────────────────────────────────

  @doc """
  Read a scope's tombstone, fail-closed.

  Returns `:absent`, `{:error, :destroyed}`, or
  `{:error, %AshVault.Errors.ProviderUnavailable{}}`. An outage is never reported as
  erasure, and erasure is never reported as an outage.
  """
  @spec check_tombstone(module(), String.t()) :: :absent | {:error, term()}
  def check_tombstone(provider, name) do
    case check_legacy_tombstone(provider, name) do
      :absent ->
        if server_retirement?(provider), do: check_retirement(provider, name), else: :absent

      other ->
        other
    end
  end

  @doc "Read only the KV tombstone, including during server-retirement migration."
  @spec check_legacy_tombstone(module(), String.t()) :: :absent | {:error, term()}
  def check_legacy_tombstone(provider, name) do
    case get(provider, kv_path(provider, "/data/tombstones/#{name}")) do
      {:ok, %{status: status, body: body}} ->
        case classify_tombstone(status, body) do
          :destroyed -> {:error, :destroyed}
          :absent -> :absent
          {:unavailable, reason} -> {:error, unavailable(provider, reason, :read_tombstone)}
        end

      {:error, error} ->
        {:error, error}
    end
  end

  defp check_retirement(provider, name) do
    case get(provider, transit_path(provider, "/ashvault/retired/#{name}")) do
      {:ok,
       %{
         status: 200,
         body: %{
           "data" => %{
             "protocol" => @retirement_protocol,
             "initialized" => true,
             "retired" => retired
           }
         }
       }}
      when is_boolean(retired) ->
        if retired, do: {:error, :destroyed}, else: :absent

      {:error, error} ->
        {:error, error}

      {:ok, response} ->
        retirement_failure(provider, response, :retirement_status_unavailable)
    end
  end

  defp retirement_failure(provider, %{status: 403} = response, _reason),
    do: unavailable!(provider, response)

  defp retirement_failure(provider, _response, reason),
    do: {:error, unavailable(provider, reason)}

  @doc """
  Classify a raw tombstone-read response into `:destroyed`, `:absent` or
  `{:unavailable, reason}`.

  Every branch demands a **positive** identification of the body; a status code alone
  decides nothing.
  """
  @spec classify_tombstone(integer(), term()) :: :destroyed | :absent | {:unavailable, term()}
  def classify_tombstone(200, body) do
    # A proxy answering 200 with an HTML page at the tombstone path must not make every
    # scope in the system report `KeyDestroyed`. Fail-closed is not an excuse for
    # deciding erasure from a status code.
    if is_map(body) and is_map(Map.get(body, "data")) do
      :destroyed
    else
      {:unavailable, {:ambiguous_tombstone_response, 200}}
    end
  end

  def classify_tombstone(404, body) do
    cond do
      # A soft-deleted tombstone still carries its metadata (`data: {"data": null,
      # "metadata": {...}}`): it existed, so it counts as destroyed.
      is_map(body) and is_map(Map.get(body, "data")) ->
        :destroyed

      # A missing KV mount is status-identical to "no tombstone here". It is an
      # outage, never "not destroyed", and the mount is NEVER created here: a freshly
      # created, empty tombstone store reports every erased scope as intact.
      route_missing_body?(body) ->
        {:unavailable, :kv_mount_unavailable}

      # The one shape a genuinely absent KV-v2 secret returns, verified live against
      # openbao 2.6.2: `404 {"errors":[]}`. `Map.has_key?/2` is load-bearing: a body
      # with no "errors" key must not be read as an empty error list.
      is_map(body) and Map.get(body, "errors") == [] and Map.has_key?(body, "errors") ->
        :absent

      true ->
        {:unavailable, {:ambiguous_tombstone_response, 404}}
    end
  end

  def classify_tombstone(status, _body) when is_integer(status),
    do: {:unavailable, {:http_status, status}}

  @doc """
  Write a scope's tombstone, mounting the KV engine on demand and retrying once.

  Creating the store in order to record an erasure cannot lose an erasure, which is why
  the **write** path may mount and the read path never may.
  """
  @spec write_tombstone(module(), String.t(), boolean()) :: :ok | {:error, Exception.t()}
  def write_tombstone(provider, name, retried? \\ false) do
    body = %{data: %{destroyed_at: DateTime.to_iso8601(DateTime.utc_now())}}

    case post(provider, kv_path(provider, "/data/tombstones/#{name}"), body) do
      {:ok, %{status: status}} when status in 200..299 ->
        :ok

      {:ok, %{status: 404} = response} ->
        if route_missing?(response) and not retried? do
          with :ok <- ensure_kv_mount(provider), do: write_tombstone(provider, name, true)
        else
          unavailable!(provider, response)
        end

      {:ok, response} ->
        unavailable!(provider, response)

      {:error, error} ->
        {:error, error}
    end
  end

  @doc """
  Mount the KV-v2 engine that holds tombstones, if it is not already mounted.

  `POST /v1/sys/mounts/<path>` is **not** idempotent — an existing mount is
  `400 "path is already in use"` — so idempotency is synthesised here.
  """
  @spec ensure_kv_mount(module()) :: :ok | {:error, Exception.t()}
  def ensure_kv_mount(provider) do
    body = %{type: "kv", options: %{version: "2"}}

    case post(provider, "/v1/sys/mounts/#{kv_mount(provider)}", body) do
      {:ok, %{status: status}} when status in 200..299 ->
        :ok

      {:ok, %{status: 400} = response} ->
        if already_mounted?(response), do: :ok, else: unavailable!(provider, response)

      {:ok, response} ->
        unavailable!(provider, response)

      {:error, error} ->
        {:error, error}
    end
  end

  # ── HTTP ───────────────────────────────────────────────────────────────────────

  @doc "Issue a GET against the configured OpenBao address."
  @spec get(module(), String.t()) :: {:ok, term()} | {:error, Exception.t()}
  def get(provider, path), do: request(provider, :get, path)

  @doc "Issue a POST against the configured OpenBao address."
  @spec post(module(), String.t(), map()) :: {:ok, term()} | {:error, Exception.t()}
  def post(provider, path, body \\ %{}), do: request(provider, :post, path, body)

  @doc """
  Issue an arbitrary request, turning every failure mode into
  `AshVault.Errors.ProviderUnavailable`.
  """
  @spec request(module(), atom(), String.t(), map() | nil) ::
          {:ok, term()} | {:error, Exception.t()}
  def request(provider, method, path, body \\ nil) do
    with {:ok, token} <- token(provider),
         {:ok, base} <- base_options(provider) do
      # A lost reply can follow a successful rotation. Replaying it rotates twice.
      rotate? = method == :post and operation(provider, method, path) == :rotate_key

      options =
        Keyword.merge(base,
          method: method,
          url: path,
          headers: [{"x-vault-token", token}],
          retry: if(rotate?, do: false, else: :transient),
          max_retries: max_retries(provider)
        )
        |> then(fn options -> if body, do: Keyword.put(options, :json, body), else: options end)

      case perform(provider, options) do
        {:error, %ProviderUnavailable{reason: {:transport, _} = reason}} when rotate? ->
          {:error, unavailable(provider, {:rotation_unconfirmed, reason})}

        result ->
          result
      end
    end
  end

  @doc """
  The token-free `Req` options every request to `provider` shares: address, timeout and
  TLS.

  Redirects are disabled, including the legacy `:follow_redirects` option. OpenBao
  credentials and Kubernetes JWT bodies must never be forwarded to another endpoint.

  `:cacertfile` becomes `connect_options: [transport_opts: [cacertfile: path, verify:
  :verify_peer]]`, merged over any `:connect_options` given. Mint keeps its own hostname
  check and server name indication on top. `verify: :verify_none` is refused outright.

  A `:cacertfile` that is not a readable regular file is
  `{:error, %ProviderUnavailable{reason: {:cacertfile_unreadable, path}}}`, checked
  before any connection: otherwise Mint's own read raises inside the request and the
  failure is indistinguishable from a network outage.
  """
  @spec base_options(module()) :: {:ok, keyword()} | {:error, Exception.t()}
  def base_options(provider) do
    config = config(provider)

    with {:ok, connect_options} <- connect_options(provider, config) do
      options =
        Keyword.get(config, :req_options, [])
        |> Keyword.delete(:follow_redirects)
        |> Keyword.merge(
          base_url: address(provider),
          receive_timeout: receive_timeout(provider),
          redirect: false
        )
        |> then(fn options ->
          if connect_options == [],
            do: options,
            else: Keyword.put(options, :connect_options, connect_options)
        end)

      {:ok, options}
    end
  end

  defp connect_options(provider, config) do
    connect_options = Keyword.get(config, :connect_options, [])
    transport_opts = Keyword.get(connect_options, :transport_opts, [])

    if Keyword.get(transport_opts, :verify) == :verify_none do
      raise ArgumentError, """
      #{inspect(provider)} refuses connect_options transport_opts verify: :verify_none.

      Point :cacertfile at the CA that signed the OpenBao server certificate instead.
      """
    end

    case Keyword.get(config, :cacertfile) do
      nil ->
        {:ok, connect_options}

      path when is_binary(path) ->
        if File.regular?(path) do
          transport_opts = Keyword.merge(transport_opts, cacertfile: path, verify: :verify_peer)
          {:ok, Keyword.put(connect_options, :transport_opts, transport_opts)}
        else
          {:error, unavailable(provider, {:cacertfile_unreadable, path})}
        end

      other ->
        raise ArgumentError,
              "#{inspect(provider)} :cacertfile must be a path string, got: #{inspect(other)}"
    end
  end

  # ── Kubernetes auth ────────────────────────────────────────────────────────────

  @doc """
  The validated `auth: {:kubernetes, opts}` options for `provider`.

  Raises `ArgumentError` if `provider` is not configured for Kubernetes auth.
  """
  @spec kubernetes_options!(module()) :: AshVault.KeyProviders.OpenBao.KubernetesAuth.options()
  def kubernetes_options!(provider) do
    case Keyword.get(config(provider), :auth) do
      {:kubernetes, opts} -> KubernetesAuth.options!(provider, opts)
      _ -> raise ArgumentError, "#{inspect(provider)} is not configured for Kubernetes auth"
    end
  end

  @doc """
  Log in with the Kubernetes auth method: read the service-account JWT, `POST` it to
  `/v1/auth/<mount>/login`, and return `{:ok, client_token, lease_seconds}`.

  Sends no `x-vault-token` header and does not retry: the token holder owns backoff.
  Every failure is `ProviderUnavailable` with reason `{:kubernetes_auth, reason}`; the
  response body, which carries the token, never reaches the error.
  """
  @spec kubernetes_login(module(), AshVault.KeyProviders.OpenBao.KubernetesAuth.options()) ::
          {:ok, String.t(), non_neg_integer()} | {:error, Exception.t()}
  def kubernetes_login(provider, options) do
    with {:ok, jwt} <- read_jwt(provider, options.jwt_path),
         {:ok, base} <- base_options(provider) do
      request =
        Keyword.merge(base,
          method: :post,
          url: "/v1/auth/#{options.mount}/login",
          json: %{role: options.role, jwt: jwt},
          retry: false
        )

      case perform(provider, request) do
        {:ok, %{status: 200, body: body}} ->
          login_result(provider, body)

        {:ok, %{status: status}} ->
          {:error, kubernetes_error(provider, {:http_status, status})}

        {:error, %ProviderUnavailable{reason: {:not_started, _app}} = error} ->
          {:error, error}

        {:error, %ProviderUnavailable{reason: reason}} ->
          {:error, kubernetes_error(provider, reason)}
      end
    end
  end

  defp read_jwt(provider, path) do
    case File.read(path) do
      {:ok, contents} ->
        case String.trim(contents) do
          "" -> {:error, kubernetes_error(provider, {:jwt_empty, path})}
          jwt -> {:ok, jwt}
        end

      {:error, posix} ->
        {:error, kubernetes_error(provider, {:jwt_unreadable, path, posix})}
    end
  end

  defp login_result(provider, %{"auth" => %{"client_token" => token} = auth})
       when is_binary(token) and token != "" do
    case Map.get(auth, "lease_duration") do
      lease when is_integer(lease) and lease >= 0 -> {:ok, token, lease}
      _ -> {:error, kubernetes_error(provider, :malformed_login_response)}
    end
  end

  defp login_result(provider, _body),
    do: {:error, kubernetes_error(provider, :malformed_login_response)}

  defp kubernetes_error(provider, {:http_status, 403}),
    do: unavailable(provider, {:kubernetes_auth, :forbidden})

  defp kubernetes_error(provider, reason), do: unavailable(provider, {:kubernetes_auth, reason})

  # `Req.request/1` returns `{:error, exception}` for a transport failure, but it also
  # *raises* (a bad `:base_url`, an unsupported scheme, a broken step) and can exit
  # (an out-of-range port). An exception escaping a Req step as a non-AshVault error
  # would be classified by callers as "some unknown failure" rather than a provider
  # outage — and, worse, such an exception can carry the whole `Req.Request`, whose
  # headers hold the token. Everything becomes `ProviderUnavailable`, carrying only the
  # kind and reason.
  defp perform(provider, options) do
    case transport_status() do
      :ready ->
        case options |> put_connection_header(provider) |> Req.new() |> Req.request() do
          {:ok,
           %{
             status: 410,
             body: %{"protocol" => @retirement_protocol, "ashvault_error" => "scope_retired"}
           } = response} ->
            if server_retirement?(provider),
              do: {:error, :destroyed},
              else: {:ok, tag_operation(response, provider, options)}

          {:ok, response} ->
            {:ok, tag_operation(response, provider, options)}

          {:error, exception} ->
            {:error, unavailable(provider, transport_reason(exception))}
        end

      {:not_started, app} ->
        {:error, unavailable(provider, {:not_started, app})}
    end
  rescue
    exception -> {:error, unavailable(provider, transport_reason(exception))}
  catch
    :exit, _reason -> {:error, unavailable(provider, {:transport, :exit})}
    :throw, _value -> {:error, unavailable(provider, {:transport, :throw})}
  end

  # Without reuse every request carries `connection: close`, so OpenBao (Go net/http)
  # answers `Connection: close`, Mint drops the socket, and the next request dials the
  # configured address afresh. Through a `<release>-active` Service that is the node
  # that is active *now*, however many leader changes the process has lived through.
  defp put_connection_header(options, provider) do
    if reuse_connections?(provider),
      do: options,
      else: Keyword.update(options, :headers, [@close_header], &add_close_header/1)
  end

  defp add_close_header(headers) when is_map(headers),
    do: Map.put(headers, "connection", ["close"])

  defp add_close_header(headers), do: List.wrap(headers) ++ [@close_header]

  @doc """
  Whether requests to `provider` reuse pooled keep-alive connections.

  `false` (the default) sends `connection: close` on every request, so each one opens a
  new connection and reaches whichever node `:address` routes to at that moment.

  This is what keeps the documented precondition — `:address` reaches the **active**
  node only — true across an HA leader change. Finch pools have no maximum connection
  lifetime, and a connection with steady traffic never goes idle, so a pooled connection
  opened while node A was active stays on A after A becomes a standby: indefinitely.
  OpenBao 2.5+ standbys serve reads locally from a copy that lags the active node and
  forward only writes, so a fresh scope's key create is forwarded and applied, and the
  very next read or `transit/hmac` on that standby finds no key (`KeyNotFound`, or `403`
  for an encrypt that the standby treats as an implicit create).

  The cost is one TCP (and TLS) handshake per request. `reuse_connections: true` opts
  back into pooling and is safe only when `:address` is a single, non-HA node, or the
  servers run with `disable_standby_reads = true`.

  Anything but a boolean raises `ArgumentError`: a misspelt value silently choosing
  either behaviour would be invisible until the next failover.
  """
  @spec reuse_connections?(module()) :: boolean()
  def reuse_connections?(provider) do
    case Keyword.get(config(provider), :reuse_connections, false) do
      reuse when is_boolean(reuse) ->
        reuse

      other ->
        raise ArgumentError,
              "#{inspect(provider)} :reuse_connections must be a boolean, got: #{inspect(other)}"
    end
  end

  @doc """
  The HA role of the node a request to `provider` lands on, from `GET /v1/sys/health`.

  `{:ok, :active}`, `{:ok, :standby}`, `{:ok, :sealed}` or `{:ok, :uninitialized}`, or
  `{:error, exception}` when the node cannot be reached or its answer is not a health
  body. Classified from the body (`standby`, `performance_standby`, `sealed`,
  `initialized`), never from the status code alone: the query asks every role to answer
  `200`, so a `429`/`473` standby code and Req's retry of a `429` never come into it.

  Unauthenticated, as the endpoint is: no token is resolved or sent. Never retried. It
  travels the same transport as every other request — `connection: close` included
  unless `reuse_connections: true` — so it reports where a request made now would land,
  which is what an operator needs to know.
  """
  @spec node_status(module()) ::
          {:ok, :active | :standby | :sealed | :uninitialized} | {:error, Exception.t()}
  def node_status(provider) do
    with {:ok, base} <- base_options(provider) do
      request =
        Keyword.merge(base,
          method: :get,
          url: "/v1/sys/health",
          params: @health_params,
          retry: false
        )

      case perform(provider, request) do
        {:ok, %{status: 200, body: body}} -> classify_health(provider, body)
        {:ok, response} -> unavailable!(provider, response)
        {:error, error} -> {:error, error}
      end
    end
  end

  @doc """
  Classify a `sys/health` body into the node's HA role.

  Public so the classification is tested against the exact bodies a live server returns.
  """
  @spec classify_health(module(), term()) ::
          {:ok, :active | :standby | :sealed | :uninitialized} | {:error, Exception.t()}
  def classify_health(provider, body) when is_map(body) do
    cond do
      Map.get(body, "initialized") == false -> {:ok, :uninitialized}
      Map.get(body, "sealed") == true -> {:ok, :sealed}
      Map.get(body, "standby") == true -> {:ok, :standby}
      Map.get(body, "performance_standby") == true -> {:ok, :standby}
      Map.get(body, "standby") == false -> {:ok, :active}
      true -> {:error, unavailable(provider, :ambiguous_health_response)}
    end
  end

  def classify_health(provider, _body),
    do: {:error, unavailable(provider, :ambiguous_health_response)}

  @doc """
  Whether the HTTP transport the OpenBao providers need is actually running.

  A missing OTP application is **not** an outage, and reporting it as one is the single
  most expensive confusion this code can cause: with `:req` unstarted, every call comes
  back looking byte-for-byte like a genuinely unreachable OpenBao, so an operator pages
  whoever owns the secrets infrastructure over a missing line in `extra_applications`.

  The check is positive and cheap: `Req`'s default pool is a supervisor registered under
  the name `Req.Finch`, so a live pid there settles it in one `Process.whereis/1`.

  Deliberately **not** done by matching on the exception's message: several `Req`/`Finch`
  messages interpolate the request, whose headers carry the token.
  """
  @spec transport_status() :: :ready | {:not_started, :req | :finch}
  def transport_status do
    cond do
      is_pid(Process.whereis(Req.Finch)) -> :ready
      # `:req` first, and it is the actionable one: starting `:req` starts `:finch`
      # with it, so naming `:finch` to someone who is missing both sends them to fix
      # the wrong dependency.
      not started?(:req) -> {:not_started, :req}
      not started?(:finch) -> {:not_started, :finch}
      # `:req` is up and has been pointed at a pool that is not `Req.Finch`. Nothing to
      # report: let the request run and fail on its own terms if it is going to.
      true -> :ready
    end
  end

  defp started?(app), do: List.keymember?(Application.started_applications(), app, 0)

  # Only the exception's *kind* and reason travel into the error struct — never the
  # request, whose headers carry the token, and never the exception's message, which for
  # several Req/Finch errors interpolates the request.
  defp transport_reason(%Req.TransportError{reason: reason}), do: {:transport, reason}

  defp transport_reason(%ArgumentError{}) do
    case transport_status() do
      {:not_started, app} -> {:not_started, app}
      :ready -> {:transport, ArgumentError}
    end
  end

  defp transport_reason(%{__struct__: module}), do: {:transport, module}
  defp transport_reason(_), do: :transport_error

  # ── response helpers ───────────────────────────────────────────────────────────

  @doc "The `\"data\"` sub-map of an OpenBao response body, or `%{}`."
  @spec data(term()) :: map()
  def data(body) when is_map(body), do: Map.get(body, "data") || %{}
  def data(_), do: %{}

  @doc "The joined `\"errors\"` strings of a response, for substring classification."
  @spec error_message(term()) :: String.t()
  def error_message(response) do
    response |> errors() |> Enum.filter(&is_binary/1) |> Enum.join(" ")
  end

  defp errors(%{body: body}) when is_map(body) do
    case Map.get(body, "errors") do
      list when is_list(list) -> list
      _ -> []
    end
  end

  defp errors(_), do: []

  @doc false
  @spec route_missing?(term()) :: boolean()
  def route_missing?(response), do: error_message(response) =~ "no handler for route"

  defp route_missing_body?(body), do: route_missing?(%{body: body})

  defp already_mounted?(response), do: error_message(response) =~ "already in use"

  @doc false
  @spec unavailable!(module(), term()) :: {:error, Exception.t()}
  def unavailable!(provider, response), do: {:error, unavailable(provider, response)}

  @doc """
  Build the error for a failed request attributed to `provider`.

  A `403` is `AshVault.Errors.ProviderForbidden`, never
  `AshVault.Errors.ProviderUnavailable`: the server answered and refused, which is a
  policy, credential or addressing fault that retrying cannot fix. Everything else is
  `ProviderUnavailable`.

  `operation` names the refused request. For a response from this module's own
  transport it is recorded on the response and need not be passed.
  """
  @spec unavailable(module(), term(), atom() | nil) :: Exception.t()
  def unavailable(provider, reason, operation \\ nil)

  def unavailable(provider, %Req.Response{status: status} = response, operation),
    do: unavailable(provider, {:http_status, status}, operation || operation_of(response))

  def unavailable(provider, %{status: status}, operation) when is_integer(status),
    do: unavailable(provider, {:http_status, status}, operation)

  def unavailable(provider, {:http_status, 403}, operation),
    do: ProviderForbidden.exception(provider: provider, operation: operation)

  def unavailable(provider, reason, _operation),
    do: ProviderUnavailable.exception(provider: provider, reason: reason)

  @operation_key :ash_vault_operation

  defp tag_operation(%Req.Response{} = response, provider, options) do
    operation = operation(provider, Keyword.get(options, :method), Keyword.get(options, :url))
    Req.Response.put_private(response, @operation_key, operation)
  end

  defp tag_operation(response, _provider, _options), do: response

  defp operation_of(response), do: Req.Response.get_private(response, @operation_key)

  @doc """
  The operation a request to `path` with `method` performs, as recorded on
  `AshVault.Errors.ProviderForbidden`: `:read_key`, `:create_key`, `:delete_key`,
  `:rotate_key`, `:configure_key`, `:encrypt`, `:decrypt`, `:hmac`, `:verify`, `:export`,
  `:read_tombstone`, `:write_tombstone`, `:list_tombstones`, `:read_retirement`,
  `:retire_scope`, `:initialize_retirement`, `:retirement_protocol`, `:mount`,
  `:login`, or `:unknown`.

  Derived from the path, never from the response, and never carrying the key name.
  """
  @spec operation(module(), atom(), String.t() | nil) :: atom()
  def operation(provider, method, path) when is_binary(path) do
    transit = "/v1/#{transit_mount(provider)}/"
    tombstones = "/v1/#{kv_mount(provider)}/data/tombstones/"

    cond do
      String.starts_with?(path, "/v1/#{kv_mount(provider)}/metadata/tombstones") ->
        :list_tombstones

      String.starts_with?(path, transit) ->
        path
        |> String.replace_prefix(transit, "")
        |> String.split("/")
        |> transit_operation(method)

      String.starts_with?(path, tombstones) ->
        if method == :get, do: :read_tombstone, else: :write_tombstone

      path == "/v1/sys/mounts" or String.starts_with?(path, "/v1/sys/mounts/") ->
        :mount

      String.starts_with?(path, "/v1/auth/") ->
        :login

      true ->
        :unknown
    end
  end

  def operation(_provider, _method, _path), do: :unknown

  defp transit_operation(["keys", _name], :get), do: :read_key
  defp transit_operation(["ashvault", "protocol"], :get), do: :retirement_protocol
  defp transit_operation(["ashvault", "retired", _name], :get), do: :read_retirement
  defp transit_operation(["ashvault", "retire", _name], :post), do: :retire_scope
  defp transit_operation(["ashvault", "initialize"], :post), do: :initialize_retirement
  defp transit_operation(["keys", _name], :post), do: :create_key
  defp transit_operation(["keys", _name], :delete), do: :delete_key
  defp transit_operation(["keys", _name, "rotate"], _method), do: :rotate_key
  defp transit_operation(["keys", _name, "config"], _method), do: :configure_key
  defp transit_operation(["encrypt" | _rest], _method), do: :encrypt
  defp transit_operation(["decrypt" | _rest], _method), do: :decrypt
  defp transit_operation(["hmac" | _rest], _method), do: :hmac
  defp transit_operation(["verify" | _rest], _method), do: :verify
  defp transit_operation(["export" | _rest], _method), do: :export
  defp transit_operation(_segments, _method), do: :unknown

  # ── configuration ──────────────────────────────────────────────────────────────

  defp config(provider), do: AshVault.KeyProvider.config(provider)

  @doc false
  @spec address(module()) :: String.t()
  def address(provider), do: Keyword.get(config(provider), :address) || @default_address

  @doc false
  @spec transit_mount(module()) :: String.t()
  def transit_mount(provider),
    do: Keyword.get(config(provider), :transit_mount) || @default_transit_mount

  @doc false
  @spec kv_mount(module()) :: String.t()
  def kv_mount(provider), do: Keyword.get(config(provider), :kv_mount) || @default_kv_mount

  @doc false
  @spec receive_timeout(module()) :: pos_integer()
  def receive_timeout(provider),
    do: Keyword.get(config(provider), :receive_timeout) || @default_receive_timeout

  @doc false
  @spec max_retries(module()) :: non_neg_integer()
  def max_retries(provider) do
    case Keyword.get(config(provider), :max_retries) do
      retries when is_integer(retries) and retries >= 0 -> retries
      _ -> @default_max_retries
    end
  end

  @doc "A path under the configured transit mount."
  @spec transit_path(module(), String.t()) :: String.t()
  def transit_path(provider, suffix), do: "/v1/#{transit_mount(provider)}#{suffix}"

  @doc "A path under the configured KV mount."
  @spec kv_path(module(), String.t()) :: String.t()
  def kv_path(provider, suffix), do: "/v1/#{kv_mount(provider)}#{suffix}"

  # Resolves the token without ever placing it in a log line or an error struct.
  defp token(provider) do
    config = config(provider)

    case {Keyword.get(config, :auth), Keyword.get(config, :token)} do
      {nil, token} ->
        static_token(provider, token)

      {{:kubernetes, opts}, nil} ->
        KubernetesAuth.token(provider, KubernetesAuth.options!(provider, opts))

      {{:kubernetes, _opts}, _token} ->
        raise ArgumentError, """
        #{inspect(provider)} is configured with both :token and auth: {:kubernetes, ...}.

        Remove one. AshVault will not guess which credential you meant.
        """

      {auth, _token} ->
        raise ArgumentError, """
        #{inspect(provider)} has an unsupported :auth #{inspect(auth_kind(auth))}.

        The supported form is auth: {:kubernetes, role: "..."}.
        """
    end
  end

  defp auth_kind({kind, _opts}) when is_atom(kind), do: kind
  defp auth_kind(_auth), do: :unknown

  defp static_token(provider, token) do
    case token do
      token when is_binary(token) and token != "" -> {:ok, token}
      {:system, variable} when is_binary(variable) -> from_env(provider, variable)
      fun when is_function(fun, 0) -> from_fun(provider, fun)
      _ -> {:error, unavailable(provider, :missing_token)}
    end
  end

  defp from_env(provider, variable) do
    case System.get_env(variable) do
      token when is_binary(token) and token != "" -> {:ok, token}
      _ -> {:error, unavailable(provider, :missing_token)}
    end
  end

  defp from_fun(provider, fun) do
    case fun.() do
      token when is_binary(token) and token != "" -> {:ok, token}
      _ -> {:error, unavailable(provider, :missing_token)}
    end
  end
end
