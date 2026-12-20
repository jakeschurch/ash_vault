defmodule AshVault.Lease.OpenBao do
  @moduledoc """
  Manage renewable dynamic credentials using OpenBao's `sys/leases` API.

  Configure `provider: MyApp.Bao, source: MyApp.DatabaseCredentials`. The provider
  uses the existing OpenBao transport settings. Use an active-node address and
  `max_retries: 0`. A lost renewal response may already have extended the lease.
  Grant the provider update access to `sys/leases/{lookup,renew,revoke}`.

  Implement this behaviour on the trusted credential source. The source issues
  and stages credentials, storing a unique immutable binding for each new handle.
  Only deliver a staged credential after successful acquisition. Reconcile lost
  replies and clean up abandoned credentials, including failed acquisitions.
  Never accept an OpenBao lease ID from an action argument.

  Configure the engine role to cap the TTL in seconds. OpenBao may grant less. Check
  the current lease before each use. This strategy supports credential lifetime
  only. KV entries, auth tokens, mutual exclusion and transactional fencing are
  outside its contract. Revoking an already removed secret is idempotent.
  A renewal reporting an overlong duration triggers synchronous revocation.
  Reconcile an unavailable response before assuming the credential is dead.
  """

  @behaviour AshVault.Lease.Strategy

  alias AshVault.KeyProviders.OpenBao.Transport
  alias AshVault.Lease.Strategy

  @type binding :: %{key: String.t(), holder: String.t(), id: String.t(), lease_id: String.t()}
  @type failure :: {:error, Strategy.reason()}

  @doc "Stage a fresh dynamic secret once for the given key, holder and ID."
  @callback issue(Strategy.request()) :: {:ok, binding()} | failure()

  @doc "Resolve the original binding, including the holder, without issuing a new secret."
  @callback fetch(key :: String.t(), id :: String.t()) :: {:ok, binding()} | failure()

  @doc "Dynamic credentials carry no exclusive ownership guarantee."
  @impl Strategy
  def capabilities, do: [:credential]

  @doc "Check the source at compile time. Provider configuration is read at runtime."
  @impl Strategy
  def validate(options) do
    with true <- Keyword.keyword?(options),
         {:ok, settings} <- Keyword.validate(options, [:provider, :source]),
         provider when is_atom(provider) and provider not in [true, false, nil] <-
           settings[:provider],
         source when is_atom(source) <- settings[:source],
         {:module, ^source} <- Code.ensure_compiled(source),
         true <- function_exported?(source, :issue, 1) and function_exported?(source, :fetch, 2) do
      :ok
    else
      _ -> {:error, "OpenBao requires a provider and a source implementing issue/1 and fetch/2"}
    end
  end

  @doc "Use a scoped handle to query, renew or synchronously revoke its dynamic secret."
  @impl Strategy
  def execute(operation, request, options) do
    provider = Keyword.fetch!(options, :provider)
    source = Keyword.fetch!(options, :source)

    with 0 <- Transport.max_retries(provider),
         {:ok, lease_id} <- resolve(source, operation, request) do
      perform(provider, operation, lease_id, request.ttl)
    else
      {:error, reason} when reason in [:denied, :expired, :busy] -> {:error, reason}
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  catch
    :exit, _ -> {:error, :unavailable}
  end

  defp resolve(source, operation, %{key: key, id: id, holder: holder} = request) do
    result =
      if operation == :acquire,
        do: source.issue(request),
        else: source.fetch(key, id)

    case result do
      {:ok, %{key: ^key, id: ^id, holder: owner, lease_id: lease_id}}
      when (operation == :revoke or owner == holder) and is_binary(lease_id) and lease_id != "" ->
        {:ok, lease_id}

      {:ok, _} ->
        {:error, :denied}

      error ->
        error
    end
  end

  defp perform(provider, operation, lease_id, ttl) when operation in [:acquire, :held] do
    case call(provider, "lookup", %{lease_id: lease_id}) do
      {:ok, %{"data" => %{"id" => ^lease_id, "ttl" => seconds, "renewable" => true}}} ->
        check_duration(provider, operation, lease_id, seconds, ttl)

      {:ok, %{"data" => %{"id" => ^lease_id, "renewable" => false}}} ->
        {:error, :denied}

      {:ok, _} ->
        {:error, :unavailable}

      error ->
        error
    end
  end

  defp perform(provider, :renew, lease_id, ttl) do
    case call(provider, "renew", %{lease_id: lease_id, increment: ttl}) do
      # Even a final, nonrenewable grant can exceed the permitted lifetime.
      {:ok, %{"lease_id" => ^lease_id, "lease_duration" => seconds, "renewable" => renewable}}
      when renewable == true or (is_integer(seconds) and seconds > ttl) ->
        check_duration(provider, :renew, lease_id, seconds, ttl)

      {:ok, _} ->
        {:error, :unavailable}

      error ->
        error
    end
  end

  defp perform(provider, operation, lease_id, _) when operation in [:release, :revoke] do
    call(provider, "revoke", %{lease_id: lease_id, sync: true})
  end

  defp check_duration(provider, operation, lease_id, seconds, ttl) do
    cond do
      not is_integer(seconds) -> {:error, :unavailable}
      seconds <= 0 -> {:error, :expired}
      seconds <= ttl -> :ok
      operation == :held -> {:error, :denied}
      perform(provider, :revoke, lease_id, ttl) == :ok -> {:error, :denied}
      true -> {:error, :unavailable}
    end
  end

  defp call(provider, path, body) do
    case Transport.request(provider, :put, "/v1/sys/leases/" <> path, body) do
      {:ok, %{status: 204}} when path == "revoke" ->
        :ok

      {:ok, %{status: 200, body: response}} when path != "revoke" ->
        {:ok, response}

      {:ok, %{status: 403}} ->
        {:error, :denied}

      {:ok, %{status: 400, body: %{"errors" => [message]}}}
      when message in ["invalid lease", "lease not found"] ->
        {:error, :expired}

      _ ->
        {:error, :unavailable}
    end
  end
end
