defmodule AshVault.Lease do
  @moduledoc """
  A lease declared in the AshVault DSL. See [Leases](leases.md).

  The generated actions take the scope attributes in declaration order. Acquire
  returns a UUID. Each subsequent action takes that UUID as the last argument.
  A UUID identifies one acquisition, even when the same actor reacquires the key.
  """
  use Ash.Resource.Actions.Implementation

  alias AshVault.{Info, Lease}

  defstruct [
    :name,
    :strategy,
    :scope,
    :holder,
    :requires,
    :ttl,
    :renewable?,
    :__identifier__,
    __spark_metadata__: nil
  ]

  @doc """
  Drop rejected values from Ash argument errors before policy checks run.

  Generated lease actions install this handler. On a protected generic action,
  configure `error_handler {AshVault.Lease, :redact_argument, []}`. This replaces
  the message and value of every invalid argument on that action.
  """
  def redact_argument(_input, %Ash.Error.Action.InvalidArgument{field: field}) do
    Ash.Error.Action.InvalidArgument.exception(field: field, message: "invalid lease argument")
  end

  def redact_argument(_input, error), do: error

  @impl true
  def run(input, options, context) do
    lease = Info.lease(input.resource, Keyword.fetch!(options, :lease))
    operation = Keyword.fetch!(options, :operation)

    case execute(input, context.actor, lease, operation) do
      {:ok, id} when operation == :acquire -> {:ok, id}
      {:ok, _} -> {:ok, true}
      {:error, reason} -> {:error, Lease.Error.exception(operation: operation, reason: reason)}
    end
  end

  @doc """
  Check a protected generic action's cast scope arguments and lease UUID against
  its actor. For transactional enforcement, call inside the protected write's
  transaction using a transactional provider and the same repository.
  """
  def check(%Ash.ActionInput{} = input, actor, name) do
    with %__MODULE__{} = lease <- Info.lease(input.resource, name),
         {:ok, _} <- execute(input, actor, lease, :held) do
      :ok
    else
      nil -> {:error, :denied}
      {:error, _} = error -> error
    end
  end

  defp execute(input, actor, lease, operation) do
    with {:ok, scope} <- scope(input, actor, lease),
         {:ok, holder} <- identity(actor, lease.holder),
         {:ok, object} <- identity(input.arguments, lease.scope),
         {:ok, id} <- lease_id(input, operation) do
      request = %{
        key: digest([:key, input.resource, lease.name, scope | object]),
        holder: digest([:holder, Map.get(actor, :__struct__) | holder]),
        id: id,
        requires: lease.requires,
        ttl: lease.ttl
      }

      dispatch(lease, operation, request)
    end
  end

  defp scope(input, actor, lease) do
    context = AshVault.Context.Builder.from_action_input(input, %{actor: actor})
    module = Info.scope_module(input.resource)
    value = module.resolve!(%{context | field: lease.name})

    if identifier?(value), do: {:ok, value}, else: {:error, :denied}
  rescue
    AshVault.Errors.MissingScope -> {:error, :denied}
  end

  defp identity(data, fields) when is_map(data) do
    values = Enum.map(fields, &{&1, Map.get(data, &1)})

    if Enum.all?(values, fn {_, value} -> identifier?(value) end),
      do: {:ok, values},
      else: {:error, :denied}
  end

  defp identity(_, _), do: {:error, :denied}

  defp identifier?(value), do: is_integer(value) or (is_binary(value) and value != "")

  defp lease_id(_, :acquire), do: {:ok, Ash.UUID.generate()}

  defp lease_id(input, _) do
    case Ecto.UUID.cast(Ash.ActionInput.get_argument(input, :lease_id)) do
      {:ok, id} -> {:ok, id}
      _ -> {:error, :denied}
    end
  end

  # Keep the same keys across OTP upgrades. Separate binary, integer and atom values.
  defp digest(parts) do
    bytes = ["ash_vault/lease/v1", Enum.map(parts, &frame/1)]
    :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
  end

  defp frame({field, value}), do: [frame(field), frame(value)]
  defp frame(name) when is_atom(name), do: ["a", frame(Atom.to_string(name))]
  defp frame(number) when is_integer(number), do: ["i", frame(Integer.to_string(number))]
  defp frame(binary), do: ["b", <<byte_size(binary)::64>>, binary]

  defp dispatch(lease, operation, request) do
    {strategy, options} = lease.strategy
    metadata = %{lease: lease.name, operation: operation, strategy: strategy}

    started = System.monotonic_time()

    # A rollback can throw a full Ash query. Never emit that term as exception metadata.
    try do
      case strategy.execute(operation, request, options) do
        :ok ->
          report(started, metadata, :ok)
          {:ok, request.id}

        {:error, reason} when reason in [:busy, :denied, :expired, :unavailable] ->
          report(started, metadata, reason)
          {:error, reason}

        _ ->
          report(started, metadata, :unavailable)
          {:error, :unavailable}
      end
    catch
      kind, failure ->
        report(started, metadata, :unavailable)
        :erlang.raise(kind, failure, __STACKTRACE__)
    end
  end

  defp report(started, metadata, result) do
    duration = System.monotonic_time() - started

    :telemetry.execute(
      [:ash_vault, :lease, :stop],
      %{duration: duration},
      Map.put(metadata, :result, result)
    )
  end
end
