defmodule AshVault.Transformers.SetupLeases do
  @moduledoc "Validates lease declarations and generates Ash actions and code interfaces."
  use Spark.Dsl.Transformer

  alias Ash.Resource.{Builder, Info}
  alias Spark.Dsl.Transformer

  @impl true
  def after?(AshVault.Transformers.SetupMacaroons), do: true
  def after?(_), do: false

  @impl true
  def transform(dsl) do
    Enum.reduce_while(AshVault.Info.leases(dsl), {:ok, dsl}, fn lease, {:ok, state} ->
      with :ok <- validate(state, lease),
           {:ok, next} <- actions(state, lease) do
        {:cont, {:ok, next}}
      else
        {:error, message} when is_binary(message) ->
          error =
            Spark.Error.DslError.exception(
              module: Transformer.get_persisted(state, :module),
              path: [:ash_vault, :lease, lease.name],
              message: message
            )

          {:halt, {:error, error}}

        {:error, _} = error ->
          {:halt, error}
      end
    end)
  end

  defp validate(dsl, lease) do
    {strategy, options} = lease.strategy
    fields = Enum.map(lease.scope, &Info.attribute(dsl, &1))

    cond do
      Ash.Policy.Authorizer not in Info.authorizers(dsl) ->
        {:error, "Lease actions require Ash.Policy.Authorizer and explicit access policies."}

      invalid_fields?(lease.holder) or invalid_fields?(lease.scope) or :lease_id in lease.scope ->
        {:error, "Specify distinct holder and scope fields. The scope cannot contain :lease_id."}

      not Enum.all?(fields, &supported?/1) ->
        {:error, "Lease scope must reference string, UUID, integer or binary attributes."}

      not strategy?(strategy) ->
        {:error, "Expected a module implementing AshVault.Lease.Strategy."}

      lease.requires not in strategy.capabilities() ->
        {:error, "The lease strategy does not support #{inspect(lease.requires)}."}

      true ->
        strategy.validate(options)
    end
  end

  defp supported?(%{type: type}),
    do: type in [Ash.Type.String, Ash.Type.UUID, Ash.Type.Integer, Ash.Type.Binary]

  defp supported?(_), do: false

  defp invalid_fields?(fields), do: fields == [] or Enum.uniq(fields) != fields

  defp strategy?(module) do
    match?({:module, _}, Code.ensure_compiled(module)) and
      Enum.all?(AshVault.Lease.Strategy.behaviour_info(:callbacks), fn {name, arity} ->
        function_exported?(module, name, arity)
      end)
  end

  defp actions(dsl, lease) do
    operations = [:acquire, :release, :revoke] ++ if(lease.renewable?, do: [:renew], else: [])

    Enum.reduce_while(operations, {:ok, dsl}, fn op, {:ok, state} ->
      case add_action(state, lease, op) do
        {:ok, next} -> {:cont, {:ok, next}}
        {:error, _} = error -> {:halt, error}
      end
    end)
  end

  defp add_action(dsl, lease, op) do
    name = :"#{op}_#{lease.name}"
    fields = if op == :acquire, do: lease.scope, else: lease.scope ++ [:lease_id]

    if Info.action(dsl, name) || Info.interface(dsl, name) do
      {:error, "Lease action or interface #{inspect(name)} already exists."}
    else
      arguments =
        Enum.reduce_while(fields, {:ok, []}, fn field, {:ok, args} ->
          case argument(dsl, field) do
            {:ok, arg} -> {:cont, {:ok, [arg | args]}}
            {:error, _} = error -> {:halt, error}
          end
        end)

      with {:ok, args} <- arguments,
           {:ok, dsl} <-
             Builder.add_action(dsl, :action, name,
               arguments: Enum.reverse(args),
               description: description(op),
               error_handler: {AshVault.Lease, :redact_argument, []},
               returns: if(op == :acquire, do: :uuid, else: :boolean),
               allow_nil?: false,
               transaction?: false,
               run: {AshVault.Lease, lease: lease.name, operation: op}
             ) do
        Builder.add_interface(dsl, name, args: fields)
      end
    end
  end

  defp description(:acquire),
    do: "Acquire this scope for the actor and return a fresh lease UUID."

  defp description(:renew), do: "Extend the actor’s current lease. A stale UUID cannot renew it."

  defp description(:release),
    do: "Release the actor’s matching lease without affecting a successor."

  defp description(:revoke), do: "Revoke the matching acquisition regardless of its holder."

  defp argument(_, :lease_id),
    do:
      Builder.build_action_argument(:lease_id, :uuid,
        allow_nil?: false,
        sensitive?: true,
        description: "UUID returned for this acquisition."
      )

  defp argument(dsl, field) do
    attribute = Info.attribute(dsl, field)

    Builder.build_action_argument(field, attribute.type,
      allow_nil?: false,
      description: "The #{field} of the object covered by the lease.",
      constraints: attribute.constraints,
      sensitive?: true
    )
  end
end
