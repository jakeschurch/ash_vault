defmodule AshVault.Checks.HoldsLease do
  @moduledoc """
  Requires the current actor to hold the given lease on a generic action.

      policy action(:publish) do
        authorize_if {AshVault.Checks.HoldsLease, lease: :publication}
      end

  The action must take the same scope arguments as the generated lease actions
  and a sensitive UUID argument named `:lease_id`. Check permission to perform
  the action separately. Authorization observes ownership at check time.
  """
  use Ash.Policy.SimpleCheck

  @impl true
  def describe(opts), do: "actor holds the #{inspect(opts[:lease])} lease"

  @impl true
  def match?(actor, %{subject: %Ash.ActionInput{} = input}, options) do
    case AshVault.Lease.check(input, actor, options[:lease]) do
      :ok ->
        true

      {:error, :unavailable} ->
        {:error, AshVault.Lease.Error.exception(operation: :held, reason: :unavailable)}

      {:error, _} ->
        false
    end
  end

  def match?(_, _, _), do: false
end
