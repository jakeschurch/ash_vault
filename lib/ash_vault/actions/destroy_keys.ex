defmodule AshVault.Actions.DestroyKeys do
  @moduledoc """
  Destroys every key version for a scope and records a permanent tombstone.
  You can't recover values encrypted under that scope. Later reads return
  `AshVault.Errors.KeyDestroyed`.

  `AshVault.Transformers.SetupEncryption` generates this action when you set
  `key_lifecycle.destroy` on a `scope_owner? true` resource. The usual actors
  and policies apply.

  On success, `Ash.run_action/1` returns `{:ok, %AshVault.Erasure{}}` with the
  resolved scope and a timestamp recorded after the provider confirmed erasure.
  """

  use Ash.Resource.Actions.Implementation

  @doc false
  @impl Ash.Resource.Actions.Implementation
  def run(input, _opts, context) do
    ctx = AshVault.Context.Builder.from_action_input(input, context)
    vault = AshVault.Info.vault!(input.resource, ctx.ash_context)
    scope = AshVault.Info.scope_module(input.resource).resolve!(ctx)

    :ok = AshVault.destroy_keys!(vault, scope, ctx)

    # Record the time only after the provider confirms erasure.
    {:ok, %AshVault.Erasure{scope: scope, destroyed_at: DateTime.utc_now()}}
  rescue
    error in [
      AshVault.Errors.MissingScope,
      AshVault.Errors.KeyNotFound,
      AshVault.Errors.KeyDestroyed,
      AshVault.Errors.ProviderUnavailable,
      AshVault.Errors.ProviderForbidden
    ] ->
      {:error, error}
  end
end
