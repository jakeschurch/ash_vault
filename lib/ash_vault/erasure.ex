defmodule AshVault.Erasure do
  @moduledoc """
  The scope erased by `AshVault.Actions.DestroyKeys` and when it completed.

  `:scope` is the binary the provider uses to identify the keys. It's often a
  tenant ID and can contain personal information. If you need to log it, use
  `AshVault.Scope.fingerprint/1`.

  AshVault records `:destroyed_at` after the provider confirms erasure.
  """

  @typedoc "A completed erasure: the scope that was erased, and when it completed."
  @type t :: %__MODULE__{scope: term(), destroyed_at: DateTime.t()}

  defstruct [:scope, :destroyed_at]
end
