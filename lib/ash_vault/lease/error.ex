defmodule AshVault.Lease.Error do
  @moduledoc "A refused or unavailable lease operation. Contains no identifiers."
  use Splode.Error, fields: [:operation, :reason], class: :invalid

  def message(error), do: "Lease #{error.operation} failed (#{error.reason})"
end
