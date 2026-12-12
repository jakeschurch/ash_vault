defmodule Example.Application do
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    # Local needs a process to serialize writes. OpenBao uses HTTP.
    children = [Example.Repo] ++ Example.Vault.current().child_specs()

    Supervisor.start_link(children, strategy: :one_for_one, name: Example.Supervisor)
  end
end
