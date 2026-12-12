defmodule Example.Backup do
  @moduledoc """
  A real `pg_dump` / `psql` backup and restore of `ash_vault_example`.

  No savepoints, no in-transaction trickery: the dump is a file on disk produced by
  `pg_dump`, and the restore drops the database and replays that file. That is the only
  kind of backup worth demonstrating against, because a transaction rollback would
  restore the *keys* too, and the keys are the whole question.

  Both tools use the host, port and credentials configured for Example.Repo.
  """

  @doc "Whether both PostgreSQL client tools are available on PATH."
  @spec available?() :: boolean()
  def available?, do: Enum.all?(["pg_dump", "psql"], &System.find_executable/1)

  @doc "`pg_dump` the example database to `path`, returning the dump's bytes."
  @spec dump!(Path.t()) :: binary()
  def dump!(path) do
    File.mkdir_p!(Path.dirname(path))

    {out, status} =
      System.cmd(
        "pg_dump",
        connection(database()) ++ ["--no-owner", "--no-privileges", "-f", path],
        env: [{"PGPASSWORD", password()}],
        stderr_to_stdout: true
      )

    if status != 0, do: raise("pg_dump exited #{status}: #{out}")
    File.read!(path)
  end

  @doc """
  Drop, recreate and reload the example database from the dump at `path`.

  The repo is terminated first — PostgreSQL will not drop a database with live
  connections — and restarted through its own supervisor afterwards.
  """
  @spec restore!(Path.t()) :: :ok
  def restore!(path) do
    File.exists?(path) || raise "no dump at #{path}"

    :ok = Supervisor.terminate_child(Example.Supervisor, Example.Repo)

    try do
      psql!("postgres", ["-c", ~s|DROP DATABASE IF EXISTS "#{database()}" WITH (FORCE)|])
      psql!("postgres", ["-c", ~s|CREATE DATABASE "#{database()}"|])
      psql!(database(), ["-f", path])
    after
      {:ok, _pid} = Supervisor.restart_child(Example.Supervisor, Example.Repo)
    end
  end

  defp connection(db), do: ["-h", host(), "-p", port(), "-U", username(), "-d", db]

  defp psql!(db, args) do
    {out, status} =
      System.cmd(
        "psql",
        [
          # -X ignores the developer's ~/.psqlrc; ON_ERROR_STOP=1 makes a failed
          # statement fail loudly rather than leaving a half-restored database.
          "-X",
          "-q",
          "-v",
          "ON_ERROR_STOP=1"
        ] ++ connection(db) ++ args,
        env: [{"PGPASSWORD", password()}],
        stderr_to_stdout: true
      )

    if status != 0 do
      raise "psql #{inspect(args)} against #{db} exited #{status}:\n#{out}"
    end

    :ok
  end

  defp repo_config, do: Application.get_env(:example, Example.Repo, [])
  defp database, do: Keyword.fetch!(repo_config(), :database)
  defp username, do: Keyword.get(repo_config(), :username, "postgres")
  defp password, do: Keyword.get(repo_config(), :password, "postgres")
  defp host, do: Keyword.get(repo_config(), :hostname, "localhost")
  defp port, do: repo_config() |> Keyword.get(:port, 5432) |> to_string()
end
