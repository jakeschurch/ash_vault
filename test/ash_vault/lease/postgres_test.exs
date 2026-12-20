defmodule AshVault.Lease.PostgresTest do
  use ExUnit.Case, async: false

  alias AshVault.Lease.Postgres
  alias AshVault.Test.{LeasePostgres, Repo}

  @options [resource: LeasePostgres]
  @wait_ms 3_000
  @poll_ms 10
  @contenders 6

  test "requires a dedicated lease resource" do
    assert :ok = Postgres.validate(@options)
    assert {:error, _} = Postgres.validate([])
    assert {:error, _} = Postgres.validate(resource: AshVault.Test.User)
  end

  describe "postgres leases" do
    @describetag :postgres

    setup do
      Repo.query!("""
      CREATE TABLE IF NOT EXISTS ash_vault_leases (
        key text PRIMARY KEY, holder text NOT NULL, lease_id uuid NOT NULL,
        expires_at timestamp(6) NOT NULL
      )
      """)

      {:ok, lease: request()}
    end

    test "a transactional policy requires the caller's transaction" do
      alias AshVault.Test.LeaseOutput, as: Output
      key = Ash.UUID.generate()
      opts = [tenant: "test", actor: %{id: "account", pod_uid: "one", writer: true}]
      assert {:ok, id} = Output.acquire_commit(key, opts)
      assert {:error, %Ash.Error.Forbidden{}} = Output.commit(key, id, opts)

      assert {:ok, {:ok, true}} =
               Ash.transact(LeasePostgres, fn -> Output.commit(key, id, opts) end)

      assert {:ok, true} = Output.release_commit(key, id, opts)
      assert {:error, _} = Ash.transact(LeasePostgres, fn -> Output.commit(key, id, opts) end)
    end

    test "a missing repository never grants ownership", %{lease: lease} do
      previous = Repo.put_dynamic_repo(:ash_vault_missing_lease_test_repo)

      try do
        assert {:error, :unavailable} = run(:acquire, lease)
        assert {:error, :unavailable} = run(:held, lease)
        assert {:error, :unavailable} = run(:held, Map.put(lease, :requires, :transactional))
      after
        Repo.put_dynamic_repo(previous)
      end
    end

    test "the observation stays on the writer even with an offline replica", %{lease: lease} do
      assert AshPostgres.DataLayer.Info.repo(LeasePostgres, :read) == AshVault.Test.LeaseReplica
      refute Process.whereis(AshVault.Test.LeaseReplica)
      assert :ok = run(:acquire, lease)
      assert :ok = run(:held, lease)
      assert :ok = run(:release, lease)
    end

    test "storage reads require a trusted actor", %{lease: lease} do
      assert :ok = run(:acquire, lease)
      assert {:error, %Ash.Error.Forbidden{}} = LeasePostgres.observe_lease(lease.key, actor: %{})
    end

    test "supports exclusive ownership and keeps generations distinct", %{lease: lease} do
      assert :ok = run(:acquire, lease)
      assert :ok = run(:held, lease)
      assert :ok = run(:renew, %{lease | ttl: lease.ttl * 2})

      assert [[true]] =
               Repo.query!(
                 "SELECT expires_at > timezone('UTC', clock_timestamp()) + interval '1 minute' FROM ash_vault_leases WHERE key = $1",
                 [lease.key]
               ).rows

      assert {:error, :busy} = run(:acquire, %{lease | id: Ash.UUID.generate()})
      assert :ok = run(:release, lease)
      assert {:error, :expired} = run(:held, lease)

      successor = %{lease | id: Ash.UUID.generate()}
      assert :ok = run(:acquire, successor)

      for operation <- [:held, :release, :renew, :revoke] do
        assert {:error, :denied} = run(operation, lease)
        assert :ok = run(:held, successor)
      end
    end

    test "validates key and holder before mutation, except for administrative revocation", %{
      lease: lease
    } do
      assert :ok = run(:acquire, lease)
      different_holder = %{lease | holder: digest()}
      different_key = %{lease | key: digest()}

      for operation <- [:held, :renew, :release] do
        assert {:error, :denied} = run(operation, different_holder)
        assert {:error, :expired} = run(operation, different_key)
      end

      assert {:error, :expired} = run(:revoke, different_key)
      assert :ok = run(:held, lease)
      assert :ok = run(:revoke, different_holder)
      assert {:error, :expired} = run(:held, lease)
    end

    test "exactly one contender wins on first acquisition and after expiry", %{lease: lease} do
      first = compete(lease.key)
      expire(first)
      second = compete(lease.key)

      assert first.id != second.id
      assert {:error, :denied} = run(:renew, first)
      assert :ok = run(:held, second)
    end

    test "a lock timeout rolls back without publishing query data to lease telemetry" do
      alias AshVault.Test.LeaseOutput, as: Output
      key = Ash.UUID.generate()
      opts = [tenant: "test", actor: %{id: "account", pod_uid: "one", writer: true}]
      assert {:ok, id} = Output.acquire_commit(key, opts)

      events = [[:ash_vault, :lease, :stop], [:ash_vault, :lease, :exception]]
      handler = make_ref()
      :ok = :telemetry.attach_many(handler, events, &__MODULE__.capture/4, self())
      on_exit(fn -> :telemetry.detach(handler) end)

      assert {:ok, {:error, _}} =
               Repo.transaction(fn ->
                 Repo.query!("SELECT key FROM ash_vault_leases WHERE lease_id = $1 FOR UPDATE", [
                   Ecto.UUID.dump!(id)
                 ])

                 Task.async(fn ->
                   Ash.transact(LeasePostgres, fn ->
                     Repo.query!("SET LOCAL lock_timeout = '100ms'")
                     Output.commit(key, id, opts)
                   end)
                 end)
                 |> Task.await()
               end)

      assert_receive {:lease_event, :stop, meta}
      assert meta == %{lease: :commit, operation: :held, strategy: Postgres, result: :unavailable}
      refute_received {:lease_event, :exception, _}
      assert {:ok, true} = Output.release_commit(key, id, opts)
    end

    test "a shared check fences revocation until the outer transaction commits", %{lease: lease} do
      assert :ok = run(:acquire, lease)

      assert {:ok, revoker} =
               Ash.transact(LeasePostgres, fn ->
                 assert :ok = run(:held, lease)
                 revoker = contend(:revoke, lease)
                 assert :ok = run(:held, lease)
                 revoker
               end)

      assert :ok = Task.await(revoker)
      assert {:error, :expired} = run(:held, lease)
    end

    test "a blocked renewal rechecks wall time even in a transaction opened before expiry", %{
      lease: lease
    } do
      assert :ok = run(:acquire, lease)

      assert {:ok, renewer} =
               Repo.transaction(fn ->
                 Repo.query!(
                   "UPDATE ash_vault_leases SET expires_at = timezone('UTC', clock_timestamp()) + interval '1 second' WHERE key = $1",
                   [lease.key]
                 )

                 renewer = contend(:renew, lease)

                 assert [[true]] =
                          Repo.query!(
                            "SELECT expires_at > timezone('UTC', clock_timestamp()) FROM ash_vault_leases WHERE key = $1",
                            [lease.key]
                          ).rows

                 Repo.query!(
                   "SELECT pg_sleep_until(expires_at AT TIME ZONE 'UTC') FROM ash_vault_leases WHERE key = $1",
                   [lease.key]
                 )

                 renewer
               end)

      assert {:error, :expired} = Task.await(renewer)
      assert {:error, :expired} = run(:held, lease)
    end
  end

  def capture([:ash_vault, :lease, type], _, meta, pid), do: send(pid, {:lease_event, type, meta})

  defp compete(key) do
    attempts = for _ <- 1..@contenders, do: %{request() | key: key}

    results =
      attempts
      |> Task.async_stream(fn lease -> {lease, run(:acquire, lease)} end,
        max_concurrency: @contenders
      )
      |> Enum.map(fn {:ok, result} -> result end)

    assert [winner] = for({lease, :ok} <- results, do: lease)
    assert Enum.count(results, fn {_, result} -> result == {:error, :busy} end) == @contenders - 1
    assert :ok = run(:held, winner)
    winner
  end

  defp contend(operation, lease) do
    task = Task.async(fn -> run(operation, lease) end)

    assert Enum.any?(1..div(@wait_ms, @poll_ms), fn _ ->
             Process.sleep(@poll_ms)

             [[blocked]] =
               Repo.query!("""
               SELECT EXISTS (
                 SELECT FROM pg_stat_activity
                 WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid))
               )
               """).rows

             blocked
           end),
           "expected another transaction to wait on the lease row"

    task
  end

  defp expire(lease) do
    Repo.query!(
      "UPDATE ash_vault_leases SET expires_at = timezone('UTC', clock_timestamp()) WHERE key = $1",
      [lease.key]
    )
  end

  defp run(operation, request), do: Postgres.execute(operation, request, @options)

  defp request do
    %{key: digest(), holder: digest(), id: Ash.UUID.generate(), ttl: 60}
  end

  defp digest, do: Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)
end
