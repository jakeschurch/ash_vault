defmodule AshVaultRustler.ClusterEvictionPeerTest do
  @moduledoc """
  Exercise `AshVault.KeyProviders.Cached.evict_scope/2` across connected nodes.
  The companion `ClusterEvictionTest` checks individual reply shapes. These tests
  verify that eviction reaches every peer and waits for each acknowledgement.

  Load `AshVaultRustler.Test.EvictStub` on each peer with `:code.load_binary/3`.
  Each node reads its response from its own `:persistent_term`, so one can fail
  while the other succeeds.

  `Node.list(:connected)` is VM-wide. Run serially and randomize node names to
  keep other suites out of the eviction calls.
  """

  use ExUnit.Case, async: false

  alias AshVault.KeyProviders.Cached
  alias AshVaultRustler.Test.EvictStub

  @moduletag :cluster

  @stub EvictStub
  @scope "peer_evict_scope"

  setup_all do
    case ensure_distributed() do
      {:ok, started} ->
        on_exit(fn -> if started, do: :net_kernel.stop() end)
        :ok

      {:error, reason} ->
        # Fail, never skip: if distribution cannot start here, the four lines stay
        # uncovered and whoever reads this output has to know that. (ExUnit has no way
        # to skip from a setup callback; returning `skip:` there used to run every test
        # on a dead node, which failed with a bare `:not_alive` and no explanation.)
        raise "distribution unavailable, cannot run the cluster suite: #{inspect(reason)}"
    end
  end

  # ── cluster plumbing ──────────────────────────────────────────────────────────────

  defp ensure_distributed do
    if Node.alive?() do
      {:ok, false}
    else
      name = :"ashvault_primary_#{System.unique_integer([:positive])}@127.0.0.1"

      # `:net_kernel.start/1` registers with epmd but, unlike `elixir --sname`, never
      # starts it. On a machine where nothing else has, registration fails and this
      # suite could not run under a plain `mix test`. `-daemon` is a no-op if epmd is
      # already up.
      start_epmd()

      case :net_kernel.start([name, :longnames]) do
        {:ok, _pid} ->
          Node.set_cookie(:ashvault_cluster_eviction_cookie)
          {:ok, true}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp start_epmd do
    epmd =
      System.find_executable("epmd") ||
        Path.join([:code.root_dir(), "erts-#{:erlang.system_info(:version)}", "bin", "epmd"])

    {_output, 0} = System.cmd(epmd, ["-daemon"], stderr_to_stdout: true)
    :ok
  end

  # The stub is the only module the peer needs. Pushing the loaded beam directly avoids
  # giving the peer this project's code paths, which would drag in the NIF — and a peer
  # that cannot load the NIF would fail for a reason that has nothing to do with eviction.
  defp start_peer!(opts \\ []) do
    name = :"ashvault_peer_#{System.unique_integer([:positive])}"

    {:ok, pid, node} =
      :peer.start_link(%{
        name: name,
        host: ~c"127.0.0.1",
        longnames: true,
        args: [~c"-setcookie", ~c"ashvault_cluster_eviction_cookie"]
      })

    on_exit(fn -> safe_stop(pid) end)

    unless opts[:without_stub] do
      {_module, binary, filename} = :code.get_object_code(@stub)
      {:module, @stub} = :erpc.call(node, :code, :load_binary, [@stub, filename, binary])
    end

    if answer = opts[:answer] do
      :ok = :erpc.call(node, @stub, :answer, [answer])
    end

    %{pid: pid, node: node}
  end

  defp safe_stop(pid) do
    :peer.stop(pid)
  catch
    _kind, _reason -> :ok
  end

  defp opts(overrides \\ []) do
    %{
      provider: AshVault.KeyProviders.Memory,
      backend: @stub,
      cache_name: @stub,
      ttl: 30_000,
      historical_ttl: 30_000,
      max_entries: 16,
      max_bytes: 4096,
      cluster: true,
      evict_timeout: 2_000
    }
    |> Map.merge(Map.new(overrides))
  end

  # ── the tests ─────────────────────────────────────────────────────────────────────

  describe "evict_scope/2 across a real cluster" do
    test "the multicall path really runs — two peers are connected and both answer" do
      a = start_peer!()
      b = start_peer!()

      # The precondition the single-node suite can never satisfy. Without it the rest of
      # this file would pass by skipping the branch it claims to cover.
      connected = Node.list(:connected)
      assert a.node in connected
      assert b.node in connected

      assert :ok = Cached.evict_scope(@scope, opts())
    end

    test "the peer evicts through its own backend during a rolling upgrade" do
      peer = start_peer!(answer: {:error, :peer_backend})

      assert {:error, {:nodes_failed, failures}} =
               Cached.evict_scope(@scope, opts(backend: AshVault.KeyCaches.ETS))

      assert failures == [{peer.node, :peer_backend}]
    end

    test "a peer answering {:error, reason} fails the eviction, named" do
      ok_peer = start_peer!()
      bad_peer = start_peer!(answer: {:error, :cache_unavailable})

      assert {:error, {:nodes_failed, failures}} = Cached.evict_scope(@scope, opts())

      assert failures == [{bad_peer.node, :cache_unavailable}]
      refute Enum.any?(failures, fn {node, _} -> node == ok_peer.node end)
    end

    test "a peer that cannot run the call at all fails the eviction" do
      # The stub is never loaded there, so `:erpc` answers with an `:undef` exception —
      # a node that is reachable but cannot acknowledge. Fail closed.
      silent = start_peer!(without_stub: true)

      assert {:error, {:nodes_failed, failures}} = Cached.evict_scope(@scope, opts())
      assert [{node, reason}] = failures
      assert node == silent.node
      assert match?({:error, {:exception, :undef, _}}, reason)
    end

    test "a peer that does not answer in time fails the eviction" do
      slow = start_peer!(answer: {:sleep, 30_000})

      assert {:error, {:nodes_failed, failures}} =
               Cached.evict_scope(@scope, opts(evict_timeout: 100))

      assert [{node, {:error, {:erpc, :timeout}}}] = failures
      assert node == slow.node
    end

    test "a peer that vanishes mid-flight fails the eviction rather than being skipped" do
      # Killed while it is sleeping inside the call: the node is in `Node.list/1` when
      # the fan-out starts and gone before it answers. This is the case an operator
      # actually hits — a rolling deploy during an erasure.
      doomed = start_peer!(answer: {:sleep, 30_000})

      task = Task.async(fn -> Cached.evict_scope(@scope, opts(evict_timeout: 10_000)) end)

      Process.sleep(200)
      safe_stop(doomed.pid)

      assert {:error, {:nodes_failed, failures}} = Task.await(task, 15_000)
      assert [{node, _reason}] = failures
      assert node == doomed.node
    end

    test "a peer whose eviction raises fails the eviction" do
      angry = start_peer!(answer: :raise)

      assert {:error, {:nodes_failed, failures}} = Cached.evict_scope(@scope, opts())
      assert [{node, {:error, {:exception, :evict_stub_told_to_raise, _stack}}}] = failures
      assert node == angry.node
    end

    test "cluster: false does not fan out, even with peers connected" do
      peer = start_peer!(answer: {:error, :cache_unavailable})
      assert peer.node in Node.list(:connected)

      # The escape hatch has to actually escape: a deployment that has opted out must not
      # be failed by a peer it deliberately ignores.
      assert :ok = Cached.evict_scope(@scope, opts(cluster: false))
    end
  end

  describe "destroy/2 across a real cluster" do
    setup do
      start_supervised!({AshVault.KeyProviders.Memory, name: AshVault.KeyProviders.Memory})
      :ok
    end

    test "a peer missing the callback cannot expose the scope in rotation logs" do
      _peer = start_peer!(without_stub: true)
      scope = "tenant@example.test"

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {:ok, 1} = Cached.rotate(scope, opts())
        end)

      assert log =~ AshVault.Scope.fingerprint(scope)
      refute log =~ scope
      refute log =~ "__ash_vault_evict_local__"
    end

    test "a node that does not acknowledge fails the destroy" do
      _bad = start_peer!(answer: {:error, :cache_unavailable})

      assert {:error, {:cache_evict_failed, {:nodes_failed, [_ | _]}}} =
               Cached.destroy("destroy_#{System.unique_integer([:positive])}", opts())
    end

    test "every node acknowledging is what lets a destroy report success" do
      _a = start_peer!()
      _b = start_peer!()

      assert :ok = Cached.destroy("destroy_#{System.unique_integer([:positive])}", opts())
    end
  end
end
