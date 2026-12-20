defmodule AshVault.Lease.DslTest do
  use ExUnit.Case, async: true

  alias AshVault.Test.LeaseOutput, as: Output

  @actor %{id: "account", pod_uid: "pod-one", writer: true}
  @opts [actor: @actor, tenant: "tenant-one"]

  test "nonrenewable leases omit the renewal interface" do
    assert Ash.Resource.Info.action(Output, :acquire_commit)
    refute Ash.Resource.Info.action(Output, :renew_commit)
    refute Ash.Resource.Info.interface(Output, :renew_commit)
  end

  test "generated actions document their scope and acquisition handles" do
    for name <- [
          :acquire_publication,
          :renew_publication,
          :release_publication,
          :revoke_publication
        ] do
      action = Ash.Resource.Info.action(Output, name)
      assert is_binary(action.description)
      assert Enum.all?(action.arguments, &is_binary(&1.description))
    end
  end

  test "casting failures do not expose rejected lease handles or scope values" do
    marker = "invalid-lease-marker"

    for result <- [
          Output.acquire_publication(marker, @opts),
          Output.renew_publication(Ash.UUID.generate(), marker, @opts),
          Output.publish(Ash.UUID.generate(), marker, @opts),
          Output.commit(marker, Ash.UUID.generate(), @opts)
        ] do
      assert {:error, error} = result
      refute Exception.message(error) =~ marker
      refute inspect(error.errors) =~ marker
    end
  end

  test "the policy checks the same tenant, scoped object, actor and acquisition" do
    key = Ash.UUID.generate()
    assert {:ok, id} = Output.acquire_publication(key, @opts)
    assert_received {:acquire, request}
    assert request.ttl == 60
    assert request.id == id
    assert {:ok, true} = Output.publish(key, id, @opts)
    assert_received {:held, ^request}
    assert {:ok, true} = Output.renew_publication(key, id, @opts)

    other = Keyword.put(@opts, :actor, %{@actor | pod_uid: "pod-two"})
    assert {:error, _} = Output.release_publication(key, id, other)
    assert {:error, _} = Output.publish(key, id, other)
    assert {:error, _} = Output.publish(key, id, Keyword.put(@opts, :tenant, "tenant-two"))
    assert {:error, _} = Output.publish(Ash.UUID.generate(), id, @opts)
    assert {:error, _} = Output.publish(key, Ash.UUID.generate(), @opts)
    assert {:error, refusal} = Output.revoke_publication(key, id, @opts)
    refute Exception.message(refusal) =~ id
    refute Exception.message(refusal) =~ key
    refute_received {:revoke, _}

    admin = Keyword.put(@opts, :actor, %{id: "admin", pod_uid: "operator", admin: true})
    assert {:ok, true} = Output.revoke_publication(key, id, admin)
    assert {:error, _} = Output.publish(key, id, @opts)
  end

  test "a delayed release cannot clear a later lease for the same holder" do
    key = Ash.UUID.generate()
    assert {:ok, old} = Output.acquire_publication(key, @opts)
    assert {:ok, true} = Output.release_publication(key, old, @opts)
    assert {:ok, next} = Output.acquire_publication(key, @opts)
    refute next == old
    assert {:error, _} = Output.release_publication(key, old, @opts)
    assert {:ok, true} = Output.publish(key, next, @opts)
  end

  test "missing identities and unauthorized actors never touch storage" do
    key = Ash.UUID.generate()
    assert {:error, _} = Output.acquire_publication(key, actor: @actor)

    for actor <- [nil, Map.delete(@actor, :pod_uid), %{@actor | writer: false}] do
      assert {:error, _} = Output.acquire_publication(key, Keyword.put(@opts, :actor, actor))
    end

    refute_received {:acquire, _}
  end
end
