defmodule Mix.Tasks.AshVault.VerifyTest do
  @moduledoc "`mix ash_vault.verify` against PostgreSQL."

  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias AshVault.KeyProviders.Memory
  alias AshVault.Test.LegacyUser
  alias AshVault.Test.LegacyVault
  alias AshVault.Test.Repo

  @moduletag :postgres

  setup do
    start_supervised!({Memory, name: Memory})
    AshVault.Test.Db.reset!()
    LegacyVault.reset!()
    on_exit(&LegacyVault.reset!/0)

    org = Ecto.UUID.generate()

    for i <- 1..8 do
      LegacyUser
      |> Ash.Changeset.for_create(:create, %{org_id: org, legacy_email: "u#{i}@example.com"},
        tenant: org
      )
      |> Ash.create!()
    end

    {:ok, org: org}
  end

  defp backfill(org) do
    capture_io(fn ->
      Mix.Tasks.AshVault.Backfill.run([
        "AshVault.Test.LegacyUser",
        "email",
        "--tenant",
        org,
        "--yes"
      ])
    end)
  end

  defp verify(argv), do: capture_io(fn -> Mix.Tasks.AshVault.Verify.run(argv) end)

  test "passes clean after a good backfill", %{org: org} do
    backfill(org)

    output =
      verify(["AshVault.Test.LegacyUser", "email", "--tenant", org, "--sample", "0"])

    assert output =~ "ash_vault.verify=result"
    assert output =~ "rows=8 checked=8 mismatches=0"
    assert output =~ "no mismatches"
  end

  test "rejects invalid sample sizes before reading", %{org: org} do
    assert_raise Mix.Error, ~r/--sample/, fn ->
      verify(["AshVault.Test.LegacyUser", "email", "--tenant", org, "--sample=-1"])
    end

    assert {:error, %ArgumentError{}} =
             AshVault.Backfill.plan(LegacyUser, :email, tenant: org, verify?: true, sample: 1.5)
  end

  test "counts the endpoints as part of the requested sample", %{org: org} do
    backfill(org)

    for {size, checked} <- [{1, 2}, {3, 3}, {5, 5}, {12, 8}] do
      assert {:ok, %{checked: ^checked}} =
               AshVault.Backfill.run(LegacyUser, :email, tenant: org, verify?: true, sample: size)
    end
  end

  test "the smallest sample detects mismatches at both ends", %{org: org} do
    backfill(org)

    ids =
      Repo.query!("SELECT id::text FROM legacy_users WHERE org_id::text = $1 ORDER BY id", [org]).rows

    [[first], [last]] = [hd(ids), List.last(ids)]

    Repo.query!("UPDATE legacy_users SET legacy_email = 'changed' WHERE id::text IN ($1, $2)", [
      first,
      last
    ])

    assert {:error, _, %{checked: 2, mismatches: [%{primary_key: ^first}, %{primary_key: ^last}]}} =
             AshVault.Backfill.run(LegacyUser, :email, tenant: org, verify?: true, sample: 1)
  end

  test "samples the first and last row by default", %{org: org} do
    backfill(org)

    output = verify(["AshVault.Test.LegacyUser", "email", "--tenant", org])

    assert output =~ "mismatches=0"
    assert output =~ "checked=2 "
  end

  test "exits non-zero when a row was never backfilled", %{org: org} do
    backfill(org)

    Repo.query!(
      "UPDATE legacy_users SET encrypted_email = NULL WHERE org_id::text = $1",
      [org]
    )

    assert_raise Mix.Error, ~r/Verification failed/, fn ->
      verify(["AshVault.Test.LegacyUser", "email", "--tenant", org, "--sample", "0"])
    end
  end

  test "exits non-zero when a row is corrupted", %{org: org} do
    backfill(org)

    [[id]] =
      Repo.query!(
        "SELECT id::text FROM legacy_users WHERE org_id::text = $1 ORDER BY id LIMIT 1",
        [org]
      ).rows

    Repo.query!(
      "UPDATE legacy_users SET encrypted_email = overlay(encrypted_email placing '\\xff'::bytea from 40) WHERE id::text = $1",
      [id]
    )

    error =
      assert_raise Mix.Error, fn ->
        verify(["AshVault.Test.LegacyUser", "email", "--tenant", org, "--sample", "0"])
      end

    assert Exception.message(error) =~ "Verification failed"
    assert Exception.message(error) =~ "decrypt_failed"
    assert Exception.message(error) =~ id
  end

  # `stats.mismatches` is handed back to the caller of `AshVault.Backfill.run/3`, so one
  # `Logger.error(inspect(stats))` in a deployment script would dump the plaintext of every
  # mismatched row. The mismatch detail therefore records that the values differ, never
  # what they were.
  test "a value mismatch records that it happened, not the plaintext", %{org: org} do
    backfill(org)

    # Rewrite the source column so the (correct) ciphertext no longer matches it.
    Repo.query!(
      "UPDATE legacy_users SET legacy_email = 'rewritten@example.com' WHERE org_id::text = $1",
      [org]
    )

    assert {:error, error, stats} =
             AshVault.Backfill.run(AshVault.Test.LegacyUser, :email,
               tenant: org,
               verify?: true,
               sample: 0
             )

    assert stats.mismatches != []

    for mismatch <- stats.mismatches do
      assert mismatch.reason == :value_mismatch
      refute Map.has_key?(mismatch, :actual)
    end

    rendered = Exception.message(error) <> inspect(stats, limit: :infinity)

    refute rendered =~ "rewritten@example.com"
    refute rendered =~ "@example.com"
  end

  test "writes nothing", %{org: org} do
    backfill(org)

    before =
      Repo.query!(
        "SELECT id::text, encrypted_email FROM legacy_users WHERE org_id::text = $1 ORDER BY id",
        [org]
      ).rows

    verify(["AshVault.Test.LegacyUser", "email", "--tenant", org, "--sample", "0"])

    assert Repo.query!(
             "SELECT id::text, encrypted_email FROM legacy_users WHERE org_id::text = $1 ORDER BY id",
             [org]
           ).rows == before
  end
end
