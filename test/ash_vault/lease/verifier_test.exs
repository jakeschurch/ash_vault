defmodule AshVault.Lease.VerifierTest do
  use ExUnit.Case, async: false

  defp compile_lease(opts) do
    module = Module.concat(__MODULE__, "Lease#{System.unique_integer([:positive])}")

    Code.compile_quoted(
      quote do
        defmodule unquote(module) do
          use Ash.Resource,
            domain: nil,
            extensions: [AshVault],
            authorizers: [Ash.Policy.Authorizer]

          attributes do
            uuid_primary_key :id
          end

          ash_vault do
            vault AshVault.Test.Vault

            lease :work do
              strategy {AshVault.Test.LeaseProbe, unquote(opts[:options] || [])}
              requires unquote(opts[:requires] || :exclusive)
              scope unquote(opts[:scope] || [:id])
              holder [:id]
              ttl 30
            end
          end
        end
      end
    )
  end

  test "reject incompatible strategies before any action runs" do
    assert_raise Spark.Error.DslError, ~r/does not support :transactional/, fn ->
      compile_lease(requires: :transactional)
    end

    assert_raise Spark.Error.DslError, ~r/unknown option/, fn ->
      compile_lease(options: [unknown: true])
    end
  end

  test "reject ambiguous, missing and reserved scope fields" do
    for fields <- [[:id, :id], [:missing], [:lease_id], []] do
      assert_raise Spark.Error.DslError, ~r/scope/, fn -> compile_lease(scope: fields) end
    end
  end
end
