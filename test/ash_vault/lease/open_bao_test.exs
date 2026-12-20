defmodule AshVault.Lease.OpenBaoTest do
  use ExUnit.Case, async: false

  alias AshVault.Lease.OpenBao

  @behaviour OpenBao
  @settings [provider: __MODULE__, source: __MODULE__]
  @lease_id "database/creds/reader/synthetic"
  @duration 60
  @request %{
    key: String.duplicate("a", 64),
    holder: String.duplicate("b", 64),
    id: "038d3483-e923-4cf9-af44-bc0d9bcacc30",
    ttl: @duration
  }

  @impl OpenBao
  def issue(request) do
    send(self(), {:issued, request})
    {:ok, Map.put(@request, :lease_id, @lease_id)}
  end

  @impl OpenBao
  def fetch(_, _), do: {:ok, Map.put(@request, :lease_id, @lease_id)}

  setup do
    Application.put_env(:ash_vault, __MODULE__,
      address: "http://openbao.test",
      token: "synthetic",
      max_retries: 0,
      req_options: [plug: {Req.Test, __MODULE__}]
    )

    on_exit(fn -> Application.delete_env(:ash_vault, __MODULE__) end)

    :ok
  end

  test "requires explicit provider and issuer, without credential material or write retries" do
    assert OpenBao.capabilities() == [:credential]
    assert :ok = OpenBao.validate(@settings)
    assert {:error, _} = OpenBao.validate(provider: __MODULE__, source: URI)
    assert {:error, _} = OpenBao.validate([token: "sensitive"] ++ @settings)

    Application.put_env(:ash_vault, __MODULE__, max_retries: 1)
    assert {:error, :unavailable} = OpenBao.execute(:acquire, @request, @settings)
    refute_received {:issued, _}
  end

  test "binds the scoped handle to a live renewable credential and renews from the server lifetime" do
    stub(lookup_reply(@duration))
    assert :ok = OpenBao.execute(:acquire, @request, @settings)
    assert_received {:issued, @request}
    assert_received {"PUT", "/v1/sys/leases/lookup", %{"lease_id" => @lease_id}}

    assert :ok = OpenBao.execute(:held, @request, @settings)
    refute_received {:issued, _}

    stub(renew_reply(div(@duration, 2)))
    assert :ok = OpenBao.execute(:renew, @request, @settings)

    assert_received {"PUT", "/v1/sys/leases/renew",
                     %{"lease_id" => @lease_id, "increment" => @duration}}
  end

  test "only administrative revocation may ignore the holder, never the key or ID" do
    stub(:empty)
    stranger = %{@request | holder: @request.key}

    for op <- [:held, :renew, :release] do
      assert {:error, :denied} = OpenBao.execute(op, stranger, @settings)
    end

    for request <- [%{@request | key: @request.holder}, %{@request | id: Ash.UUID.generate()}] do
      assert {:error, :denied} = OpenBao.execute(:revoke, request, @settings)
    end

    refute_received {"PUT", _, _}

    for {operation, request} <- [release: @request, revoke: stranger] do
      assert :ok = OpenBao.execute(operation, request, @settings)
      assert_received {"PUT", "/v1/sys/leases/revoke", %{"lease_id" => @lease_id, "sync" => true}}
    end
  end

  test "an overlong grant is refused and revoked, and failed cleanup is uncertain" do
    for {result, expected} <- [
          {:empty, :denied},
          {:outage, :unavailable},
          {{403, %{}}, :unavailable}
        ] do
      for {op, response} <- [
            acquire: lookup_reply(@duration + 1),
            renew: renew_reply(@duration + 1),
            renew: Map.put(renew_reply(@duration + 1), "renewable", false)
          ] do
        stub(response, revoke: result)
        assert {:error, ^expected} = OpenBao.execute(op, @request, @settings)

        assert_received {"PUT", "/v1/sys/leases/revoke",
                         %{"lease_id" => @lease_id, "sync" => true}}
      end
    end
  end

  test "a holder check never mutates and distinguishes expiry, denial and ambiguous replies" do
    for {reason, response} <- [
          denied: lookup_reply(@duration + 1),
          denied: put_in(lookup_reply(@duration), ["data", "renewable"], false),
          expired: lookup_reply(0),
          expired: {400, %{"errors" => ["invalid lease"]}},
          denied: {403, %{"errors" => [@lease_id]}},
          unavailable: {400, %{"errors" => [@lease_id]}},
          unavailable: put_in(lookup_reply(@duration), ["data", "id"], "unrelated"),
          unavailable: lookup_reply("1"),
          unavailable: :outage
        ] do
      stub(response)
      assert {:error, ^reason} = OpenBao.execute(:held, @request, @settings)
    end

    refute_received {"PUT", "/v1/sys/leases/revoke", _}
  end

  defmodule TransactionSource do
    @moduledoc false
    alias AshVault.Test.Repo

    def issue(_), do: Repo.rollback(:discard_binding)
    def fetch(_, _), do: Repo.rollback(:discard_binding)
  end

  @tag :postgres
  test "handling a provider outage cannot commit a rolled back credential binding" do
    settings = Keyword.put(@settings, :source, TransactionSource)

    for operation <- [:acquire, :held] do
      assert {:error, :discard_binding} =
               AshVault.Test.Repo.transaction(fn ->
                 case OpenBao.execute(operation, @request, settings) do
                   {:error, :unavailable} -> :handled
                   result -> result
                 end
               end)
    end
  end

  test "untrusted source errors stay out of the result" do
    defmodule FailingSource do
      def issue(_), do: raise("sensitive response")
      def fetch(_, _), do: {:error, "sensitive response"}
    end

    for operation <- [:acquire, :held] do
      assert {:error, :unavailable} =
               OpenBao.execute(
                 operation,
                 @request,
                 Keyword.put(@settings, :source, FailingSource)
               )
    end
  end

  test "lost and mismatched renewals never authorize or replay automatically" do
    for response <- [:outage, Map.put(renew_reply(@duration), "lease_id", "another")] do
      stub(response)
      assert {:error, :unavailable} = OpenBao.execute(:renew, @request, @settings)
      assert_received {"PUT", "/v1/sys/leases/renew", _}
      refute_received {"PUT", "/v1/sys/leases/renew", _}
    end
  end

  defp lookup_reply(seconds) do
    %{"data" => %{"id" => @lease_id, "ttl" => seconds, "renewable" => true}}
  end

  defp renew_reply(seconds) do
    %{"lease_id" => @lease_id, "lease_duration" => seconds, "renewable" => true}
  end

  defp stub(response, options \\ []) do
    recipient = self()

    Req.Test.stub(__MODULE__, fn conn ->
      {:ok, raw, conn} = Plug.Conn.read_body(conn)
      send(recipient, {conn.method, conn.request_path, Jason.decode!(raw)})

      reply =
        if conn.request_path == "/v1/sys/leases/revoke",
          do: Keyword.get(options, :revoke, response),
          else: response

      case reply do
        :empty -> Plug.Conn.send_resp(conn, 204, "")
        :outage -> Req.Test.transport_error(conn, :closed)
        {status, body} -> conn |> Plug.Conn.put_status(status) |> Req.Test.json(body)
        body -> Req.Test.json(conn, body)
      end
    end)
  end
end
