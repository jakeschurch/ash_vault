# Measures where AES-256-GCM crosses the BEAM's ~1 ms per-NIF budget on this machine,
# which is what the dirty-scheduler threshold in AshVaultRustler.Cipher is set from.
alias AshVaultRustler.Native

key = :crypto.strong_rand_bytes(32)
aad = "ashvault:v1|acme|MyApp.User|ssn"

bench = fn label, fun, iterations ->
  fun.()
  {micros, _} = :timer.tc(fn -> Enum.each(1..iterations, fn _ -> fun.() end) end)
  per_op = micros / iterations
  IO.puts(:io_lib.format("~-34s ~10.3f us/op", [label, per_op]) |> to_string())
  per_op
end

IO.puts("\n== AES-256-GCM encrypt, normal scheduler ==")

for size <- [16, 64, 256, 1_024, 4_096, 16_384, 65_536, 262_144, 1_048_576, 4_194_304] do
  pt = :crypto.strong_rand_bytes(size)
  iterations = max(div(20_000_000, size + 64), 20)
  bench.("rust  #{size} B", fn -> Native.encrypt(key, pt, aad) end, iterations)
end

IO.puts("\n== AES-256-GCM encrypt, dirty CPU scheduler ==")

for size <- [16, 1_024, 65_536, 1_048_576, 4_194_304] do
  pt = :crypto.strong_rand_bytes(size)
  iterations = max(div(20_000_000, size + 64), 20)
  bench.("rust dirty #{size} B", fn -> Native.encrypt_dirty(key, pt, aad) end, iterations)
end

IO.puts("\n== OTP :crypto, for reference ==")

for size <- [16, 1_024, 65_536, 1_048_576] do
  pt = :crypto.strong_rand_bytes(size)
  iterations = max(div(20_000_000, size + 64), 20)

  bench.(
    "otp   #{size} B",
    fn ->
      AshVault.Ciphers.AES.GCM.encrypt(pt, key, aad)
    end,
    iterations
  )
end

IO.puts("\n== Cache fetch (DashMap) vs ETS ==")

entry = {:key_info, %{version: 1, key: key, created_at: DateTime.utc_now()}}

for {label, backend, name} <- [
      {"rust", AshVaultRustler.KeyCache, :bench_cache},
      {"ets", AshVault.KeyCaches.ETS, :bench_ets}
    ] do
  {:ok, _} = backend.start_link(name: name, max_entries: 1_024, max_bytes: 1_048_576)

  seed = fn scope ->
    {:miss, generation} = backend.fetch(name, scope, :current)
    :ok = backend.put(name, scope, :current, entry, 60_000, generation)
  end

  seed.("acme")

  bench.(
    "#{label} fetch",
    fn -> {:ok, _, _} = backend.fetch(name, "acme", :current) end,
    200_000
  )

  # Warm up separately. Every timed eviction should drop a live entry.
  :ok = backend.evict_scope(name, "acme")
  scopes = Enum.map(1..1_024, &Integer.to_string/1)
  Enum.each(scopes, seed)
  %{entries: 1_024} = backend.stats(name)

  {micros, :ok} =
    :timer.tc(fn ->
      Enum.each(scopes, fn scope -> :ok = backend.evict_scope(name, scope) end)
    end)

  %{entries: 0} = backend.stats(name)
  IO.puts(:io_lib.format("~-34s ~10.3f us/op", ["#{label} evict_scope", micros / length(scopes)]))
end
