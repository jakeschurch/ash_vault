defmodule AshVaultRustler do
  @moduledoc """
  A Rust-backed key cache and AES-256-GCM cipher for AshVault.

  Use the components together or choose the ones your vault needs.

    * `AshVaultRustler.KeyCache` overwrites its copy of each key on eviction.
      Select it as the backend in your vault's `cache:` option.
    * `AshVaultRustler.Cipher` reads and writes the same envelopes as
      `AshVault.Ciphers.AES.GCM` and can use opaque key handles.
    * `AshVaultRustler.KeyProviders.Opaque` imports a provider's binary keys into
      `%AshVault.Key{}` handles for the native cipher.

  The parent `ash_vault` package works without Rust. See the README for installation,
  cache limits and supported platforms.
  """

  alias AshVaultRustler.Native

  @doc """
  Whether the NIF loaded.

      iex> is_boolean(AshVaultRustler.available?())
      true

  """
  @spec available?() :: boolean()
  def available? do
    _ = Native.mlock_status()
    true
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  @doc """
  `%{locked: n, failed: n}` — how many secret allocations were locked into RAM, and how
  many could not be.

  A non-zero `:failed` means `RLIMIT_MEMLOCK` is too low and some key material may reach
  swap or a hibernation image. Raise it with `ulimit -l`, or `LimitMEMLOCK=` in a systemd
  unit. Worth an alert in production.
  """
  @spec mlock_status() :: %{locked: non_neg_integer(), failed: non_neg_integer()}
  def mlock_status do
    {locked, failed} = Native.mlock_status()
    %{locked: locked, failed: failed}
  end
end
