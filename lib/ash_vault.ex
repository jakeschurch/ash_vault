defmodule AshVault do
  @moduledoc """
  Encrypted attributes for Ash resources.

      defmodule MyApp.Accounts.User do
        use Ash.Resource, extensions: [AshVault]

        ash_vault do
          vault MyApp.Vault
          scope :tenant

          encrypt :email
          encrypt :ssn, encrypt_nil?: false

          decrypt_by_default [:email]
        end
      end

  Each encrypted attribute is *replaced*: the plaintext attribute entity is removed, a
  private `encrypted_<name>` `:binary` attribute takes its place in the data layer, and a
  calculation of the original name and type decrypts on read. There is no plaintext
  column, so no data layer can write one.

  Writes go through an argument of the original name and type plus an
  `AshVault.Changes.Encrypt` change that encrypts in a `before_action` hook and scrubs the
  plaintext from `changeset.arguments` and `changeset.params`.

  See `AshVault.Dsl` for the DSL, `AshVault.Info` for introspection, and
  `AshVault.Serializer` for the plaintext wire format.

  ## Limitations

    * The decrypt calculation is `filterable?: false, sortable?: false` — randomized AEAD
      ciphertext supports neither. For **equality** searching, `encrypt :email,
      searchable?: true` adds a deterministic `email_lookup` HMAC column beside the
      ciphertext; see `AshVault.Lookup` and `AshVault.Query`. Ordering and prefix
      matching remain impossible, by construction.
    * Encrypted attributes on *embedded* resources require ash >= 3.26, which is when
      `Ash.Type.Binary` started handling its own base64 encoding.
  """

  @transformers [
    AshVault.Transformers.ExpandAttributes,
    AshVault.Transformers.SetupEncryption,
    AshVault.Transformers.SetupMacaroons
  ]

  @verifiers [
    AshVault.Verifiers.VerifyVault,
    AshVault.Verifiers.VerifyMacaroons
  ]

  use Spark.Dsl.Extension,
    sections: AshVault.Dsl.sections(),
    transformers: @transformers,
    verifiers: @verifiers

  alias AshVault.Errors.SerializationFailed

  @doc """
  Rotate the key for `scope` in `vault`, minting a new key version.

  Existing values keep decrypting with their original key version; new writes use the
  new one.

  > #### Rotation does not touch lookup tokens {: .info}
  >
  > A searchable field's `<field>_lookup` token is an HMAC under the provider's
  > **lookup key**, which is a separate, non-rotating, per-scope secret
  > (`c:AshVault.KeyProvider.lookup_key/1`). Rotating the data key leaves every stored
  > token valid and every query still matching, which is the whole point: if rotation
  > moved the tokens, existing rows would silently stop being findable and `unique?`
  > would silently stop preventing duplicates.
  >
  > Changing a lookup key requires a coordinated rebuild of every affected token.
  > `mix ash_vault.backfill --lookup` fills missing tokens only.

  ## Rotating the `:mac` keyring

  `opts` takes `purpose: :mac` to rotate the scope's MAC keyring instead of its data
  key. New tags are minted under the new version; tags minted under older versions keep
  verifying, because the old versions stay fetchable. Neither keyring's rotation moves
  the other. See [Key purposes and MACs](key-purposes-and-macs.md).
  """
  @spec rotate_key!(module(), term(), AshVault.Context.t() | nil, keyword()) ::
          {:ok, non_neg_integer()}
  def rotate_key!(vault, scope, context \\ nil, opts \\ []) do
    purpose = AshVault.Vault.purpose!(opts)

    metadata =
      context
      |> AshVault.Telemetry.context_metadata()
      |> Map.merge(%{
        vault: vault,
        scope: scope,
        scope_fingerprint: scope_fingerprint(scope),
        purpose: purpose,
        key_version: nil
      })

    :telemetry.span([:ash_vault, :key, :rotate], metadata, fn ->
      # `:data` keeps calling `rotate!/1`, so a hand-written vault module that predates
      # purposes still rotates through here.
      result =
        if purpose == :data, do: vault.rotate!(scope), else: vault.rotate!(scope, opts)

      {result,
       metadata
       |> Map.merge(AshVault.Telemetry.result_metadata(result))
       |> Map.put(:key_version, key_version(result))}
    end)
  end

  defp key_version({:ok, version}) when is_integer(version), do: version
  defp key_version(_other), do: nil

  # `AshVault.Scope.fingerprint/1` is deliberately not total. A lifecycle call can be made
  # with a scope the vault has not normalised yet (a mix task, a direct call), and a
  # telemetry span must never be the thing that raises.
  defp scope_fingerprint(scope) when is_binary(scope), do: AshVault.Scope.fingerprint(scope)
  defp scope_fingerprint(_scope), do: nil

  @doc """
  Crypto-erase `scope` in `vault`: destroy every key version and tombstone the scope.

  This is irreversible. Every value encrypted under `scope` becomes permanently
  unrecoverable, and later reads raise `AshVault.Errors.KeyDestroyed`.
  """
  @spec destroy_keys!(module(), term(), AshVault.Context.t() | nil) :: :ok
  def destroy_keys!(vault, scope, context \\ nil) do
    metadata =
      context
      |> AshVault.Telemetry.context_metadata()
      |> Map.merge(%{
        vault: vault,
        scope: scope,
        scope_fingerprint: scope_fingerprint(scope)
      })

    :telemetry.span([:ash_vault, :key, :destroy], metadata, fn ->
      result = vault.destroy!(scope)
      {result, Map.merge(metadata, AshVault.Telemetry.result_metadata(result))}
    end)
  end

  @doc """
  The name of the backing ciphertext attribute for an encrypted field.

  This is the single place the naming scheme lives; the transformer mints the atom at
  compile time and every runtime lookup goes through here.
  """
  @spec encrypted_field_name(atom()) :: atom()
  def encrypted_field_name(field) when is_atom(field), do: :"encrypted_#{field}"

  @doc "The backing ciphertext attribute, resolving a field's `stored_as` alias."
  @spec encrypted_field_name(module() | Spark.Dsl.t(), atom()) :: atom()
  def encrypted_field_name(resource_or_dsl, field) do
    encrypted_field_name(AshVault.Info.stored_as(resource_or_dsl, field))
  end

  @doc """
  The name of the deterministic lookup-token attribute for a searchable field.

  As with `encrypted_field_name/1`, this is the single place the naming scheme lives.
  """
  @spec lookup_field_name(atom()) :: atom()
  def lookup_field_name(field) when is_atom(field), do: :"#{field}_lookup"

  @doc """
  The name of the generated read action that finds rows by a searchable field's value.
  """
  @spec lookup_action_name(atom()) :: atom()
  def lookup_action_name(field) when is_atom(field), do: :"by_#{field}"

  @doc """
  Encrypt `value` and write it to the backing attribute of `field`, scrubbing the
  plaintext from the changeset.

  Returns the changeset with the error added when encryption fails, so `MissingScope`,
  `KeyDestroyed` and `ProviderUnavailable` surface as ordinary Ash errors rather than a
  raise inside a `before_action` hook.

  On an update, a backing attribute that must become `nil` (an explicit `nil` with
  `encrypt_nil?: false`, or its lookup token) is written as an unconditional `NULL`
  assignment. An attribute change would be dropped whenever the caller's in-memory
  record already holds `nil` (a stale record), leaving the stored ciphertext in place.
  """
  @spec encrypt_and_set(Ash.Changeset.t(), atom(), term(), AshVault.Context.t()) ::
          Ash.Changeset.t()
  def encrypt_and_set(changeset, field, value, %AshVault.Context{} = context) do
    case write_attributes(changeset.resource, field, value, context) do
      {:ok, attributes} ->
        attributes
        |> Enum.reduce(changeset, &set_backing_attribute(&2, &1))
        |> scrub_plaintext(field)

      {:error, error} ->
        changeset
        |> scrub_plaintext(field)
        |> Ash.Changeset.add_error(error)
    end
  end

  defp set_backing_attribute(%Ash.Changeset{action_type: :update} = changeset, {name, nil}),
    do: Ash.Changeset.atomic_update(changeset, name, nil)

  defp set_backing_attribute(changeset, {name, value}),
    do: Ash.Changeset.force_change_attribute(changeset, name, value)

  @doc """
  Every backing attribute a write of `field` must set: the ciphertext, plus the lookup
  token when the field is `searchable?`. An explicit SQL NULL also clears a declared
  `backfill_from` attribute so a retry cannot restore the previous value.

  Normalization happens **once**, here, and the same normalized value is both encrypted
  and hashed. Normalizing twice would be wrong for a custom `normalize:` MFA that is not
  idempotent, and encrypting the raw value while hashing the normalized one would make
  the stored plaintext and the stored token disagree about what the row holds.

  One consequence worth knowing: with `normalize: :downcase_trim`, writing
  `" Jake@Example.COM "` stores — and later decrypts to — `"jake@example.com"`. The
  normalization is lossy on the encrypted column too. That is deliberate; a token that
  did not match the value it sits beside would be worse.
  """
  @spec write_attributes(module(), atom(), term(), AshVault.Context.t()) ::
          {:ok, %{atom() => binary() | nil}} | {:error, Exception.t()}
  def write_attributes(resource, field, value, %AshVault.Context{} = context) do
    searchable? = AshVault.Info.searchable?(resource, field)

    with {:ok, value} <- prepare_value(resource, field, value, searchable?),
         {:ok, blob} <- encrypt_value(resource, field, value, context),
         {:ok, token} <- maybe_token(resource, field, value, context, searchable?) do
      attributes = %{encrypted_field_name(resource, field) => blob}

      attributes =
        if searchable?, do: Map.put(attributes, lookup_field_name(field), token), else: attributes

      with nil <- blob,
           %{backfill_from: source, legacy_of: nil} when not is_nil(source) <-
             AshVault.Info.encrypted_field(resource, field) do
        {:ok, Map.put(attributes, source, nil)}
      else
        _ -> {:ok, attributes}
      end
    end
  end

  defp prepare_value(resource, field, nil, _searchable?) do
    if Ash.Resource.Info.calculation(resource, field).allow_nil? do
      {:ok, nil}
    else
      {:error,
       Ash.Error.Changes.Required.exception(resource: resource, field: field, type: :argument)}
    end
  end

  defp prepare_value(_resource, _field, value, false), do: {:ok, value}

  defp prepare_value(resource, field, value, true),
    do: AshVault.Lookup.normalize_for(resource, field, value)

  defp maybe_token(_resource, _field, _value, _context, false), do: {:ok, nil}

  defp maybe_token(resource, field, value, context, true),
    do: AshVault.Lookup.token_for_normalized(resource, field, value, context)

  @doc """
  Encrypt one value for a field of a resource, returning the bytes to store.

  Returns `{:ok, nil}` for a `nil` value on a field configured `encrypt_nil?: false` —
  that is the "store SQL NULL" case.
  """
  @spec encrypt_value(module(), atom(), term(), AshVault.Context.t()) ::
          {:ok, binary() | nil} | {:error, Exception.t()}
  def encrypt_value(resource, field, value, %AshVault.Context{} = context) do
    metadata =
      context
      |> AshVault.Telemetry.context_metadata()
      |> Map.merge(%{resource: resource, field: field})

    :telemetry.span([:ash_vault, :encrypt], metadata, fn ->
      result = do_encrypt_value(resource, field, value, context)
      {result, Map.merge(metadata, AshVault.Telemetry.result_metadata(result))}
    end)
  end

  defp do_encrypt_value(resource, field, value, context) do
    if is_nil(value) and not AshVault.Info.encrypt_nil?(resource, field) do
      {:ok, nil}
    else
      %{type: type, constraints: constraints} = Ash.Resource.Info.calculation(resource, field)
      vault = AshVault.Info.vault!(resource, context.ash_context)

      plaintext = AshVault.Serializer.serialize!(value, type, constraints, resource, field)
      {:ok, vault.encrypt!(plaintext, context)}
    end
  rescue
    error in [
      AshVault.Errors.MissingScope,
      AshVault.Errors.KeyNotFound,
      AshVault.Errors.KeyDestroyed,
      AshVault.Errors.ProviderUnavailable,
      AshVault.Errors.ProviderForbidden,
      AshVault.Errors.CiphertextIntegrityFailed,
      AshVault.Errors.UnsupportedEnvelope,
      AshVault.Errors.UnsupportedCipher,
      AshVault.Errors.InvalidCiphertext,
      SerializationFailed
    ] ->
      {:error, error}
  end

  @doc """
  Decrypt one stored value, returning `{:ok, value}` or `{:error, %AshVault.Errors.*{}}`.

  Never raises: crypto failures are values here, so the decrypt calculation can return
  them to Ash and a destroyed tenant comes out of `Ash.read/2` as a clean
  `AshVault.Errors.KeyDestroyed`.
  """
  @spec decrypt_value(module(), binary(), AshVault.Context.t(), Ash.Type.t(), keyword()) ::
          {:ok, term()} | {:error, Exception.t()}
  def decrypt_value(vault, blob, %AshVault.Context{} = context, type, constraints) do
    metadata =
      context
      |> AshVault.Telemetry.context_metadata()
      |> Map.put(:vault, vault)

    :telemetry.span([:ash_vault, :decrypt], metadata, fn ->
      result = do_decrypt_value(vault, blob, context, type, constraints)
      {result, Map.merge(metadata, AshVault.Telemetry.result_metadata(result))}
    end)
  end

  defp do_decrypt_value(vault, blob, context, type, constraints) do
    plaintext = vault.decrypt!(blob, context)

    AshVault.Serializer.deserialize(
      plaintext,
      type,
      constraints,
      context.resource,
      context.field
    )
  rescue
    error in [
      AshVault.Errors.MissingScope,
      AshVault.Errors.KeyNotFound,
      AshVault.Errors.KeyDestroyed,
      AshVault.Errors.ProviderUnavailable,
      AshVault.Errors.ProviderForbidden,
      AshVault.Errors.CiphertextIntegrityFailed,
      AshVault.Errors.UnsupportedEnvelope,
      AshVault.Errors.UnsupportedCipher,
      AshVault.Errors.InvalidCiphertext,
      SerializationFailed
    ] ->
      {:error, error}
  end

  @doc """
  Remove a field's plaintext from `changeset.arguments` and `changeset.params`.

  Without this the plaintext survives in the changeset — and therefore in `inspect` output,
  telemetry and error reports — long after it has been encrypted.
  """
  @spec scrub_plaintext(Ash.Changeset.t(), atom()) :: Ash.Changeset.t()
  def scrub_plaintext(changeset, field) do
    changeset
    |> Map.update!(:arguments, &Map.delete(&1, field))
    |> Map.update!(:params, &Map.drop(&1, [field, to_string(field)]))
  end
end
