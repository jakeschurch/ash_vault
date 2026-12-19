defmodule AshVault.Dsl do
  @moduledoc """
  The `ash_vault` DSL section, as consumed by `use Spark.Dsl.Extension` in `AshVault`.

      use Ash.Resource, extensions: [AshVault]

      ash_vault do
        vault MyApp.Vault
        scope :tenant

        encrypt :email
        encrypt :ssn, encrypt_nil?: false

        decrypt_by_default [:email]
      end

  `attributes [:email, :ssn]` is sugar for a list of `encrypt` entities with default
  options; `AshVault.Transformers.ExpandAttributes` expands it.

  A `macaroon` entity declares an attenuable bearer token for the resource's records;
  see `AshVault.Macaroon` and [Macaroons](macaroons.md).
  """

  @encrypt %Spark.Dsl.Entity{
    name: :encrypt,
    describe: "Encrypt a single attribute of this resource.",
    examples: ["encrypt :email", "encrypt :ssn, encrypt_nil?: false"],
    target: AshVault.Encrypted,
    args: [:name],
    schema: [
      name: [type: :atom, required: true, doc: "The attribute to encrypt."],
      encrypt_nil?: [
        type: :boolean,
        doc: "Encrypt `nil` instead of storing SQL NULL. Defaults to the section-level setting."
      ],
      searchable?: [
        type: :boolean,
        default: false,
        doc:
          "Also store a deterministic `<name>_lookup` HMAC token, so the field can be " <>
            "filtered on. Leaks equality within the scope — see `AshVault.Lookup`."
      ],
      unique?: [
        type: :boolean,
        default: false,
        doc: "Add a unique identity on the lookup token, per tenant. Requires `searchable?`."
      ],
      pre_check_with: [
        type: {:behaviour, Ash.Domain},
        doc:
          "Domain to pre-check the generated unique identity against, in a before_action " <>
            "hook. Required for `unique?: true` on a data layer that cannot enforce " <>
            "uniqueness itself (Mnesia or ETS outside a transaction group). It costs a read on every write."
      ],
      normalize: [
        type: {:or, [{:in, [:none, :downcase, :downcase_trim]}, :mfa, {:fun, 1}]},
        default: :none,
        doc:
          "How a searchable value is normalized before hashing (and before encrypting). " <>
            "Changing it after rows exist invalidates every stored token."
      ],
      backfill_from: [
        type: :atom,
        doc:
          "Plaintext source for a migration. With `encrypt_nil?: false`, clearing the " <>
            "field also clears this attribute to keep backfill retries safe."
      ],
      legacy: [
        type: {:or, [:atom, {:tuple, [:atom, :keyword_list]}]},
        doc: """
        Expand mode for migrating an attribute that is already stored by another Ash type
        (an app-level encrypted type, say) to AshVault without a data migration. The
        attribute keeps its column, now typed with this `legacy` type (`Type` or
        `{Type, constraints}`); the type the attribute was *declared* with becomes the type
        of its AshVault copy, stored beside it in `encrypted_<stored_as>`. Every create and
        update that changes the attribute writes both copies, reads by `decrypt_for` actors
        prefer the AshVault copy, and `AshVault.Backfill` fills old rows. See
        [Migrating with `legacy:`](legacy-expand.md).
        """
      ],
      stored_as: [
        type: :atom,
        doc: """
        Stable storage and cryptographic binding name. The ciphertext column is
        `encrypted_<stored_as>` and AEAD associated data names `stored_as`, while the
        logical field, calculation and action argument keep `name`. Defaults to `name`
        for ordinary encryption and `vault_<name>` with `legacy:`. Preserve this value
        when contracting a legacy migration. Changing it after rows exist makes them
        undecryptable. Lookup token names and derivation still use the logical name.
        """
      ],
      decrypt_for: [
        type: {:list, :any},
        doc: """
        Who may have the field decrypted: `Ash.Policy.SimpleCheck` modules, `{check,
        opts}`, or a remote `&Mod.fun/1` actor predicate. An entry `{check, only: [actions]}` matches
        only on those read actions. With `legacy:`, matching actors read the AshVault copy
        in place of the legacy value; everyone else keeps the legacy value (subject to field
        policies). Without `legacy:`, the decrypt calculation answers
        `%Ash.ForbiddenField{}` to everyone else. Unset: no restriction (and, with
        `legacy:`, no swap).
        """
      ]
    ]
  }

  @caveat %Spark.Dsl.Entity{
    name: :caveat,
    describe: """
    Declare a caveat a token may carry. Every caveat a token carries must be declared,
    and every one must admit the request; see `AshVault.Macaroon.Caveat`.
    """,
    examples: [
      "caveat :ip, :string, check: MyApp.Caveats.Ip",
      """
      caveat :actions, {:array, :string},
        phase: :authorize,
        check: AshVault.Macaroon.Caveats.ActionIn
      """
    ],
    target: AshVault.Macaroon.CaveatDefinition,
    args: [:name, :type],
    identifier: :name,
    schema: [
      name: [type: :atom, required: true, doc: "The caveat's name, as it appears in tokens."],
      type: [
        type: :any,
        required: true,
        doc:
          "The value type: `:string`, `:integer`, `:boolean`, `:utc_datetime`, " <>
            "`:utc_datetime_usec`, `{:array, :string}` or `{:array, :integer}`."
      ],
      constraints: [type: :keyword_list, default: [], doc: "Constraints for casting on mint."],
      check: [
        type:
          {:spark_function_behaviour, AshVault.Macaroon.Caveat,
           {AshVault.Macaroon.Caveat.Function, 2}},
        required: true,
        doc:
          "An `AshVault.Macaroon.Caveat` module, `{module, opts}`, or a " <>
            "`fn value, check_context -> ... end`."
      ],
      phase: [
        type: {:in, [:verify, :authorize]},
        default: :verify,
        doc:
          "`:verify` checks run in the verifying read, once the record is loaded. " <>
            "`:authorize` checks run in `AshVault.Checks.MacaroonAllows`, against the " <>
            "action being authorized — and only there."
      ]
    ]
  }

  @rotation %Spark.Dsl.Entity{
    name: :rotation,
    describe: """
    Rotate this macaroon's credentials automatically: mint a successor at two thirds of
    each credential's lifetime, deliver it, and revoke the predecessor once it has gone
    unused for the quiet period. Generates a rotate action to schedule. See
    [Macaroon rotation](macaroon-rotation.md).
    """,
    examples: [
      """
      rotation do
        source MyApp.Credentials.RotationSource
        delivery AshVault.Macaroon.Rotation.OpenBaoKV
        issue_action :issue
        revoke_action :revoke
      end
      """
    ],
    target: AshVault.Macaroon.Rotation.Definition,
    schema: [
      source: [
        type: {:behaviour, AshVault.Macaroon.Rotation.Source},
        required: true,
        doc: "Lists the credentials to rotate and stores their state."
      ],
      delivery: [
        type: {:behaviour, AshVault.Macaroon.Rotation.Delivery},
        required: true,
        doc: "Stages each minted token and hands it to the credential's consumers."
      ],
      issue_action: [
        type: :atom,
        required: true,
        doc:
          "A create action taking the spec's `attributes` plus the expiry attribute. " <>
            "It must not mint a token itself: rotation mints through the macaroon."
      ],
      revoke_action: [
        type: :atom,
        required: true,
        doc: "An update action, taking no input, after which `revoked_when` holds."
      ],
      expires_at_attribute: [
        type: :atom,
        default: :expires_at,
        doc: "The credential's expiry attribute (`:utc_datetime_usec`)."
      ],
      last_used_at_attribute: [
        type: :atom,
        default: :last_used_at,
        doc:
          "When the credential was last used, kept current by the application on " <>
            "verification. It is how consumers confirm they moved on."
      ],
      quiet_period: [
        type: :pos_integer,
        default: 3600,
        doc:
          "Seconds a superseded credential must go unused before it is revoked, unless " <>
            "a credential's spec sets its own."
      ],
      rotate_action: [type: :atom, doc: "Name of the generated rotate action. `:rotate_<name>`."]
    ]
  }

  @macaroon %Spark.Dsl.Entity{
    name: :macaroon,
    describe: """
    Declare a macaroon: an attenuable bearer token naming one record of this resource,
    signed under the scope's `:mac` key. Generates a mint action and a verifying read
    action, each with a code interface. See [Macaroons](macaroons.md).
    """,
    examples: [
      """
      macaroon :api do
        prefix "myapp"
        identity :id
        revoked_when expr(not is_nil(revoked_at))
        default_ttl 86_400
        caveat :ip, :string, check: MyApp.Caveats.Ip
      end
      """
    ],
    target: AshVault.Macaroon.Definition,
    imports: [Ash.Expr],
    args: [:name],
    identifier: :name,
    entities: [caveats: [@caveat], rotation: [@rotation]],
    singleton_entity_keys: [:rotation],
    schema: [
      name: [type: :atom, required: true, doc: "The macaroon's name."],
      prefix: [
        type: :string,
        required: true,
        doc:
          "The token prefix: 2-32 characters of `[a-z][a-z0-9]*`. Make it distinctive " <>
            "so secret scanners can recognise a leaked token."
      ],
      identity: [
        type: :atom,
        required: true,
        doc:
          "How a token names its record: the (single) primary key attribute, or an " <>
            "identity with exactly one key."
      ],
      revoked_when: [
        type: :any,
        doc:
          "An expression over the record. The token verifies only while it evaluates " <>
            "to exactly `false`; `true`, `nil` or an error all revoke."
      ],
      default_ttl: [
        type:
          {:or,
           [
             :pos_integer,
             {:in, [:infinity]},
             {:spark_function_behaviour, AshVault.Macaroon.Ttl,
              {AshVault.Macaroon.Ttl.Function, 1}}
           ]},
        required: true,
        doc:
          "Lifetime of a minted token in seconds, `:infinity` for no expiry caveat, or an " <>
            "`AshVault.Macaroon.Ttl` module / `fn input -> seconds end` evaluated at mint. " <>
            "A function requires `max_ttl`."
      ],
      max_ttl: [
        type: {:or, [:pos_integer, {:in, [:infinity]}]},
        doc:
          "The longest lifetime any token of this macaroon may have, in seconds. Every " <>
            "minted TTL — static, computed or passed as `:ttl` — is held to it. Required " <>
            "when `default_ttl` is a function."
      ],
      accepted_key_versions: [
        type:
          {:or,
           [
             :pos_integer,
             {:in, [:all]},
             :mfa,
             {:spark_behaviour, AshVault.Macaroon.KeyWindow}
           ]},
        default: 1,
        doc:
          "How many of the most recent `:mac` key versions are accepted: an integer, " <>
            "`:all`, or an `AshVault.Macaroon.KeyWindow` module / MFA evaluated per scope " <>
            "at verify (failing closed to `1`). With `1`, rotating the scope's `:mac` " <>
            "keyring revokes every outstanding token of this macaroon in that scope."
      ],
      require_authorize_enforcement?: [
        type: :boolean,
        default: false,
        doc:
          "Refuse, in the verifying read, any token carrying `phase: :authorize` caveats " <>
            "unless the caller asserts they will be enforced, with " <>
            "`context: %{ash_vault: %{authorize_caveats_enforced?: true}}`."
      ],
      mint_action: [type: :atom, doc: "Name of the generated mint action. `:mint_<name>`."],
      read_action: [
        type: :atom,
        doc: "Name of the generated verifying read action. `:<name>_by_token`."
      ]
    ]
  }

  @lease %Spark.Dsl.Entity{
    name: :lease,
    describe: "Generate scoped lease actions. See [Leases](leases.md).",
    target: AshVault.Lease,
    args: [:name],
    identifier: :name,
    schema: [
      name: [type: :atom, required: true, doc: "Suffix of the generated actions."],
      strategy: [
        type: {:tuple, [:atom, :keyword_list]},
        required: true,
        doc: "Strategy module and configuration. Keep credentials out of the DSL."
      ],
      requires: [
        type: {:in, [:exclusive, :transactional, :coordination, :credential]},
        required: true,
        doc: "Capability the strategy must support."
      ],
      scope: [
        type: {:wrap_list, :atom},
        required: true,
        doc: "Resource attributes defining the leased object within the vault scope."
      ],
      holder: [
        type: {:wrap_list, :atom},
        required: true,
        doc: "Stable identity fields read from the authenticated Ash actor."
      ],
      ttl: [
        type: :pos_integer,
        required: true,
        doc: "Lifetime per acquisition or renewal in seconds."
      ],
      renewable?: [type: :boolean, default: false, doc: "Generate a renewal action."]
    ]
  }

  @key_lifecycle %Spark.Dsl.Section{
    name: :key_lifecycle,
    describe: "Generate generic actions for key rotation and cryptographic erasure.",
    schema: [
      rotate: [type: :atom, doc: "Name of a generic action that rotates this scope's key."],
      destroy: [type: :atom, doc: "Name of a generic action that destroys this scope's keys."]
    ]
  }

  @ash_vault %Spark.Dsl.Section{
    name: :ash_vault,
    describe: "Configure encrypted attributes for this resource.",
    entities: [@encrypt, @macaroon, @lease],
    sections: [@key_lifecycle],
    schema: [
      vault: [
        type: {:or, [{:behaviour, AshVault.Vault}, :mfa, {:fun, 2}]},
        required: true,
        doc:
          "The vault to encrypt and decrypt with. A module using `AshVault.Vault`, an MFA, " <>
            "or a `fun/2` of `(resource, context) -> vault_module`."
      ],
      scope: [
        type: {:or, [{:in, [:tenant, :global]}, {:behaviour, AshVault.Scope}]},
        default: :tenant,
        doc:
          "The *key* scope: `:tenant` (`AshVault.Scopes.AshTenant`), `:global` " <>
            "(`AshVault.Scopes.Global`), or an `AshVault.Scope` module. Unrelated to `Ash.Scope`."
      ],
      attributes: [
        type: {:wrap_list, :atom},
        default: [],
        doc: "Shorthand for a list of `encrypt` entities with default options."
      ],
      decrypt_by_default: [
        type: {:wrap_list, :atom},
        default: [],
        doc: "Encrypted fields whose decrypt calculation is loaded automatically."
      ],
      encrypt_nil?: [
        type: :boolean,
        default: true,
        doc: "Encrypt `nil` rather than storing SQL NULL. Overridable per field."
      ],
      scope_owner?: [
        type: :boolean,
        default: false,
        doc:
          "This resource *is* the scope (the tenant/organization). Required for `key_lifecycle`."
      ]
    ]
  }

  @doc "The `ash_vault` section definition."
  @spec sections() :: [Spark.Dsl.Section.t()]
  def sections, do: [@ash_vault]
end
