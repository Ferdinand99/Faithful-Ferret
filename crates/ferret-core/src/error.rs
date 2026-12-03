//! Errors. Every error is `Copy` and carries no data about secrets.
//!
//! All authentication failures (wrong key, AAD, tag, commit, signature,
//! padding) are the single [`Error::Decrypt`] without a cause. Structure and
//! parameter errors, which do not depend on secrets, have their own stable
//! codes ([`Error::code`]). The codes are listed in `vectors/ERRORS.md`, and
//! the test vectors refer to them.

use core::fmt;

/// Why a text or byte input was rejected.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// Shorter than the minimum.
    TooShort,
    /// Longer than the maximum.
    TooLong,
    /// Not valid UTF-8.
    NotUtf8,
    /// Contains a forbidden or unassigned character.
    ForbiddenCharacter,
    /// An export password equal to the master password.
    SameAsMasterPassword,
    /// The secret key handed to an account flow is not the one in the OPAQUE
    /// input (or one is there and the other is not).
    SecretKeyMismatch,
    /// A key that came from outside the core is all zero bytes: no real
    /// authenticator, keystore or KDF returns that, so it is a broken or
    /// wiped buffer, never a key.
    AllZero,
    /// A request would remove the last `password` or the last `recovery`
    /// method of the vault (Fase 1 § 4.3: at least one of each must stay).
    LastMethod,
    /// Two values that must name the same account name different ones (for
    /// example the device's pin of a contact and the keys shown for them).
    OtherAccount,
}

/// Why a list of folder names was refused (Fase 1 § 5.2 and Appendix B, the
/// `folders` key of an item body).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderError {
    /// A name that is empty once its surrounding white space is trimmed.
    Empty,
    /// A name longer than 64 characters once in NFC and trimmed.
    TooLong,
    /// A name with a control character, a line or paragraph separator, a
    /// bidirectional control, a zero width space or a byte order mark.
    BadCharacter,
    /// More than 20 names for one item.
    TooMany,
    /// Two names that are equal when case is ignored.
    Duplicate,
}

/// Why the name of a passkey method was refused (Fase 1 § 4.3 and Appendix B,
/// the `n` key of a manifest entry). The rules are those of a folder name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodNameError {
    /// A name that is empty once its surrounding white space is trimmed.
    Empty,
    /// A name longer than 64 characters once in NFC and trimmed.
    TooLong,
    /// A name with a control character, a line or paragraph separator, a
    /// bidirectional control, a zero width space or a byte order mark.
    BadCharacter,
}

/// Which structure was malformed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedKind {
    /// Item or manifest envelope.
    Envelope,
    /// CBOR: syntax error, truncated input, bad UTF-8 or a reserved byte.
    Cbor,
    /// CBOR: a map with the same key twice.
    CborDuplicateKey,
    /// CBOR: indefinite length (`0x5f`, `0x7f`, `0x9f`, `0xbf`).
    CborIndefinite,
    /// CBOR: a tag (the allow-list is empty in v1).
    CborTag,
    /// CBOR: more than 16 levels of arrays and maps.
    CborDepth,
    /// CBOR: an array or map with more than 10 000 entries, or (where the
    /// caller sets a limit, as for an export body) too many nodes in all.
    CborCount,
    /// CBOR: text or bytes longer than 64 KiB.
    CborSize,
    /// CBOR: a map key that is not text.
    CborKeyType,
    /// CBOR: `undefined` or a simple value other than `true`, `false`, `null`.
    CborSimple,
    /// CBOR: an integer outside the range of `i64` and `u64`.
    CborInt,
    /// CBOR: bytes after the first data item.
    CborTrailing,
    /// An item body or manifest whose CBOR does not have the shape of
    /// the item body schema (a missing or mistyped field).
    ItemBody,
    /// Export file header, or the layout of the file around it (a file too
    /// short to hold the wrapped content key and a body).
    ExportHeader,
    /// TLV encoding.
    Tlv,
    /// Checkpoint entries.
    Entries,
    /// Recovery or secret key code: wrong prefix or a letter outside the
    /// alphabet.
    Code,
    /// The pinned record: a value out of range or a record that would grow
    /// without bound.
    PinnedRecord,
    /// A stored rollback memory (`SyncMemory`) that `to_bytes` would not
    /// have written.
    SyncMemory,
    /// An OPAQUE message from the server that has the wrong length or holds
    /// something that is not a group element or key. Only the structure is
    /// reported: a message that parses but does not authenticate is
    /// [`Error::Decrypt`].
    OpaqueMessage,
    /// An `otpauth://` address or a TOTP setting: wrong scheme or type, an
    /// unknown or repeated parameter, bad base32, a value out of range.
    Otpauth,
    /// An origin that is not one a passkey may be used from: not `https` (or
    /// `http://localhost`), an IP host, an opaque origin, or not valid.
    Origin,
    /// An RP ID that the origin may not use: not the host or a suffix of it,
    /// a public suffix, or not a valid domain.
    RpId,
    /// A WebAuthn request that is wrong in itself (user handle length,
    /// `evalByCredential` naming a credential that is not allowed).
    WebauthnOptions,
    /// The setup QR payload of the emergency sheet, or a field that goes into
    /// it.
    SetupQr,
    /// The public part of a user's keys (delivery 2): a `key_generation`
    /// outside 1 to 2^32 - 1.
    UserKeys,
    /// The CBOR of a contact book (delivery 2, Fase 1 Appendix B) that does
    /// not have its shape or breaks its limits.
    ContactBook,
    /// The CBOR of a device's sharing record (delivery 2, Fase 1 § 4.5) that
    /// does not have its shape.
    SharingRecord,
}

/// Why a checkpoint did not verify.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointFailure {
    /// The checkpoint MAC is wrong.
    BadMac,
    /// The digest does not match the entries.
    BadDigest,
    /// An entry in the checkpoint is missing from the server's rows.
    HiddenOrRolledBack,
    /// A row has a lower `rev` than the checkpoint records.
    LowerRev,
    /// A row has the same `rev` but a different hash.
    SameRevDifferentHash,
    /// A live row is older than a tombstone.
    LiveBehindTombstone,
    /// The checkpoint's `seq` is above the server's top `seq`.
    SeqAboveTop,
    /// At the top `seq` the recomputed digest differs.
    TopDigestMismatch,
    /// The server's highest `seq` is below the highest this device has seen
    /// (Fase 1 § 8.6, "Lokalt minne").
    RememberedTopSeq,
    /// The checkpoint's `seq` is below the highest verified checkpoint this
    /// device remembers.
    RememberedCheckpointSeq,
    /// A row has a lower `rev` than the highest this device has seen for the
    /// item.
    RememberedRev,
}

/// Why the server's list of unlock methods does not match the manifest.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodListFailure {
    /// The server lists a method that the manifest does not (or lists one
    /// id twice).
    Unknown,
    /// The server lists a method of the manifest with another type or
    /// another `kek_generation`.
    Changed,
    /// The manifest lists a method that the server does not.
    Missing,
}

/// Which pinned value a server or record contradicted. Spec: Fase 1 § 4.2
/// ("Pinning og SK-bit") and § 4.3 (the client remembers the highest
/// `kek_generation` and `vk_epoch` and rejects lower ones).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedField {
    /// The server address differs from the pinned one.
    ServerUrl,
    /// The account differs from the pinned one.
    AccountId,
    /// The vault differs from the pinned one.
    VaultId,
    /// A wrap has a lower `kek_generation` than the highest seen.
    KekGeneration,
    /// The vault context has a lower `vk_epoch` than the highest seen.
    VkEpoch,
    /// A server unlock shows a higher `vk_epoch` than the highest seen. Only
    /// a full rekey raises the epoch, and its proof (signed with the previous
    /// `sk_a`) is not checked yet, so a device does not follow it.
    EpochAhead,
    /// The secret key (SK) bit differs from the pinned one.
    SkBit,
    /// The OPAQUE server public key differs from the pinned one, or is
    /// missing.
    ServerKey,
    /// The vault's authentication public key `pk_a` differs from the pinned
    /// one within the same `vk_epoch`.
    AuthKey,
}

/// The error type of the whole crate.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Every authentication failure, without a cause.
    Decrypt,
    /// Argon2id parameters outside the floor and ceiling.
    KdfOutOfRange,
    /// Unknown KSF profile.
    KdfProfileUnknown,
    /// KSF profile below the pinned one.
    KdfProfileDowngrade,
    /// Argon2id could not allocate its memory.
    KdfOutOfMemory,
    /// Rejected input (master password rules, UTF-8, length, characters).
    InvalidInput(InputError),
    /// Malformed envelope, CBOR, export header, TLV or entries.
    Malformed(MalformedKind),
    /// Larger than the allowed size.
    TooLarge,
    /// The item has a newer schema and is read-only.
    ReadOnlySchema,
    /// A tombstone failed verification.
    TombstoneInvalid,
    /// Checkpoint verification failed.
    Checkpoint(CheckpointFailure),
    /// The server's list of unlock methods does not match the manifest.
    MethodList(MethodListFailure),
    /// Recovery or secret key checksum error.
    Checksum,
    /// Recovery or secret key is valid but not in canonical form.
    NonCanonical,
    /// Passkey: user verification missing, cancelled or no match (same value).
    NotAllowed,
    /// Passkey `create`: a credential in `excludeCredentials` is already
    /// stored for this RP (WebAuthn `InvalidStateError`).
    InvalidState,
    /// Not supported by this build or version.
    Unsupported,
    /// A value pinned on this device was contradicted. A hard error with a
    /// loud warning, never reported as a wrong password (Fase 1 § 4.2).
    Pinned(PinnedField),
    /// A wrap or manifest entry the server holds is at the largest
    /// `kek_generation`, so no later generation exists for a new wrap.
    GenerationExhausted,
    /// The folder names of an item break a rule.
    Folder(FolderError),
    /// The options of the password or passphrase generator are out of range.
    GeneratorOptions,
    /// The server's rule does not allow a PIN at all.
    PinNotAllowed,
    /// The name of a passkey method breaks a rule.
    MethodName(MethodNameError),
    /// The contact book is full: a 101st contact, a 1 001st floor, or a book
    /// whose CBOR would not fit the padded body any more (Fase 1 § 4.5,
    /// Appendix B).
    ContactsFull,
    /// The server shows a contact's keys at a lower `key_generation` than
    /// this device pinned (in the contact book or the sharing record), or
    /// other keys at the pinned generation: an attack, never a change. Only a
    /// removal and a new comparison of all 30 digits confirm them again
    /// (Fase 1 § 4.5).
    ContactKeyOlder,
    /// The server shows the user's own keys at a lower `key_generation` than
    /// this device pinned, other keys at the pinned generation, or none at
    /// all, inside the restore epoch of the pin: an attack or a denial, never
    /// a reason to make or rotate keys (Fase 1 § 4.5).
    UserKeysOlder,
    /// The server shows a contact book at a lower `rev` than this device has
    /// opened, inside the restore epoch of that floor (Fase 1 § 4.5).
    ContactsOlder,
    /// An item key would be sealed to an account that is not in the contact
    /// book: the user has not compared its sharing code (Fase 1 § 4.4).
    ContactUnverified,
    /// An item key would be sealed to a contact whose keys have changed since
    /// they were confirmed (Fase 1 § 4.4, § 4.5).
    ContactKeyChanged,
    /// A share comes from an account that is not in the contact book: it
    /// waits under Sharing until the sharer is confirmed (Fase 1 § 4.4,
    /// § 8.9).
    ShareUnverified,
    /// A share comes from a contact whose keys have changed since they were
    /// confirmed: sharing stops both ways until they are confirmed again
    /// (Fase 1 § 4.5).
    ShareKeyChanged,
    /// A row of a shared item carries no signature of the sharer (Fase 1
    /// § 4.4, "The sharer signs every shared row").
    SharedRowUnsigned,
    /// A row of a shared item whose signature does not verify under the
    /// sharer's pinned key, or that is under another item key than the
    /// grant's (`ik_commit`) (Fase 1 § 4.4).
    SharedRowInvalid,
    /// A row of a shared item below the recipient's floor for it (Fase 1
    /// § 8.9, "The floor").
    SharedRevLower,
}

impl Error {
    /// Every error value, one per code. Keep in sync with `code()` and with
    /// `vectors/ERRORS.md`; a test checks all three.
    pub const ALL: &'static [Error] = &[
        Error::Decrypt,
        Error::KdfOutOfRange,
        Error::KdfProfileUnknown,
        Error::KdfProfileDowngrade,
        Error::KdfOutOfMemory,
        Error::InvalidInput(InputError::TooShort),
        Error::InvalidInput(InputError::TooLong),
        Error::InvalidInput(InputError::NotUtf8),
        Error::InvalidInput(InputError::ForbiddenCharacter),
        Error::InvalidInput(InputError::SameAsMasterPassword),
        Error::InvalidInput(InputError::SecretKeyMismatch),
        Error::InvalidInput(InputError::AllZero),
        Error::InvalidInput(InputError::LastMethod),
        Error::InvalidInput(InputError::OtherAccount),
        Error::Malformed(MalformedKind::Envelope),
        Error::Malformed(MalformedKind::Cbor),
        Error::Malformed(MalformedKind::CborDuplicateKey),
        Error::Malformed(MalformedKind::CborIndefinite),
        Error::Malformed(MalformedKind::CborTag),
        Error::Malformed(MalformedKind::CborDepth),
        Error::Malformed(MalformedKind::CborCount),
        Error::Malformed(MalformedKind::CborSize),
        Error::Malformed(MalformedKind::CborKeyType),
        Error::Malformed(MalformedKind::CborSimple),
        Error::Malformed(MalformedKind::CborInt),
        Error::Malformed(MalformedKind::CborTrailing),
        Error::Malformed(MalformedKind::ItemBody),
        Error::Malformed(MalformedKind::ExportHeader),
        Error::Malformed(MalformedKind::Tlv),
        Error::Malformed(MalformedKind::Entries),
        Error::Malformed(MalformedKind::Code),
        Error::Malformed(MalformedKind::PinnedRecord),
        Error::Malformed(MalformedKind::SyncMemory),
        Error::Malformed(MalformedKind::OpaqueMessage),
        Error::Malformed(MalformedKind::Otpauth),
        Error::Malformed(MalformedKind::Origin),
        Error::Malformed(MalformedKind::RpId),
        Error::Malformed(MalformedKind::WebauthnOptions),
        Error::Malformed(MalformedKind::SetupQr),
        Error::Malformed(MalformedKind::UserKeys),
        Error::Malformed(MalformedKind::ContactBook),
        Error::Malformed(MalformedKind::SharingRecord),
        Error::TooLarge,
        Error::ReadOnlySchema,
        Error::TombstoneInvalid,
        Error::Checkpoint(CheckpointFailure::BadMac),
        Error::Checkpoint(CheckpointFailure::BadDigest),
        Error::Checkpoint(CheckpointFailure::HiddenOrRolledBack),
        Error::Checkpoint(CheckpointFailure::LowerRev),
        Error::Checkpoint(CheckpointFailure::SameRevDifferentHash),
        Error::Checkpoint(CheckpointFailure::LiveBehindTombstone),
        Error::Checkpoint(CheckpointFailure::SeqAboveTop),
        Error::Checkpoint(CheckpointFailure::TopDigestMismatch),
        Error::Checkpoint(CheckpointFailure::RememberedTopSeq),
        Error::Checkpoint(CheckpointFailure::RememberedCheckpointSeq),
        Error::Checkpoint(CheckpointFailure::RememberedRev),
        Error::MethodList(MethodListFailure::Unknown),
        Error::MethodList(MethodListFailure::Changed),
        Error::MethodList(MethodListFailure::Missing),
        Error::Checksum,
        Error::NonCanonical,
        Error::NotAllowed,
        Error::InvalidState,
        Error::Unsupported,
        Error::Pinned(PinnedField::ServerUrl),
        Error::Pinned(PinnedField::AccountId),
        Error::Pinned(PinnedField::VaultId),
        Error::Pinned(PinnedField::KekGeneration),
        Error::Pinned(PinnedField::VkEpoch),
        Error::Pinned(PinnedField::EpochAhead),
        Error::Pinned(PinnedField::SkBit),
        Error::Pinned(PinnedField::ServerKey),
        Error::Pinned(PinnedField::AuthKey),
        Error::GenerationExhausted,
        Error::Folder(FolderError::Empty),
        Error::Folder(FolderError::TooLong),
        Error::Folder(FolderError::BadCharacter),
        Error::Folder(FolderError::TooMany),
        Error::Folder(FolderError::Duplicate),
        Error::GeneratorOptions,
        Error::PinNotAllowed,
        Error::MethodName(MethodNameError::Empty),
        Error::MethodName(MethodNameError::TooLong),
        Error::MethodName(MethodNameError::BadCharacter),
        Error::ContactsFull,
        Error::ContactKeyOlder,
        Error::UserKeysOlder,
        Error::ContactsOlder,
        Error::ContactUnverified,
        Error::ContactKeyChanged,
        Error::ShareUnverified,
        Error::ShareKeyChanged,
        Error::SharedRowUnsigned,
        Error::SharedRowInvalid,
        Error::SharedRevLower,
    ];

    /// The stable, data-free code that test vectors and bindings use.
    pub const fn code(&self) -> &'static str {
        match self {
            Error::Decrypt => "decrypt",
            Error::KdfOutOfRange => "kdf_out_of_range",
            Error::KdfProfileUnknown => "kdf_profile_unknown",
            Error::KdfProfileDowngrade => "kdf_profile_downgrade",
            Error::KdfOutOfMemory => "kdf_out_of_memory",
            Error::InvalidInput(kind) => match kind {
                InputError::TooShort => "input_too_short",
                InputError::TooLong => "input_too_long",
                InputError::NotUtf8 => "input_not_utf8",
                InputError::ForbiddenCharacter => "input_forbidden_character",
                InputError::SameAsMasterPassword => "input_same_as_master_password",
                InputError::SecretKeyMismatch => "input_secret_key_mismatch",
                InputError::AllZero => "input_all_zero",
                InputError::LastMethod => "input_last_method",
                InputError::OtherAccount => "input_other_account",
            },
            Error::Malformed(kind) => match kind {
                MalformedKind::Envelope => "malformed_envelope",
                MalformedKind::Cbor => "malformed_cbor",
                MalformedKind::CborDuplicateKey => "malformed_cbor_duplicate_key",
                MalformedKind::CborIndefinite => "malformed_cbor_indefinite",
                MalformedKind::CborTag => "malformed_cbor_tag",
                MalformedKind::CborDepth => "malformed_cbor_depth",
                MalformedKind::CborCount => "malformed_cbor_count",
                MalformedKind::CborSize => "malformed_cbor_size",
                MalformedKind::CborKeyType => "malformed_cbor_key_type",
                MalformedKind::CborSimple => "malformed_cbor_simple",
                MalformedKind::CborInt => "malformed_cbor_int",
                MalformedKind::CborTrailing => "malformed_cbor_trailing",
                MalformedKind::ItemBody => "malformed_item_body",
                MalformedKind::ExportHeader => "malformed_export_header",
                MalformedKind::Tlv => "malformed_tlv",
                MalformedKind::Entries => "malformed_entries",
                MalformedKind::Code => "malformed_code",
                MalformedKind::PinnedRecord => "malformed_pinned_record",
                MalformedKind::SyncMemory => "malformed_sync_memory",
                MalformedKind::OpaqueMessage => "malformed_opaque_message",
                MalformedKind::Otpauth => "malformed_otpauth",
                MalformedKind::Origin => "malformed_origin",
                MalformedKind::RpId => "malformed_rp_id",
                MalformedKind::WebauthnOptions => "malformed_webauthn_options",
                MalformedKind::SetupQr => "malformed_setup_qr",
                MalformedKind::UserKeys => "malformed_user_keys",
                MalformedKind::ContactBook => "malformed_contact_book",
                MalformedKind::SharingRecord => "malformed_sharing_record",
            },
            Error::TooLarge => "too_large",
            Error::ReadOnlySchema => "read_only_schema",
            Error::TombstoneInvalid => "tombstone_invalid",
            Error::Checkpoint(kind) => match kind {
                CheckpointFailure::BadMac => "checkpoint_bad_mac",
                CheckpointFailure::BadDigest => "checkpoint_bad_digest",
                CheckpointFailure::HiddenOrRolledBack => "checkpoint_hidden_or_rolled_back",
                CheckpointFailure::LowerRev => "checkpoint_lower_rev",
                CheckpointFailure::SameRevDifferentHash => "checkpoint_same_rev_different_hash",
                CheckpointFailure::LiveBehindTombstone => "checkpoint_live_behind_tombstone",
                CheckpointFailure::SeqAboveTop => "checkpoint_seq_above_top",
                CheckpointFailure::TopDigestMismatch => "checkpoint_top_digest_mismatch",
                CheckpointFailure::RememberedTopSeq => "checkpoint_top_seq_below_remembered",
                CheckpointFailure::RememberedCheckpointSeq => "checkpoint_seq_below_remembered",
                CheckpointFailure::RememberedRev => "checkpoint_rev_below_remembered",
            },
            Error::MethodList(kind) => match kind {
                MethodListFailure::Unknown => "method_list_unknown",
                MethodListFailure::Changed => "method_list_changed",
                MethodListFailure::Missing => "method_list_missing",
            },
            Error::Checksum => "checksum",
            Error::NonCanonical => "non_canonical",
            Error::NotAllowed => "not_allowed",
            Error::InvalidState => "invalid_state",
            Error::Unsupported => "unsupported",
            Error::Pinned(field) => match field {
                PinnedField::ServerUrl => "pinned_server_url",
                PinnedField::AccountId => "pinned_account_id",
                PinnedField::VaultId => "pinned_vault_id",
                PinnedField::KekGeneration => "pinned_kek_generation",
                PinnedField::VkEpoch => "pinned_vk_epoch",
                PinnedField::EpochAhead => "pinned_epoch_ahead",
                PinnedField::SkBit => "pinned_sk_bit",
                PinnedField::ServerKey => "pinned_server_key",
                PinnedField::AuthKey => "pinned_auth_key",
            },
            Error::GenerationExhausted => "generation_exhausted",
            Error::Folder(kind) => match kind {
                FolderError::Empty => "folder_empty",
                FolderError::TooLong => "folder_too_long",
                FolderError::BadCharacter => "folder_bad_character",
                FolderError::TooMany => "folder_too_many",
                FolderError::Duplicate => "folder_duplicate",
            },
            Error::GeneratorOptions => "generator_options",
            Error::PinNotAllowed => "pin_not_allowed",
            Error::MethodName(kind) => match kind {
                MethodNameError::Empty => "method_name_empty",
                MethodNameError::TooLong => "method_name_too_long",
                MethodNameError::BadCharacter => "method_name_bad_character",
            },
            Error::ContactsFull => "contacts_full",
            Error::ContactKeyOlder => "contact_key_older",
            Error::UserKeysOlder => "user_keys_older",
            Error::ContactsOlder => "contacts_older",
            Error::ContactUnverified => "contact_unverified",
            Error::ContactKeyChanged => "contact_key_changed",
            Error::ShareUnverified => "share_unverified",
            Error::ShareKeyChanged => "share_key_changed",
            Error::SharedRowUnsigned => "shared_row_unsigned",
            Error::SharedRowInvalid => "shared_row_invalid",
            Error::SharedRevLower => "shared_rev_lower",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl core::error::Error for Error {}
