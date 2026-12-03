//! Crypto core of Faithful Ferret, a self-hosted zero-knowledge password
//! manager.
//!
//! The core is written in safe Rust, takes all randomness from a
//! [`SecureRng`], and reports failures as stable [`Error`] codes. Nothing in
//! this crate does I/O.
//!
//! # Features
//!
//! * `test-support` (off by default, never part of a release): a replaying
//!   RNG, a deterministic test RNG and the test-vector loader and runner in
//!   `testing` (documented with the feature on).
//! * `server-suite` (off by default, never enabled by the WASM package): the
//!   OPAQUE cipher suite, the `rand 0.8` adapter and the message lengths, as
//!   `opaque::server_suite`, for a server built on this crate.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
// Unit tests inside the crate may use the panicking helpers; the rules above
// are for production code.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::arithmetic_side_effects
    )
)]

pub mod account;
pub mod cbor;
pub mod codes;
pub mod envelope;
pub mod error;
pub mod export;
pub mod generator;
pub mod ids;
pub mod integrity;
pub mod item;
pub mod keys;
pub mod ksf_profile;
pub mod methods;
pub mod opaque;
pub mod passkey;
pub mod pin_profile;
pub mod pinning;
pub mod prim;
pub mod rng;
pub mod secret;
pub mod sharing;
pub mod sheet;
pub mod sync_memory;
#[cfg(feature = "test-support")]
pub mod testing;
pub mod text;
pub mod tlv;
pub mod totp;
pub mod wrap;

pub use account::{
    FIRST_EPOCH, FIRST_GENERATION, FIRST_MANIFEST_REV, FIRST_SEQ, ManifestRow, NewAccount,
    NewAccountIds, NewPassword, PasswordChange, Recovered, RecoveryInput, RenewedRecovery,
    change_password, create_account, recover, renew_recovery, renew_recovery_after_restore,
    verify_recovery_setup, verify_secret_key_entry,
};
pub use codes::{decode_recovery_key, decode_secret_key, encode_recovery_key, encode_secret_key};
pub use envelope::{
    SealedItem, decrypt_item, decrypt_manifest, encrypt_item, encrypt_manifest, item_tag,
    parse_envelope, verify_item_tag,
};
pub use error::{
    CheckpointFailure, Error, FolderError, InputError, MalformedKind, MethodListFailure,
    MethodNameError, PinnedField,
};
pub use export::{
    EXPORT_KDF, ExportDraft, ExportHeader, ExportItem, PlainExportOptions, export_begin,
    export_encrypt, export_plain_csv, export_plain_json, export_wrap_key, import_decrypt,
    import_decrypt_with_key, import_prepare, parse_export_header,
};
pub use generator::{
    Generated, PassphraseOptions, PasswordOptions, generate_passphrase, generate_password,
};
pub use ids::{AccountId, ItemId, MethodId, ShareId, VaultId};
pub use integrity::{
    AuthOp, AuthPublicKey, Checkpoint, CheckpointEntry, MutationOp, RecoveryPublicKey, RekeyBundle,
    RekeyInput, RekeyItem, RekeyTombstone, RowState, ServerRow, Tombstone, auth_sign,
    make_checkpoint, make_tombstone, recovery_sign, verify_auth_proof, verify_checkpoint,
    verify_recovery_proof, verify_tombstone,
};
pub use item::{
    DecodedItem, DisplayHost, Field, FieldKind, ItemBody, ItemType, Manifest, ManifestEntry,
    PageOrigin, Passkey, PasswordHistoryEntry, Totp, UrlEntry, UrlMatch, UrlMatchResult,
    display_host, page_origin, same_site, url_match,
};
pub use keys::{UnlockedVault, VaultContext, pin_extension_key, recovery_public_key};
pub use ksf_profile::KsfProfile;
pub use methods::{
    CurrentManifest, MAX_METHOD_NAME_CHARS, MethodChange, PasskeyMeta, PrfMethod, ServerMethod,
    check_server_methods, manifest_add_method, manifest_remove_method, normalize_method_name,
};
pub use opaque::{
    LoginFinished, LoginState, OPAQUE_CONTEXT, PinState, RegistrationFinished, RegistrationState,
    opaque_login_finish, opaque_login_start, opaque_register_finish, opaque_register_start,
};
pub use passkey::{
    CallerContext, CanonicalOrigin, CreateRequest, CreatedPasskey, ExistingCredential, GetRequest,
    ImportKey, ImportNotes, ImportPrf, ImportedPasskeyInput, PasskeyRecord, PasskeySite, RpId,
    StoredPasskeyRef, UserVerification, UvOutcome, canonical_origin, canonical_rp_id,
    passkey_candidates, passkey_candidates_for, passkey_create, passkey_get, passkey_import,
    passkey_site, prf_output, seal_passkey_item, validate_rp_id,
};
pub use pin_profile::{
    PIN_OFFLINE_GUESSES_PER_SECOND, PIN_PROFILE_1_PARAMS, PIN_PROFILE_MIN, PinProfile,
};
pub use pinning::{MethodFloor, MethodKey, MethodManifestView, Pinned, ServerView};
pub use prim::{KDF_CEIL, KDF_FLOOR, KdfParams, check_kdf_params};
pub use rng::{OsRng, SecureRng};
pub use secret::{
    AuthSeed, ExportContentKey, ExportKey, ExportWrapKey, ItemKey, KContacts, KDel, KHead, KMeta,
    KRecord, Kek, KekDevPin, PrfOutput, PrfSeed, RecoveryKey, SecretKey, VaultKey,
};
pub use sheet::{
    AccessPage, EmergencySheet, RecoveryPage, SETUP_QR_PREFIX, ServerAddress, SetupQr,
    account_id_text, emergency_sheet, parse_server_address, parse_setup_qr, setup_qr_payload,
};
pub use sync_memory::{MAX_TRACKED_ITEMS, RollbackMemory, SYNC_MEMORY_VERSION, SyncMemory};
#[cfg(feature = "test-support")]
pub use testing::{ReplayRng, TestRng};
pub use text::{
    ExportPassword, MasterPassword, MpPolicy, OpaqueInput, PIN_FLOOR, PIN_MAX_BYTES,
    PIN_MAX_SCALARS, Pin, PinRule, pin_meets_rule,
};
pub use tlv::Tlv;
pub use totp::{
    TotpAlgorithm, TotpParams, TotpSecret, parse_otpauth, totp_code, totp_seconds_left,
};
pub use wrap::{Method, WrapRecord, prf_salt_new, unwrap_vk, wrap_vk};
