//! Sharing single items with another account (delivery 2): the user keys,
//! the sharing code, the contact book, the device's sharing record, and the
//! shares themselves.
//!
//! Spec: Fase 1 § 4.5 ("A key pair per user" to "The device's sharing
//! record"), § 3 and § 3.1 (X25519 and HPKE from the `hpke` crate, suite 1,
//! the five TLV tags of delivery 2), § 8.8 ("Sharing") and Appendix B
//! (the contact book's CBOR).
//!
//! * [`user_keys`]: two random seeds per account, sealed under VK
//!   (`keys_wrap`), the Ed25519 key `pk_s` that signs and the X25519 key
//!   `pk_x` (HPKE `DeriveKeyPair`) that wraps, the self-signature, and the
//!   own-key pin of a device.
//! * [`code`]: the fingerprint and the 30-digit sharing code.
//! * [`contacts`]: the contact book under `K_contacts`, with the floors of
//!   what the account received and the account's own shares.
//! * [`record`]: the device's sharing record under `K_record`, with the pins
//!   of the own keys, of each contact and of the book.
//! * [`share`]: the sharer's side: IK sealed to a confirmed recipient with
//!   HPKE (`ik_seal`, `grant_sig`), the row signature with `ik_commit`, and
//!   the re-key of a stop.
//! * [`open`]: the recipient's side and the server's checks: the grant, the
//!   item key, the row signature, the floor and the body.
//!
//! Only IK crosses to another account. Nothing here carries VK, `K_head`,
//! `K_del`, `K_meta`, a seed or the IK of another item to another account.

pub mod code;
pub mod contacts;
pub mod open;
pub mod record;
pub mod share;
pub mod user_keys;

pub use code::{CODE_GROUP_DIGITS, CODE_GROUPS, sharing_code, user_key_fingerprint};
pub use contacts::{
    CONTACTS_SCHEMA, Contact, ContactBook, ContactState, MAX_CONTACTS, MAX_CONTACTS_BLOB,
    MAX_EMAIL_BYTES, MAX_FLOORS, MAX_OWN_SHARES, MAX_SHARES_PER_ITEM, OwnShare, SharerFloors,
    open_contacts, seal_contacts,
};
pub use open::{
    OpenedShare, SharedFloor, SharedRow, decrypt_shared_item, open_share, verify_grant,
    verify_shared_row,
};
pub use record::{
    BookFloor, FLOORS_PER_CONTACT, RECORD_SCHEMA, RecipientFloor, RecordItem, SharingRecord,
    open_sharing_record, seal_sharing_record,
};
pub use share::{
    IK_COMMIT_LEN, IK_SEAL_LEN, ItemRow, RemainingShare, ShareGrant, ShareRekey, SharerKeys,
    SignedRow, ik_commit, rekey_shared_item, reseal_with_new_ik, seal_share, sign_shared_row,
};
pub use user_keys::{
    FIRST_KEY_GENERATION, KEYS_WRAP_LEN, MAX_KEY_GENERATION, OwnKeysAction, OwnKeysPin, PinnedKeys,
    SEED_LEN, SealedUserKeys, UserKeys, UserKeysPublic, new_user_keys, open_user_keys,
    own_keys_action, verify_user_keys_public,
};
