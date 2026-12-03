//! Sharing single items with another account (delivery 2): the user keys,
//! the contact book, the device's sharing record, the shares a person makes
//! and the shares that person opens.
//!
//! Spec: Fase 1 § 4.4, § 4.5 and § 8.9. Everything secret stays here: the
//! seeds of the user keys and the item key of an opened share never leave
//! WASM, and no reply carries VK, `K_contacts`, `K_record`, a seed, a private
//! key or an item key. What leaves is public (keys, signatures, the sharing
//! code, e-mails of contacts) or sealed (`keys_wrap` under VK, the contact
//! book under `K_contacts`, the record under `K_record`, `ik_seal` to the
//! recipient).
//!
//! The order of the calls:
//!
//! ```text
//! after unlock:  sharing_record_open(stored | null, restore_epoch)
//!                user_keys_action(keys/self | null)
//!                  open   -> user_keys_open(keys/self)            -> { code }
//!                  create / rotate_forward
//!                         -> user_keys_new(keys/self | null)      -> upload (PUT keys/self)
//!                            user_keys_commit() after 200/201     -> { code }
//!                contacts_open(rev, blob | null)
//! confirm:       contact_candidate(public, email) -> { code, state, pending }
//!                contact_confirm(pending, now_ms, active | null) -> { rev, blob }   (PUT the book)
//! restored:      contacts_rebase(own_rev, own_blob) -> { rev, blob }       (the newer copy goes up again)
//!                contacts_commit(rev) after the server took it, else contacts_rollback()
//! share:         share_seal(handle, recipient, share_id, ik_commit | null)
//!                  -> PUT the book it gives, then POST shares
//! after an edit: row_sign(handle, ik_commit | null)             (PUT row-sig)
//! stop, re-key:  rekey_item(handle, remaining, after_restore, keep | null)
//!                  -> PUT the book it gives (if any), then POST stop
//! receive:       share_open(grant, sharer) -> share
//!                open_shared_item(share, row, device_floor) -> handle
//!                contacts_floor(share, rev) -> { rev, blob } | null
//!                share_close(share)
//! keep:          sharing_record_seal() -> blob (store it at rest)
//! ```
//!
//! Every change of the contact book is made as the next revision and kept
//! aside until the caller says the server has it (`contacts_commit`) or not
//! (`contacts_rollback`): the book in WASM is always one the server holds.
//! On a `409` the caller opens the current book and makes its change again.
//!
//! An item another account shared with this one is never written: every
//! write of it is `shared_read_only`.

use crate::convert::{
    ANY, Shape, Shaped, arr, b16, b32, b64, bytes, from_js, from_js_list, js_time, js_u64, opt_b64,
    to_js,
};
use crate::error::{Fail, Res, run};
use crate::vault::{Inner, MAX_OPEN, OpenItem, Vault};
use ferret_core::sharing::{
    ContactBook, ContactState, FLOORS_PER_CONTACT, ItemRow, OpenedShare, OwnKeysAction, OwnShare,
    PinnedKeys, RemainingShare, SealedUserKeys, ShareGrant, SharedFloor, SharedRow, SharerKeys,
    SharingRecord, UserKeys, UserKeysPublic, decrypt_shared_item, new_user_keys, open_contacts,
    open_share, open_sharing_record, rekey_shared_item, seal_contacts, seal_share,
    seal_sharing_record, sharing_code, sign_shared_row,
};
use ferret_core::{AccountId, Error, ItemId, OsRng, ShareId, UnlockedVault, VaultId};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;

/// The most opened shares (the inbox lists at most 1 000).
const MAX_SHARES: usize = 1_000;
/// The most contacts waiting for a confirmation.
const MAX_CANDIDATES: usize = 16;

/// The account's own user keys with what the server holds of them.
pub(crate) struct HeldKeys {
    keys: UserKeys,
    sealed: SealedUserKeys,
}

impl HeldKeys {
    /// The keys with their public part, as the sharer's calls take them.
    fn sharer(&self) -> SharerKeys<'_> {
        SharerKeys {
            keys: &self.keys,
            public: &self.sealed.public,
        }
    }
}

/// A contact shown for a comparison, waiting for `contact_confirm`.
struct Candidate {
    public: UserKeysPublic,
    email: String,
}

/// The next revision of the contact book, made but not yet taken by the
/// server.
struct PendingBook {
    rev: u64,
    book: ContactBook,
    /// The keys a confirmation pins in the record once the server has it.
    confirmed: Option<PinnedKeys>,
    /// The account a removal forgets in the record (its pin) once the server
    /// has the book without it.
    removed: Option<AccountId>,
    /// The removal is the user's, to make room: the record lets go of the
    /// floors of the person's shares too.
    free_room: bool,
}

/// The contact book the server holds, opened.
struct Book {
    rev: u64,
    book: ContactBook,
    pending: Option<PendingBook>,
}

/// Everything of sharing that an unlocked vault holds. `lock()` drops it
/// with the vault: the seeds and every item key are wiped.
pub(crate) struct Sharing {
    /// The device's sharing record, once `sharing_record_open` has run.
    record: Option<SharingRecord>,
    /// The restore epoch the device has accepted.
    restore_epoch: u64,
    keys: Option<HeldKeys>,
    /// Keys made by `user_keys_new` or `user_keys_rotate`, until the server
    /// has taken them (`user_keys_commit`).
    pending_keys: Option<HeldKeys>,
    book: Option<Book>,
    candidates: BTreeMap<u32, Candidate>,
    shares: BTreeMap<u32, OpenedShare>,
    next: u32,
}

impl Sharing {
    pub(crate) fn new() -> Self {
        let mut start = [0u8; 4];
        ferret_core::SecureRng::fill(&mut OsRng, &mut start);
        Self {
            record: None,
            restore_epoch: 0,
            keys: None,
            pending_keys: None,
            book: None,
            candidates: BTreeMap::new(),
            shares: BTreeMap::new(),
            next: u32::from_le_bytes(start),
        }
    }

    /// Whether an opened share is of the item with this id.
    pub(crate) fn holds_shared_item(&self, id: &ItemId) -> bool {
        self.shares.values().any(|s| s.item_id() == *id)
    }

    /// What a rekey carries over: the record and the book, to be sealed again
    /// under the new vault key. Keys, shares and anything pending go.
    pub(crate) fn after_rekey(&mut self) {
        self.keys = None;
        self.pending_keys = None;
        self.candidates.clear();
        self.shares.clear();
        if let Some(book) = self.book.as_mut() {
            book.pending = None;
        }
    }

    /// The sealed own keys this vault holds (opened or waiting), for the
    /// rekey's guard.
    pub(crate) fn sealed_keys(&self) -> Option<&SealedUserKeys> {
        self.keys
            .as_ref()
            .or(self.pending_keys.as_ref())
            .map(|k| &k.sealed)
    }

    /// The opened record, for the rekey's guard.
    pub(crate) fn record(&self) -> Option<&SharingRecord> {
        self.record.as_ref()
    }

    fn record_ref(&self) -> Res<&SharingRecord> {
        self.record.as_ref().ok_or(Error::InvalidState.into())
    }

    fn record_mut(&mut self) -> Res<&mut SharingRecord> {
        self.record.as_mut().ok_or(Error::InvalidState.into())
    }

    fn held(&self) -> Res<&HeldKeys> {
        self.keys.as_ref().ok_or(Fail::UserKeysMissing)
    }

    fn book(&self) -> Res<&Book> {
        self.book.as_ref().ok_or(Error::InvalidState.into())
    }

    fn number(&mut self) -> Res<u32> {
        for _ in 0..=MAX_SHARES.saturating_add(MAX_CANDIDATES) {
            let n = self.next;
            self.next = n.wrapping_add(1);
            if !self.shares.contains_key(&n) && !self.candidates.contains_key(&n) {
                return Ok(n);
            }
        }
        Err(Error::TooLarge.into())
    }

    /// Keeps `next` as the next revision of the book, made from the book the
    /// server holds.
    fn stage(
        &mut self,
        vault: &UnlockedVault,
        next: ContactBook,
        confirmed: Option<PinnedKeys>,
        removed: Option<AccountId>,
    ) -> Res<JsValue> {
        to_js(&self.stage_book(vault, next, confirmed, removed)?)
    }

    fn stage_book(
        &mut self,
        vault: &UnlockedVault,
        next: ContactBook,
        confirmed: Option<PinnedKeys>,
        removed: Option<AccountId>,
    ) -> Res<BookOutDto> {
        let book = self.book.as_mut().ok_or(Fail::Core(Error::InvalidState))?;
        let rev = book.rev.checked_add(1).ok_or(Fail::Core(Error::TooLarge))?;
        let blob = seal_contacts(&mut OsRng, vault, &next, rev)?;
        book.pending = Some(PendingBook {
            rev,
            book: next,
            confirmed,
            removed,
            free_room: false,
        });
        Ok(BookOutDto { rev, blob })
    }
}

/// The public part of an account's user keys as the server shows it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicDto {
    #[serde(with = "b16")]
    account_id: [u8; 16],
    key_generation: u64,
    #[serde(with = "b32")]
    sign_public: [u8; 32],
    #[serde(with = "b32")]
    seal_public: [u8; 32],
    #[serde(with = "b64")]
    self_sig: [u8; 64],
}

impl PublicDto {
    fn core(&self) -> UserKeysPublic {
        UserKeysPublic {
            account_id: AccountId::from_bytes(self.account_id),
            key_generation: self.key_generation,
            sign_public: self.sign_public,
            seal_public: self.seal_public,
            self_sig: self.self_sig,
        }
    }
}

/// The account's own keys as `GET /api/sharing/keys/self` gives them (and as
/// `user_keys_new` gives them for the upload).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealedKeysDto {
    key_generation: u64,
    #[serde(with = "b32")]
    sign_public: [u8; 32],
    #[serde(with = "b32")]
    seal_public: [u8; 32],
    #[serde(with = "b64")]
    self_sig: [u8; 64],
    #[serde(with = "bytes")]
    keys_wrap: Vec<u8>,
    vk_epoch: u64,
}

impl SealedKeysDto {
    /// The keys of the vault's own account.
    pub(crate) fn core(&self, vault: &UnlockedVault) -> Res<SealedUserKeys> {
        Ok(SealedUserKeys {
            public: UserKeysPublic {
                account_id: vault.context().account_id,
                key_generation: self.key_generation,
                sign_public: self.sign_public,
                seal_public: self.seal_public,
                self_sig: self.self_sig,
            },
            vk_epoch: self.vk_epoch,
            keys_wrap: arr(&self.keys_wrap)?,
        })
    }

    fn of(s: &SealedUserKeys) -> Self {
        Self {
            key_generation: s.public.key_generation,
            sign_public: s.public.sign_public,
            seal_public: s.public.seal_public,
            self_sig: s.public.self_sig,
            keys_wrap: s.keys_wrap.to_vec(),
            vk_epoch: s.vk_epoch,
        }
    }
}

/// `null` or the keys: the argument must be given either way.
pub(crate) fn nullable_keys<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<SealedKeysDto>, D::Error> {
    Option::<SealedKeysDto>::deserialize(d)
}

/// The shown own keys of a call that takes `null` for `404`.
fn shown_keys(vault: &UnlockedVault, shown: JsValue) -> Res<Option<SealedUserKeys>> {
    if shown.is_null() {
        return Ok(None);
    }
    Ok(Some(from_js::<SealedKeysDto>(shown)?.core(vault)?))
}

/// A grant of a share, as the inbox gives it (the recipient is the caller).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantInDto {
    #[serde(with = "b16")]
    share_id: [u8; 16],
    #[serde(with = "b16")]
    sharer_id: [u8; 16],
    #[serde(with = "b16")]
    sharer_vault_id: [u8; 16],
    #[serde(with = "b16")]
    item_id: [u8; 16],
    key_generation: u64,
    #[serde(with = "bytes")]
    ik_seal: Vec<u8>,
    #[serde(with = "b64")]
    grant_sig: [u8; 64],
}

/// One row of a shared item, as `GET /api/sharing/rows/{share_id}` gives it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedRowDto {
    rev: u64,
    #[serde(with = "bytes")]
    envelope: Vec<u8>,
    #[serde(with = "b32")]
    tag: [u8; 32],
    #[serde(with = "b32")]
    ik_commit: [u8; 32],
    #[serde(default, with = "opt_b64")]
    row_sig: Option<[u8; 64]>,
}

/// A share that stays after a stop or a re-key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemainingDto {
    #[serde(with = "b16")]
    share_id: [u8; 16],
    recipient: PublicDto,
}

/// A new grant of `rekey_item` (the share names its recipient).
#[derive(Serialize)]
struct GrantOutDto {
    #[serde(with = "b16")]
    share_id: [u8; 16],
    key_generation: u64,
    #[serde(with = "bytes")]
    ik_seal: Vec<u8>,
    #[serde(with = "b64")]
    grant_sig: [u8; 64],
}

impl GrantOutDto {
    fn of(g: &ShareGrant) -> Self {
        Self {
            share_id: *g.share_id.as_bytes(),
            key_generation: g.key_generation,
            ik_seal: g.ik_seal.to_vec(),
            grant_sig: g.grant_sig,
        }
    }
}

/// What `share_seal` gives: the grant and the row signature of `POST
/// /api/sharing/shares` (the caller has the ids and the generation).
#[derive(Serialize)]
struct ShareOutDto {
    #[serde(with = "bytes")]
    ik_seal: Vec<u8>,
    #[serde(with = "b64")]
    grant_sig: [u8; 64],
    rev: u64,
    #[serde(with = "b32")]
    ik_commit: [u8; 32],
    #[serde(with = "b64")]
    row_sig: [u8; 64],
    /// The book with the share recorded as the user's own, sealed as its
    /// next revision: it goes up before the share.
    book: BookOutDto,
}

/// A row signature: the body of `PUT /api/sharing/row-sig` without the id.
#[derive(Serialize)]
struct RowSigDto {
    rev: u64,
    #[serde(with = "b32")]
    ik_commit: [u8; 32],
    #[serde(with = "b64")]
    row_sig: [u8; 64],
}

#[derive(Serialize)]
struct SealedRowDto {
    rev: u64,
    #[serde(with = "bytes")]
    envelope: Vec<u8>,
    #[serde(with = "b32")]
    tag: [u8; 32],
}

/// What `rekey_item` gives: the body of `POST /api/sharing/stop` without the
/// ids, the `idem` and the shares the caller stops.
#[derive(Serialize)]
struct RekeyOutDto {
    item: SealedRowDto,
    #[serde(with = "b32")]
    ik_commit: [u8; 32],
    #[serde(with = "b64")]
    row_sig: [u8; 64],
    reseal: Vec<GrantOutDto>,
    ended: Vec<ByteId>,
    unknown: Vec<ByteId>,
    book: Option<BookOutDto>,
}

#[derive(Serialize)]
struct ByteId(#[serde(with = "b16")] [u8; 16]);

#[derive(Serialize)]
struct BookOutDto {
    rev: u64,
    #[serde(with = "bytes")]
    blob: Vec<u8>,
}

#[derive(Serialize)]
struct CodeDto {
    code: String,
}

#[derive(Serialize)]
struct ActionDto {
    /// `"create"`, `"open"` or `"rotate_forward"`.
    action: &'static str,
    /// The generation to make keys at (`null` for `"open"`).
    key_generation: Option<u64>,
}

#[derive(Serialize)]
struct ContactDto<'a> {
    #[serde(with = "b16")]
    account_id: [u8; 16],
    email: &'a str,
    key_generation: u64,
    verified_at: u64,
    code: String,
    /// Whether exactly these keys were confirmed on this device.
    here: bool,
    /// Whether the device's pin for this contact refuses the book's keys (a
    /// lower generation, or other keys at the pinned one): an attack, or a
    /// book a restore brought back. The contact is refused until a new
    /// comparison of all 30 digits: warn.
    refused: bool,
    /// The room the contact uses on this device: the floors of the
    /// contact's shares the record keeps, and the user's own shares with
    /// the contact the book holds.
    floors: usize,
    own_shares: usize,
}

#[derive(Serialize)]
struct CandidateDto {
    code: String,
    /// `"verified"`, `"changed"` or `"unknown"`.
    state: &'static str,
    pending: u32,
}

#[derive(Serialize)]
struct RecordItemDto {
    #[serde(with = "b16")]
    item_id: [u8; 16],
}

#[derive(Serialize)]
struct RecordInfoDto {
    items: Vec<RecordItemDto>,
}

/// The 30-digit code of public keys (the fingerprint has no signature in
/// it).
fn code_of(keys: &PinnedKeys) -> String {
    sharing_code(&UserKeysPublic {
        account_id: keys.account_id,
        key_generation: keys.key_generation,
        sign_public: keys.sign_public,
        seal_public: keys.seal_public,
        self_sig: [0; 64],
    })
}

/// The row of an open item of this vault, refusing a shared one.
fn own_row(item: &OpenItem) -> Res<ItemRow<'_>> {
    item.writable()?;
    Ok(ItemRow {
        item_id: item.item_id,
        rev: item.rev,
        envelope: &item.envelope,
        tag: &item.tag,
    })
}

/// Makes keys at `key_generation` and keeps them until the server has them.
fn make_keys(inner: &mut Inner, key_generation: u64) -> Res<JsValue> {
    let (keys, sealed) = new_user_keys(&mut OsRng, &inner.vault, key_generation)?;
    let out = to_js(&SealedKeysDto::of(&sealed))?;
    inner.sharing.pending_keys = Some(HeldKeys { keys, sealed });
    Ok(out)
}

/// Opens and pins the own keys the server shows; returns the own code.
fn hold_keys(inner: &mut Inner, sealed: SealedUserKeys) -> Res<JsValue> {
    let epoch = inner.sharing.restore_epoch;
    let record = inner.sharing.record_ref()?;
    let keys = record.open_own_keys(&inner.vault, &sealed, epoch)?;
    let mut next = record.clone();
    next.pin_own_keys(&sealed.public, epoch)?;
    let code = code_of(&sealed.public.pinned());
    inner.sharing.record = Some(next);
    inner.sharing.keys = Some(HeldKeys { keys, sealed });
    inner.sharing.pending_keys = None;
    to_js(&CodeDto { code })
}

/// Raises the floor of an opened share's item in `record`, within the
/// contact's budget (`contacts_full` when it does not fit).
fn raise_floor(record: &mut SharingRecord, opened: &OpenedShare, rev: u64, epoch: u64) -> Res<()> {
    let (sharer, item_id) = (opened.sharer().account_id, opened.item_id());
    if !record.has_room_for(&sharer, &item_id, FLOORS_PER_CONTACT) {
        return Err(Error::ContactsFull.into());
    }
    record.note_recipient_floor(sharer, item_id, rev, epoch);
    Ok(())
}

#[wasm_bindgen]
impl Vault {
    // ------------------------------------------------------------ record

    /// Opens the device's sharing record (`stored`, what
    /// `sharing_record_seal` gave last time) or starts an empty one
    /// (`null`: a device with no record), for the restore epoch the device
    /// has accepted. Every other sharing call needs it (`invalid_state`
    /// before). A record that does not open is `decrypt` (after a rekey this
    /// device did not see: say so, and start with `null`; never fall back
    /// silently). Opening it again with a newer epoch is how the device
    /// takes an accepted restore. Returns `{ items: [{ item_id }] }`, the
    /// items this device shared or saw in the outgoing list.
    pub fn sharing_record_open(
        &mut self,
        stored: Option<Vec<u8>>,
        restore_epoch: f64,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let epoch = js_u64(restore_epoch)?;
            let inner = self.inner_mut()?;
            let record = match stored {
                None => SharingRecord::empty(),
                Some(blob) => open_sharing_record(&inner.vault, &blob)?,
            };
            let out = to_js(&RecordInfoDto {
                items: record
                    .items()
                    .iter()
                    .map(|i| RecordItemDto {
                        item_id: *i.item_id.as_bytes(),
                    })
                    .collect(),
            })?;
            inner.sharing.record = Some(record);
            inner.sharing.restore_epoch = epoch;
            Ok(out)
        })
    }

    /// The record sealed under `K_record` for this vault, to be stored on the
    /// device in place of the old one. Call it after every call that changes
    /// the record (the own keys, a confirmation, a book, a share, a row
    /// signature, a re-key) and after `rekey_commit`.
    pub fn sharing_record_seal(&self) -> Result<Vec<u8>, JsValue> {
        run(|| {
            let inner = self.inner()?;
            Ok(seal_sharing_record(
                &mut OsRng,
                &inner.vault,
                inner.sharing.record_ref()?,
            )?)
        })
    }

    // --------------------------------------------------------- user keys

    /// What to do with the own keys the server shows (`keys/self`, or `null`
    /// for `404`), by the device's pin: `{ action: "create" | "open" |
    /// "rotate_forward", key_generation }`. Keys older than the pin, or
    /// other keys at its generation, inside the pin's restore epoch are
    /// `user_keys_older` (an attack or a denial: warn, make nothing).
    pub fn user_keys_action(&self, shown: JsValue) -> Result<JsValue, JsValue> {
        run(|| {
            let inner = self.inner()?;
            let shown = shown_keys(&inner.vault, shown)?;
            let action = inner.sharing.record_ref()?.own_keys_action(
                shown.as_ref().map(|s| &s.public),
                inner.sharing.restore_epoch,
            )?;
            to_js(&match action {
                OwnKeysAction::Create { key_generation } => ActionDto {
                    action: "create",
                    key_generation: Some(key_generation),
                },
                OwnKeysAction::Open => ActionDto {
                    action: "open",
                    key_generation: None,
                },
                OwnKeysAction::RotateForward { key_generation } => ActionDto {
                    action: "rotate_forward",
                    key_generation: Some(key_generation),
                },
            })
        })
    }

    /// Opens the own keys the server shows (`keys/self`) with the device's
    /// pin, pins them and keeps them. Returns `{ code }`, the own sharing
    /// code. Keys the pin refuses are `user_keys_older`; keys that do not
    /// open or check are `decrypt`. Store the record afterwards.
    pub fn user_keys_open(&mut self, sealed: JsValue) -> Result<JsValue, JsValue> {
        run(|| {
            let inner = self.inner_mut()?;
            let sealed = from_js::<SealedKeysDto>(sealed)?.core(&inner.vault)?;
            hold_keys(inner, sealed)
        })
    }

    /// Makes the first keys (`shown` is `null`: `404`) or rotates forward
    /// after an accepted restore, at the generation `user_keys_action` names.
    /// Keys the device should open instead are `invalid_state`. Returns the
    /// upload `{ key_generation, sign_public, seal_public, self_sig,
    /// keys_wrap, vk_epoch }` for `PUT /api/sharing/keys/self` (sign it with
    /// `auth_sign("user-keys.put", …)`); the keys are kept aside until
    /// `user_keys_commit`.
    pub fn user_keys_new(&mut self, shown: JsValue) -> Result<JsValue, JsValue> {
        run(|| {
            let inner = self.inner_mut()?;
            let shown = shown_keys(&inner.vault, shown)?;
            let action = inner.sharing.record_ref()?.own_keys_action(
                shown.as_ref().map(|s| &s.public),
                inner.sharing.restore_epoch,
            )?;
            match action {
                OwnKeysAction::Create { key_generation }
                | OwnKeysAction::RotateForward { key_generation } => {
                    make_keys(inner, key_generation)
                }
                OwnKeysAction::Open => Err(Error::InvalidState.into()),
            }
        })
    }

    /// "Replace my sharing keys": new keys at the next generation above the
    /// open ones and the pin, kept aside until `user_keys_commit`. Returns
    /// the upload as `user_keys_new` does. Without open keys,
    /// `user_keys_missing`.
    pub fn user_keys_rotate(&mut self) -> Result<JsValue, JsValue> {
        run(|| {
            let inner = self.inner_mut()?;
            let held = inner.sharing.held()?.sealed.public.key_generation;
            let pinned = inner
                .sharing
                .record_ref()?
                .own_keys()
                .map_or(0, |p| p.keys.key_generation);
            let next = held
                .max(pinned)
                .checked_add(1)
                .ok_or(Fail::Core(Error::GenerationExhausted))?;
            make_keys(inner, next)
        })
    }

    /// The server has taken the keys of `user_keys_new` or
    /// `user_keys_rotate` (`200` or `201`): they are pinned and kept. Returns
    /// `{ code }`. Store the record afterwards. Without waiting keys,
    /// `invalid_input`; a client that lost a race opens the winner's keys
    /// with `user_keys_open` instead.
    pub fn user_keys_commit(&mut self) -> Result<JsValue, JsValue> {
        run(|| {
            let inner = self.inner_mut()?;
            let epoch = inner.sharing.restore_epoch;
            let pending = inner.sharing.pending_keys.as_ref().ok_or(Fail::Input)?;
            let mut next = inner.sharing.record_ref()?.clone();
            next.pin_own_keys(&pending.sealed.public, epoch)?;
            let code = code_of(&pending.sealed.public.pinned());
            inner.sharing.record = Some(next);
            inner.sharing.keys = inner.sharing.pending_keys.take();
            to_js(&CodeDto { code })
        })
    }

    // ----------------------------------------------------------- contacts

    /// Opens the contact book the server holds at `rev` (`blob`), or starts
    /// an empty one at revision 0 (`null`: no book yet). A book below the
    /// record's floor in the same restore epoch is `contacts_older`, and so
    /// is "no book" (a `404`) on a device whose record holds a floor in that
    /// epoch: a server cannot drop the book, its contacts and its floors by
    /// hiding it. One that does not open is `decrypt`. The record notes the
    /// book and the keys of its contacts (a contact older than the device's
    /// pin stays refused); a newer book without a contact this device pinned
    /// (the user removed them on another device) drops that pin and its
    /// "confirmed here" (`SharingRecord::open_book`). Store the record
    /// afterwards. Anything kept aside is dropped.
    pub fn contacts_open(&mut self, rev: f64, blob: Option<Vec<u8>>) -> Result<(), JsValue> {
        run(|| {
            let rev = js_u64(rev)?;
            let inner = self.inner_mut()?;
            let epoch = inner.sharing.restore_epoch;
            let mut record = inner.sharing.record_ref()?.clone();
            let book = match blob {
                None if rev == 0 => {
                    record.check_book(0, epoch)?;
                    ContactBook::empty()
                }
                None => return Err(Fail::Input),
                Some(blob) => record.open_book(&inner.vault, rev, epoch, &blob)?,
            };
            inner.sharing.record = Some(record);
            inner.sharing.book = Some(Book {
                rev,
                book,
                pending: None,
            });
            Ok(())
        })
    }

    /// The contacts: `[{ account_id, email, key_generation, verified_at,
    /// code, here, refused }]`, where `here` says the keys were confirmed on
    /// this device and `refused` that the device's pin refuses them.
    pub fn contacts_list(&self) -> Result<JsValue, JsValue> {
        run(|| {
            let sharing = &self.inner()?.sharing;
            let record = sharing.record_ref()?;
            let book = &sharing.book()?.book;
            let list: Vec<ContactDto<'_>> = book
                .contacts()
                .iter()
                .map(|c| ContactDto {
                    account_id: *c.keys.account_id.as_bytes(),
                    email: &c.email,
                    key_generation: c.keys.key_generation,
                    verified_at: c.verified_at,
                    code: code_of(&c.keys),
                    here: record.confirmed_here(&c.keys),
                    refused: record
                        .contact_pin(&c.keys.account_id)
                        .is_some_and(|pin| pin.refuses(&c.keys)),
                    floors: record.recipient_floor_count(&c.keys.account_id),
                    own_shares: book
                        .own_shares()
                        .iter()
                        .filter(|s| s.recipient == c.keys.account_id)
                        .count(),
                })
                .collect();
            to_js(&list)
        })
    }

    /// The keys the server shows for an account (`{ account_id,
    /// key_generation, sign_public, seal_public, self_sig }`) and the e-mail
    /// the lookup gave: `{ code, state, pending }`, the 30-digit code to
    /// compare, `"verified"`, `"changed"` or `"unknown"`, and the number to
    /// confirm with. Keys older than the book or the device's pin are
    /// `contact_key_older` (an attack: warn, never offer to confirm); keys
    /// that do not verify are `decrypt`. At most 16 candidates wait at once:
    /// the 17th drops every earlier one, whose `pending` numbers are then
    /// `invalid_handle` (show the code again).
    pub fn contact_candidate(
        &mut self,
        public: JsValue,
        email: String,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let public = from_js::<PublicDto>(public)?.core();
            let sharing = &mut self.inner_mut()?.sharing;
            let pin = sharing
                .record_ref()?
                .contact_pin(&public.account_id)
                .copied();
            let state = match sharing.book()?.book.state_of(&public, pin.as_ref())? {
                ContactState::Verified => "verified",
                ContactState::Changed => "changed",
                ContactState::Unknown => "unknown",
            };
            if sharing.candidates.len() >= MAX_CANDIDATES {
                sharing.candidates.clear();
            }
            let pending = sharing.number()?;
            let code = code_of(&public.pinned());
            sharing
                .candidates
                .insert(pending, Candidate { public, email });
            to_js(&CandidateDto {
                code,
                state,
                pending,
            })
        })
    }

    /// The user compared all 30 digits of a candidate: the book with the
    /// contact confirmed, sealed as the next revision, `{ rev, blob }`, for
    /// `PUT /api/sharing/contacts`. It is kept aside: `contacts_commit(rev)`
    /// once the server has it, `contacts_rollback()` otherwise. A 101st
    /// contact is `contacts_full`. `active` is `null`, or the shares that
    /// are active in the inbox now (`sharer_id ‖ item_id`, 32 bytes each, one
    /// after the other; another length is `invalid_input`): then a book that
    /// does not fit drops the floors of ended shares, oldest first, until it
    /// does, and never the floor of an active share. A book that still does
    /// not fit is `contacts_full`.
    pub fn contact_confirm(
        &mut self,
        pending: u32,
        now_ms: f64,
        active: Option<Vec<u8>>,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let now = js_time(now_ms)?;
            if active.as_ref().is_some_and(|a| a.len() % 32 != 0) {
                return Err(Fail::Input);
            }
            let inner = self.inner_mut()?;
            let candidate = inner.sharing.candidates.get(&pending).ok_or(Fail::Handle)?;
            let mut next = inner.sharing.book()?.book.clone();
            match &active {
                None => next.confirm(&candidate.email, candidate.public.clone(), now)?,
                Some(active) => next.confirm_making_room(
                    &candidate.email,
                    candidate.public.clone(),
                    now,
                    |sharer, item| {
                        active.chunks(32).any(|c| {
                            c.get(..16) == Some(sharer.as_bytes().as_slice())
                                && c.get(16..) == Some(item.as_bytes().as_slice())
                        })
                    },
                )?,
            }
            let keys = candidate.public.pinned();
            let out = inner.sharing.stage(&inner.vault, next, Some(keys), None)?;
            inner.sharing.candidates.remove(&pending);
            Ok(out)
        })
    }

    /// Removes a contact: the next revision of the book, kept aside as for
    /// `contact_confirm`. Once the server has it (`contacts_commit`), the
    /// device's pin of that contact goes too (and the user's other devices
    /// drop theirs when they open that book), so a new comparison may take
    /// keys of a lower generation (an account a legitimate restore took
    /// back); the floors of their shares stay. With `free_room` (the user's
    /// own removal to make room, when the contact's budget of floors is spent
    /// or the record is full) the floors of the person's shares go too, in
    /// the book and in the record, and the user's own shares with the person
    /// leave the book. An account that is no longer
    /// in the book but that this device still pins (another device removed
    /// it, and this device carried its pin over a restore) is forgotten on
    /// this device only: nothing is staged, and the answer is `null` (store
    /// the record afterwards). Any other account is `invalid_input`.
    pub fn contact_remove(
        &mut self,
        account_id: Vec<u8>,
        free_room: bool,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let account = AccountId::from_bytes(arr(&account_id)?);
            let inner = self.inner_mut()?;
            let mut next = inner.sharing.book()?.book.clone();
            let removed = if free_room {
                next.remove_freeing_room(&account)
            } else {
                next.remove(&account)
            };
            if !removed {
                let record = inner.sharing.record_mut()?;
                if record.contact_pin(&account).is_none() {
                    return Err(Fail::Input);
                }
                record.forget_contact(&account);
                if free_room {
                    record.free_contact_floors(&account);
                }
                return Ok(JsValue::NULL);
            }
            let out = inner
                .sharing
                .stage(&inner.vault, next, None, Some(account))?;
            if let Some(pending) = inner.sharing.book.as_mut().and_then(|b| b.pending.as_mut()) {
                pending.free_room = free_room;
            }
            Ok(out)
        })
    }

    /// Raises the floor of an opened share's item in the book to `rev`, the
    /// revision just opened: the next revision of the book, `{ rev, blob }`,
    /// kept aside as for `contact_confirm`, or `null` when the book already
    /// holds that floor (or holds floors of a restore epoch this device has
    /// not accepted). A book that cannot take it is `contacts_full`: the
    /// device keeps the floor in its own store.
    pub fn contacts_floor(&mut self, share: u32, rev: f64) -> Result<JsValue, JsValue> {
        run(|| {
            let rev = js_u64(rev)?;
            let inner = self.inner_mut()?;
            let epoch = inner.sharing.restore_epoch;
            let opened = inner.sharing.shares.get(&share).ok_or(Fail::Handle)?;
            let (sharer, item) = (opened.sharer().account_id, opened.item_id());
            let current = &inner.sharing.book()?.book;
            let mut next = current.clone();
            if !next.set_floor(sharer, item, rev, epoch)? || next == *current {
                return Ok(JsValue::NULL);
            }
            inner.sharing.stage(&inner.vault, next, None, None)
        })
    }

    /// The book as it is, sealed as the next revision (after a rekey, under
    /// the new vault key), `{ rev, blob }`, kept aside as for
    /// `contact_confirm`. With `keep` (16-byte ids one after the other: the
    /// share ids the outgoing list names and the ids of the live and listed
    /// items), the own shares `keep` names by neither their share nor their
    /// item go first (they ended with a deleted item), and the answer is
    /// `null` when none went.
    pub fn contacts_seal(&mut self, keep: Option<Vec<u8>>) -> Result<JsValue, JsValue> {
        run(|| {
            let inner = self.inner_mut()?;
            let mut next = inner.sharing.book()?.book.clone();
            if let Some(keep) = keep
                && !next.keep_shares(&keep)
            {
                return Ok(JsValue::NULL);
            }
            inner.sharing.stage(&inner.vault, next, None, None)
        })
    }

    /// After a restore the user accepted, the server can hold an older book
    /// than this device's own copy (`rev`, `blob`: the book this device last
    /// had, as it stored it). That copy, sealed as the next revision of the
    /// book the server holds (opened with `contacts_open`), kept aside as for
    /// `contact_confirm`: the newer book goes up again. A copy that is not
    /// newer than the server's book is `invalid_input`; one that does not
    /// open is `decrypt`.
    pub fn contacts_rebase(&mut self, rev: f64, blob: Vec<u8>) -> Result<JsValue, JsValue> {
        run(|| {
            let rev = js_u64(rev)?;
            let inner = self.inner_mut()?;
            if rev <= inner.sharing.book()?.rev {
                return Err(Fail::Input);
            }
            let own = open_contacts(&inner.vault, rev, &blob)?;
            inner.sharing.stage(&inner.vault, own, None, None)
        })
    }

    /// The server has stored the book kept aside at `rev`: it becomes the
    /// book, the record's floor rises, and a confirmation is pinned (and
    /// counts as confirmed on this device). Store the record afterwards.
    /// Another `rev`, or nothing kept aside, is `invalid_input`.
    pub fn contacts_commit(&mut self, rev: f64) -> Result<(), JsValue> {
        run(|| {
            let rev = js_u64(rev)?;
            let sharing = &mut self.inner_mut()?.sharing;
            let epoch = sharing.restore_epoch;
            let book = sharing.book.as_mut().ok_or(Fail::Input)?;
            if book.pending.as_ref().map(|p| p.rev) != Some(rev) {
                return Err(Fail::Input);
            }
            let record = sharing
                .record
                .as_mut()
                .ok_or(Fail::Core(Error::InvalidState))?;
            let pending = book.pending.take().ok_or(Fail::Input)?;
            record.note_book(rev, epoch);
            if let Some(account) = pending.removed {
                record.forget_contact(&account);
                if pending.free_room {
                    record.free_contact_floors(&account);
                }
            }
            if let Some(keys) = pending.confirmed {
                record.confirm_contact(keys);
            }
            book.rev = pending.rev;
            book.book = pending.book;
            Ok(())
        })
    }

    /// Drops the book kept aside (the server refused it).
    pub fn contacts_rollback(&mut self) -> Result<(), JsValue> {
        run(|| {
            if let Some(book) = self.inner_mut()?.sharing.book.as_mut() {
                book.pending = None;
            }
            Ok(())
        })
    }

    // --------------------------------------------------- the sharer's side

    /// Shares the open item `handle` with a confirmed contact: `recipient` is
    /// the keys the server shows for the recipient, `share_id` 16 fresh random bytes,
    /// `ik_commit` the commitment of the item's last signature as the
    /// server gives it (`null` for none). Returns what goes into `POST
    /// /api/sharing/shares` beside the ids and the recipient's generation:
    /// `{ ik_seal, grant_sig, rev, ik_commit, row_sig }` (the grant and the
    /// signature of the item's current row), and `book`, the
    /// contact book with the share recorded as the user's own, kept aside as
    /// for `contact_confirm`: it goes up first (`contacts_commit`), then the
    /// share. A recipient who is not confirmed is `contact_unverified`, other
    /// keys `contact_key_changed`, older ones `contact_key_older`. A row
    /// under another item key than the last signature's (the record's
    /// `ik_commit`, else `ik_commit`) is `shared_row_invalid`, as for
    /// `row_sign`: re-key it first. A book that cannot take the share is
    /// `contacts_full`. An item shared with this account is
    /// `shared_read_only`; without the own keys, `user_keys_missing`; without
    /// the book, `invalid_state`. Store the record afterwards.
    pub fn share_seal(
        &mut self,
        handle: u32,
        recipient: JsValue,
        share_id: Vec<u8>,
        ik_commit: Option<Vec<u8>>,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let recipient = from_js::<PublicDto>(recipient)?.core();
            let share_id = ShareId::from_bytes(arr(&share_id)?);
            let given = ik_commit.as_deref().map(arr::<32>).transpose()?;
            let inner = self.inner_mut()?;
            let row = own_row(inner.item(handle)?)?;
            let sharing = &inner.sharing;
            let held = sharing.held()?;
            let record = sharing.record_ref()?;
            let book = &sharing.book()?.book;
            let signed = sign_shared_row(&inner.vault, &held.sharer(), &row)?;
            let expected = record.item(&row.item_id).map(|(_, c)| c).or(given);
            if expected.is_some_and(|e| e != signed.ik_commit) {
                return Err(Error::SharedRowInvalid.into());
            }
            let mut next = book.clone();
            next.add_share(OwnShare {
                share_id,
                item_id: row.item_id,
                recipient: recipient.account_id,
                key_generation: recipient.key_generation,
                ik_commit: signed.ik_commit,
                prev_commit: signed.ik_commit,
            })?;
            let grant = seal_share(
                &mut OsRng,
                &inner.vault,
                &held.keys,
                book,
                record,
                &row,
                &recipient,
                share_id,
            )?;
            let (id, epoch) = (row.item_id, sharing.restore_epoch);
            let up = inner.sharing.stage_book(&inner.vault, next, None, None)?;
            let out = to_js(&ShareOutDto {
                ik_seal: grant.ik_seal.to_vec(),
                grant_sig: grant.grant_sig,
                rev: signed.rev,
                ik_commit: signed.ik_commit,
                row_sig: signed.row_sig,
                book: up,
            })?;
            inner
                .sharing
                .record_mut()?
                .note_item(id, signed.rev, signed.ik_commit, epoch);
            Ok(out)
        })
    }

    /// Signs the current row of the open item `handle` (after an edit of a
    /// shared item, or a row an older client wrote): `{ rev, ik_commit,
    /// row_sig }` for `PUT /api/sharing/row-sig`. The row must be under the
    /// item key of the last signature: the record's `ik_commit` for the item,
    /// or on a device whose record does not hold it, `ik_commit` as the
    /// server gives it (`null` for none). A row under another item key is
    /// `shared_row_invalid` and is never signed: re-key it (`rekey_item`).
    /// Store the record afterwards.
    pub fn row_sign(
        &mut self,
        handle: u32,
        ik_commit: Option<Vec<u8>>,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let given = ik_commit.as_deref().map(arr::<32>).transpose()?;
            let inner = self.inner_mut()?;
            let row = own_row(inner.item(handle)?)?;
            let sharing = &inner.sharing;
            let held = sharing.held()?;
            let expected = sharing
                .record_ref()?
                .item(&row.item_id)
                .map(|(_, c)| c)
                .or(given);
            let signed = sign_shared_row(&inner.vault, &held.sharer(), &row)?;
            if expected.is_some_and(|e| e != signed.ik_commit) {
                return Err(Error::SharedRowInvalid.into());
            }
            let out = to_js(&RowSigDto {
                rev: signed.rev,
                ik_commit: signed.ik_commit,
                row_sig: signed.row_sig,
            })?;
            let (id, epoch) = (row.item_id, sharing.restore_epoch);
            inner
                .sharing
                .record_mut()?
                .note_item(id, signed.rev, signed.ik_commit, epoch);
            Ok(out)
        })
    }

    /// Gives the open item `handle` a new item key at the next revision (a
    /// stop, "Continue sharing", a re-key after a restore, a resurrection,
    /// "Keep mine"): the same id, the padded plaintext sealed again without
    /// reading it, so an item of a newer schema can be stopped too.
    /// `remaining` is `[{ share_id, recipient }]`, the shares that stay, with
    /// the keys the server shows for each recipient now (`[]` for a stop of
    /// every share). `drop` is the shares the caller ends (16-byte ids, one
    /// after the other; the item's own id ends every share of it, as after a
    /// deletion), or `null` for a re-key of this device alone that leaves
    /// the book as it is (a kept version, re-keyed again with its shares
    /// later); with a `drop`, the book must be open (`invalid_state`: a stop
    /// is never made without the book). The item key the book's entries must
    /// name is always the open row's own. `resumed` is the share the user
    /// continues ("Continue sharing"), or `null`. `server` is the handle of
    /// the server's row this device holds, open (`open_item`), for a version
    /// kept over it ("Keep mine"): the own shares whose entries name that
    /// row's key move to the fresh key (`ContactBook::after_rekey`), so the
    /// re-key of the kept version seals to them; `null` otherwise.
    ///
    /// Returns `{ item: { rev, envelope, tag }, ik_commit, row_sig, reseal:
    /// [{ share_id, key_generation, ik_seal, grant_sig }],
    /// ended: [share_id], unknown: [share_id], book }`: each remaining share
    /// that the book holds as the user's own and whose recipient is still
    /// exactly confirmed gets a new grant; one whose recipient is not is in
    /// `ended` (that share ends too: name the person in the dialog); one the book
    /// does not hold with a grant for the row's item key is in `unknown` (the
    /// server lists a share the user never made, or one a stop ended: it is
    /// never sealed to; end it and warn). `book` is `null`, or the contact
    /// book without the shares in `drop`, `ended` and `unknown`, and with the
    /// resealed ones at the new item key and the row's key as the one before
    /// (`ContactBook::after_rekey`: every other entry stays as it is, and a
    /// request the server never takes leaves the resealed shares sealed to
    /// again at the next re-key), kept aside as for `contact_confirm`: it goes
    /// up before the stop. The open item holds the new row from then on.
    /// Keeping a share needs the contact book open (`contacts_open`):
    /// without it, a non-empty `remaining` is `invalid_state`.
    ///
    /// `after_restore` is `true` only for the re-key after a restore the
    /// user accepted, which may put the item below the revision the record
    /// holds; the record takes that once per newer restore epoch
    /// (`invalid_state` otherwise). An item shared with this account is
    /// `shared_read_only`; without the own keys, `user_keys_missing`. Store
    /// the record afterwards.
    pub fn rekey_item(
        &mut self,
        handle: u32,
        remaining: JsValue,
        after_restore: bool,
        drop: Option<Vec<u8>>,
        resumed: Option<Vec<u8>>,
        server: Option<u32>,
    ) -> Result<JsValue, JsValue> {
        run(|| {
            let list: Vec<RemainingDto> = from_js_list(remaining)?;
            let keys: Vec<UserKeysPublic> = list.iter().map(|r| r.recipient.core()).collect();
            let remaining: Vec<RemainingShare<'_>> = list
                .iter()
                .zip(&keys)
                .map(|(r, k)| RemainingShare {
                    share_id: ShareId::from_bytes(r.share_id),
                    recipient: k,
                })
                .collect();
            let resumed = resumed
                .as_deref()
                .map(arr::<16>)
                .transpose()?
                .map(ShareId::from_bytes);
            let inner = self.inner_mut()?;
            let row = own_row(inner.item(handle)?)?;
            let sharing = &inner.sharing;
            let held = sharing.held()?;
            // The item key of the server's row this device holds, for a kept
            // version re-keyed on this device alone.
            let server = match server {
                Some(h) => Some(
                    sign_shared_row(&inner.vault, &held.sharer(), &own_row(inner.item(h)?)?)?
                        .ik_commit,
                ),
                None => None,
            };
            // A re-key of this device alone that names no server row seals to
            // nobody and needs no book; keeping a share, a stop and a move
            // need the book.
            let empty = ContactBook::empty();
            let alone = remaining.is_empty() && drop.is_none() && server.is_none();
            let book = match (&sharing.book, alone) {
                (Some(b), _) => &b.book,
                (None, true) => &empty,
                (None, false) => return Err(Error::InvalidState.into()),
            };
            let r = rekey_shared_item(
                &mut OsRng,
                &inner.vault,
                &held.sharer(),
                book,
                sharing.record_ref()?,
                &row,
                &remaining,
                resumed.as_ref(),
            )?;
            // The book without the shares that end, with the resealed ones at
            // the new item key.
            let next = match (&sharing.book, drop) {
                (Some(b), drop) if drop.is_some() || server.is_some() => {
                    let mut drop = drop.unwrap_or_default();
                    for s in r.ended.iter().chain(&r.unknown) {
                        drop.extend_from_slice(s.as_bytes());
                    }
                    let mut next = b.book.clone();
                    next.after_rekey(
                        &row.item_id,
                        server.as_ref().unwrap_or(&r.from_commit),
                        &r.row.ik_commit,
                        &r.reseal,
                        &drop,
                        server.is_some(),
                    )
                    .then_some(next)
                }
                _ => None,
            };
            let mut record = sharing.record_ref()?.clone();
            if after_restore {
                record.replace_item_after_restore(
                    row.item_id,
                    r.item.rev,
                    r.row.ik_commit,
                    sharing.restore_epoch,
                )?;
            } else {
                record.note_item(
                    row.item_id,
                    r.item.rev,
                    r.row.ik_commit,
                    sharing.restore_epoch,
                );
            }
            let ids = |list: &[ShareId]| list.iter().map(|s| ByteId(*s.as_bytes())).collect();
            let book = match next {
                Some(next) => Some(inner.sharing.stage_book(&inner.vault, next, None, None)?),
                None => None,
            };
            let out = to_js(&RekeyOutDto {
                item: SealedRowDto {
                    rev: r.item.rev,
                    envelope: r.item.envelope.clone(),
                    tag: r.item.tag,
                },
                ik_commit: r.row.ik_commit,
                row_sig: r.row.row_sig,
                reseal: r.reseal.iter().map(GrantOutDto::of).collect(),
                ended: ids(&r.ended),
                unknown: ids(&r.unknown),
                book,
            })?;
            inner.sharing.record = Some(record);
            if let Some(open) = inner.items.get_mut(&handle) {
                open.envelope = r.item.envelope;
                open.rev = r.item.rev;
                open.tag = r.item.tag;
            }
            Ok(out)
        })
    }

    // ------------------------------------------------ the recipient's side

    /// Opens a share to this account: `grant` is `{ share_id, sharer_id,
    /// sharer_vault_id, item_id, key_generation, ik_seal, grant_sig }` from
    /// the inbox and `sharer` the keys the server shows for the sharer. The
    /// sharer must be confirmed with exactly these keys
    /// (`share_unverified`, `share_key_changed`, `contact_key_older`), and
    /// the grant must verify and open (`decrypt`). Returns the number of the
    /// opened share; the item key stays here.
    pub fn share_open(&mut self, grant: JsValue, sharer: JsValue) -> Result<u32, JsValue> {
        run(|| {
            let g: GrantInDto = from_js(grant)?;
            let sharer = from_js::<PublicDto>(sharer)?.core();
            let inner = self.inner_mut()?;
            let me = inner.vault.context().account_id;
            let grant = ShareGrant {
                share_id: ShareId::from_bytes(g.share_id),
                sharer: AccountId::from_bytes(g.sharer_id),
                sharer_vault: VaultId::from_bytes(g.sharer_vault_id),
                item_id: ItemId::from_bytes(g.item_id),
                recipient: me,
                key_generation: g.key_generation,
                ik_seal: arr(&g.ik_seal)?,
                grant_sig: g.grant_sig,
            };
            let sharing = &mut inner.sharing;
            if sharing.shares.len() >= MAX_SHARES {
                return Err(Error::TooLarge.into());
            }
            let opened = open_share(
                &sharing.held()?.keys,
                &me,
                &sharing.book()?.book,
                sharing.record_ref()?,
                &grant,
                &sharer,
            )?;
            let n = sharing.number()?;
            sharing.shares.insert(n, opened);
            Ok(n)
        })
    }

    /// Opens a row of an opened share's item (`{ rev, envelope, tag,
    /// ik_commit, row_sig }`) and returns an item handle. Its view has
    /// `shared` and `read_only`; every write of it is `shared_read_only`.
    /// The floor is the book's, the one the device's record holds for the
    /// sharer and item, and `device_floor` (a number, or `null`), whichever is
    /// highest. A row without a signature is `shared_row_unsigned`, one with a
    /// wrong signature or under another item key `shared_row_invalid`, one
    /// below the floor `shared_rev_lower`: keep the last good version. The
    /// record is not changed: before a new row is shown, store
    /// `sharing_record_seal_floor(share, rev)` and then call
    /// `sharing_floor_commit(share, rev)`; then raise the book's floor with
    /// `contacts_floor`.
    pub fn open_shared_item(
        &mut self,
        share: u32,
        row: JsValue,
        device_floor: JsValue,
    ) -> Result<u32, JsValue> {
        run(|| {
            let r: SharedRowDto = from_js(row)?;
            let device_floor = if device_floor.is_null() {
                None
            } else {
                Some(js_u64(device_floor.as_f64().ok_or(Fail::Input)?)?)
            };
            let inner = self.inner_mut()?;
            if inner.items.len() >= MAX_OPEN {
                return Err(Error::TooLarge.into());
            }
            let sharing = &inner.sharing;
            let epoch = sharing.restore_epoch;
            let opened = sharing.shares.get(&share).ok_or(Fail::Handle)?;
            let (sharer, item_id) = (opened.sharer().account_id, opened.item_id());
            let mut floor = SharedFloor::of(opened, &sharing.book()?.book, epoch);
            if let Some(f) = sharing
                .record_ref()?
                .recipient_floor(&sharer, &item_id, epoch)
            {
                floor = floor.with_device_floor(f);
            }
            if let Some(f) = device_floor {
                floor = floor.with_device_floor(f);
            }
            let decoded = decrypt_shared_item(
                opened,
                &SharedRow {
                    rev: r.rev,
                    envelope: &r.envelope,
                    tag: &r.tag,
                    ik_commit: &r.ik_commit,
                    row_sig: r.row_sig.as_ref(),
                },
                &floor,
            )?;
            inner.open(OpenItem {
                item_id,
                envelope: r.envelope,
                body: decoded.body,
                rev: r.rev,
                tag: r.tag,
                shared: Some(share),
            })
        })
    }

    /// The device's record sealed with the floor of an opened share's item
    /// raised to `rev` (in the restore epoch the device has accepted), as
    /// `sharing_record_seal` seals it, without changing the record: store it,
    /// and only then call `sharing_floor_commit(share, rev)`. A contact keeps
    /// at most `FLOORS_PER_CONTACT` floors: at that budget a new item of the
    /// contact does not fit (`contacts_full`; no floor is ever let go to make
    /// room, only the user's removal of the contact frees it). A record that
    /// would not fit is `too_large`. Either way nothing changes. A floor is
    /// never lowered.
    pub fn sharing_record_seal_floor(&self, share: u32, rev: f64) -> Result<Vec<u8>, JsValue> {
        run(|| {
            let rev = js_u64(rev)?;
            let inner = self.inner()?;
            let sharing = &inner.sharing;
            let opened = sharing.shares.get(&share).ok_or(Fail::Handle)?;
            let mut next = sharing.record_ref()?.clone();
            raise_floor(&mut next, opened, rev, sharing.restore_epoch)?;
            Ok(seal_sharing_record(&mut OsRng, &inner.vault, &next)?)
        })
    }

    /// Raises the record's floor of an opened share's item to `rev` (it
    /// keeps it for good in the restore epoch the device has accepted), once
    /// the record that `sharing_record_seal_floor(share, rev)` sealed is
    /// stored: the same change, made to the record this vault holds.
    pub fn sharing_floor_commit(&mut self, share: u32, rev: f64) -> Result<(), JsValue> {
        run(|| {
            let rev = js_u64(rev)?;
            let sharing = &mut self.inner_mut()?.sharing;
            let epoch = sharing.restore_epoch;
            let opened = sharing.shares.get(&share).ok_or(Fail::Handle)?;
            let mut next = sharing.record_ref()?.clone();
            raise_floor(&mut next, opened, rev, epoch)?;
            *sharing.record_mut()? = next;
            Ok(())
        })
    }

    /// Ends an opened share here: its item key is wiped and every item
    /// handle opened through it is closed. A number that is not open is
    /// `invalid_handle`.
    pub fn share_close(&mut self, share: u32) -> Result<(), JsValue> {
        run(|| {
            let inner = self.inner_mut()?;
            inner.sharing.shares.remove(&share).ok_or(Fail::Handle)?;
            inner.items.retain(|_, i| i.shared != Some(share));
            Ok(())
        })
    }
}

impl Shaped for PublicDto {
    const SHAPE: Shape = Shape::Obj(&[
        ("account_id", &ANY),
        ("key_generation", &ANY),
        ("sign_public", &ANY),
        ("seal_public", &ANY),
        ("self_sig", &ANY),
    ]);
}

impl Shaped for SealedKeysDto {
    const SHAPE: Shape = Shape::Obj(&[
        ("key_generation", &ANY),
        ("sign_public", &ANY),
        ("seal_public", &ANY),
        ("self_sig", &ANY),
        ("keys_wrap", &ANY),
        ("vk_epoch", &ANY),
    ]);
}

impl Shaped for GrantInDto {
    const SHAPE: Shape = Shape::Obj(&[
        ("share_id", &ANY),
        ("sharer_id", &ANY),
        ("sharer_vault_id", &ANY),
        ("item_id", &ANY),
        ("key_generation", &ANY),
        ("ik_seal", &ANY),
        ("grant_sig", &ANY),
    ]);
}

impl Shaped for SharedRowDto {
    const SHAPE: Shape = Shape::Obj(&[
        ("rev", &ANY),
        ("envelope", &ANY),
        ("tag", &ANY),
        ("ik_commit", &ANY),
        ("row_sig", &ANY),
    ]);
}

impl Shaped for RemainingDto {
    const SHAPE: Shape = Shape::Obj(&[("share_id", &ANY), ("recipient", &PublicDto::SHAPE)]);
}

#[cfg(feature = "test-support")]
impl Sharing {
    /// `seed_s ‖ seed_x` of the open own keys, for the leak tests.
    pub(crate) fn test_seeds(&self) -> Option<Vec<u8>> {
        self.keys.as_ref().map(|k| k.keys.test_seeds().to_vec())
    }

    /// The item key an opened share holds, for the leak tests.
    pub(crate) fn test_share_key(&self, share: u32) -> Option<Vec<u8>> {
        self.shares
            .get(&share)
            .map(|s| ferret_core::testing::sharing::item_key_bytes(s).to_vec())
    }
}
