//! The device's sharing record: what one device holds against the server
//! for sharing, sealed at rest under `K_record`.
//!
//! Spec: Fase 1 § 4.5 ("The device's sharing record", "Opening them",
//! "States", "The floor of the book"):
//!
//! ```text
//! K_record = vk_derive("ferret/v1/sharing-record")
//! blob = AEAD(K_record, nonce, pad(cbor),
//!        aad = TLV[ label="ferret/v1/sharing-record", suite, account_id,
//!                   vault_id, vk_epoch ])
//!
//! { "schema": 1,
//!   "book":  { "r": u64 rev, "e": u64 restore epoch }?,
//!   "own":   { "a": bytes(16), "g": u64, "s": bytes(32), "x": bytes(32),
//!              "e": u64 restore epoch }?,
//!   "items": [ bytes(64): item_id ‖ u64be rev ‖ ik_commit (32) ‖
//!              u64be restore epoch ],
//!   "pins":  [ { "a": bytes(16), "g": u64, "s": bytes(32), "x": bytes(32) } ],
//!   "here":  [ { "a": bytes(16), "g": u64, "s": bytes(32), "x": bytes(32) } ] }
//! ```
//!
//! * `book`: the floor of the contact book: the highest `rev` this device
//!   has opened, in the restore epoch it had accepted then.
//! * `own`: the pin of the account's own keys, with its restore epoch.
//! * `items`: every item this device has shared or seen in the outgoing
//!   list, with the `ik_commit` of the highest revision it signed or
//!   verified, and the restore epoch the device had accepted when the entry
//!   was written (an entry is lowered at most once per newer accepted
//!   restore epoch, see [`SharingRecord::replace_item_after_restore`]).
//! * `pins`: for each contact, the highest generation this device confirmed
//!   or saw confirmed, with its keys. No restore and no book resets it; only
//!   a new comparison of all 30 digits replaces it, also downward.
//! * `here`: the contacts confirmed on this device (the extension lists the
//!   others as "confirmed elsewhere: compare again here").
//!
//! Unknown keys at the top level are kept and written back after the known
//! ones. The maps inside (`book`, `own`, the entries of `pins` and `here`)
//! are closed: a later version adds its fields at the top level.

use crate::cbor::{self, Entries, Value};
use crate::error::{Error, MalformedKind};
use crate::ids::{AccountId, ItemId};
use crate::item::pad::{MAX_PADDED, pad, unpad};
use crate::keys::UnlockedVault;
use crate::prim::aead::{OVERHEAD, aead_open, aead_seal};
use crate::rng::SecureRng;
use crate::sharing::user_keys::{
    OwnKeysAction, OwnKeysPin, PinnedKeys, SealedUserKeys, UserKeys, UserKeysPublic,
    check_generation, open_user_keys, own_keys_action, verify_user_keys_public,
};
use crate::tlv::{SUITE, Tlv, tag};
use zeroize::Zeroizing;

/// The `schema` this version reads and writes.
pub const RECORD_SCHEMA: u64 = 1;
/// Label of the AAD. Spec: Fase 1 § 4.5.
const LABEL_RECORD: &str = "ferret/v1/sharing-record";
/// Length of one entry of `items`.
const ITEM_ENTRY_LEN: usize = 64;

const fn bad() -> Error {
    Error::Malformed(MalformedKind::SharingRecord)
}

/// The floor of the contact book on this device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BookFloor {
    /// The highest `rev` of the book this device has opened.
    pub rev: u64,
    /// The restore epoch this device had accepted then.
    pub restore_epoch: u64,
}

/// An item this device has shared or seen in the outgoing list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecordItem {
    /// The item.
    pub item_id: ItemId,
    /// The highest revision this device signed or verified.
    pub rev: u64,
    /// The `ik_commit` of that revision.
    pub ik_commit: [u8; 32],
    /// The restore epoch the device had accepted when the entry was written.
    pub restore_epoch: u64,
}

/// The sharing record of one device (account and vault).
///
/// The fields are private: the methods are the only way to change them, so
/// the rules hold whatever the caller does. The own-key pin and the contact
/// pins never go down (only a new comparison of all 30 digits replaces a
/// contact pin), the book floor and the items only rise (an item is replaced
/// lower only through [`SharingRecord::replace_item_after_restore`]).
#[derive(Clone, PartialEq, Eq)]
pub struct SharingRecord {
    /// The floor of the contact book.
    book_floor: Option<BookFloor>,
    /// The pin of the account's own keys.
    own_keys: Option<OwnKeysPin>,
    /// The items this device has shared or seen in the outgoing list.
    items: Vec<RecordItem>,
    /// The pin of each contact.
    contact_pins: Vec<PinnedKeys>,
    /// The contacts (account and keys) confirmed on this device.
    confirmed_here: Vec<PinnedKeys>,
    /// Top-level keys this version does not know, in the order they were
    /// read.
    extra: Vec<(String, Value)>,
}

// The record names contacts and items: `Debug` shows the shape only.
impl core::fmt::Debug for SharingRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharingRecord")
            .field("items", &self.items.len())
            .field("contact_pins", &self.contact_pins.len())
            .finish_non_exhaustive()
    }
}

fn upsert(list: &mut Vec<PinnedKeys>, keys: PinnedKeys) {
    match list.iter_mut().find(|k| k.account_id == keys.account_id) {
        Some(slot) => *slot = keys,
        None => list.push(keys),
    }
}

impl SharingRecord {
    /// The record of a device that has seen nothing yet.
    pub fn empty() -> Self {
        Self {
            book_floor: None,
            own_keys: None,
            items: Vec::new(),
            contact_pins: Vec::new(),
            confirmed_here: Vec::new(),
            extra: Vec::new(),
        }
    }

    /// The floor of the contact book.
    pub fn book_floor(&self) -> Option<BookFloor> {
        self.book_floor
    }

    /// The pin of the account's own keys.
    pub fn own_keys(&self) -> Option<&OwnKeysPin> {
        self.own_keys.as_ref()
    }

    /// The items this device has shared or seen in the outgoing list.
    pub fn items(&self) -> &[RecordItem] {
        &self.items
    }

    /// The pin of each contact.
    pub fn contact_pins(&self) -> &[PinnedKeys] {
        &self.contact_pins
    }

    /// [`own_keys_action`] with this record's pin.
    pub fn own_keys_action(
        &self,
        shown: Option<&UserKeysPublic>,
        restore_epoch: u64,
    ) -> Result<OwnKeysAction, Error> {
        own_keys_action(self.own_keys.as_ref(), shown, restore_epoch)
    }

    /// [`open_user_keys`] with this record's pin.
    pub fn open_own_keys(
        &self,
        vault: &UnlockedVault,
        sealed: &SealedUserKeys,
        restore_epoch: u64,
    ) -> Result<UserKeys, Error> {
        open_user_keys(vault, sealed, self.own_keys.as_ref(), restore_epoch)
    }

    /// Pins the account's own keys, once the server has taken an upload of
    /// them or they were opened and checked. The keys must verify.
    ///
    /// The pin never goes down, in any restore epoch: a lower generation, or
    /// other keys at the pinned generation, is `user_keys_older` and the pin
    /// stays. After a restore the device rotates forward to a generation
    /// above its pin, and a device that lost a rotation race pins the
    /// winner's keys, which are higher too; neither path lowers it. The same
    /// keys again move the pin to the newer restore epoch.
    ///
    /// Spec: Fase 1 § 4.5 ("Opening them").
    pub fn pin_own_keys(
        &mut self,
        public: &UserKeysPublic,
        restore_epoch: u64,
    ) -> Result<(), Error> {
        verify_user_keys_public(public)?;
        let keys = public.pinned();
        let mut epoch = restore_epoch;
        if let Some(pin) = &self.own_keys {
            if pin.keys.refuses(&keys) {
                return Err(Error::UserKeysOlder);
            }
            epoch = epoch.max(pin.restore_epoch);
        }
        self.own_keys = Some(OwnKeysPin {
            keys,
            restore_epoch: epoch,
        });
        Ok(())
    }

    /// The pin of a contact.
    pub fn contact_pin(&self, account: &AccountId) -> Option<&PinnedKeys> {
        self.contact_pins.iter().find(|k| k.account_id == *account)
    }

    /// Notes keys this device saw confirmed (in the contact book): the pin
    /// only rises. A lower generation than the pin, or other keys at the
    /// pinned generation, is `contact_key_older` and the pin stays.
    pub fn note_contact(&mut self, keys: &PinnedKeys) -> Result<(), Error> {
        match self
            .contact_pins
            .iter_mut()
            .find(|k| k.account_id == keys.account_id)
        {
            None => self.contact_pins.push(*keys),
            Some(pin) if pin.refuses(keys) => return Err(Error::ContactKeyOlder),
            Some(pin) => *pin = *keys,
        }
        Ok(())
    }

    /// Forgets a contact the user removed from the book (once the server has
    /// the book without her): this device's pin of her keys and its record of
    /// having confirmed them here go. Only then can a new comparison of all
    /// 30 digits take keys of a lower generation (an account that a
    /// legitimate restore took back): every other pin, and the floors of her
    /// shares, stay.
    pub fn forget_contact(&mut self, account: &AccountId) {
        self.contact_pins.retain(|k| k.account_id != *account);
        self.confirmed_here.retain(|k| k.account_id != *account);
    }

    /// Records a confirmation on this device after a comparison of all 30
    /// digits: the pin becomes exactly these keys, also when they are of a
    /// lower generation (an account that a legitimate restore took back),
    /// and these keys count as confirmed here.
    pub fn confirm_contact(&mut self, keys: PinnedKeys) {
        upsert(&mut self.contact_pins, keys);
        upsert(&mut self.confirmed_here, keys);
    }

    /// Whether exactly these keys (account, generation, `pk_s` and `pk_x`)
    /// were confirmed on this device. Keys confirmed only elsewhere, such as
    /// a rotation that the web vault confirmed, are not: the extension lists
    /// such a contact as "confirmed elsewhere: compare again here"
    /// (Fase 1 § 4.5, § 2.4).
    pub fn confirmed_here(&self, keys: &PinnedKeys) -> bool {
        self.confirmed_here.iter().any(|k| k == keys)
    }

    /// Checks the `rev` of a contact book the server shows against the
    /// floor: a lower one inside the floor's restore epoch (or an older one)
    /// is `contacts_older`. After a newer accepted restore epoch the floor
    /// no longer holds.
    pub fn check_book(&self, rev: u64, restore_epoch: u64) -> Result<(), Error> {
        match self.book_floor {
            Some(f) if restore_epoch <= f.restore_epoch && rev < f.rev => Err(Error::ContactsOlder),
            _ => Ok(()),
        }
    }

    /// Notes a book this device opened: the floor rises, and starts again
    /// under a newer accepted restore epoch.
    pub fn note_book(&mut self, rev: u64, restore_epoch: u64) {
        self.book_floor = Some(match self.book_floor {
            Some(f) if restore_epoch <= f.restore_epoch => BookFloor {
                rev: f.rev.max(rev),
                restore_epoch: f.restore_epoch,
            },
            _ => BookFloor { rev, restore_epoch },
        });
    }

    /// Notes an item this device shared or saw in the outgoing list, with
    /// the `ik_commit` of a revision it signed or verified, while the device
    /// has accepted `restore_epoch`. Only a higher revision replaces what is
    /// there; the entry keeps the newer of the two restore epochs.
    pub fn note_item(
        &mut self,
        item_id: ItemId,
        rev: u64,
        ik_commit: [u8; 32],
        restore_epoch: u64,
    ) {
        match self.items.iter_mut().find(|i| i.item_id == item_id) {
            Some(slot) if rev > slot.rev => {
                *slot = RecordItem {
                    item_id,
                    rev,
                    ik_commit,
                    restore_epoch: slot.restore_epoch.max(restore_epoch),
                };
            }
            Some(_) => {}
            None => self.items.push(RecordItem {
                item_id,
                rev,
                ik_commit,
                restore_epoch,
            }),
        }
    }

    /// Replaces the entry of an item whatever its revision. Only for the
    /// re-key after a restore the user accepts (Fase 1 § 4.5: the
    /// `ik_commit` is never lowered, except after such a restore), when the
    /// restored item may be at a lower revision than the record holds.
    ///
    /// The guard: `restore_epoch` must be newer than the epoch the entry was
    /// written in, otherwise `invalid_state` and the entry stays. So an entry
    /// is lowered at most once per newer accepted restore epoch, and never
    /// inside the epoch it was written in. An item the record does not hold
    /// is added.
    pub fn replace_item_after_restore(
        &mut self,
        item_id: ItemId,
        rev: u64,
        ik_commit: [u8; 32],
        restore_epoch: u64,
    ) -> Result<(), Error> {
        let entry = RecordItem {
            item_id,
            rev,
            ik_commit,
            restore_epoch,
        };
        match self.items.iter_mut().find(|i| i.item_id == item_id) {
            Some(slot) if restore_epoch <= slot.restore_epoch => Err(Error::InvalidState),
            Some(slot) => {
                *slot = entry;
                Ok(())
            }
            None => {
                self.items.push(entry);
                Ok(())
            }
        }
    }

    /// The revision and `ik_commit` this device holds for an item.
    pub fn item(&self, item_id: &ItemId) -> Option<(u64, [u8; 32])> {
        self.items
            .iter()
            .find(|i| i.item_id == *item_id)
            .map(|i| (i.rev, i.ik_commit))
    }

    /// Reads a record from its CBOR. Another `schema` is `unsupported`; any
    /// other defect is `malformed_sharing_record`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(cbor::decode(bytes)?)
    }

    /// Reads a record from a CBOR tree.
    pub fn from_value(value: Value) -> Result<Self, Error> {
        let mut e = Entries::new(value.into_map().map_err(|_| bad())?);
        let schema = take_u64(&mut e, "schema")?;
        if schema != RECORD_SCHEMA {
            return Err(Error::Unsupported);
        }
        let book_floor = match e.take("book") {
            None => None,
            Some(v) => {
                let mut b = closed(v)?;
                let floor = BookFloor {
                    rev: take_u64(&mut b, "r")?,
                    restore_epoch: take_u64(&mut b, "e")?,
                };
                end(b)?;
                Some(floor)
            }
        };
        let own_keys = match e.take("own") {
            None => None,
            Some(v) => {
                let mut o = closed(v)?;
                let keys = take_keys(&mut o)?;
                let restore_epoch = take_u64(&mut o, "e")?;
                end(o)?;
                Some(OwnKeysPin {
                    keys,
                    restore_epoch,
                })
            }
        };
        let mut items: Vec<RecordItem> = Vec::new();
        for v in take_list(&mut e, "items")? {
            let b = v.into_bytes().map_err(|_| bad())?;
            if b.len() != ITEM_ENTRY_LEN {
                return Err(bad());
            }
            let (id, rest) = b.split_first_chunk::<16>().ok_or_else(bad)?;
            let (rev, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
            let (commit, epoch) = rest.split_first_chunk::<32>().ok_or_else(bad)?;
            let epoch: [u8; 8] = epoch.try_into().map_err(|_| bad())?;
            let item = RecordItem {
                item_id: ItemId::from_bytes(*id),
                rev: u64::from_be_bytes(*rev),
                ik_commit: *commit,
                restore_epoch: u64::from_be_bytes(epoch),
            };
            if items.iter().any(|i| i.item_id == item.item_id) {
                return Err(bad());
            }
            items.push(item);
        }
        let contact_pins = keys_list(take_list(&mut e, "pins")?)?;
        let confirmed_here = keys_list(take_list(&mut e, "here")?)?;
        Ok(Self {
            book_floor,
            own_keys,
            items,
            contact_pins,
            confirmed_here,
            extra: e.into_rest(),
        })
    }

    /// The record as a CBOR tree: the known keys in schema order, then the
    /// unknown top-level keys in the order they were read.
    pub fn to_value(&self) -> Value {
        let mut m = vec![("schema".to_owned(), Value::uint(RECORD_SCHEMA))];
        if let Some(f) = &self.book_floor {
            m.push((
                "book".to_owned(),
                Value::Map(vec![
                    ("r".to_owned(), Value::uint(f.rev)),
                    ("e".to_owned(), Value::uint(f.restore_epoch)),
                ]),
            ));
        }
        if let Some(pin) = &self.own_keys {
            let mut o = keys_entries(&pin.keys);
            o.push(("e".to_owned(), Value::uint(pin.restore_epoch)));
            m.push(("own".to_owned(), Value::Map(o)));
        }
        let items = self
            .items
            .iter()
            .map(|i| {
                let mut b = Vec::with_capacity(ITEM_ENTRY_LEN);
                b.extend_from_slice(i.item_id.as_bytes());
                b.extend_from_slice(&i.rev.to_be_bytes());
                b.extend_from_slice(&i.ik_commit);
                b.extend_from_slice(&i.restore_epoch.to_be_bytes());
                Value::Bytes(b)
            })
            .collect();
        m.push(("items".to_owned(), Value::Array(items)));
        let list = |l: &[PinnedKeys]| {
            Value::Array(l.iter().map(|k| Value::Map(keys_entries(k))).collect())
        };
        m.push(("pins".to_owned(), list(&self.contact_pins)));
        m.push(("here".to_owned(), list(&self.confirmed_here)));
        m.extend(self.extra.iter().cloned());
        Value::Map(m)
    }

    /// The record as CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(&self.to_value())
    }
}

fn take_u64(e: &mut Entries, key: &str) -> Result<u64, Error> {
    e.take(key).and_then(|v| v.as_u64()).ok_or_else(bad)
}

fn take_array<const N: usize>(e: &mut Entries, key: &str) -> Result<[u8; N], Error> {
    let b = e
        .take(key)
        .ok_or_else(bad)?
        .into_bytes()
        .map_err(|_| bad())?;
    b.as_slice().try_into().map_err(|_| bad())
}

fn take_list(e: &mut Entries, key: &str) -> Result<Vec<Value>, Error> {
    e.take(key).ok_or_else(bad)?.into_array().map_err(|_| bad())
}

/// The entries of a closed map.
fn closed(v: Value) -> Result<Entries, Error> {
    Ok(Entries::new(v.into_map().map_err(|_| bad())?))
}

/// A closed map must have no key left.
fn end(e: Entries) -> Result<(), Error> {
    if e.into_rest().is_empty() {
        Ok(())
    } else {
        Err(bad())
    }
}

/// `a`, `g`, `s`, `x` of a closed map.
fn take_keys(e: &mut Entries) -> Result<PinnedKeys, Error> {
    let account_id = AccountId::from_bytes(take_array(e, "a")?);
    let key_generation = take_u64(e, "g")?;
    check_generation(key_generation).map_err(|_| bad())?;
    Ok(PinnedKeys {
        account_id,
        key_generation,
        sign_public: take_array(e, "s")?,
        seal_public: take_array(e, "x")?,
    })
}

fn keys_entries(k: &PinnedKeys) -> Vec<(String, Value)> {
    vec![
        (
            "a".to_owned(),
            Value::Bytes(k.account_id.as_bytes().to_vec()),
        ),
        ("g".to_owned(), Value::uint(k.key_generation)),
        ("s".to_owned(), Value::Bytes(k.sign_public.to_vec())),
        ("x".to_owned(), Value::Bytes(k.seal_public.to_vec())),
    ]
}

/// A list of `{a, g, s, x}`, one per account.
fn keys_list(list: Vec<Value>) -> Result<Vec<PinnedKeys>, Error> {
    let mut out: Vec<PinnedKeys> = Vec::with_capacity(list.len());
    for v in list {
        let mut e = closed(v)?;
        let keys = take_keys(&mut e)?;
        end(e)?;
        if out.iter().any(|k| k.account_id == keys.account_id) {
            return Err(bad());
        }
        out.push(keys);
    }
    Ok(out)
}

/// `TLV[label="ferret/v1/sharing-record", suite, account_id, vault_id,
/// vk_epoch]`.
fn record_aad(vault: &UnlockedVault) -> Result<Vec<u8>, Error> {
    let ctx = vault.context();
    Tlv::new()
        .label(LABEL_RECORD)
        .u8(tag::SUITE, SUITE)
        .bytes(tag::ACCOUNT_ID, ctx.account_id.as_bytes())?
        .bytes(tag::VAULT_ID, ctx.vault_id.as_bytes())?
        .u64(tag::VK_EPOCH, ctx.vk_epoch)
        .finish()
}

/// Seals the record for storage on the device. The nonce is the one draw.
/// A record whose CBOR does not fit a padded body is `too_large`.
///
/// Spec: Fase 1 § 4.5 ("The device's sharing record").
pub fn seal_sharing_record<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    record: &SharingRecord,
) -> Result<Vec<u8>, Error> {
    let cbor = Zeroizing::new(record.to_cbor()?);
    let padded = pad(&cbor)?;
    let aad = record_aad(vault)?;
    aead_seal(rng, vault.k_record().expose(), &aad, &padded)
}

/// Opens a record that this device stored. A blob longer than a sealed
/// padded body is `too_large`; every failure to authenticate (another
/// account, vault, epoch or key, any changed byte) is `decrypt`. A device
/// whose record does not open after a rekey says so and works as a device
/// with no record (Fase 1 § 4.5).
pub fn open_sharing_record(vault: &UnlockedVault, blob: &[u8]) -> Result<SharingRecord, Error> {
    if blob.len() > MAX_PADDED.saturating_add(OVERHEAD) {
        return Err(Error::TooLarge);
    }
    let aad = record_aad(vault)?;
    let padded = aead_open(vault.k_record().expose(), &aad, blob)?;
    let len = unpad(&padded)?;
    let plain = padded.get(..len).ok_or(Error::Decrypt)?;
    SharingRecord::from_cbor(plain)
}
