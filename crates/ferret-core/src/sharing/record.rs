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
//!   "pins":  [ { "a": bytes(16), "g": u64, "s": bytes(32), "x": bytes(32),
//!                "e": u64 restore epoch (absent: 0) } ],
//!   "here":  [ { "a": bytes(16), "g": u64, "s": bytes(32), "x": bytes(32) } ],
//!   "floors": [ bytes(48): sharer account_id (16) ‖ item_id (16) ‖
//!               u64be rev ‖ u64be restore epoch ]? }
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
//!   or saw confirmed, with its keys, and the restore epoch of the book floor
//!   when it was last noted (written only when it is not 0). No restore
//!   resets it, and a new comparison of all 30 digits never lowers it: only a
//!   removal of the contact lets it go (after which a new comparison may set
//!   one at a lower generation), on the device that
//!   removes them ([`SharingRecord::forget_contact`]), and on every other
//!   device that opens a newer book without them
//!   ([`SharingRecord::open_book`]).
//! * `here`: the contacts confirmed on this device (the extension lists the
//!   others as "confirmed elsewhere: compare again here").
//! * `floors` (delivery 2, 2026-12-03): the recipient's floors this device
//!   holds for a sharer's item: the highest revision it opened, with the
//!   restore epoch the device had accepted then. Noted before the row is
//!   shown, whatever becomes of the write of the book, and kept for good in
//!   that epoch: a book is no proof (two devices of the user can seal two
//!   books of one revision), so a share that disappears and comes back, or a
//!   sign-out, never loses one (Fase 1 § 8.9, "The floor"). Only a newer
//!   accepted epoch replaces them. Written only when it is not empty.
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
use crate::sharing::contacts::{ContactBook, open_contacts};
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
/// Length of one entry of `floors`.
const FLOOR_ENTRY_LEN: usize = 48;

/// The most recipient's floors the record keeps for one contact (sharer).
///
/// A floor is about 50 bytes of CBOR, so 300 of them are about 15 KB, a
/// quarter of the record's padded body (61 440 bytes): one contact can
/// never fill the record by itself, whatever it shares. The server lets one
/// account share at most 200 items with another at a time (the pair quota),
/// so a contact at this budget has at least 100 ended shares whose floors
/// can make room ([`SharingRecord::make_room_for`]): an honest sharer never
/// meets the refusal, only a server that lists more active shares than the
/// quota allows. Spec: Fase 1 § 8.9 ("The floor").
pub const FLOORS_PER_CONTACT: usize = 300;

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

/// A recipient's floor for a sharer's item that this device holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RecipientFloor {
    /// The sharer.
    pub sharer: AccountId,
    /// The item.
    pub item_id: ItemId,
    /// The highest revision this device opened.
    pub rev: u64,
    /// The restore epoch the device had accepted then.
    pub restore_epoch: u64,
}

/// The pin of a contact, with the restore epoch of the book floor when it
/// was last noted or confirmed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ContactPin {
    keys: PinnedKeys,
    restore_epoch: u64,
}

/// The sharing record of one device (account and vault).
///
/// The fields are private: the methods are the only way to change them, so
/// the rules hold whatever the caller does. The own-key pin and the contact
/// pins never go down (only a new comparison of all 30 digits replaces a
/// contact pin, and a removal of the contact drops it), the book floor and the items only rise (an item is replaced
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
    contact_pins: Vec<ContactPin>,
    /// The contacts (account and keys) confirmed on this device.
    confirmed_here: Vec<PinnedKeys>,
    /// The recipient's floors, one per sharer and item.
    floors: Vec<RecipientFloor>,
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
            .field("floors", &self.floors.len())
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
            floors: Vec::new(),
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
    pub fn contact_pins(&self) -> impl ExactSizeIterator<Item = &PinnedKeys> {
        self.contact_pins.iter().map(|p| &p.keys)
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
        self.contact_pins
            .iter()
            .find(|p| p.keys.account_id == *account)
            .map(|p| &p.keys)
    }

    /// The restore epoch of the book floor, which a pin noted now carries.
    fn floor_epoch(&self) -> u64 {
        self.book_floor.map_or(0, |f| f.restore_epoch)
    }

    /// Notes keys this device saw confirmed (in the contact book): the pin
    /// only rises. A lower generation than the pin, or other keys at the
    /// pinned generation, is `contact_key_older` and the pin stays (with the
    /// restore epoch it had).
    pub fn note_contact(&mut self, keys: &PinnedKeys) -> Result<(), Error> {
        let restore_epoch = self.floor_epoch();
        match self
            .contact_pins
            .iter_mut()
            .find(|p| p.keys.account_id == keys.account_id)
        {
            None => self.contact_pins.push(ContactPin {
                keys: *keys,
                restore_epoch,
            }),
            Some(pin) if pin.keys.refuses(keys) => return Err(Error::ContactKeyOlder),
            Some(pin) => {
                pin.keys = *keys;
                pin.restore_epoch = pin.restore_epoch.max(restore_epoch);
            }
        }
        Ok(())
    }

    /// Forgets a contact the user removed from the book (once the server has
    /// the book without them): this device's pin of their keys and its record of
    /// having confirmed them here go. Only then can a new comparison of all
    /// 30 digits take keys of a lower generation (an account that a
    /// legitimate restore took back). The floors this device kept for that
    /// person's shares go with it (the room is the user's to free); every
    /// other pin stays.
    pub fn forget_contact(&mut self, account: &AccountId) {
        self.contact_pins.retain(|p| p.keys.account_id != *account);
        self.confirmed_here.retain(|k| k.account_id != *account);
        // The user's own act frees the room the contact used: its shares wait for a new comparison anyway.
        self.floors.retain(|f| f.sharer != *account);
    }

    /// Records a confirmation on this device after a comparison of all 30
    /// digits: the pin becomes exactly these keys, also when they are of a
    /// lower generation (an account that a legitimate restore took back),
    /// and these keys count as confirmed here.
    pub fn confirm_contact(&mut self, keys: PinnedKeys) {
        let pin = ContactPin {
            keys,
            restore_epoch: self.floor_epoch(),
        };
        match self
            .contact_pins
            .iter_mut()
            .find(|p| p.keys.account_id == keys.account_id)
        {
            Some(slot) => *slot = pin,
            None => self.contact_pins.push(pin),
        }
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

    /// Opens the contact book the server holds at `rev` ([`open_contacts`])
    /// after checking it against the floor ([`SharingRecord::check_book`]),
    /// and notes it: the floor rises ([`SharingRecord::note_book`]) and the
    /// keys of its contacts are noted ([`SharingRecord::note_contact`]; a pin
    /// that refuses a contact's keys stays, and the contact stays refused).
    ///
    /// **A removal reaches every device.** When the book is newer than the
    /// floor (a higher `rev` in the floor's restore epoch), a contact this
    /// device pinned that is not in it was removed by the user on another
    /// device: their pin and "confirmed here" go, as
    /// [`SharingRecord::forget_contact`] does on the device that removed them,
    /// so a new comparison of all 30 digits may take keys of a lower
    /// generation. Only the user's devices can seal a book (under VK), and
    /// the floor refuses an older one inside its restore epoch. That holds
    /// only for a pin noted in the floor's restore epoch: one carried over an
    /// accepted restore stays until a book of the new epoch has shown the
    /// contact at keys it accepts, so a restore (or one the server fakes)
    /// cannot walk the device through older books without them into one with
    /// their older keys. The book at the floor's own `rev`, an older one, and
    /// the first one after a newer restore epoch forget nothing. A contact in
    /// the book keeps their pin; the floors of their shares stay (they are the
    /// book's).
    ///
    /// On an error the record is left as it was. Spec: Fase 1 § 4.5.
    pub fn open_book(
        &mut self,
        vault: &UnlockedVault,
        rev: u64,
        restore_epoch: u64,
        blob: &[u8],
    ) -> Result<ContactBook, Error> {
        self.check_book(rev, restore_epoch)?;
        let book = open_contacts(vault, rev, blob)?;
        let newer = self
            .book_floor
            .is_some_and(|f| restore_epoch <= f.restore_epoch && rev > f.rev);
        self.note_book(rev, restore_epoch);
        if newer {
            let epoch = self.floor_epoch();
            let gone: Vec<AccountId> = self
                .contact_pins
                .iter()
                .filter(|p| p.restore_epoch >= epoch && book.get(&p.keys.account_id).is_none())
                .map(|p| p.keys.account_id)
                .collect();
            for account in &gone {
                self.forget_contact(account);
            }
        }
        for c in book.contacts() {
            // A pin that refuses the book's keys stays; `state_of` refuses
            // that contact from then on.
            let _ = self.note_contact(&c.keys);
        }
        Ok(book)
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

    /// The floor this device holds for a sharer's item while it has accepted
    /// `restore_epoch`: one of that epoch, or of a newer one (then the
    /// caller's epoch is behind, and the floor still holds). `None` for none.
    pub fn recipient_floor(
        &self,
        sharer: &AccountId,
        item_id: &ItemId,
        restore_epoch: u64,
    ) -> Option<u64> {
        self.floors
            .iter()
            .find(|f| f.sharer == *sharer && f.item_id == *item_id)
            .filter(|f| f.restore_epoch >= restore_epoch)
            .map(|f| f.rev)
    }

    /// Whether the record can keep a floor of `sharer`'s `item_id` within the
    /// sharer's budget (`budget` floors, [`FLOORS_PER_CONTACT`]). A floor the
    /// record holds already can always rise. A new one fits under the budget;
    /// at the budget, the oldest floor of the sharer whose share is not in
    /// `active` (the shares the inbox lists now, as sharer and item) goes to
    /// make room, and only the floor of an ended share ever does. With none
    /// ended, `false`: the sharer's new share is refused, and nothing changes.
    pub fn make_room_for(
        &mut self,
        sharer: &AccountId,
        item_id: &ItemId,
        budget: usize,
        active: &[(AccountId, ItemId)],
    ) -> bool {
        if self
            .floors
            .iter()
            .any(|f| f.sharer == *sharer && f.item_id == *item_id)
        {
            return true;
        }
        let held = self.floors.iter().filter(|f| f.sharer == *sharer).count();
        if held < budget {
            return true;
        }
        let ended = self.floors.iter().position(|f| {
            f.sharer == *sharer && !active.iter().any(|(s, i)| s == sharer && *i == f.item_id)
        });
        match ended {
            Some(at) => {
                self.floors.remove(at);
                true
            }
            None => false,
        }
    }

    /// How many recipient's floors the record keeps for a contact.
    pub fn recipient_floor_count(&self, sharer: &AccountId) -> usize {
        self.floors.iter().filter(|f| f.sharer == *sharer).count()
    }

    /// Notes a revision of a sharer's item this device opened, while it has
    /// accepted `restore_epoch`. Within an epoch the floor only rises; a
    /// floor of an older epoch is replaced (and every floor of an older epoch
    /// goes: none of them holds any more); one of a newer epoch stays.
    pub fn note_recipient_floor(
        &mut self,
        sharer: AccountId,
        item_id: ItemId,
        rev: u64,
        restore_epoch: u64,
    ) {
        self.floors.retain(|f| f.restore_epoch >= restore_epoch);
        match self
            .floors
            .iter_mut()
            .find(|f| f.sharer == sharer && f.item_id == item_id)
        {
            Some(slot) if slot.restore_epoch > restore_epoch => {}
            Some(slot) => slot.rev = slot.rev.max(rev),
            None => self.floors.push(RecipientFloor {
                sharer,
                item_id,
                rev,
                restore_epoch,
            }),
        }
    }

    /// The recipient's floors this device holds.
    pub fn recipient_floors(&self) -> &[RecipientFloor] {
        &self.floors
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
        let contact_pins = keys_list(take_list(&mut e, "pins")?, true)?;
        let confirmed_here = keys_list(take_list(&mut e, "here")?, false)?
            .into_iter()
            .map(|p| p.keys)
            .collect();
        let mut floors: Vec<RecipientFloor> = Vec::new();
        if let Some(list) = e.take("floors") {
            for v in list.into_array().map_err(|_| bad())? {
                let b = v.into_bytes().map_err(|_| bad())?;
                if b.len() != FLOOR_ENTRY_LEN {
                    return Err(bad());
                }
                let (sharer, rest) = b.split_first_chunk::<16>().ok_or_else(bad)?;
                let (item, rest) = rest.split_first_chunk::<16>().ok_or_else(bad)?;
                let (rev, epoch) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
                let epoch: [u8; 8] = epoch.try_into().map_err(|_| bad())?;
                let floor = RecipientFloor {
                    sharer: AccountId::from_bytes(*sharer),
                    item_id: ItemId::from_bytes(*item),
                    rev: u64::from_be_bytes(*rev),
                    restore_epoch: u64::from_be_bytes(epoch),
                };
                if floors
                    .iter()
                    .any(|f| f.sharer == floor.sharer && f.item_id == floor.item_id)
                {
                    return Err(bad());
                }
                floors.push(floor);
            }
        }
        Ok(Self {
            book_floor,
            own_keys,
            items,
            contact_pins,
            confirmed_here,
            floors,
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
        let pins = self
            .contact_pins
            .iter()
            .map(|p| keys_value(&p.keys, p.restore_epoch))
            .collect();
        m.push(("pins".to_owned(), Value::Array(pins)));
        let here = self
            .confirmed_here
            .iter()
            .map(|k| keys_value(k, 0))
            .collect();
        m.push(("here".to_owned(), Value::Array(here)));
        if !self.floors.is_empty() {
            let floors = self
                .floors
                .iter()
                .map(|f| {
                    let mut b = Vec::with_capacity(FLOOR_ENTRY_LEN);
                    b.extend_from_slice(f.sharer.as_bytes());
                    b.extend_from_slice(f.item_id.as_bytes());
                    b.extend_from_slice(&f.rev.to_be_bytes());
                    b.extend_from_slice(&f.restore_epoch.to_be_bytes());
                    Value::Bytes(b)
                })
                .collect();
            m.push(("floors".to_owned(), Value::Array(floors)));
        }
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

/// `{a, g, s, x}`, and `e` when `restore_epoch` is not 0.
fn keys_value(k: &PinnedKeys, restore_epoch: u64) -> Value {
    let mut entry = keys_entries(k);
    if restore_epoch != 0 {
        entry.push(("e".to_owned(), Value::uint(restore_epoch)));
    }
    Value::Map(entry)
}

/// A list of `{a, g, s, x}`, one per account, with `e` (a restore epoch,
/// absent: 0) where `epochs` allows it.
fn keys_list(list: Vec<Value>, epochs: bool) -> Result<Vec<ContactPin>, Error> {
    let mut out: Vec<ContactPin> = Vec::with_capacity(list.len());
    for v in list {
        let mut e = closed(v)?;
        let keys = take_keys(&mut e)?;
        // Without `epochs` an `e` is left in the map, and `end` refuses it.
        let restore_epoch = match epochs.then(|| e.take("e")).flatten() {
            Some(v) => v.as_u64().ok_or_else(bad)?,
            None => 0,
        };
        end(e)?;
        if out.iter().any(|p| p.keys.account_id == keys.account_id) {
            return Err(bad());
        }
        out.push(ContactPin {
            keys,
            restore_epoch,
        });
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
