//! The contact book: the confirmed contacts of an account and the floors of
//! what it has received, in one blob sealed under `K_contacts`.
//!
//! Spec: Fase 1 § 4.5 ("The contact book", "States", "What the states
//! allow"), § 8.8 ("The size of the book") and Appendix B:
//!
//! ```text
//! K_contacts = vk_derive("ferret/v1/contacts")
//! blob = AEAD(K_contacts, nonce, pt = pad(cbor),
//!        aad = TLV[ label="ferret/v1/contacts", suite, account_id, vault_id,
//!                   vk_epoch, rev ])
//!
//! { "schema": 1,
//!   "contacts": [ { "a": bytes(16), "e": text, "s": bytes(32), "x": bytes(32),
//!                   "g": u64, "v": u64 } ],
//!   "floors_epoch": u64,
//!   "floors": [ { "a": bytes(16), "f": [ bytes(24): item_id ‖ u64be rev ] } ],
//!   "shares": [ bytes(120): share_id ‖ item_id ‖ recipient_id ‖
//!               u64be key_generation ‖ ik_commit ‖ prev_commit ]? }
//! ```
//!
//! `shares` are the account's own shares, as the user made them on any of
//! their devices, each with the `ik_commit` of the item key its newest
//! grant seals and the one before it (`prev_commit`: the key the server
//! holds until it takes the re-key that made the newest grant). Only a share
//! in the book whose entry names the item key of the row being re-keyed (the
//! row this device holds and opened itself) is ever sealed to again (a
//! re-key, a stop, a resume), so the server cannot make the client seal an
//! item key to an account the user did not choose, nor to one a stop ended
//! (a stop takes that share's entry out; a book that never learned of the
//! stop has it only at keys from before the stop, which the row after the
//! stop is not under). A book without the key holds no own share; the key is
//! written only when it has one.
//!
//! Unknown keys of the book, of a contact and of a sharer's floors are kept
//! and written back after the known keys, in the order they were read.
//!
//! **Size.** At most 100 contacts (one per account), at most 1 000 floors,
//! and the CBOR must fit a padded body (less than 61 440 bytes). A change
//! after which it would not fit is `contacts_full` and leaves the book as it
//! was. The `*_making_room` forms first drop the floors of ended shares,
//! oldest first (the order of the book: a sharer's floors in the order they
//! were first written, the sharers in the order of their first floor); they
//! never drop a contact or the floor of an active share.
//!
//! **Floors** only rise, and belong to the restore epoch of `floors_epoch`.
//! A device that has accepted an older epoch writes none; a device that has
//! accepted a newer one starts the list again. A merge (`409` on the upload)
//! takes the floors of the higher epoch as a whole.

use crate::cbor::{self, Entries, Value};
use crate::error::{Error, InputError, MalformedKind};
use crate::ids::{AccountId, ItemId, ShareId};
use crate::item::pad::{MAX_PLAINTEXT, pad, unpad};
use crate::keys::UnlockedVault;
use crate::prim::aead::{aead_open, aead_seal};
use crate::rng::SecureRng;
use crate::sharing::share::ShareGrant;
use crate::sharing::user_keys::{
    PinnedKeys, UserKeysPublic, check_generation, verify_user_keys_public,
};
use crate::tlv::{SUITE, Tlv, tag};
use zeroize::Zeroizing;

/// The most contacts a book holds.
pub const MAX_CONTACTS: usize = 100;
/// The most floors a book holds, over all sharers.
pub const MAX_FLOORS: usize = 1_000;
/// The most own shares a book holds (the most shares one account makes).
pub const MAX_OWN_SHARES: usize = 1_000;
/// The most own shares of one item (an item is shared with at most 10
/// people).
pub const MAX_SHARES_PER_ITEM: usize = 10;
/// The longest e-mail of a contact, in bytes.
pub const MAX_EMAIL_BYTES: usize = 254;
/// The `schema` this version reads and writes.
pub const CONTACTS_SCHEMA: u64 = 1;
/// The largest blob the server stores (and this version opens).
pub const MAX_CONTACTS_BLOB: usize = 65_536;
/// Label of the AAD. Spec: Fase 1 § 4.5.
const LABEL_CONTACTS: &str = "ferret/v1/contacts";

const fn bad() -> Error {
    Error::Malformed(MalformedKind::ContactBook)
}

/// What the book says about the keys the server shows for an account.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContactState {
    /// The same keys and generation as pinned.
    Verified,
    /// The same account with other keys at the pinned generation, or a
    /// higher generation: "the key has changed".
    Changed,
    /// Not in the book.
    Unknown,
}

/// One confirmed contact.
#[derive(Clone, PartialEq, Eq)]
pub struct Contact {
    /// The account, generation and keys that were confirmed.
    pub keys: PinnedKeys,
    /// The e-mail as the lookup gave it when the contact was confirmed.
    pub email: String,
    /// When the contact was confirmed (Unix milliseconds).
    pub verified_at: u64,
    /// Keys this version does not know, in the order they were read.
    pub extra: Vec<(String, Value)>,
}

/// The floors that one sharer's items have in the book.
#[derive(Clone, PartialEq, Eq)]
pub struct SharerFloors {
    /// The account of the person who shares.
    pub sharer: AccountId,
    /// `(item_id, highest rev opened)`, in the order they were first written.
    pub items: Vec<(ItemId, u64)>,
    /// Keys this version does not know, in the order they were read.
    pub extra: Vec<(String, Value)>,
}

/// One share the account made: the share, the item and the recipient with
/// the generation of the recipient's keys the share was made for, and the
/// `ik_commit` of the item key its current grant seals.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwnShare {
    /// The share.
    pub share_id: ShareId,
    /// The shared item.
    pub item_id: ItemId,
    /// The account it is shared with.
    pub recipient: AccountId,
    /// The recipient's generation the share was made or last sealed for.
    pub key_generation: u64,
    /// The commitment to the item key the share's newest grant seals.
    pub ik_commit: [u8; 32],
    /// The commitment to the item key before it: the server's until it takes
    /// the re-key that made the newest grant (the request may fail).
    pub prev_commit: [u8; 32],
}

impl OwnShare {
    /// Whether this entry vouches for a share the server lists: the same
    /// share, item and recipient, keys of this generation or a newer one,
    /// and a grant for the item key `ik_commit`, the newest or the one before
    /// (`None`: the user's explicit "Continue sharing" of this share, which
    /// seals to it anew).
    pub fn vouches(
        &self,
        share_id: &ShareId,
        item_id: &ItemId,
        recipient: &AccountId,
        key_generation: u64,
        ik_commit: Option<&[u8; 32]>,
    ) -> bool {
        self.share_id == *share_id
            && self.item_id == *item_id
            && self.recipient == *recipient
            && key_generation >= self.key_generation
            && ik_commit.is_none_or(|c| *c == self.ik_commit || *c == self.prev_commit)
    }

    fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let (share, rest) = b.split_first_chunk::<16>().ok_or_else(bad)?;
        let (item, rest) = rest.split_first_chunk::<16>().ok_or_else(bad)?;
        let (recipient, rest) = rest.split_first_chunk::<16>().ok_or_else(bad)?;
        let (generation, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let (ik_commit, prev_commit) = rest.split_first_chunk::<32>().ok_or_else(bad)?;
        let prev_commit: [u8; 32] = prev_commit.try_into().map_err(|_| bad())?;
        Ok(Self {
            share_id: ShareId::from_bytes(*share),
            item_id: ItemId::from_bytes(*item),
            recipient: AccountId::from_bytes(*recipient),
            key_generation: u64::from_be_bytes(*generation),
            ik_commit: *ik_commit,
            prev_commit,
        })
    }

    fn to_value(self) -> Value {
        let mut b = Vec::with_capacity(120);
        b.extend_from_slice(self.share_id.as_bytes());
        b.extend_from_slice(self.item_id.as_bytes());
        b.extend_from_slice(self.recipient.as_bytes());
        b.extend_from_slice(&self.key_generation.to_be_bytes());
        b.extend_from_slice(&self.ik_commit);
        b.extend_from_slice(&self.prev_commit);
        Value::Bytes(b)
    }
}

/// The contact book of an account.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactBook {
    contacts: Vec<Contact>,
    floors_epoch: u64,
    floors: Vec<SharerFloors>,
    shares: Vec<OwnShare>,
    extra: Vec<(String, Value)>,
}

// Contacts carry e-mails: `Debug` shows the shape only.
impl core::fmt::Debug for Contact {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Contact")
            .field("account_id", &self.keys.account_id)
            .field("key_generation", &self.keys.key_generation)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SharerFloors {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharerFloors")
            .field("floors", &self.items.len())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for ContactBook {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ContactBook")
            .field("contacts", &self.contacts.len())
            .field("floors_epoch", &self.floors_epoch)
            .field("floors", &self.floor_count())
            .field("shares", &self.shares.len())
            .finish_non_exhaustive()
    }
}

/// An e-mail of 1 to 254 bytes.
fn check_email(email: &str) -> Result<(), Error> {
    if email.is_empty() {
        Err(Error::InvalidInput(InputError::TooShort))
    } else if email.len() > MAX_EMAIL_BYTES {
        Err(Error::InvalidInput(InputError::TooLong))
    } else {
        Ok(())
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

impl Contact {
    fn from_value(value: Value) -> Result<Self, Error> {
        let mut e = Entries::new(value.into_map().map_err(|_| bad())?);
        let account_id = AccountId::from_bytes(take_array(&mut e, "a")?);
        let email = e
            .take("e")
            .ok_or_else(bad)?
            .into_text()
            .map_err(|_| bad())?;
        check_email(&email).map_err(|_| bad())?;
        let sign_public = take_array(&mut e, "s")?;
        let seal_public = take_array(&mut e, "x")?;
        let key_generation = take_u64(&mut e, "g")?;
        check_generation(key_generation).map_err(|_| bad())?;
        let verified_at = take_u64(&mut e, "v")?;
        Ok(Self {
            keys: PinnedKeys {
                account_id,
                key_generation,
                sign_public,
                seal_public,
            },
            email,
            verified_at,
            extra: e.into_rest(),
        })
    }

    fn to_value(&self) -> Value {
        let mut m = vec![
            (
                "a".to_owned(),
                Value::Bytes(self.keys.account_id.as_bytes().to_vec()),
            ),
            ("e".to_owned(), Value::text(self.email.as_str())),
            ("s".to_owned(), Value::Bytes(self.keys.sign_public.to_vec())),
            ("x".to_owned(), Value::Bytes(self.keys.seal_public.to_vec())),
            ("g".to_owned(), Value::uint(self.keys.key_generation)),
            ("v".to_owned(), Value::uint(self.verified_at)),
        ];
        m.extend(self.extra.iter().cloned());
        Value::Map(m)
    }
}

impl SharerFloors {
    fn from_value(value: Value) -> Result<Self, Error> {
        let mut e = Entries::new(value.into_map().map_err(|_| bad())?);
        let sharer = AccountId::from_bytes(take_array(&mut e, "a")?);
        let list = e
            .take("f")
            .ok_or_else(bad)?
            .into_array()
            .map_err(|_| bad())?;
        let mut items: Vec<(ItemId, u64)> = Vec::with_capacity(list.len());
        for entry in list {
            let b = entry.into_bytes().map_err(|_| bad())?;
            let (id, rev) = b.split_first_chunk::<16>().ok_or_else(bad)?;
            let rev: [u8; 8] = rev.try_into().map_err(|_| bad())?;
            let id = ItemId::from_bytes(*id);
            if items.iter().any(|(known, _)| *known == id) {
                return Err(bad());
            }
            items.push((id, u64::from_be_bytes(rev)));
        }
        Ok(Self {
            sharer,
            items,
            extra: e.into_rest(),
        })
    }

    fn to_value(&self) -> Value {
        let list = self
            .items
            .iter()
            .map(|(id, rev)| {
                let mut b = Vec::with_capacity(24);
                b.extend_from_slice(id.as_bytes());
                b.extend_from_slice(&rev.to_be_bytes());
                Value::Bytes(b)
            })
            .collect();
        let mut m = vec![
            (
                "a".to_owned(),
                Value::Bytes(self.sharer.as_bytes().to_vec()),
            ),
            ("f".to_owned(), Value::Array(list)),
        ];
        m.extend(self.extra.iter().cloned());
        Value::Map(m)
    }
}

impl ContactBook {
    /// A book with no contacts and no floors (`floors_epoch` 0).
    pub fn empty() -> Self {
        Self {
            contacts: Vec::new(),
            floors_epoch: 0,
            floors: Vec::new(),
            shares: Vec::new(),
            extra: Vec::new(),
        }
    }

    /// The account's own shares, in the order they were made.
    pub fn own_shares(&self) -> &[OwnShare] {
        &self.shares
    }

    /// The entry of an own share, if the book holds it.
    pub fn own_share(&self, share_id: &ShareId) -> Option<&OwnShare> {
        self.shares.iter().find(|s| s.share_id == *share_id)
    }

    /// Records a share the user makes. An entry of the same share, or of the
    /// same item and recipient (one account holds at most one share of an
    /// item), is replaced. An 11th share of an item, a 1 001st share, or a
    /// book that would not fit any more is `contacts_full`, and the book is
    /// left as it was.
    ///
    /// Spec: Fase 1 § 4.4 ("Sharing IK") and § 4.5.
    pub fn add_share(&mut self, share: OwnShare) -> Result<(), Error> {
        check_generation(share.key_generation)?;
        let mut next = self.clone();
        next.shares.retain(|s| {
            s.share_id != share.share_id
                && !(s.item_id == share.item_id && s.recipient == share.recipient)
        });
        let of_item = next
            .shares
            .iter()
            .filter(|s| s.item_id == share.item_id)
            .count();
        if of_item >= MAX_SHARES_PER_ITEM || next.shares.len() >= MAX_OWN_SHARES {
            return Err(Error::ContactsFull);
        }
        next.shares.push(share);
        if !next.fits() {
            return Err(Error::ContactsFull);
        }
        *self = next;
        Ok(())
    }

    /// After a re-key of `item` from the row under the item key `from` to the
    /// item key `to`: the shares `drop` names go (16-byte ids one after the
    /// other: the shares the re-key ends, or the item's id for every share of
    /// it, as after a deletion), and each share `resealed` (sealed to only
    /// because its entry vouched for `from`, or the share the user resumed)
    /// moves to `to` and to the generation it was sealed for (never lower),
    /// with `from`, the key the server holds until it takes the re-key, as the
    /// one before: a request the server refuses or never gets leaves it sealed
    /// to again at the next re-key. Every other entry stays exactly as it is
    /// (a paused share, one the server's list left out, a stale entry of a
    /// stopped share in an older book): it never moves to a later key. Nothing
    /// is added. Returns whether the book changed.
    pub fn after_rekey(
        &mut self,
        item: &ItemId,
        from: &[u8; 32],
        to: &[u8; 32],
        resealed: &[ShareGrant],
        drop: &[u8],
        kept: bool,
    ) -> bool {
        let before = self.shares.len();
        self.shares.retain(|s| {
            s.item_id != *item
                || !drop
                    .chunks(16)
                    .any(|d| d == s.share_id.as_bytes() || d == s.item_id.as_bytes())
        });
        let mut changed = self.shares.len() != before;
        for g in resealed {
            if let Some(s) = self
                .shares
                .iter_mut()
                .find(|s| s.share_id == g.share_id && s.item_id == *item)
            {
                s.key_generation = s.key_generation.max(g.key_generation);
                s.prev_commit = *from;
                s.ik_commit = *to;
                changed = true;
            }
        }
        if kept {
            for s in &mut self.shares {
                if s.item_id == *item && (s.ik_commit == *from || s.prev_commit == *from) {
                    s.prev_commit = *from;
                    s.ik_commit = *to;
                    changed = true;
                }
            }
        }
        changed
    }

    /// Keeps only the own shares that `keep` names by their share or their
    /// item (16-byte ids one after the other): the others ended with a
    /// deleted item. Returns whether one went.
    pub fn keep_shares(&mut self, keep: &[u8]) -> bool {
        let before = self.shares.len();
        self.shares.retain(|s| {
            keep.chunks(16)
                .any(|k| k == s.share_id.as_bytes() || k == s.item_id.as_bytes())
        });
        self.shares.len() != before
    }

    /// The contacts, in the order of the book.
    pub fn contacts(&self) -> &[Contact] {
        &self.contacts
    }

    /// The floors, per sharer, in the order of the book.
    pub fn floors(&self) -> &[SharerFloors] {
        &self.floors
    }

    /// The restore epoch the floors belong to.
    pub fn floors_epoch(&self) -> u64 {
        self.floors_epoch
    }

    /// The number of floors over all sharers.
    pub fn floor_count(&self) -> usize {
        self.floors
            .iter()
            .fold(0usize, |n, g| n.saturating_add(g.items.len()))
    }

    /// The contact of this account, if it is in the book.
    pub fn get(&self, account: &AccountId) -> Option<&Contact> {
        self.contacts.iter().find(|c| c.keys.account_id == *account)
    }

    /// What the book says about the keys the server shows for an account.
    ///
    /// `pin` is the device's own pin of that contact (its sharing record),
    /// if it has one; a pin of another account is `input_other_account`
    /// (the caller looked up the wrong pin). The keys must verify
    /// ([`verify_user_keys_public`], else `decrypt` or
    /// `malformed_user_keys`). A lower generation than
    /// the pin, or other keys at the pinned generation, is
    /// `contact_key_older` whatever the book says; so is a lower generation
    /// than the book's. Otherwise: the book's keys and generation are
    /// [`ContactState::Verified`], other keys or a higher generation
    /// [`ContactState::Changed`], an account not in the book
    /// [`ContactState::Unknown`].
    ///
    /// Spec: Fase 1 § 4.5 ("States").
    pub fn state_of(
        &self,
        public: &UserKeysPublic,
        pin: Option<&PinnedKeys>,
    ) -> Result<ContactState, Error> {
        verify_user_keys_public(public)?;
        let shown = public.pinned();
        if let Some(pin) = pin {
            if pin.account_id != shown.account_id {
                return Err(Error::InvalidInput(InputError::OtherAccount));
            }
            if pin.refuses(&shown) {
                return Err(Error::ContactKeyOlder);
            }
        }
        let Some(contact) = self.get(&shown.account_id) else {
            return Ok(ContactState::Unknown);
        };
        if shown.key_generation < contact.keys.key_generation {
            return Err(Error::ContactKeyOlder);
        }
        if shown.key_generation == contact.keys.key_generation && contact.keys.same_keys(&shown) {
            Ok(ContactState::Verified)
        } else {
            Ok(ContactState::Changed)
        }
    }

    /// Confirms a contact after the user compared all 30 digits: the keys
    /// must verify, the e-mail has 1 to 254 bytes. An entry of the same
    /// account is replaced by keys of the same or a higher generation; a
    /// lower generation than the entry's is `contact_key_older` (as
    /// [`ContactBook::state_of`] says of such keys), so a comparison made
    /// before the book moved on can never take it back. After a legitimate
    /// restore the user removes the contact first (which also drops this
    /// device's pin of them, `SharingRecord::forget_contact`), and a new
    /// comparison confirms the keys the account has now. A 101st contact, or a book that would
    /// not fit any more, is `contacts_full`, and the book is left as it was.
    ///
    /// Spec: Fase 1 § 4.5 ("States") and Appendix B.
    pub fn confirm(
        &mut self,
        email: &str,
        public: UserKeysPublic,
        now_ms: u64,
    ) -> Result<(), Error> {
        check_email(email)?;
        verify_user_keys_public(&public)?;
        if self
            .get(&public.account_id)
            .is_some_and(|c| public.key_generation < c.keys.key_generation)
        {
            return Err(Error::ContactKeyOlder);
        }
        let entry = Contact {
            keys: public.pinned(),
            email: email.to_owned(),
            verified_at: now_ms,
            extra: Vec::new(),
        };
        let mut next = self.clone();
        match next
            .contacts
            .iter_mut()
            .find(|c| c.keys.account_id == entry.keys.account_id)
        {
            Some(slot) => *slot = entry,
            None => {
                if next.contacts.len() >= MAX_CONTACTS {
                    return Err(Error::ContactsFull);
                }
                next.contacts.push(entry);
            }
        }
        if !next.fits() {
            return Err(Error::ContactsFull);
        }
        *self = next;
        Ok(())
    }

    /// [`ContactBook::confirm`], dropping the floors of ended shares (oldest
    /// first; `is_active` says which shares are active) until the contact
    /// fits. `contacts_full` when it still does not, and the book is left as
    /// it was.
    pub fn confirm_making_room(
        &mut self,
        email: &str,
        public: UserKeysPublic,
        now_ms: u64,
        is_active: impl Fn(&AccountId, &ItemId) -> bool,
    ) -> Result<(), Error> {
        let mut next = self.clone();
        loop {
            match next.confirm(email, public.clone(), now_ms) {
                Err(Error::ContactsFull) => {
                    let replaces = next.get(&public.account_id).is_some();
                    if (!replaces && next.contacts.len() >= MAX_CONTACTS)
                        || !next.drop_oldest_ended(&is_active)
                    {
                        return Err(Error::ContactsFull);
                    }
                }
                Err(e) => return Err(e),
                Ok(()) => {
                    *self = next;
                    return Ok(());
                }
            }
        }
    }

    /// Removes the contact of this account. Returns whether there was one.
    /// Its floors stay, and no share ends by this (a stop does that).
    pub fn remove(&mut self, account: &AccountId) -> bool {
        let before = self.contacts.len();
        self.contacts.retain(|c| c.keys.account_id != *account);
        self.contacts.len() != before
    }

    /// Removes the contact to make room: the user's own choice when the
    /// contact's budget of floors is spent or the device's record is full.
    /// The floors of the person's shares and the user's own shares with the
    /// person go with it (a re-key no longer seals to them). Returns whether
    /// there was one.
    pub fn remove_freeing_room(&mut self, account: &AccountId) -> bool {
        if !self.remove(account) {
            return false;
        }
        self.floors.retain(|g| g.sharer != *account);
        self.shares.retain(|s| s.recipient != *account);
        true
    }

    /// The floor of an item of a sharer, for a device that has accepted
    /// `restore_epoch`. Floors of an older epoch than the device's no longer
    /// hold the item back (`None`).
    pub fn floor(&self, sharer: &AccountId, item: &ItemId, restore_epoch: u64) -> Option<u64> {
        if restore_epoch > self.floors_epoch {
            return None;
        }
        self.floors
            .iter()
            .find(|g| g.sharer == *sharer)?
            .items
            .iter()
            .find(|(id, _)| id == item)
            .map(|(_, rev)| *rev)
    }

    /// Raises the floor of an item of a sharer to `rev` (never lowers it).
    ///
    /// * `restore_epoch` below the book's `floors_epoch`: the device has not
    ///   accepted the book's epoch, writes nothing and gets `false`.
    /// * Above it: the floors of the older epoch are dropped, and the list
    ///   starts again under `restore_epoch`.
    /// * A 1 001st floor, or a book that would not fit any more:
    ///   `contacts_full`, and the book is left as it was.
    ///
    /// Spec: Fase 1 § 4.5 and § 8.9 ("The floor").
    pub fn set_floor(
        &mut self,
        sharer: AccountId,
        item: ItemId,
        rev: u64,
        restore_epoch: u64,
    ) -> Result<bool, Error> {
        if restore_epoch < self.floors_epoch {
            return Ok(false);
        }
        let mut next = self.clone();
        if restore_epoch > next.floors_epoch {
            next.floors.clear();
            next.floors_epoch = restore_epoch;
        }
        let count = next.floor_count();
        match next.floors.iter_mut().find(|g| g.sharer == sharer) {
            Some(group) => match group.items.iter_mut().find(|(id, _)| *id == item) {
                Some(slot) => slot.1 = slot.1.max(rev),
                None => {
                    if count >= MAX_FLOORS {
                        return Err(Error::ContactsFull);
                    }
                    group.items.push((item, rev));
                }
            },
            None => {
                if count >= MAX_FLOORS {
                    return Err(Error::ContactsFull);
                }
                next.floors.push(SharerFloors {
                    sharer,
                    items: vec![(item, rev)],
                    extra: Vec::new(),
                });
            }
        }
        if !next.fits() {
            return Err(Error::ContactsFull);
        }
        *self = next;
        Ok(true)
    }

    /// [`ContactBook::set_floor`], dropping the floors of ended shares
    /// (oldest first) until the floor fits. `contacts_full` when it still
    /// does not (the new share then keeps a floor on the device only), and
    /// the book is left as it was.
    pub fn set_floor_making_room(
        &mut self,
        sharer: AccountId,
        item: ItemId,
        rev: u64,
        restore_epoch: u64,
        is_active: impl Fn(&AccountId, &ItemId) -> bool,
    ) -> Result<bool, Error> {
        let mut next = self.clone();
        loop {
            match next.set_floor(sharer, item, rev, restore_epoch) {
                Err(Error::ContactsFull) => {
                    if !next.drop_oldest_ended(&is_active) {
                        return Err(Error::ContactsFull);
                    }
                }
                Err(e) => return Err(e),
                Ok(written) => {
                    *self = next;
                    return Ok(written);
                }
            }
        }
    }

    /// Takes the floors of another copy of the book into this one.
    ///
    /// **Direction.** After a `409` on the upload, `self` is the current book
    /// the client has just opened from the server (the base it applies its
    /// change to again and seals at `current_rev + 1`), and `other` is the
    /// device's own copy that the server refused. The contacts are not
    /// merged: the caller applies its own contact change to `self` again.
    ///
    /// * The higher `floors_epoch` wins as a whole: the floors of a lower
    ///   epoch are dropped, never taken per item by maximum.
    /// * In the same epoch each item keeps the higher floor; a sharer or an
    ///   item that only `other` has is added after the ones of `self`, and a
    ///   sharer's unknown keys that only `other` has are kept.
    ///
    /// The result can break the limits (more than 1 000 floors, or CBOR that
    /// no longer fits); [`seal_contacts`] then refuses it with
    /// `contacts_full`.
    ///
    /// Spec: Fase 1 § 4.5 ("Merging across epochs").
    pub fn merge_floors(&mut self, other: &ContactBook) {
        if other.floors_epoch > self.floors_epoch {
            self.floors = other.floors.clone();
            self.floors_epoch = other.floors_epoch;
            return;
        }
        if other.floors_epoch < self.floors_epoch {
            return;
        }
        for theirs in &other.floors {
            match self.floors.iter_mut().find(|g| g.sharer == theirs.sharer) {
                None => self.floors.push(theirs.clone()),
                Some(ours) => {
                    for (id, rev) in &theirs.items {
                        match ours.items.iter_mut().find(|(known, _)| known == id) {
                            Some(slot) => slot.1 = slot.1.max(*rev),
                            None => ours.items.push((*id, *rev)),
                        }
                    }
                    for (key, value) in &theirs.extra {
                        if !ours.extra.iter().any(|(k, _)| k == key) {
                            ours.extra.push((key.clone(), value.clone()));
                        }
                    }
                }
            }
        }
    }

    /// Drops the oldest floor whose share has ended. Returns whether one
    /// was dropped. A sharer with no floors and no unknown keys left goes
    /// with it.
    fn drop_oldest_ended(&mut self, is_active: &impl Fn(&AccountId, &ItemId) -> bool) -> bool {
        let found = self.floors.iter().enumerate().find_map(|(gi, group)| {
            group
                .items
                .iter()
                .position(|(id, _)| !is_active(&group.sharer, id))
                .map(|ii| (gi, ii))
        });
        let Some((gi, ii)) = found else {
            return false;
        };
        let Some(group) = self.floors.get_mut(gi) else {
            return false;
        };
        group.items.remove(ii);
        if group.items.is_empty() && group.extra.is_empty() {
            self.floors.remove(gi);
        }
        true
    }

    /// Whether the book has at most 1 000 floors and its CBOR fits a padded
    /// body.
    fn fits(&self) -> bool {
        self.floor_count() <= MAX_FLOORS && cbor::encoded_len(&self.to_value()) <= MAX_PLAINTEXT
    }

    /// Reads a book from its CBOR. Another `schema` is `unsupported`; a book
    /// that breaks the shape or the limits of Appendix B is
    /// `malformed_contact_book`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(cbor::decode(bytes)?)
    }

    /// Reads a book from a CBOR tree.
    pub fn from_value(value: Value) -> Result<Self, Error> {
        let mut e = Entries::new(value.into_map().map_err(|_| bad())?);
        let schema = take_u64(&mut e, "schema")?;
        if schema != CONTACTS_SCHEMA {
            return Err(Error::Unsupported);
        }
        let list = e
            .take("contacts")
            .ok_or_else(bad)?
            .into_array()
            .map_err(|_| bad())?;
        if list.len() > MAX_CONTACTS {
            return Err(bad());
        }
        let mut contacts: Vec<Contact> = Vec::with_capacity(list.len());
        for v in list {
            let c = Contact::from_value(v)?;
            if contacts
                .iter()
                .any(|k| k.keys.account_id == c.keys.account_id)
            {
                return Err(bad());
            }
            contacts.push(c);
        }
        let floors_epoch = take_u64(&mut e, "floors_epoch")?;
        let list = e
            .take("floors")
            .ok_or_else(bad)?
            .into_array()
            .map_err(|_| bad())?;
        let mut floors: Vec<SharerFloors> = Vec::with_capacity(list.len());
        let mut count = 0usize;
        for v in list {
            let g = SharerFloors::from_value(v)?;
            if floors.iter().any(|k| k.sharer == g.sharer) {
                return Err(bad());
            }
            count = count.saturating_add(g.items.len());
            if count > MAX_FLOORS {
                return Err(bad());
            }
            floors.push(g);
        }
        let mut shares: Vec<OwnShare> = Vec::new();
        if let Some(list) = e.take("shares") {
            let list = list.into_array().map_err(|_| bad())?;
            if list.len() > MAX_OWN_SHARES {
                return Err(bad());
            }
            for v in list {
                shares.push(OwnShare::from_bytes(&v.into_bytes().map_err(|_| bad())?)?);
            }
        }
        Ok(Self {
            contacts,
            floors_epoch,
            floors,
            shares,
            extra: e.into_rest(),
        })
    }

    /// The book as a CBOR tree: the known keys in schema order, then the
    /// unknown keys in the order they were read.
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            ("schema".to_owned(), Value::uint(CONTACTS_SCHEMA)),
            (
                "contacts".to_owned(),
                Value::Array(self.contacts.iter().map(Contact::to_value).collect()),
            ),
            ("floors_epoch".to_owned(), Value::uint(self.floors_epoch)),
            (
                "floors".to_owned(),
                Value::Array(self.floors.iter().map(SharerFloors::to_value).collect()),
            ),
        ];
        if !self.shares.is_empty() {
            m.push((
                "shares".to_owned(),
                Value::Array(self.shares.iter().map(|s| s.to_value()).collect()),
            ));
        }
        m.extend(self.extra.iter().cloned());
        Value::Map(m)
    }

    /// The book as CBOR bytes.
    pub fn to_cbor(&self) -> Result<Vec<u8>, Error> {
        cbor::encode(&self.to_value())
    }
}

/// `TLV[label="ferret/v1/contacts", suite, account_id, vault_id, vk_epoch,
/// rev]`.
fn contacts_aad(vault: &UnlockedVault, rev: u64) -> Result<Vec<u8>, Error> {
    let ctx = vault.context();
    Tlv::new()
        .label(LABEL_CONTACTS)
        .u8(tag::SUITE, SUITE)
        .bytes(tag::ACCOUNT_ID, ctx.account_id.as_bytes())?
        .bytes(tag::VAULT_ID, ctx.vault_id.as_bytes())?
        .u64(tag::VK_EPOCH, ctx.vk_epoch)
        .u64(tag::REV, rev)
        .finish()
}

/// Seals the book for `rev`, the revision the server will store it under
/// (`base_rev + 1` of the upload). The nonce is the one draw. A book that
/// does not fit (more than 1 000 floors after a merge, or CBOR that does not
/// fit a padded body) is `contacts_full`.
///
/// Spec: Fase 1 § 4.5.
pub fn seal_contacts<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    book: &ContactBook,
    rev: u64,
) -> Result<Vec<u8>, Error> {
    if !book.fits() {
        return Err(Error::ContactsFull);
    }
    let cbor = Zeroizing::new(book.to_cbor()?);
    let padded = pad(&cbor)?;
    let aad = contacts_aad(vault, rev)?;
    aead_seal(rng, vault.k_contacts().expose(), &aad, &padded)
}

/// Opens the book the server holds at `rev`. A blob longer than 65 536
/// bytes is `too_large`; every failure to authenticate (another account,
/// vault, epoch, `rev` or key, any changed byte) is `decrypt`; an authentic
/// book of the wrong shape is `malformed_contact_book` or `unsupported`.
///
/// The floor of the book (a lower `rev` than this device has opened) is the
/// device's sharing record's ([`crate::sharing::SharingRecord::check_book`]).
///
/// Spec: Fase 1 § 4.5.
pub fn open_contacts(vault: &UnlockedVault, rev: u64, blob: &[u8]) -> Result<ContactBook, Error> {
    if blob.len() > MAX_CONTACTS_BLOB {
        return Err(Error::TooLarge);
    }
    let aad = contacts_aad(vault, rev)?;
    let padded = aead_open(vault.k_contacts().expose(), &aad, blob)?;
    let len = unpad(&padded)?;
    let plain = padded.get(..len).ok_or(Error::Decrypt)?;
    ContactBook::from_cbor(plain)
}
