//! The recipient's side of a share, and the checks the server makes: the
//! grant signature, opening the item key, the row signature and the body of
//! a shared item.
//!
//! Spec: Fase 1 § 4.4 ("The signature is what makes a share", "The
//! recipient"), § 5.3 ("For the recipient of a share") and § 8.9 ("The
//! recipient's feed", "The floor").
//!
//! The order of the checks is the design's: the sharer is confirmed in the
//! contact book with exactly the keys shown; then `grant_sig`, the HPKE AAD
//! and `recipient_id`; then `row_sig` under the pinned `pk_s` and `ik_commit`
//! against the IK of the grant; then the floor; and only then the body under
//! IK, with the sharer's `vault_id`, the `item_id` and `rev` in its AAD.

use crate::envelope::open_item_with_key;
use crate::error::{Error, InputError};
use crate::ids::{AccountId, ItemId, ShareId, VaultId};
use crate::item::DecodedItem;
use crate::prim::ct::ct_eq;
use crate::prim::ed25519::ed25519_verify;
use crate::secret::ItemKey;
use crate::sharing::contacts::{ContactBook, ContactState};
use crate::sharing::record::SharingRecord;
use crate::sharing::share::{
    IK_COMMIT_LEN, ShareGrant, grant_message, ik_commit, row_message, share_aad, share_info,
};
use crate::sharing::user_keys::{PinnedKeys, UserKeys, UserKeysPublic};

/// Checks `grant_sig` under the sharer's `pk_s`, as the server does before it
/// stores a share (`422 grant_invalid`) and as the recipient does before it
/// opens one. Every field of the grant is bound, and `hash` binds the seal,
/// so a seal swapped under a valid signature fails. Every failure is
/// `decrypt`.
///
/// Spec: Fase 1 § 4.4 ("The signature is what makes a share").
pub fn verify_grant(grant: &ShareGrant, sharer_sign_public: &[u8; 32]) -> Result<(), Error> {
    let msg = grant_message(&grant.fields(), &grant.ik_seal).map_err(|_| Error::Decrypt)?;
    ed25519_verify(sharer_sign_public, &msg, &grant.grant_sig)
}

/// A share the recipient has opened: the item key of one item, and the
/// sharer's keys as the recipient's contact book pinned them. It opens rows of that item
/// only, and only after their signature verifies ([`decrypt_shared_item`]).
///
/// It holds a secret (IK), so there is no `Clone` and `Debug` prints the
/// share only.
pub struct OpenedShare {
    share_id: ShareId,
    sharer: PinnedKeys,
    sharer_vault: VaultId,
    item_id: ItemId,
    ik: ItemKey,
}

impl core::fmt::Debug for OpenedShare {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedShare")
            .field("share_id", &self.share_id)
            .finish_non_exhaustive()
    }
}

impl OpenedShare {
    /// The share.
    pub fn share_id(&self) -> ShareId {
        self.share_id
    }

    /// The sharer's account, generation and keys, as confirmed in the book.
    pub fn sharer(&self) -> &PinnedKeys {
        &self.sharer
    }

    /// The sharer's vault.
    pub fn sharer_vault(&self) -> VaultId {
        self.sharer_vault
    }

    /// The shared item.
    pub fn item_id(&self) -> ItemId {
        self.item_id
    }

    /// The item key of the shared item. It opens that item only.
    pub fn item_key(&self) -> &ItemKey {
        &self.ik
    }
}

/// Opens a share addressed to `me`, fail closed, in the order of the design:
///
/// 1. `sharer` must be the keys of the grant's sharer (`input_other_account`
///    otherwise: the caller took the keys of another account).
/// 2. The sharer must be confirmed in `book` with exactly these keys and this
///    generation, and the device's pin of the sharer (`record`) must not refuse
///    them: `share_unverified` for an account not in the book,
///    `share_key_changed` for other keys or a higher generation,
///    `contact_key_older` for a lower one (or other keys at the pinned
///    generation), `decrypt` for keys whose self-signature fails.
/// 3. `grant_sig` must verify under the pinned `pk_s`, the grant must be
///    addressed to `me`, and the seal must open with `sk_x` under the AAD of
///    the grant's fields; every failure is `decrypt`.
///
/// Spec: Fase 1 § 4.4 and § 8.9 ("The recipient's feed").
pub fn open_share(
    keys: &UserKeys,
    me: &AccountId,
    book: &ContactBook,
    record: &SharingRecord,
    grant: &ShareGrant,
    sharer: &UserKeysPublic,
) -> Result<OpenedShare, Error> {
    if sharer.account_id != grant.sharer {
        return Err(Error::InvalidInput(InputError::OtherAccount));
    }
    match book.state_of(sharer, record.contact_pin(&sharer.account_id))? {
        ContactState::Verified => {}
        ContactState::Changed => return Err(Error::ShareKeyChanged),
        ContactState::Unknown => return Err(Error::ShareUnverified),
    }
    verify_grant(grant, &sharer.sign_public)?;
    if grant.recipient != *me {
        return Err(Error::Decrypt);
    }
    let pt = keys.open_seal(&grant.ik_seal, &share_info()?, &share_aad(&grant.fields())?)?;
    let mut bytes = [0u8; ItemKey::LEN];
    if pt.len() != bytes.len() {
        return Err(Error::Decrypt);
    }
    bytes.copy_from_slice(&pt);
    Ok(OpenedShare {
        share_id: grant.share_id,
        sharer: sharer.pinned(),
        sharer_vault: grant.sharer_vault,
        item_id: grant.item_id,
        ik: ItemKey::from_array_wiping(&mut bytes),
    })
}

/// One row of a shared item as `GET /api/sharing/rows/{share_id}` gives it.
#[derive(Clone, Copy, Debug)]
pub struct SharedRow<'a> {
    /// The revision.
    pub rev: u64,
    /// The envelope (`blob`).
    pub envelope: &'a [u8],
    /// Its item tag under the sharer's `K_head`.
    pub tag: &'a [u8; 32],
    /// The commitment to the item key the row is under.
    pub ik_commit: &'a [u8; IK_COMMIT_LEN],
    /// The sharer's signature; `None` when the row has none.
    pub row_sig: Option<&'a [u8; 64]>,
}

/// Checks the signature of a shared row under the sharer's `pk_s` and
/// generation, as the server does before it stores one (`422
/// row_sig_invalid`) and as the recipient does before it opens one. A row
/// without a signature is `shared_row_unsigned`; any failure of the
/// signature (another sharer, vault, item, revision, generation, blob, tag
/// or `ik_commit`) is `shared_row_invalid`.
///
/// Spec: Fase 1 § 4.4 ("The sharer signs every shared row").
pub fn verify_shared_row(
    sharer: &PinnedKeys,
    sharer_vault: &VaultId,
    item_id: ItemId,
    row: &SharedRow<'_>,
) -> Result<(), Error> {
    let Some(sig) = row.row_sig else {
        return Err(Error::SharedRowUnsigned);
    };
    let msg = row_message(
        &sharer.account_id,
        sharer_vault,
        &item_id,
        row.rev,
        sharer.key_generation,
        row.envelope,
        row.tag,
        row.ik_commit,
    )
    .map_err(|_| Error::SharedRowInvalid)?;
    ed25519_verify(&sharer.sign_public, &msg, sig).map_err(|_| Error::SharedRowInvalid)
}

/// The recipient's floor for the item of one opened share: the highest
/// revision the recipient has opened for that sharer and item, in the
/// restore epoch the recipient's client has accepted (Fase 1 § 4.5, § 8.9 "The floor").
///
/// It is made only from the recipient's contact book and that epoch
/// ([`SharedFloor::of`]), so the epoch rule of the book applies and the
/// check cannot be left out by passing nothing; a floor the device holds
/// outside the book (the store `shared`, until the book has it) is added
/// with [`SharedFloor::with_device_floor`], which only raises it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SharedFloor {
    sharer: AccountId,
    item_id: ItemId,
    rev: Option<u64>,
}

impl SharedFloor {
    /// The floor `book` holds for the share's sharer and item, for a device
    /// that has accepted `restore_epoch`: floors of an older epoch no longer
    /// hold the item back (`None` until the first good row of this epoch).
    pub fn of(share: &OpenedShare, book: &ContactBook, restore_epoch: u64) -> Self {
        Self {
            sharer: share.sharer.account_id,
            item_id: share.item_id,
            rev: book.floor(&share.sharer.account_id, &share.item_id, restore_epoch),
        }
    }

    /// Raises the floor to a revision this device holds outside the book
    /// for the same restore epoch. It never lowers it.
    #[must_use]
    pub fn with_device_floor(self, rev: u64) -> Self {
        Self {
            rev: Some(self.rev.map_or(rev, |r| r.max(rev))),
            ..self
        }
    }

    /// The floor's revision, `None` when nothing was opened in this epoch.
    pub fn rev(&self) -> Option<u64> {
        self.rev
    }
}

/// Opens a row of a shared item for its recipient:
///
/// 1. the row signature under the sharer's pinned key
///    (`shared_row_unsigned`, `shared_row_invalid`);
/// 2. `ik_commit` must be the commitment of the grant's IK, so a row under
///    another item key is refused (`shared_row_invalid`);
/// 3. `floor` (the recipient's floor for this sharer and item, see [`SharedFloor`]): a
///    lower `rev` is `shared_rev_lower`; a floor made for another share's
///    sharer or item is `input_other_account`;
/// 4. the body under IK, with the sharer's `vault_id`, the `item_id` and
///    `rev` in its AAD; the manifest's `kind`, another revision, item or
///    vault, or any changed byte is `decrypt`.
///
/// Spec: Fase 1 § 4.4 ("The recipient"), § 5.3 and § 8.9.
pub fn decrypt_shared_item(
    share: &OpenedShare,
    row: &SharedRow<'_>,
    floor: &SharedFloor,
) -> Result<DecodedItem, Error> {
    if floor.sharer != share.sharer.account_id || floor.item_id != share.item_id {
        return Err(Error::InvalidInput(InputError::OtherAccount));
    }
    verify_shared_row(&share.sharer, &share.sharer_vault, share.item_id, row)?;
    if !ct_eq(&ik_commit(&share.ik)?, row.ik_commit) {
        return Err(Error::SharedRowInvalid);
    }
    if floor.rev.is_some_and(|f| row.rev < f) {
        return Err(Error::SharedRevLower);
    }
    open_item_with_key(
        &share.ik,
        &share.sharer_vault,
        share.item_id,
        row.rev,
        row.envelope,
    )
}
