//! The sharer's side of a share: the item key sealed to a confirmed
//! recipient, the grant signature, the row signature, and the re-key that a
//! stop (or any other path back to an old item key) makes.
//!
//! Spec: Fase 1 § 4.4 ("Sharing IK", "Re-key", "The sharer signs every
//! shared row"), § 3.1 (`HPKE.SealBase`) and § 8.9 ("Stopping a share, and
//! re-keying"):
//!
//! ```text
//! ik_seal   = HPKE.SealBase(pkR = pk_x of the recipient,
//!               info = TLV[label="ferret/v1/share/info", suite],
//!               aad  = TLV[label="ferret/v1/share", suite, account_id (sharer),
//!                          vault_id, item_id, recipient_id, share_id,
//!                          key_generation (the recipient's)],
//!               pt   = IK)                                  # 80 bytes
//! grant_sig = Ed25519.Sign(sk_s, TLV[label="ferret/v1/share-grant", suite,
//!               account_id, vault_id, item_id, recipient_id, share_id,
//!               key_generation, hash = SHA-256(ik_seal)])
//! ik_commit = HKDF-SHA256(salt = none, ikm = IK, info = "ferret/v1/ik-commit", L = 32)
//! row_sig   = Ed25519.Sign(sk_s, TLV[label="ferret/v1/shared-row", suite,
//!               account_id, vault_id, item_id, rev, key_generation (the sharer's),
//!               hash = SHA-256(blob ‖ tag ‖ ik_commit)])
//! ```
//!
//! Only IK crosses to the other account: a grant holds the seal and the
//! signature and nothing derived from VK, and the seal is made only to a
//! contact whose keys are exactly the confirmed ones.

use crate::envelope::{SealedItem, open_item_checked, seal_item_new_key};
use crate::error::{Error, InputError, MalformedKind};
use crate::ids::{AccountId, ItemId, ShareId, VaultId};
use crate::keys::UnlockedVault;
use crate::prim::hkdf::hkdf_sha256;
use crate::prim::hpke::hpke_seal_base;
use crate::rng::SecureRng;
use crate::secret::ItemKey;
use crate::sharing::contacts::{ContactBook, ContactState, MAX_SHARES_PER_ITEM};
use crate::sharing::record::SharingRecord;
use crate::sharing::user_keys::{UserKeys, UserKeysPublic, check_generation};
use crate::tlv::{SUITE, Tlv, tag};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Length of `ik_seal`: `enc (32) ‖ IK sealed (32) ‖ tag (16)`.
pub const IK_SEAL_LEN: usize = 80;
/// Length of `ik_commit`.
pub const IK_COMMIT_LEN: usize = 32;

/// Label of the HPKE `info`. Spec: Fase 1 § 4.4.
const LABEL_SHARE_INFO: &str = "ferret/v1/share/info";
/// Label of the HPKE `aad`. Spec: Fase 1 § 4.4.
const LABEL_SHARE: &str = "ferret/v1/share";
/// Label of the grant signature. Spec: Fase 1 § 4.4.
const LABEL_GRANT: &str = "ferret/v1/share-grant";
/// Label of the row signature. Spec: Fase 1 § 4.4.
const LABEL_ROW: &str = "ferret/v1/shared-row";
/// `info` of `ik_commit`. Spec: Fase 1 § 4.4.
const INFO_IK_COMMIT: &[u8] = b"ferret/v1/ik-commit";

/// One share as the server stores it and the recipient reads it: the item
/// key sealed to the recipient and the sharer's signature over the seal.
/// Public data only.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareGrant {
    /// 16 random bytes the sharer's client made.
    pub share_id: ShareId,
    /// The account of the person who shares.
    pub sharer: AccountId,
    /// The sharer's vault, which holds the item.
    pub sharer_vault: VaultId,
    /// The shared item.
    pub item_id: ItemId,
    /// The account the item is shared with.
    pub recipient: AccountId,
    /// The recipient's `key_generation` the seal was made for.
    pub key_generation: u64,
    /// `HPKE.SealBase` of IK to the recipient's `pk_x`.
    pub ik_seal: [u8; IK_SEAL_LEN],
    /// The sharer's signature with `sk_s`.
    pub grant_sig: [u8; 64],
}

/// The signature of one row of a shared item, as it goes to the server
/// (`PUT /api/sharing/row-sig`, or inside a share, a stop or a re-key).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SignedRow {
    /// The revision that was signed.
    pub rev: u64,
    /// The commitment to the row's item key.
    pub ik_commit: [u8; IK_COMMIT_LEN],
    /// The sharer's signature with `sk_s`.
    pub row_sig: [u8; 64],
}

/// `TLV[label="ferret/v1/share/info", suite]`.
pub(crate) fn share_info() -> Result<Vec<u8>, Error> {
    Tlv::new()
        .label(LABEL_SHARE_INFO)
        .u8(tag::SUITE, SUITE)
        .finish()
}

/// The fields every share TLV binds, after its label and `suite`.
fn share_fields(t: Tlv, grant: &GrantFields<'_>) -> Result<Tlv, Error> {
    Ok(t.bytes(tag::ACCOUNT_ID, grant.sharer.as_bytes())?
        .bytes(tag::VAULT_ID, grant.sharer_vault.as_bytes())?
        .bytes(tag::ITEM_ID, grant.item_id.as_bytes())?
        .bytes(tag::RECIPIENT_ID, grant.recipient.as_bytes())?
        .bytes(tag::SHARE_ID, grant.share_id.as_bytes())?
        .u64(tag::KEY_GENERATION, grant.key_generation))
}

/// The bound fields of a grant, borrowed.
pub(crate) struct GrantFields<'a> {
    pub(crate) share_id: &'a ShareId,
    pub(crate) sharer: &'a AccountId,
    pub(crate) sharer_vault: &'a VaultId,
    pub(crate) item_id: &'a ItemId,
    pub(crate) recipient: &'a AccountId,
    pub(crate) key_generation: u64,
}

impl ShareGrant {
    pub(crate) fn fields(&self) -> GrantFields<'_> {
        GrantFields {
            share_id: &self.share_id,
            sharer: &self.sharer,
            sharer_vault: &self.sharer_vault,
            item_id: &self.item_id,
            recipient: &self.recipient,
            key_generation: self.key_generation,
        }
    }
}

/// The HPKE `aad` of the seal.
pub(crate) fn share_aad(grant: &GrantFields<'_>) -> Result<Vec<u8>, Error> {
    let t = Tlv::new().label(LABEL_SHARE).u8(tag::SUITE, SUITE);
    share_fields(t, grant)?.finish()
}

/// The message of `grant_sig`.
pub(crate) fn grant_message(
    grant: &GrantFields<'_>,
    ik_seal: &[u8; IK_SEAL_LEN],
) -> Result<Vec<u8>, Error> {
    let t = Tlv::new().label(LABEL_GRANT).u8(tag::SUITE, SUITE);
    share_fields(t, grant)?
        .bytes(tag::HASH, &Sha256::digest(ik_seal))?
        .finish()
}

/// The commitment to an item key, `HKDF-SHA256(salt = none, ikm = IK,
/// info = "ferret/v1/ik-commit", L = 32)`. It reveals nothing of IK; it lets
/// a recipient check that a row is under the IK of her grant, and lets the
/// sharer's client tell an IK it did not seal.
///
/// Spec: Fase 1 § 4.4 ("The sharer signs every shared row").
pub fn ik_commit(ik: &ItemKey) -> Result<[u8; IK_COMMIT_LEN], Error> {
    let mut out = [0u8; IK_COMMIT_LEN];
    // "salt = none": RFC 5869 then uses a string of HashLen zeros, which is
    // what an empty salt gives.
    hkdf_sha256(&[], ik.expose(), INFO_IK_COMMIT, &mut out)?;
    Ok(out)
}

/// The message of `row_sig`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn row_message(
    sharer: &AccountId,
    sharer_vault: &VaultId,
    item_id: &ItemId,
    rev: u64,
    key_generation: u64,
    envelope: &[u8],
    tag: &[u8; 32],
    ik_commit: &[u8; IK_COMMIT_LEN],
) -> Result<Vec<u8>, Error> {
    let mut h = Sha256::new();
    h.update(envelope);
    h.update(tag);
    h.update(ik_commit);
    Tlv::new()
        .label(LABEL_ROW)
        .u8(tag::SUITE, SUITE)
        .bytes(tag::ACCOUNT_ID, sharer.as_bytes())?
        .bytes(tag::VAULT_ID, sharer_vault.as_bytes())?
        .bytes(tag::ITEM_ID, item_id.as_bytes())?
        .u64(tag::REV, rev)
        .u64(tag::KEY_GENERATION, key_generation)
        .bytes(tag::HASH, &h.finalize())?
        .finish()
}

/// One row of the sharer's own item, as the server holds it.
#[derive(Clone, Copy, Debug)]
pub struct ItemRow<'a> {
    /// The item.
    pub item_id: ItemId,
    /// Its current revision.
    pub rev: u64,
    /// The envelope (`blob`).
    pub envelope: &'a [u8],
    /// Its item tag under `K_head`.
    pub tag: &'a [u8; 32],
}

impl ItemRow<'_> {
    /// Opens the row completely (tag, item key, body): what the sharer's
    /// client checks before it seals the row's key, signs the row or re-keys
    /// it. Every failure is `decrypt` (or `malformed_envelope` for the
    /// manifest's reserved id).
    fn open(&self, vault: &UnlockedVault) -> Result<(ItemKey, Zeroizing<Vec<u8>>), Error> {
        open_item_checked(vault, self.item_id, self.rev, self.envelope, self.tag)
    }
}

/// The sharer's own user keys with their public part: the generation that
/// her row signatures carry is taken from the same object as the keys, so
/// the two cannot disagree.
#[derive(Clone, Copy, Debug)]
pub struct SharerKeys<'a> {
    /// The opened user keys.
    pub keys: &'a UserKeys,
    /// Their public part (account, generation, `pk_s`, `pk_x`).
    pub public: &'a UserKeysPublic,
}

impl SharerKeys<'_> {
    /// Checks that the keys are the vault account's and match their public
    /// part: another account is `input_other_account`, a generation outside
    /// 1 to 2^32 - 1 `malformed_user_keys`, keys that do not make the public
    /// ones `decrypt`. Returns the generation.
    fn generation(&self, vault: &UnlockedVault) -> Result<u64, Error> {
        if self.public.account_id != vault.context().account_id {
            return Err(Error::InvalidInput(InputError::OtherAccount));
        }
        check_generation(self.public.key_generation)?;
        if self.keys.sign_public() != self.public.sign_public
            || self.keys.seal_public() != self.public.seal_public
        {
            return Err(Error::Decrypt);
        }
        Ok(self.public.key_generation)
    }
}

/// What the book (with the device's pin of that contact) says about a
/// recipient: only exactly the confirmed keys may get a seal.
fn check_recipient(
    book: &ContactBook,
    record: &SharingRecord,
    recipient: &UserKeysPublic,
) -> Result<(), Error> {
    let pin = record.contact_pin(&recipient.account_id);
    match book.state_of(recipient, pin)? {
        ContactState::Verified => Ok(()),
        ContactState::Changed => Err(Error::ContactKeyChanged),
        ContactState::Unknown => Err(Error::ContactUnverified),
    }
}

/// Seals `ik` to `recipient` and signs the grant. One draw: the HPKE
/// ephemeral key (32 bytes).
fn seal_grant<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    keys: &UserKeys,
    ik: &ItemKey,
    item_id: ItemId,
    recipient: &UserKeysPublic,
    share_id: ShareId,
) -> Result<ShareGrant, Error> {
    let ctx = vault.context();
    let fields = GrantFields {
        share_id: &share_id,
        sharer: &ctx.account_id,
        sharer_vault: &ctx.vault_id,
        item_id: &item_id,
        recipient: &recipient.account_id,
        key_generation: recipient.key_generation,
    };
    let sealed = hpke_seal_base(
        rng,
        &recipient.seal_public,
        &share_info()?,
        &share_aad(&fields)?,
        ik.expose(),
    )?;
    // HPKE always gives 32 + 32 + 16 bytes for a 32-byte key.
    let ik_seal: [u8; IK_SEAL_LEN] = sealed.as_slice().try_into().map_err(|_| Error::Decrypt)?;
    let grant_sig = keys.sign(&grant_message(&fields, &ik_seal)?)?;
    Ok(ShareGrant {
        share_id,
        sharer: ctx.account_id,
        sharer_vault: ctx.vault_id,
        item_id,
        recipient: recipient.account_id,
        key_generation: recipient.key_generation,
        ik_seal,
        grant_sig,
    })
}

/// Seals the item key of a row to a confirmed recipient, with the sharer's
/// grant signature.
///
/// * The recipient must be confirmed in `book` with exactly these keys and
///   this generation, and the device's pin of her (`record`) must not
///   refuse them: an account not in the book is `contact_unverified`, other
///   keys or a higher generation `contact_key_changed`, a lower generation
///   (or other keys at the pinned one) `contact_key_older`, keys whose
///   self-signature fails `decrypt`. Nothing is drawn then.
/// * The row is opened completely, as for any read: its tag under `K_head`,
///   its item key under VK and its body under IK must verify (`decrypt`
///   otherwise), so the key that is sealed is the key of the row the sharer
///   checked, never of another envelope the server hands her.
/// * One draw: the HPKE ephemeral key.
///
/// The caller signs the same row as well ([`sign_shared_row`]) and posts
/// both.
///
/// Spec: Fase 1 § 4.4 ("Sharing IK") and § 8.9 ("Making a share").
#[allow(clippy::too_many_arguments)]
pub fn seal_share<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    keys: &UserKeys,
    book: &ContactBook,
    record: &SharingRecord,
    row: &ItemRow<'_>,
    recipient: &UserKeysPublic,
    share_id: ShareId,
) -> Result<ShareGrant, Error> {
    check_recipient(book, record, recipient)?;
    let (ik, _padded) = row.open(vault)?;
    seal_grant(rng, vault, keys, &ik, row.item_id, recipient, share_id)
}

/// Signs a row of a shared item after checking it: the tag under `K_head`,
/// the item key under VK and the body under IK must all verify (`decrypt`
/// otherwise), so the sharer never signs a row she did not write. The
/// generation in the signature is the one of `sharer` (see
/// [`SharerKeys`]). Nothing is drawn.
///
/// Spec: Fase 1 § 4.4 ("The sharer signs every shared row", "Signed in one
/// step").
pub fn sign_shared_row(
    vault: &UnlockedVault,
    sharer: &SharerKeys<'_>,
    row: &ItemRow<'_>,
) -> Result<SignedRow, Error> {
    let key_generation = sharer.generation(vault)?;
    let (ik, _padded) = row.open(vault)?;
    sign_row(vault, sharer.keys, key_generation, row, &ik)
}

fn sign_row(
    vault: &UnlockedVault,
    keys: &UserKeys,
    key_generation: u64,
    row: &ItemRow<'_>,
    ik: &ItemKey,
) -> Result<SignedRow, Error> {
    let ctx = vault.context();
    let commit = ik_commit(ik)?;
    let msg = row_message(
        &ctx.account_id,
        &ctx.vault_id,
        &row.item_id,
        row.rev,
        key_generation,
        row.envelope,
        row.tag,
        &commit,
    )?;
    Ok(SignedRow {
        rev: row.rev,
        ik_commit: commit,
        row_sig: keys.sign(&msg)?,
    })
}

/// `rev + 1`, or `malformed_envelope` at the end of the range.
fn next_rev(rev: u64) -> Result<u64, Error> {
    rev.checked_add(1)
        .ok_or(Error::Malformed(MalformedKind::Envelope))
}

/// Opens a row (tag, item key, body) and seals its padded plaintext again
/// under a fresh item key at `rev + 1`, without reading the CBOR, so an item
/// of a newer `schema` gets a new IK as well (it can never be edited). Draws
/// the new IK (32), the nonce of its wrap (24) and the nonce of the body
/// (24).
fn reseal_new_ik<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    row: &ItemRow<'_>,
) -> Result<(SealedItem, ItemKey, [u8; IK_COMMIT_LEN]), Error> {
    let new_rev = next_rev(row.rev)?;
    let (old_ik, padded) = row.open(vault)?;
    let old_commit = ik_commit(&old_ik)?;
    let (item, ik) = seal_item_new_key(rng, vault, row.item_id, new_rev, &padded)?;
    Ok((item, ik, old_commit))
}

/// The new-IK seal of a stop or a re-key: the row is checked and written
/// again under a fresh item key at `rev + 1`, as the rekey does (the CBOR is
/// not read, so an item of a newer schema can be stopped too). A wrong tag,
/// key or body is `decrypt`; nothing is drawn then.
///
/// Spec: Fase 1 § 4.4 ("A stop gives the item a new IK") and ruling R2.
pub fn reseal_with_new_ik<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    row: &ItemRow<'_>,
) -> Result<SealedItem, Error> {
    Ok(reseal_new_ik(rng, vault, row)?.0)
}

/// A share that stays after a stop or a re-key, with the keys the server
/// shows now for its recipient.
#[derive(Clone, Copy, Debug)]
pub struct RemainingShare<'a> {
    /// The share.
    pub share_id: ShareId,
    /// The recipient's keys as the server shows them now.
    pub recipient: &'a UserKeysPublic,
}

/// Everything of one `POST /api/sharing/stop` (a stop, or with an empty
/// `stop` list a re-key): the item under its new IK, the signature of that
/// row, a new grant for every remaining share that can be sealed, and the
/// shares the stop has to end as well.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareRekey {
    /// The item at `rev + 1` under a fresh item key, with its tag.
    pub item: SealedItem,
    /// The signature of that row.
    pub row: SignedRow,
    /// The new grants, in the order of the remaining shares.
    pub reseal: Vec<ShareGrant>,
    /// Remaining shares whose recipient could not be resealed (her key has
    /// changed, she is no longer in the book, or the server shows keys the
    /// pins refuse): the client moves them into `stop` and names them in the
    /// dialog.
    pub ended: Vec<ShareId>,
    /// Remaining shares the book does not hold as the user's own (another
    /// share id, item or recipient, or keys older than the book's entry):
    /// the server listed a share the user never made. They are never sealed
    /// to; the client moves them into `stop` and warns.
    pub unknown: Vec<ShareId>,
}

/// Re-keys a shared item: the row is checked and written again under a fresh
/// IK at `rev + 1`, the new row is signed, and the new IK is sealed to every
/// remaining share whose recipient is still confirmed. A stop never waits for
/// anyone: a remaining recipient that is not exactly confirmed (changed,
/// unknown, refused by a pin, or keys that do not verify) is not resealed but
/// listed in [`ShareRekey::ended`].
///
/// **Only the user's own current shares are sealed to.** The remaining
/// shares come from the server's outgoing list. A share the book does not
/// hold as an own share whose grant is for the item key of the row being
/// re-keyed ([`ContactBook::own_share`], [`OwnShare::vouches`]: the same
/// share id, item and recipient, at the entry's generation or a newer one,
/// with the entry's `ik_commit` equal to the row's) is never sealed to,
/// whoever its recipient is, and is listed in [`ShareRekey::unknown`]: a
/// server cannot make the client seal the new item key to an account the
/// user did not choose for this item, nor to one a stop ended (its entry,
/// in a book that never learned of the stop, is at the item key from before
/// the stop). `signed_commit` replaces the row's own `ik_commit` as that key:
/// the item's last signed key as the server lists it (every grant is made
/// with a signed row, so a row under a fresh key, such as a "Keep mine",
/// keeps the shares of the signed key); `resumed` is a share the
/// user continues explicitly ("Continue sharing"), whose grant may be for
/// an older key.
///
/// [`OwnShare::vouches`]: crate::sharing::OwnShare::vouches
///
/// The shares the caller stops are simply not in `remaining`. With nothing
/// stopped, this is the re-key of "Continue sharing", a restore, a
/// resurrection, a recipient's deletion or a "Keep mine".
///
/// Refused before anything is drawn: keys that are not the vault account's
/// or do not match their public part (see [`SharerKeys`]); more than 10
/// remaining shares, or one `share_id` or one recipient account listed twice
/// in `remaining` (`malformed_entries`: an item is shared with at most 10
/// people, and one account holds at most one share of an item); a row that
/// does not open (`decrypt`).
///
/// Draws: the new IK (32), the nonce of its wrap (24), the nonce of the
/// body (24), then one HPKE ephemeral key (32) per resealed share, in the
/// order of `remaining`.
///
/// Spec: Fase 1 § 4.4 ("Re-key") and § 8.9 ("Stopping a share, and
/// re-keying"); ruling R9.
#[allow(clippy::too_many_arguments)]
pub fn rekey_shared_item<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    sharer: &SharerKeys<'_>,
    book: &ContactBook,
    record: &SharingRecord,
    row: &ItemRow<'_>,
    remaining: &[RemainingShare<'_>],
    signed_commit: Option<&[u8; IK_COMMIT_LEN]>,
    resumed: Option<&ShareId>,
) -> Result<ShareRekey, Error> {
    let key_generation = sharer.generation(vault)?;
    if remaining.len() > MAX_SHARES_PER_ITEM {
        return Err(Error::Malformed(MalformedKind::Entries));
    }
    for (n, share) in remaining.iter().enumerate() {
        let twice = remaining.iter().skip(n.saturating_add(1)).any(|other| {
            other.share_id == share.share_id
                || other.recipient.account_id == share.recipient.account_id
        });
        if twice {
            return Err(Error::Malformed(MalformedKind::Entries));
        }
    }
    let (item, ik, row_commit) = reseal_new_ik(rng, vault, row)?;
    let current = signed_commit.unwrap_or(&row_commit);
    let new_row = ItemRow {
        item_id: row.item_id,
        rev: item.rev,
        envelope: &item.envelope,
        tag: &item.tag,
    };
    let signed = sign_row(vault, sharer.keys, key_generation, &new_row, &ik)?;
    let mut reseal = Vec::with_capacity(remaining.len());
    let mut ended = Vec::new();
    let mut unknown = Vec::new();
    for share in remaining {
        let own = book.own_share(&share.share_id).is_some_and(|s| {
            s.vouches(
                &share.share_id,
                &row.item_id,
                &share.recipient.account_id,
                share.recipient.key_generation,
                (resumed != Some(&share.share_id)).then_some(current),
            )
        });
        if !own {
            unknown.push(share.share_id);
        } else if check_recipient(book, record, share.recipient).is_ok() {
            // Any refusal of the recipient ends that share; it never stops
            // the stop (ruling R9).
            reseal.push(seal_grant(
                rng,
                vault,
                sharer.keys,
                &ik,
                row.item_id,
                share.recipient,
                share.share_id,
            )?);
        } else {
            ended.push(share.share_id);
        }
    }
    Ok(ShareRekey {
        item,
        row: signed,
        reseal,
        ended,
        unknown,
    })
}
