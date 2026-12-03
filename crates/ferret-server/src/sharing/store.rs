//! The rows of sharing (`0011_sharing.sql`): the user keys of an account, the
//! lookup of an account by e-mail, the contact book, the shares, and the one
//! row signature per shared item.
//!
//! The server cannot open anything here: the public keys and the
//! self-signature are checked by the route before they are stored, the sealed
//! seeds and the contact book are ciphertext for the account's own clients.
//! A share and a row signature are stored only after their signatures verify
//! under the sharer's stored `pk_s` (here, in the transaction that stores
//! them); the seal itself is for the recipient's client.
//!
//! Spec: Fase 1 § 4.4 (sharing IK, the row signature, the re-key), § 4.5
//! ("Where they live", the contact book), § 8.9 (the routes), § 11
//! ("Sharing", the tables and the limits).

use ferret_core::sharing::{PinnedKeys, ShareGrant, SharedRow, verify_grant, verify_shared_row};
use ferret_core::{ItemId, ShareId};
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use crate::error::StoreError;
use crate::ids::{AccountId, DeviceId, MANIFEST_ITEM_ID, VaultId};
use crate::vault::idem::{self, Lookup as IdemLookup};
use crate::vault::quota::Limits;
use crate::vault::store::{self as vault_store, Conflict, PutBody, PutOutcome, PutRequest};
use crate::wire::{
    InboxShareJson, KEYS_WRAP_LEN, MAX_CONTACTS_BLOB, MAX_JSON_INT, MAX_KEY_GENERATION,
    MAX_OUTGOING_ITEMS, MAX_RECIPIENTS_PER_ITEM, MAX_SHARES_IN, MAX_SHARES_OUT,
    MAX_SHARES_PER_PAIR, OutgoingItemJson, OutgoingRes, OutgoingShareJson, ResealJson, ResumeReq,
    RowSigReq, ShareCreateReq, SharedRowRes, StopReq, StopWriteJson, UserKeysJson,
};

/// The stored user keys of one account: the public part, the seeds sealed
/// under the vault key and the `vk_epoch` they are sealed under.
///
/// Nothing in it is secret to the server (the seeds are sealed), but the
/// sealed seeds are the account's own: only `GET /api/sharing/keys/self`
/// hands them out.
#[derive(Clone, PartialEq, Eq)]
pub struct UserKeysRow {
    /// 1 to 2^32 - 1; a rotation replaces the row with a higher one.
    pub key_generation: u64,
    /// `pk_s`, the Ed25519 key that signs.
    pub sign_public: [u8; 32],
    /// `pk_x`, the X25519 key item keys are sealed to.
    pub seal_public: [u8; 32],
    /// The self-signature with `sk_s`.
    pub self_sig: [u8; 64],
    /// The two seeds sealed under the vault key.
    pub keys_wrap: [u8; KEYS_WRAP_LEN],
    /// The epoch of the vault key the seeds are sealed under.
    pub vk_epoch: u64,
}

impl std::fmt::Debug for UserKeysRow {
    /// The generation and the epoch; the keys and the sealed seeds stay out
    /// of a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserKeysRow")
            .field("key_generation", &self.key_generation)
            .field("vk_epoch", &self.vk_epoch)
            .finish_non_exhaustive()
    }
}

/// What [`put_user_keys`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutUserKeys {
    /// The account had no keys; these are its first (`201`).
    First,
    /// The account had keys at a lower generation; these replace them (`200`).
    Rotated,
    /// The account has keys at this generation or a higher one; nothing was
    /// written (`409 conflict`).
    NotHigher,
}

/// The result of [`account_by_email_for_sharing`].
#[derive(Clone, PartialEq, Eq)]
pub enum Lookup {
    /// An active account other than the caller's, with user keys.
    Found {
        /// The account.
        account: AccountId,
        /// Its e-mail, as the server stores the sign-in name.
        email: String,
        /// Its user keys; only the public part goes out.
        keys: Box<UserKeysRow>,
    },
    /// No such account, a disabled one, an account without a vault, or the
    /// caller's own: all the same answer.
    NotFound,
    /// An active account other than the caller's that has never published
    /// user keys.
    NoKeys,
}

impl std::fmt::Debug for Lookup {
    /// Which answer it is, never the e-mail.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Lookup::Found { .. } => "Lookup::Found",
            Lookup::NotFound => "Lookup::NotFound",
            Lookup::NoKeys => "Lookup::NoKeys",
        })
    }
}

/// What [`put_contacts`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutContacts {
    /// The book is stored at `rev`, which is always `base_rev + 1`.
    Stored {
        /// The revision stored.
        rev: u64,
    },
    /// `base_rev` is not the stored revision; nothing was written.
    Conflict {
        /// The revision on the server (0 when there is no book).
        current_rev: u64,
    },
}

/// A stored row that does not read back as this server wrote it.
fn corrupt(what: &'static str) -> StoreError {
    tracing::error!(what, "a stored sharing row does not read back");
    StoreError::Invalid("a stored sharing row does not read back")
}

/// A count or generation as SQLite stores it.
fn to_sql_int(value: u64, what: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Invalid(what))
}

/// The columns of a row of `ferret_user_keys`, as SQLite gives them.
type KeyColumns = (i64, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, i64);

const KEY_COLUMNS: &str = "key_generation, sign_public, seal_public, self_sig, keys_wrap, vk_epoch";

/// The six key columns of `row`, from column `at` on. `at` is a constant of
/// this file, so the index cannot wrap.
fn read_key_columns(row: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<KeyColumns> {
    let column = |n: usize| at.wrapping_add(n);
    Ok((
        row.get(column(0))?,
        row.get(column(1))?,
        row.get(column(2))?,
        row.get(column(3))?,
        row.get(column(4))?,
        row.get(column(5))?,
    ))
}

fn key_row(columns: KeyColumns) -> Result<UserKeysRow, StoreError> {
    let (generation, sign_public, seal_public, self_sig, keys_wrap, vk_epoch) = columns;
    let key_generation = u64::try_from(generation)
        .ok()
        .filter(|g| (1..=MAX_KEY_GENERATION).contains(g))
        .ok_or_else(|| corrupt("key_generation"))?;
    Ok(UserKeysRow {
        key_generation,
        sign_public: sign_public.try_into().map_err(|_| corrupt("sign_public"))?,
        seal_public: seal_public.try_into().map_err(|_| corrupt("seal_public"))?,
        self_sig: self_sig.try_into().map_err(|_| corrupt("self_sig"))?,
        keys_wrap: keys_wrap.try_into().map_err(|_| corrupt("keys_wrap"))?,
        vk_epoch: u64::try_from(vk_epoch).map_err(|_| corrupt("vk_epoch"))?,
    })
}

/// The user keys of `account`, or `None` when it has never published any.
pub fn user_keys_of(
    conn: &Connection,
    account: &AccountId,
) -> Result<Option<UserKeysRow>, StoreError> {
    let columns = conn
        .query_row(
            &format!("SELECT {KEY_COLUMNS} FROM ferret_user_keys WHERE account_id = ?1"),
            params![account.as_bytes().as_slice()],
            |row| read_key_columns(row, 0),
        )
        .optional()?;
    columns.map(key_row).transpose()
}

/// Stores `row` as the user keys of `account`: the first keys at any
/// generation, or a rotation to a generation above the stored one. A
/// rotation marks every shared item of the account `rekey_due` (its grants
/// and row signatures were made with the retired keys). A generation that
/// is not above the stored one writes nothing
/// ([`PutUserKeys::NotHigher`]), so a replayed or older upload changes
/// nothing.
///
/// Run it inside the caller's transaction (`BEGIN IMMEDIATE`), after the
/// proof and the self-signature have been checked: the read and the write
/// then see the same row.
///
/// Spec: Fase 1 § 4.5 ("Rotation"), § 4.6 (`user-keys.put`).
pub fn put_user_keys(
    conn: &Connection,
    account: &AccountId,
    row: &UserKeysRow,
    now: i64,
) -> Result<PutUserKeys, StoreError> {
    if !(1..=MAX_KEY_GENERATION).contains(&row.key_generation) {
        return Err(StoreError::Invalid("key_generation"));
    }
    let stored: Option<i64> = conn
        .query_row(
            "SELECT key_generation FROM ferret_user_keys WHERE account_id = ?1",
            params![account.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let generation = to_sql_int(row.key_generation, "key_generation")?;
    let vk_epoch = to_sql_int(row.vk_epoch, "vk_epoch")?;
    let values = params![
        account.as_bytes().as_slice(),
        generation,
        row.sign_public.as_slice(),
        row.seal_public.as_slice(),
        row.self_sig.as_slice(),
        row.keys_wrap.as_slice(),
        vk_epoch,
        now,
    ];
    match stored {
        None => {
            conn.execute(
                "INSERT INTO ferret_user_keys
                   (account_id, key_generation, sign_public, seal_public, self_sig,
                    keys_wrap, vk_epoch, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                values,
            )?;
            Ok(PutUserKeys::First)
        }
        Some(stored) if generation > stored => {
            conn.execute(
                "UPDATE ferret_user_keys
                 SET key_generation = ?2, sign_public = ?3, seal_public = ?4, self_sig = ?5,
                     keys_wrap = ?6, vk_epoch = ?7, created_at = ?8
                 WHERE account_id = ?1",
                values,
            )?;
            // Every grant and row signature of the account's shares was made
            // with the retired keys: each shared item is marked for a re-key
            // in the same transaction, so whichever device of the sharer
            // syncs next re-keys it, also after the rotating tab is gone.
            conn.execute(
                "UPDATE ferret_shared_rows SET rekey_due = 1 WHERE sharer_id = ?1",
                params![account.as_bytes().as_slice()],
            )?;
            Ok(PutUserKeys::Rotated)
        }
        Some(_) => Ok(PutUserKeys::NotHigher),
    }
}

/// Finds the account whose sign-in name is exactly `email`, for sharing.
///
/// `email` must be normalized as a sign-in name is
/// (`ferret_server_auth::normalize_login_name`): the comparison is equality
/// with the stored name and nothing else, never a prefix, a pattern or a
/// list. An unknown name, a disabled account, a user without a vault and the
/// caller's own account (`me`) are all [`Lookup::NotFound`]; an account that
/// has never published user keys is [`Lookup::NoKeys`].
///
/// Spec: Fase 1 § 8.9 ("Finding the recipient"), § 11 ("Disable").
pub fn account_by_email_for_sharing(
    conn: &Connection,
    email: &str,
    me: &AccountId,
) -> Result<Lookup, StoreError> {
    type Found = (Vec<u8>, String, bool, Option<KeyColumns>);
    let found: Option<Found> = conn
        .query_row(
            &format!(
                "SELECT a.account_id, u.username, u.active, k.{}
                 FROM users u
                 JOIN ferret_accounts a ON a.user_id = u.id
                 JOIN ferret_vaults v ON v.account_id = a.account_id
                 LEFT JOIN ferret_user_keys k ON k.account_id = a.account_id
                 WHERE u.username = ?1",
                KEY_COLUMNS.replace(", ", ", k.")
            ),
            params![email],
            |row| {
                let generation: Option<i64> = row.get(3)?;
                let keys = match generation {
                    Some(_) => Some(read_key_columns(row, 3)?),
                    None => None,
                };
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, keys))
            },
        )
        .optional()?;
    let Some((account, email, active, keys)) = found else {
        return Ok(Lookup::NotFound);
    };
    let account =
        AccountId::from_bytes(<[u8; 16]>::try_from(account).map_err(|_| corrupt("account_id"))?);
    if !active || account == *me {
        return Ok(Lookup::NotFound);
    }
    match keys {
        None => Ok(Lookup::NoKeys),
        Some(columns) => Ok(Lookup::Found {
            account,
            email,
            keys: Box::new(key_row(columns)?),
        }),
    }
}

/// The contact book of `account`: its revision and the sealed blob, or
/// `(0, None)` when the account has none.
pub fn contacts_of(
    conn: &Connection,
    account: &AccountId,
) -> Result<(u64, Option<Vec<u8>>), StoreError> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT rev, blob FROM ferret_contact_books WHERE account_id = ?1",
            params![account.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok((0, None)),
        Some((rev, blob)) => {
            let rev = u64::try_from(rev)
                .ok()
                .filter(|rev| (1..=MAX_JSON_INT).contains(rev))
                .ok_or_else(|| corrupt("rev"))?;
            if blob.is_empty() || blob.len() > MAX_CONTACTS_BLOB {
                return Err(corrupt("blob"));
            }
            Ok((rev, Some(blob)))
        }
    }
}

/// Stores the contact book of `account` at exactly `base_rev + 1`, the
/// revision the client sealed it for, when `base_rev` is the stored revision
/// (0 when there is no book). Another `base_rev` writes nothing and gives the
/// stored revision ([`PutContacts::Conflict`]), so the client opens the
/// current book, merges its change and seals again.
///
/// The read and the write are one `BEGIN IMMEDIATE` transaction, so two
/// clients that build on the same revision cannot both store.
///
/// Spec: Fase 1 § 4.5 (the contact book), § 8.9.
pub fn put_contacts(
    conn: &mut Connection,
    account: &AccountId,
    base_rev: u64,
    blob: &[u8],
    now: i64,
) -> Result<PutContacts, StoreError> {
    if blob.is_empty() || blob.len() > MAX_CONTACTS_BLOB {
        return Err(StoreError::Invalid("a contact book of 1 to 65 536 bytes"));
    }
    let rev = base_rev
        .checked_add(1)
        .filter(|rev| *rev <= MAX_JSON_INT)
        .ok_or(StoreError::Invalid("base_rev"))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let stored: Option<i64> = tx
        .query_row(
            "SELECT rev FROM ferret_contact_books WHERE account_id = ?1",
            params![account.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let current_rev = match stored {
        None => 0,
        Some(rev) => u64::try_from(rev).map_err(|_| corrupt("rev"))?,
    };
    if current_rev != base_rev {
        return Ok(PutContacts::Conflict { current_rev });
    }
    tx.execute(
        "INSERT INTO ferret_contact_books (account_id, rev, blob, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (account_id) DO UPDATE
         SET rev = excluded.rev, blob = excluded.blob, updated_at = excluded.updated_at",
        params![
            account.as_bytes().as_slice(),
            to_sql_int(rev, "rev")?,
            blob,
            now
        ],
    )?;
    tx.commit()?;
    Ok(PutContacts::Stored { rev })
}

// ------------------------------------------------------------------- shares

/// Why a share was not made. Nothing is written for any of them.
#[derive(Debug)]
pub enum ShareRefusal {
    /// The item is not a live item of the sharer's vault (the manifest, a
    /// tombstone, an unknown id, another vault's item), or the recipient is
    /// not an active account other than the sharer: `404 not_found`.
    NotFound,
    /// The item is shared with that recipient already, or the share id is
    /// taken: `409 conflict`.
    Conflict,
    /// The recipient's user keys are not of the generation the item key was
    /// sealed to: `409 key_changed`.
    KeyChanged,
    /// The row signature is for another revision than the item's current
    /// one: `409 {current_rev}`.
    CurrentRev(u64),
    /// 10 recipients of the item, 1 000 shares of the sharer or 1 000 to the
    /// recipient: `413 quota_exceeded`.
    Quota,
    /// 200 shares of the sharer to this recipient already: `413
    /// pair_quota_exceeded`.
    PairQuota,
    /// `grant_sig` does not verify under the sharer's stored `pk_s` (or the sharer
    /// has none): `422 grant_invalid`.
    GrantInvalid,
    /// `row_sig` does not verify for the item's current row: `422
    /// row_sig_invalid`.
    RowSigInvalid,
    /// The database failed.
    Store(StoreError),
}

impl From<StoreError> for ShareRefusal {
    fn from(e: StoreError) -> Self {
        ShareRefusal::Store(e)
    }
}

impl From<rusqlite::Error> for ShareRefusal {
    fn from(e: rusqlite::Error) -> Self {
        ShareRefusal::Store(StoreError::from(e))
    }
}

/// The most of each limit, as SQLite counts.
fn limit_of(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// 16 stored bytes as an id; another length is a row this server did not
/// write.
fn id16(bytes: Vec<u8>, what: &'static str) -> Result<[u8; 16], StoreError> {
    bytes.try_into().map_err(|_| corrupt(what))
}

/// [`id16`] inside a function of the row writer, which speaks
/// `rusqlite::Result`.
fn sql_id16(bytes: Vec<u8>) -> rusqlite::Result<[u8; 16]> {
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            bytes.len(),
            rusqlite::types::Type::Blob,
            "an id of 16 bytes".into(),
        )
    })
}

/// A stored count, time or revision that cannot be negative.
fn unsigned(value: i64, what: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| corrupt(what))
}

/// The vault of `account`, or `None` when it has none.
fn vault_of(conn: &Connection, account: &AccountId) -> Result<Option<VaultId>, StoreError> {
    let vault: Option<Vec<u8>> = conn
        .query_row(
            "SELECT vault_id FROM ferret_vaults WHERE account_id = ?1",
            params![account.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    vault
        .map(|v| id16(v, "vault_id").map(VaultId::from_bytes))
        .transpose()
}

/// A live row of a vault: its revision, envelope and tag.
struct LiveRow {
    rev: u64,
    blob: Vec<u8>,
    tag: [u8; 32],
}

/// The live row of `item` in `vault`: `None` for the manifest, a tombstone
/// and an id the vault does not have.
fn live_row(
    conn: &Connection,
    vault: &VaultId,
    item: &ItemId,
) -> Result<Option<LiveRow>, StoreError> {
    if *item == MANIFEST_ITEM_ID {
        return Ok(None);
    }
    let row: Option<(i64, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT rev, blob, tag FROM ferret_items
             WHERE vault_id = ?1 AND item_id = ?2 AND deleted = 0",
            params![vault.as_bytes().as_slice(), item.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    row.map(|(rev, blob, tag)| {
        Ok(LiveRow {
            rev: unsigned(rev, "rev")?,
            blob,
            tag: tag.try_into().map_err(|_| corrupt("tag"))?,
        })
    })
    .transpose()
}

/// The sharer's stored keys as a signature is checked against them, or
/// `None` when the sharer has none.
fn signing_keys(conn: &Connection, account: &AccountId) -> Result<Option<PinnedKeys>, StoreError> {
    Ok(user_keys_of(conn, account)?.map(|row| PinnedKeys {
        account_id: *account,
        key_generation: row.key_generation,
        sign_public: row.sign_public,
        seal_public: row.seal_public,
    }))
}

/// A row signature as the server checks and stores it.
struct RowSignature<'a> {
    rev: u64,
    ik_commit: &'a [u8; 32],
    row_sig: &'a [u8; 64],
}

/// Whether `sig` is the sharer's signature (under `keys`) of the row of
/// `item` in `vault` at `sig.rev` with this envelope and tag.
fn row_signature_verifies(
    keys: &PinnedKeys,
    vault: &VaultId,
    item: ItemId,
    blob: &[u8],
    tag: &[u8; 32],
    sig: &RowSignature<'_>,
) -> bool {
    verify_shared_row(
        keys,
        vault,
        item,
        &SharedRow {
            rev: sig.rev,
            envelope: blob,
            tag,
            ik_commit: sig.ik_commit,
            row_sig: Some(sig.row_sig),
        },
    )
    .is_ok()
}

/// Stores `sig` as the newest signed revision of the sharer's `item`, made
/// under the sharer's `key_generation`. `clear_due` clears `rekey_due` (a stop
/// or a re-key); otherwise it stays as it is.
///
/// An older revision than the stored one never replaces it, and the call
/// fails then ([`StoreError::Invalid`], so the caller's transaction is
/// dropped and nothing of the request is kept): every caller has checked the
/// signature against the item's current revision in the same transaction,
/// and revisions only rise, so a stored signature above it is a row this
/// server did not write. Failing keeps a stop from committing new grants
/// beside an old signature.
fn store_signature(
    tx: &Transaction<'_>,
    sharer: &AccountId,
    item: &ItemId,
    key_generation: u64,
    sig: &RowSignature<'_>,
    clear_due: bool,
) -> Result<(), StoreError> {
    let changed = tx.execute(
        "INSERT INTO ferret_shared_rows
           (sharer_id, item_id, rev, key_generation, ik_commit, row_sig, rekey_due)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
         ON CONFLICT (sharer_id, item_id) DO UPDATE
         SET rev = excluded.rev, key_generation = excluded.key_generation,
             ik_commit = excluded.ik_commit, row_sig = excluded.row_sig,
             rekey_due = CASE WHEN ?7 THEN 0 ELSE ferret_shared_rows.rekey_due END
         WHERE excluded.rev >= ferret_shared_rows.rev",
        params![
            sharer.as_bytes().as_slice(),
            item.as_bytes().as_slice(),
            to_sql_int(sig.rev, "rev")?,
            to_sql_int(key_generation, "key_generation")?,
            sig.ik_commit.as_slice(),
            sig.row_sig.as_slice(),
            clear_due,
        ],
    )?;
    if changed != 1 {
        tracing::error!("a stored row signature is newer than the item's current revision");
        return Err(StoreError::Invalid(
            "a stored row signature is newer than the item",
        ));
    }
    Ok(())
}

/// One share of an item: its id, its recipient and the recipient's vault, and whether a
/// restore paused it.
struct ItemShare {
    share_id: [u8; 16],
    recipient: AccountId,
    vault: VaultId,
    paused: bool,
}

/// Every share of the sharer's `item`, paused ones included, with the vaults
/// of their recipients.
fn item_shares(conn: &Connection, sharer: &[u8], item: &[u8]) -> rusqlite::Result<Vec<ItemShare>> {
    let mut stmt = conn.prepare(
        "SELECT s.share_id, s.recipient_id, v.vault_id, s.paused_at IS NOT NULL
         FROM ferret_shares s JOIN ferret_vaults v ON v.account_id = s.recipient_id
         WHERE s.sharer_id = ?1 AND s.item_id = ?2
         ORDER BY s.share_id",
    )?;
    let rows = stmt.query_map(params![sharer, item], |r| {
        Ok(ItemShare {
            share_id: sql_id16(r.get(0)?)?,
            recipient: AccountId::from_bytes(sql_id16(r.get(1)?)?),
            vault: VaultId::from_bytes(sql_id16(r.get(2)?)?),
            paused: r.get(3)?,
        })
    })?;
    rows.collect()
}

/// The active shares of the sharer's `item` (not the paused ones).
fn active_shares(
    conn: &Connection,
    sharer: &[u8],
    item: &[u8],
) -> rusqlite::Result<Vec<ItemShare>> {
    let mut shares = item_shares(conn, sharer, item)?;
    shares.retain(|share| !share.paused);
    Ok(shares)
}

/// Whether this database has the sharing tables. A database written by a
/// build before `0011_sharing.sql` has none, and so no share to end: the
/// upgrade fixtures of 0.12 and 0.13 write their rows with the row writer of
/// this build.
fn has_sharing_tables(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
                       WHERE type = 'table' AND name = 'ferret_shares')",
        [],
        |r| r.get(0),
    )
}

/// The hook of the row writer, called inside the transaction of every row
/// write (`PUT`, batch and import, and the write of a stop): a tombstone of a
/// shared item deletes every share of it, paused ones included, and clears
/// its `rekey_due`. Its signatures row stays until the tombstone is purged
/// ([`drop_signatures_of_purged`]). The answer is the vaults of the
/// recipients whose active share ended, to be told (`shared`) after the
/// commit. A live write changes nothing here: a new revision is announced
/// only once its signature is stored.
///
/// Spec: Fase 1 § 8.9 ("Writes of the sharer"), § 11.
pub(crate) fn on_item_written(
    tx: &Transaction<'_>,
    vault: &VaultId,
    item_id: &[u8; 16],
    deleted: bool,
) -> rusqlite::Result<Vec<VaultId>> {
    if !deleted || !has_sharing_tables(tx)? {
        return Ok(Vec::new());
    }
    let sharer: Option<Vec<u8>> = tx
        .query_row(
            "SELECT account_id FROM ferret_vaults WHERE vault_id = ?1",
            params![vault.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(sharer) = sharer else {
        return Ok(Vec::new());
    };
    let wake = active_shares(tx, &sharer, item_id)?
        .into_iter()
        .map(|share| share.vault)
        .collect();
    let ended = tx.execute(
        "DELETE FROM ferret_shares WHERE sharer_id = ?1 AND item_id = ?2",
        params![sharer, item_id.as_slice()],
    )?;
    tx.execute(
        "UPDATE ferret_shared_rows SET rekey_due = 0 WHERE sharer_id = ?1 AND item_id = ?2",
        params![sharer, item_id.as_slice()],
    )?;
    if ended > 0 {
        tracing::info!(ended, "a tombstone ended the shares of its item");
    }
    Ok(wake)
}

/// The part of the purge of tombstones (`vault::store::purge_tombstones`)
/// that belongs to sharing: the signatures rows of the tombstones it removes
/// (those of `vault` written before `before` with `seq <= max_seq`) go with
/// them. Run it in the purge's transaction, before the rows are deleted.
///
/// Spec: Fase 1 § 8.9 ("Writes of the sharer"), § 11.
pub(crate) fn drop_signatures_of_purged(
    tx: &Transaction<'_>,
    vault: &VaultId,
    before: i64,
    max_seq: i64,
) -> rusqlite::Result<usize> {
    if !has_sharing_tables(tx)? {
        return Ok(0);
    }
    tx.execute(
        "DELETE FROM ferret_shared_rows
         WHERE sharer_id = (SELECT account_id FROM ferret_vaults WHERE vault_id = ?1)
           AND item_id IN (SELECT item_id FROM ferret_items
                           WHERE vault_id = ?1 AND deleted = 1
                             AND changed_at < ?2 AND seq <= ?3)",
        params![vault.as_bytes().as_slice(), before, max_seq],
    )
}

/// Makes the share `req` of the sharer's item, with the signature of the
/// item's current row, in one `BEGIN IMMEDIATE` transaction, checked in the
/// order of the design:
///
/// 1. the item is live in the sharer's vault (not the manifest, not a
///    tombstone, not another vault's item): [`ShareRefusal::NotFound`];
/// 2. the recipient is an active account with a vault, not the sharer
///    (`NotFound`), whose user keys are of exactly `key_generation`
///    ([`ShareRefusal::KeyChanged`]);
/// 3. `grant_sig` under the sharer's stored `pk_s`, over the sharer, the sharer's
///    vault, the item, the recipient, the share id, the generation and the
///    seal ([`ShareRefusal::GrantInvalid`]);
/// 4. `row_sig` for the item's current revision
///    ([`ShareRefusal::CurrentRev`] for another one,
///    [`ShareRefusal::RowSigInvalid`]);
/// 5. the limits: 10 recipients per item, 1 000 shares out and 1 000 in
///    ([`ShareRefusal::Quota`]), 200 from the sharer to this recipient
///    ([`ShareRefusal::PairQuota`]);
/// 6. the item is not shared with that recipient already, and the share id
///    is new ([`ShareRefusal::Conflict`]).
///
/// Then the share is stored and the row signature becomes the item's newest
/// signed revision (its `rekey_due` is left as it is). The answer is the
/// recipient's vault, to be told (`shared`) after the commit.
///
/// Spec: Fase 1 § 4.4, § 8.9 ("Making a share"), § 11 ("Limits").
pub fn create_share(
    conn: &mut Connection,
    sharer: &AccountId,
    req: &ShareCreateReq,
    now: i64,
) -> Result<Vec<VaultId>, ShareRefusal> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let item = ItemId::from_bytes(req.item_id);
    let vault = vault_of(&tx, sharer)?.ok_or(ShareRefusal::NotFound)?;
    let row = live_row(&tx, &vault, &item)?.ok_or(ShareRefusal::NotFound)?;

    let recipient = AccountId::from_bytes(req.recipient_id);
    if recipient == *sharer {
        return Err(ShareRefusal::NotFound);
    }
    let found: Option<(bool, Vec<u8>, Option<i64>)> = tx
        .query_row(
            "SELECT u.active, v.vault_id, k.key_generation
             FROM ferret_accounts a
             JOIN users u ON u.id = a.user_id
             JOIN ferret_vaults v ON v.account_id = a.account_id
             LEFT JOIN ferret_user_keys k ON k.account_id = a.account_id
             WHERE a.account_id = ?1",
            params![recipient.as_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((active, recipient_vault, generation)) = found else {
        return Err(ShareRefusal::NotFound);
    };
    if !active {
        return Err(ShareRefusal::NotFound);
    }
    let recipient_vault = VaultId::from_bytes(id16(recipient_vault, "vault_id")?);
    if generation != Some(to_sql_int(req.key_generation, "key_generation")?) {
        return Err(ShareRefusal::KeyChanged);
    }

    let keys = signing_keys(&tx, sharer)?.ok_or(ShareRefusal::GrantInvalid)?;
    let grant = ShareGrant {
        share_id: ShareId::from_bytes(req.share_id),
        sharer: *sharer,
        sharer_vault: vault,
        item_id: item,
        recipient,
        key_generation: req.key_generation,
        ik_seal: req.ik_seal,
        grant_sig: req.grant_sig,
    };
    if verify_grant(&grant, &keys.sign_public).is_err() {
        return Err(ShareRefusal::GrantInvalid);
    }
    if req.rev != row.rev {
        return Err(ShareRefusal::CurrentRev(row.rev));
    }
    let sig = RowSignature {
        rev: req.rev,
        ik_commit: &req.ik_commit,
        row_sig: &req.row_sig,
    };
    if !row_signature_verifies(&keys, &vault, item, &row.blob, &row.tag, &sig) {
        return Err(ShareRefusal::RowSigInvalid);
    }

    let (of_item, out, into, pair): (i64, i64, i64, i64) = tx.query_row(
        "SELECT
           (SELECT COUNT(*) FROM ferret_shares WHERE sharer_id = ?1 AND item_id = ?2),
           (SELECT COUNT(*) FROM ferret_shares WHERE sharer_id = ?1),
           (SELECT COUNT(*) FROM ferret_shares WHERE recipient_id = ?3),
           (SELECT COUNT(*) FROM ferret_shares WHERE recipient_id = ?3 AND sharer_id = ?1)",
        params![
            sharer.as_bytes().as_slice(),
            item.as_bytes().as_slice(),
            recipient.as_bytes().as_slice()
        ],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    if of_item >= limit_of(MAX_RECIPIENTS_PER_ITEM)
        || out >= limit_of(MAX_SHARES_OUT)
        || into >= limit_of(MAX_SHARES_IN)
    {
        return Err(ShareRefusal::Quota);
    }
    if pair >= limit_of(MAX_SHARES_PER_PAIR) {
        return Err(ShareRefusal::PairQuota);
    }
    let taken: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM ferret_shares
                       WHERE share_id = ?1
                          OR (sharer_id = ?2 AND item_id = ?3 AND recipient_id = ?4))",
        params![
            req.share_id.as_slice(),
            sharer.as_bytes().as_slice(),
            item.as_bytes().as_slice(),
            recipient.as_bytes().as_slice()
        ],
        |r| r.get(0),
    )?;
    if taken {
        return Err(ShareRefusal::Conflict);
    }

    tx.execute(
        "INSERT INTO ferret_shares
           (share_id, sharer_id, item_id, recipient_id, key_generation, ik_seal, grant_sig,
            created_at, paused_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
        params![
            req.share_id.as_slice(),
            sharer.as_bytes().as_slice(),
            item.as_bytes().as_slice(),
            recipient.as_bytes().as_slice(),
            to_sql_int(req.key_generation, "key_generation")?,
            req.ik_seal.as_slice(),
            req.grant_sig.as_slice(),
            now,
        ],
    )?;
    store_signature(&tx, sharer, &item, keys.key_generation, &sig, false)?;
    tx.commit()?;
    Ok(vec![recipient_vault])
}

/// The public part of a user keys row, as the columns
/// `key_generation, sign_public, seal_public, self_sig` give it.
fn public_keys(
    generation: i64,
    sign_public: Vec<u8>,
    seal_public: Vec<u8>,
    self_sig: Vec<u8>,
) -> Result<UserKeysJson, StoreError> {
    Ok(UserKeysJson {
        key_generation: u64::try_from(generation)
            .ok()
            .filter(|g| (1..=MAX_KEY_GENERATION).contains(g))
            .ok_or_else(|| corrupt("key_generation"))?,
        sign_public: sign_public.try_into().map_err(|_| corrupt("sign_public"))?,
        seal_public: seal_public.try_into().map_err(|_| corrupt("seal_public"))?,
        self_sig: self_sig.try_into().map_err(|_| corrupt("self_sig"))?,
    })
}

/// The columns of one share of the outgoing list, as SQLite gives them.
type OutgoingColumns = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    i64,
    Option<(i64, Vec<u8>, Vec<u8>, Vec<u8>)>,
    bool,
    i64,
);

/// The sharer's list: every share they made (the paused ones marked), each
/// with the recipient's e-mail and current public keys, at most
/// [`MAX_SHARES_OUT`]; and every **live** item of theirs that has a signatures
/// row (it is or was shared), with its newest signed revision, its
/// `ik_commit` and `rekey_due`, at most [`MAX_OUTGOING_ITEMS`]. Live items
/// are at most the item quota of a vault, so the bound holds; a tombstoned
/// item is not listed, since it is never re-keyed.
///
/// Spec: Fase 1 § 8.9 (the table, "Writes of the sharer").
pub fn outgoing(conn: &Connection, sharer: &AccountId) -> Result<OutgoingRes, StoreError> {
    let me = sharer.as_bytes().as_slice();
    let mut stmt = conn.prepare(
        "SELECT s.share_id, s.item_id, s.recipient_id, u.username, s.key_generation,
                k.key_generation, k.sign_public, k.seal_public, k.self_sig,
                s.paused_at IS NOT NULL, s.created_at
         FROM ferret_shares s
         JOIN ferret_accounts a ON a.account_id = s.recipient_id
         JOIN users u ON u.id = a.user_id
         LEFT JOIN ferret_user_keys k ON k.account_id = s.recipient_id
         WHERE s.sharer_id = ?1
         ORDER BY s.created_at, s.share_id
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![me, limit_of(MAX_SHARES_OUT)], |r| {
        let generation: Option<i64> = r.get(5)?;
        let keys = match generation {
            Some(generation) => Some((generation, r.get(6)?, r.get(7)?, r.get(8)?)),
            None => None,
        };
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            keys,
            r.get(9)?,
            r.get(10)?,
        ))
    })?;
    let mut shares = Vec::new();
    for row in rows {
        let (share_id, item_id, recipient_id, email, generation, keys, paused, created_at): OutgoingColumns =
            row?;
        // A share always has a recipient with keys: the keys are made before
        // a share can be sealed to them, and they go only with the account,
        // which takes its shares with it.
        let (g, s, x, sig) = keys.ok_or_else(|| corrupt("recipient_keys"))?;
        shares.push(OutgoingShareJson {
            share_id: id16(share_id, "share_id")?,
            item_id: id16(item_id, "item_id")?,
            recipient_id: id16(recipient_id, "recipient_id")?,
            recipient_email: email,
            key_generation: unsigned(generation, "key_generation")?,
            recipient_keys: public_keys(g, s, x, sig)?,
            paused,
            created_at: unsigned(created_at, "created_at")?,
        });
    }

    let mut stmt = conn.prepare(
        "SELECT r.item_id, r.rev, r.ik_commit, r.rekey_due
         FROM ferret_shared_rows r
         JOIN ferret_vaults v ON v.account_id = r.sharer_id
         JOIN ferret_items i ON i.vault_id = v.vault_id AND i.item_id = r.item_id
                            AND i.deleted = 0
         WHERE r.sharer_id = ?1
         ORDER BY r.item_id
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![me, limit_of(MAX_OUTGOING_ITEMS)], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Vec<u8>>(2)?,
            r.get::<_, bool>(3)?,
        ))
    })?;
    let mut items = Vec::new();
    for row in rows {
        let (item_id, rev, ik_commit, rekey_due) = row?;
        items.push(OutgoingItemJson {
            item_id: id16(item_id, "item_id")?,
            signed_rev: unsigned(rev, "rev")?,
            ik_commit: ik_commit.try_into().map_err(|_| corrupt("ik_commit"))?,
            rekey_due,
        });
    }
    Ok(OutgoingRes { shares, items })
}

/// The columns of one share of the inbox, as SQLite gives them.
type InboxColumns = (
    (Vec<u8>, Vec<u8>, Vec<u8>, String),
    Option<(i64, Vec<u8>, Vec<u8>, Vec<u8>)>,
    (Vec<u8>, i64, i64, Vec<u8>, Vec<u8>, i64),
);

/// The recipient's feed: every **active** share to the recipient (not paused) whose
/// item is live in the sharer's vault and has a signed revision, each with
/// that newest signed revision and the sharer's current public keys, at most
/// [`MAX_SHARES_IN`]. A share of a disabled sharer stays, at its last version.
///
/// Spec: Fase 1 § 8.9 ("The recipient's feed"), § 11 ("Disable").
pub fn inbox(conn: &Connection, recipient: &AccountId) -> Result<Vec<InboxShareJson>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT s.share_id, s.sharer_id, v.vault_id, u.username,
                k.key_generation, k.sign_public, k.seal_public, k.self_sig,
                s.item_id, r.rev, s.key_generation, s.ik_seal, s.grant_sig, s.created_at
         FROM ferret_shares s
         JOIN ferret_vaults v ON v.account_id = s.sharer_id
         JOIN ferret_items i ON i.vault_id = v.vault_id AND i.item_id = s.item_id
                            AND i.deleted = 0
         JOIN ferret_shared_rows r ON r.sharer_id = s.sharer_id AND r.item_id = s.item_id
         JOIN ferret_accounts a ON a.account_id = s.sharer_id
         JOIN users u ON u.id = a.user_id
         LEFT JOIN ferret_user_keys k ON k.account_id = s.sharer_id
         WHERE s.recipient_id = ?1 AND s.paused_at IS NULL
         ORDER BY s.created_at, s.share_id
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(
        params![recipient.as_bytes().as_slice(), limit_of(MAX_SHARES_IN)],
        |r| {
            Ok((
                (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?),
                match r.get::<_, Option<i64>>(4)? {
                    Some(generation) => Some((generation, r.get(5)?, r.get(6)?, r.get(7)?)),
                    None => None,
                },
                (
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ),
            ))
        },
    )?;
    let mut shares = Vec::new();
    for row in rows {
        let (who, keys, share): InboxColumns = row?;
        let (share_id, sharer_id, vault_id, email) = who;
        // A share always has a sharer with keys (the grant was checked under
        // them, and they go only with the account, which takes its shares
        // with it). A missing row is a database this server did not write:
        // fail closed, as the outgoing list does, rather than hide the share.
        let (g, s, x, sig) = keys.ok_or_else(|| corrupt("sharer_keys"))?;
        let (item_id, rev, generation, ik_seal, grant_sig, created_at) = share;
        shares.push(InboxShareJson {
            share_id: id16(share_id, "share_id")?,
            sharer_id: id16(sharer_id, "sharer_id")?,
            sharer_vault_id: id16(vault_id, "vault_id")?,
            sharer_email: email,
            sharer_keys: public_keys(g, s, x, sig)?,
            item_id: id16(item_id, "item_id")?,
            rev: unsigned(rev, "rev")?,
            key_generation: unsigned(generation, "key_generation")?,
            ik_seal: ik_seal.try_into().map_err(|_| corrupt("ik_seal"))?,
            grant_sig: grant_sig.try_into().map_err(|_| corrupt("grant_sig"))?,
            created_at: unsigned(created_at, "created_at")?,
        });
    }
    Ok(shares)
}

/// The answer of [`shared_row`] for a share the caller may read.
pub enum SharedRowAnswer {
    /// The item's current row is its newest signed revision: the row with
    /// the sharer's signature.
    Row(Box<SharedRowRes>),
    /// A newer write waits for the sharer's signature: the newest signed
    /// revision (`409 row_unsigned`, "keep what you have").
    Unsigned(u64),
}

impl std::fmt::Debug for SharedRowAnswer {
    /// Which answer, never the envelope.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SharedRowAnswer::Row(row) => write!(f, "SharedRowAnswer::Row(rev {})", row.rev),
            SharedRowAnswer::Unsigned(rev) => write!(f, "SharedRowAnswer::Unsigned({rev})"),
        }
    }
}

/// The row of `share` for its recipient: `None` (one `404` for all) for a
/// share that is not the caller's, is paused or unknown, or whose item is a
/// tombstone or has no signed revision.
///
/// Spec: Fase 1 § 8.9 (the table, "The recipient's feed").
pub fn shared_row(
    conn: &Connection,
    recipient: &AccountId,
    share: &ShareId,
) -> Result<Option<SharedRowAnswer>, StoreError> {
    type Columns = (Vec<u8>, i64, Vec<u8>, Vec<u8>, i64, Vec<u8>, Vec<u8>);
    let row: Option<Columns> = conn
        .query_row(
            "SELECT s.item_id, i.rev, i.blob, i.tag, r.rev, r.ik_commit, r.row_sig
             FROM ferret_shares s
             JOIN ferret_vaults v ON v.account_id = s.sharer_id
             JOIN ferret_items i ON i.vault_id = v.vault_id AND i.item_id = s.item_id
                                AND i.deleted = 0
             JOIN ferret_shared_rows r ON r.sharer_id = s.sharer_id AND r.item_id = s.item_id
             WHERE s.share_id = ?1 AND s.recipient_id = ?2 AND s.paused_at IS NULL",
            params![share.as_bytes().as_slice(), recipient.as_bytes().as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((item_id, rev, blob, tag, signed_rev, ik_commit, row_sig)) = row else {
        return Ok(None);
    };
    let rev = unsigned(rev, "rev")?;
    let signed_rev = unsigned(signed_rev, "rev")?;
    if rev != signed_rev {
        return Ok(Some(SharedRowAnswer::Unsigned(signed_rev)));
    }
    Ok(Some(SharedRowAnswer::Row(Box::new(SharedRowRes {
        share_id: *share.as_bytes(),
        item_id: id16(item_id, "item_id")?,
        rev,
        blob,
        tag: tag.try_into().map_err(|_| corrupt("tag"))?,
        ik_commit: ik_commit.try_into().map_err(|_| corrupt("ik_commit"))?,
        row_sig: row_sig.try_into().map_err(|_| corrupt("row_sig"))?,
    }))))
}

/// What [`put_row_sig`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum RowSigOutcome {
    /// The signature is the item's newest signed revision now; the vaults of
    /// the active recipients, to be told (`shared`) after the commit.
    Stored {
        /// The vaults to wake.
        wake: Vec<VaultId>,
    },
    /// Not a live item of the caller's that is or was shared: `404`.
    NotFound,
    /// Not the item's current revision: `409 {current_rev}`.
    CurrentRev(u64),
    /// The signature does not verify under the stored key: `422
    /// row_sig_invalid`.
    Invalid,
}

/// Stores the sharer's signature of the current revision of their shared item
/// (`PUT /api/sharing/row-sig`), in one `BEGIN IMMEDIATE` transaction: the
/// item must be live in the sharer's vault and have a signatures row (it is or was
/// shared), `req.rev` must be its current revision, and the signature must
/// verify under the sharer's stored `pk_s` over that row. It then replaces the stored
/// signature; `rekey_due` stays as it is.
///
/// Spec: Fase 1 § 4.4 ("Signed in one step", "The newest signed revision
/// counts"), § 8.9.
pub fn put_row_sig(
    conn: &mut Connection,
    sharer: &AccountId,
    req: &RowSigReq,
) -> Result<RowSigOutcome, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let item = ItemId::from_bytes(req.item_id);
    let Some(vault) = vault_of(&tx, sharer)? else {
        return Ok(RowSigOutcome::NotFound);
    };
    let Some(row) = live_row(&tx, &vault, &item)? else {
        return Ok(RowSigOutcome::NotFound);
    };
    let shared: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2)",
        params![sharer.as_bytes().as_slice(), item.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if !shared {
        return Ok(RowSigOutcome::NotFound);
    }
    if req.rev != row.rev {
        return Ok(RowSigOutcome::CurrentRev(row.rev));
    }
    let Some(keys) = signing_keys(&tx, sharer)? else {
        return Ok(RowSigOutcome::Invalid);
    };
    let sig = RowSignature {
        rev: req.rev,
        ik_commit: &req.ik_commit,
        row_sig: &req.row_sig,
    };
    if !row_signature_verifies(&keys, &vault, item, &row.blob, &row.tag, &sig) {
        return Ok(RowSigOutcome::Invalid);
    }
    store_signature(&tx, sharer, &item, keys.key_generation, &sig, false)?;
    let wake = active_shares(&tx, sharer.as_bytes(), item.as_bytes())?
        .into_iter()
        .map(|share| share.vault)
        .collect();
    tx.commit()?;
    Ok(RowSigOutcome::Stored { wake })
}

/// What a stop, a re-key or a resume asks of one item, as [`rekey`] checks
/// it: a [`StopReq`] or a [`ResumeReq`] with the share it resumes.
struct Rekey<'a> {
    item_id: [u8; 16],
    /// The shares that end; always empty for a resume.
    stop: &'a [[u8; 16]],
    write: &'a StopWriteJson,
    ik_commit: &'a [u8; 32],
    row_sig: &'a [u8; 64],
    reseal: &'a [ResealJson],
    /// The paused share a resume wakes; `None` for a stop or a re-key.
    resume: Option<[u8; 16]>,
}

/// Whether the lists of a stop fit the item's `shares` (A active, P paused):
/// every id in `stop` and `reseal` names a share of the item, and only once;
/// `stop` ⊆ A ∪ P; `reseal` = A \ `stop` exactly, so no paused share is
/// resealed and no active share is left out. Stopped and duplicate
/// recipients can then never be resealed (one share per recipient and item).
/// For a resume the resumed share counts as active, so `reseal` must be
/// exactly the item's active shares and the resumed one.
///
/// Spec: Fase 1 § 8.9 ("Stopping a share, and re-keying", "Pause and
/// resume").
fn stop_sets_hold(shares: &[ItemShare], req: &Rekey<'_>) -> bool {
    let find = |id: &[u8; 16]| shares.iter().find(|s| s.share_id == *id);
    let mut named: Vec<&[u8; 16]> = req
        .stop
        .iter()
        .chain(req.reseal.iter().map(|r| &r.share_id))
        .collect();
    let count = named.len();
    named.sort_unstable();
    named.dedup();
    if named.len() != count {
        return false;
    }
    let stops_known = req.stop.iter().all(|id| find(id).is_some());
    let reseals_active = req
        .reseal
        .iter()
        .all(|r| find(&r.share_id).is_some_and(|s| !s.paused));
    let every_active_named = shares
        .iter()
        .filter(|s| !s.paused)
        .all(|s| named.contains(&&s.share_id));
    stops_known && reseals_active && every_active_named
}

/// How [`stop`] or [`resume`] ended.
#[derive(Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// The stop, re-key or resume is in: the item's new revision and `seq`,
    /// whether this is the answer of an earlier identical request, and the
    /// vaults of the recipients whose share ended, got a new seal or came
    /// back, to be told (`shared`) after the commit.
    Stored {
        /// The new revision of the item.
        rev: u64,
        /// The vault sequence number of the write.
        seq: u64,
        /// Whether this answers an earlier request with the same `idem`.
        replayed: bool,
        /// The vaults to wake.
        wake: Vec<VaultId>,
    },
    /// `base_rev` is not the item's revision: the ordinary `409`.
    Conflict(Conflict),
    /// `stop` and `reseal` are not exactly the item's active shares (with the
    /// resumed one): `409 shares_changed`.
    SharesChanged,
    /// The `idem` was used with another body: `422 idem_reuse`.
    IdemMismatch,
    /// Not a live item of the caller's that is or was shared, or for a
    /// resume not a paused share of the caller's of that item: `404`.
    NotFound,
    /// The new row's signature does not verify: `422 row_sig_invalid`.
    RowSigInvalid,
    /// A new grant does not verify: `422 grant_invalid`.
    GrantInvalid,
    /// A new grant is for another generation than its recipient's keys (or
    /// the recipient has none): `409 key_changed`.
    KeyChanged,
    /// The new envelope does not fit the vault: `413 quota_exceeded`.
    QuotaExceeded,
}

/// Stops shares of the sharer's item, or re-keys it (an empty `req.stop`), in
/// one `BEGIN IMMEDIATE` transaction that writes everything or nothing:
///
/// 1. the idempotency record of `req.write.idem` with `request_hash`: a
///    replay answers as it was ([`StopOutcome::Stored`] with `replayed`),
///    another body is [`StopOutcome::IdemMismatch`];
/// 2. the item must be live in the sharer's vault and be or have been shared
///    (a share or a signatures row): [`StopOutcome::NotFound`], also for a
///    tombstone, which is never re-keyed;
/// 3. `write.base_rev` must be its revision ([`StopOutcome::Conflict`]);
/// 4. the lists ([`stop_sets_hold`]): `stop` names shares of the item, active
///    or paused ("Stop sharing" on a paused share), and `reseal` exactly its
///    active shares that are not stopped; a paused share is never resealed
///    here ([`StopOutcome::SharesChanged`]). A paused share that is not
///    named keeps its old seal;
/// 5. `row_sig` must verify for the new row (`base_rev + 1`, the new
///    envelope and tag, `ik_commit`) under the sharer's stored `pk_s`
///    ([`StopOutcome::RowSigInvalid`]); each new grant must be for its
///    recipient's current generation ([`StopOutcome::KeyChanged`], also for
///    a recipient with no keys) and verify ([`StopOutcome::GrantInvalid`]);
/// 6. the item is written as an ordinary live write with its `idem` (the
///    vault's quota and `seq`, [`StopOutcome::QuotaExceeded`]);
/// 7. the shares in `stop` are deleted, those in `reseal` get the new seal,
///    grant and generation, and the signature becomes the newest signed
///    revision with `rekey_due` cleared; when the item has no share left at
///    all (also no paused one), its signatures row goes instead.
///
/// Spec: Fase 1 § 4.4 ("Re-key"), § 8.9 ("Stopping a share, and
/// re-keying"), § 11.
pub fn stop(
    conn: &mut Connection,
    sharer: &AccountId,
    device: &DeviceId,
    req: &StopReq,
    request_hash: &[u8; 32],
    limits: &Limits,
    now: i64,
) -> Result<StopOutcome, StoreError> {
    let plan = Rekey {
        item_id: req.item_id,
        stop: &req.stop,
        write: &req.write,
        ik_commit: &req.ik_commit,
        row_sig: &req.row_sig,
        reseal: &req.reseal,
        resume: None,
    };
    rekey(conn, sharer, device, &plan, request_hash, limits, now)
}

/// "Continue sharing": resumes the sharer's paused `share` with the re-key
/// `req`, in one `BEGIN IMMEDIATE` transaction that writes everything or
/// nothing. The checks are those of [`stop`] with an empty `stop`, and two
/// more:
///
/// * after the `idem` (a replay answers as it was, though the share is no
///   longer paused), `share` must be a paused share of the sharer of the item
///   `req.item_id` ([`StopOutcome::NotFound`] for another account's share,
///   an active one, an unknown id or another item);
/// * `reseal` must be exactly the item's active shares and `share`
///   ([`StopOutcome::SharesChanged`]): the resumed share is sealed again
///   under the new item key with the others, and every other paused share of
///   the item stays paused with its old seal.
///
/// Then `share` is active again (`paused_at` cleared). So the item key a
/// restore may have brought back is never the key of a version that is
/// shared again.
///
/// Spec: Fase 1 § 4.4 ("Re-key"), § 8.9 ("Pause and resume"), § 11
/// ("Backup and restore").
#[allow(clippy::too_many_arguments)]
pub fn resume(
    conn: &mut Connection,
    sharer: &AccountId,
    device: &DeviceId,
    share: &ShareId,
    req: &ResumeReq,
    request_hash: &[u8; 32],
    limits: &Limits,
    now: i64,
) -> Result<StopOutcome, StoreError> {
    let plan = Rekey {
        item_id: req.item_id,
        stop: &[],
        write: &req.write,
        ik_commit: &req.ik_commit,
        row_sig: &req.row_sig,
        reseal: &req.reseal,
        resume: Some(*share.as_bytes()),
    };
    rekey(conn, sharer, device, &plan, request_hash, limits, now)
}

/// Whether `share` is a paused share of `sharer` of the item `item`.
fn is_paused_share_of(
    conn: &Connection,
    share: &[u8; 16],
    sharer: &[u8],
    item: &[u8; 16],
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ferret_shares
                       WHERE share_id = ?1 AND sharer_id = ?2 AND item_id = ?3
                         AND paused_at IS NOT NULL)",
        params![share.as_slice(), sharer, item.as_slice()],
        |r| r.get(0),
    )
}

/// The transaction of [`stop`] and [`resume`].
fn rekey(
    conn: &mut Connection,
    sharer: &AccountId,
    device: &DeviceId,
    req: &Rekey<'_>,
    request_hash: &[u8; 32],
    limits: &Limits,
    now: i64,
) -> Result<StopOutcome, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let item = ItemId::from_bytes(req.item_id);
    let Some(vault) = vault_of(&tx, sharer)? else {
        return Ok(StopOutcome::NotFound);
    };
    match idem::lookup(&tx, &vault, device, &req.write.idem, request_hash)? {
        IdemLookup::Replay { rev, seq } => {
            return Ok(StopOutcome::Stored {
                rev,
                seq,
                replayed: true,
                wake: Vec::new(),
            });
        }
        IdemLookup::Mismatch => return Ok(StopOutcome::IdemMismatch),
        IdemLookup::Fresh => {}
    }
    let me = sharer.as_bytes().as_slice();
    if let Some(share) = &req.resume
        && !is_paused_share_of(&tx, share, me, &req.item_id)?
    {
        return Ok(StopOutcome::NotFound);
    }

    let Some(row) = live_row(&tx, &vault, &item)? else {
        return Ok(StopOutcome::NotFound);
    };
    let shared: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM ferret_shares WHERE sharer_id = ?1 AND item_id = ?2)
             OR EXISTS(SELECT 1 FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2)",
        params![me, item.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if !shared {
        return Ok(StopOutcome::NotFound);
    }
    if req.write.base_rev != row.rev {
        return Ok(StopOutcome::Conflict(Conflict {
            current_rev: row.rev,
            blob: Some(row.blob),
            tag: Some(row.tag),
            deleted: false,
        }));
    }

    // The lists against the item's shares (A active, P paused): every id
    // names a share of this item, once; `stop` ⊆ A ∪ P (a paused share may be
    // stopped); `reseal` = A \ `stop` exactly (a paused share is never
    // resealed here, only by a resume, for which the resumed share counts as
    // active). Paused shares not named keep their old seal.
    let mut shares = item_shares(&tx, me, item.as_bytes())?;
    if let Some(resumed) = &req.resume {
        for share in shares.iter_mut().filter(|s| s.share_id == *resumed) {
            share.paused = false;
        }
    }
    if !stop_sets_hold(&shares, req) {
        return Ok(StopOutcome::SharesChanged);
    }
    let active: Vec<&ItemShare> = shares.iter().filter(|s| !s.paused).collect();

    let Some(keys) = signing_keys(&tx, sharer)? else {
        return Ok(StopOutcome::RowSigInvalid);
    };
    let new_rev = row.rev.checked_add(1).ok_or(StoreError::Invalid("rev"))?;
    let sig = RowSignature {
        rev: new_rev,
        ik_commit: req.ik_commit,
        row_sig: req.row_sig,
    };
    if !row_signature_verifies(&keys, &vault, item, &req.write.blob, &req.write.tag, &sig) {
        return Ok(StopOutcome::RowSigInvalid);
    }
    for reseal in req.reseal {
        let Some(share) = active.iter().find(|s| s.share_id == reseal.share_id) else {
            return Ok(StopOutcome::SharesChanged);
        };
        // A recipient with no keys has no generation to seal to: the same
        // answer as a changed key.
        let generation = user_keys_of(&tx, &share.recipient)?.map(|k| k.key_generation);
        if generation != Some(reseal.key_generation) {
            return Ok(StopOutcome::KeyChanged);
        }
        let grant = ShareGrant {
            share_id: ShareId::from_bytes(reseal.share_id),
            sharer: *sharer,
            sharer_vault: vault,
            item_id: item,
            recipient: share.recipient,
            key_generation: reseal.key_generation,
            ik_seal: reseal.ik_seal,
            grant_sig: reseal.grant_sig,
        };
        if verify_grant(&grant, &keys.sign_public).is_err() {
            return Ok(StopOutcome::GrantInvalid);
        }
    }

    let put = PutRequest {
        item_id: item,
        base_rev: req.write.base_rev,
        body: PutBody::Live {
            blob: &req.write.blob,
            tag: req.write.tag,
        },
        idem: req.write.idem,
        request_hash: *request_hash,
        resurrect: false,
        restore_epoch: None,
    };
    let (rev, seq) = match vault_store::write_item(&tx, &vault, device, &put, limits, now)?.0 {
        PutOutcome::Stored {
            rev,
            seq,
            replayed: false,
        } => (rev, seq),
        PutOutcome::Conflict(conflict) => return Ok(StopOutcome::Conflict(conflict)),
        PutOutcome::QuotaExceeded => return Ok(StopOutcome::QuotaExceeded),
        PutOutcome::IdemMismatch => return Ok(StopOutcome::IdemMismatch),
        // The replay, the manifest and the restore epoch were ruled out
        // above.
        PutOutcome::Stored { replayed: true, .. }
        | PutOutcome::ManifestNotWritable
        | PutOutcome::RestoreEpochChanged { .. } => {
            return Err(StoreError::Invalid("a stop write that cannot be"));
        }
    };

    for share in req.stop {
        tx.execute(
            "DELETE FROM ferret_shares WHERE share_id = ?1 AND sharer_id = ?2",
            params![share.as_slice(), me],
        )?;
    }
    for reseal in req.reseal {
        // The resumed share is the one paused share sealed again, and it is
        // active from here on.
        let resumed = req.resume == Some(reseal.share_id);
        let changed = tx.execute(
            "UPDATE ferret_shares SET key_generation = ?3, ik_seal = ?4, grant_sig = ?5,
                                      paused_at = NULL
             WHERE share_id = ?1 AND sharer_id = ?2 AND (paused_at IS NULL OR ?6)",
            params![
                reseal.share_id.as_slice(),
                me,
                to_sql_int(reseal.key_generation, "key_generation")?,
                reseal.ik_seal.as_slice(),
                reseal.grant_sig.as_slice(),
                resumed,
            ],
        )?;
        if changed != 1 {
            // The transaction is IMMEDIATE and the share was read above.
            return Err(StoreError::Invalid("a resealed share changed"));
        }
    }
    let left: i64 = tx.query_row(
        "SELECT COUNT(*) FROM ferret_shares WHERE sharer_id = ?1 AND item_id = ?2",
        params![me, item.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    if left == 0 {
        tx.execute(
            "DELETE FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2",
            params![me, item.as_bytes().as_slice()],
        )?;
    } else {
        store_signature(&tx, sharer, &item, keys.key_generation, &sig, true)?;
    }
    tx.commit()?;
    // Every recipient whose share ended, got a new seal or came back: the
    // active ones (the resumed one among them), and a paused one that was
    // stopped (the recipient's client dropped the share at the pause; the hint costs
    // nothing).
    let mut wake: Vec<VaultId> = shares
        .iter()
        .filter(|s| !s.paused || req.stop.contains(&s.share_id))
        .map(|s| s.vault)
        .collect();
    wake.sort_unstable_by_key(|v| *v.as_bytes());
    wake.dedup();
    tracing::info!(
        stopped = req.stop.len(),
        resealed = req.reseal.len(),
        resumed = req.resume.is_some(),
        left,
        "item re-keyed"
    );
    Ok(StopOutcome::Stored {
        rev,
        seq,
        replayed: false,
        wake,
    })
}

// ----------------------------------------------------------------- lifecycle

/// What the deletion page counts of one account's shares, as SQLite counts
/// them: the items it shares, the people it shares them with, and the shares
/// it has received. Paused shares count: they end with the account too.
pub(crate) fn share_counts(
    conn: &Connection,
    account: &AccountId,
) -> rusqlite::Result<(i64, i64, i64)> {
    conn.query_row(
        "SELECT
           (SELECT COUNT(DISTINCT item_id) FROM ferret_shares WHERE sharer_id = ?1),
           (SELECT COUNT(DISTINCT recipient_id) FROM ferret_shares WHERE sharer_id = ?1),
           (SELECT COUNT(*) FROM ferret_shares WHERE recipient_id = ?1)",
        params![account.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
}

/// Every other account that shares with `account` or receives from it, each
/// once: its kit user and its vault, oldest user first.
pub(crate) fn counterparts_of(
    conn: &Connection,
    account: &AccountId,
) -> rusqlite::Result<Vec<(i64, VaultId)>> {
    let mut stmt = conn.prepare(
        "SELECT a.user_id, v.vault_id
         FROM (SELECT recipient_id AS other FROM ferret_shares WHERE sharer_id = ?1
               UNION
               SELECT sharer_id FROM ferret_shares WHERE recipient_id = ?1) o
         JOIN ferret_accounts a ON a.account_id = o.other
         JOIN ferret_vaults v ON v.account_id = o.other
         ORDER BY a.user_id",
    )?;
    let rows = stmt.query_map(params![account.as_bytes().as_slice()], |r| {
        Ok((r.get(0)?, VaultId::from_bytes(sql_id16(r.get(1)?)?)))
    })?;
    rows.collect()
}

/// Marks `rekey_due` on every item that `account` has received, for its
/// sharer: the shares end with the account, and the item key it holds must
/// not be the key of a version written after that. Returns how many items.
pub(crate) fn mark_received_due(
    tx: &Transaction<'_>,
    account: &AccountId,
) -> rusqlite::Result<usize> {
    // Driven by the recipient's shares (the index `ferret_shares_recipient`),
    // not by a scan of every signatures row on the server.
    tx.execute(
        "UPDATE ferret_shared_rows SET rekey_due = 1
         WHERE (sharer_id, item_id) IN (SELECT sharer_id, item_id FROM ferret_shares
                                        WHERE recipient_id = ?1)",
        params![account.as_bytes().as_slice()],
    )
}

/// Pauses every share that is not paused yet at `now`; a share a restore
/// paused before keeps its time. Returns how many it paused. A database
/// without the sharing tables has none.
pub(crate) fn pause_every_share(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<usize> {
    if !has_sharing_tables(tx)? {
        return Ok(0);
    }
    tx.execute(
        "UPDATE ferret_shares SET paused_at = ?1 WHERE paused_at IS NULL",
        params![now],
    )
}
