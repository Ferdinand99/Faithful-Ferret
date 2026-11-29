//! The rows of sharing (`0011_sharing.sql`): the user keys of an account, the
//! lookup of an account by e-mail, and the contact book.
//!
//! The server cannot open anything here: the public keys and the
//! self-signature are checked by the route before they are stored, the sealed
//! seeds and the contact book are ciphertext for the account's own clients.
//!
//! Spec: Fase 1 § 4.5 ("Where they live", the contact book), § 8.9 (the
//! routes), § 11 ("Sharing", the tables).

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use crate::error::StoreError;
use crate::ids::AccountId;
use crate::wire::{KEYS_WRAP_LEN, MAX_CONTACTS_BLOB, MAX_JSON_INT, MAX_KEY_GENERATION};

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
/// generation that is not above the stored one writes nothing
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
