//! Shares over the life of an account and of the server: what the deletion
//! of an account does to its shares, the counts the deletion page shows, and
//! the pause of the sweep of a restore. The SQL is in [`store`]; this module
//! puts it together with the account log.
//!
//! * **Disable** changes nothing here: the shares of a disabled account stand
//!   both ways. Its recipients keep its items at their last version, and a
//!   disabled recipient finds hers again when she is enabled.
//! * **Deletion** ([`end_for_deleted`], in the transaction of the deletion,
//!   before the account's rows go): every item the account received is marked
//!   `rekey_due` for its sharer, and each other account that shared with it or
//!   received from it gets the event `shares_ended` once, by the
//!   administrator. The shares, the user keys, the contact book and the
//!   signatures rows of the account then go with it (the tables cascade).
//! * **The counts** ([`counts_for`]) are what the deletion page says before
//!   the e-mail is typed: "shares N items with M people, and has received K".
//! * **A restore** ([`pause_all`], in the sweep, in the transaction of the
//!   epoch) pauses every share: a paused share is not in the inbox and its
//!   rows answer `404`, until the sharer resumes or stops it, and both re-key
//!   the item.
//!
//! Spec: Fase 1 § 8.9 ("Pause and resume"), § 11 ("Sharing": disable,
//! deletion, backup and restore, the account log).

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use super::store;
use crate::accounts::log::{self, Actor, EventKind};
use crate::ids::{AccountId, VaultId};

/// What the deletion page says of an account's shares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShareCounts {
    /// The items it shares.
    pub items_out: u32,
    /// The people it shares them with.
    pub people_out: u32,
    /// The shares it has received (one item each).
    pub items_in: u32,
}

/// The account of the kit user `user_id`, if it has one.
fn account_of(conn: &Connection, user_id: i64) -> rusqlite::Result<Option<AccountId>> {
    let account: Option<Vec<u8>> = conn
        .query_row(
            "SELECT account_id FROM ferret_accounts WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    account
        .map(|bytes| {
            <[u8; 16]>::try_from(bytes.as_slice())
                .map(AccountId::from_bytes)
                .map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Blob,
                        "an account id of 16 bytes".into(),
                    )
                })
        })
        .transpose()
}

/// A count as the page prints it.
fn count_of(n: i64) -> u32 {
    u32::try_from(n.max(0)).unwrap_or(u32::MAX)
}

/// The share counts of the kit user `user_id` for the deletion page, paused
/// shares included; all zero for a user without an account.
///
/// Spec: Fase 1 § 11 ("Deletion").
pub fn counts_for(conn: &Connection, user_id: i64) -> rusqlite::Result<ShareCounts> {
    let Some(account) = account_of(conn, user_id)? else {
        return Ok(ShareCounts::default());
    };
    let (items_out, people_out, items_in) = store::share_counts(conn, &account)?;
    Ok(ShareCounts {
        items_out: count_of(items_out),
        people_out: count_of(people_out),
        items_in: count_of(items_in),
    })
}

/// The part of the deletion of the kit user `user_id` that belongs to
/// sharing, in the deletion's transaction and before its rows are deleted:
/// every item it received is marked `rekey_due` for its sharer, and every
/// other account that shared with it or received from it gets `shares_ended`
/// by `by` in its log, once. Returns the vaults of those accounts, to be told
/// (`shared`) after the commit: a recipient drops the items at once, and a
/// sharer's client sees `rekey_due` and re-keys.
///
/// Spec: Fase 1 § 8.9 (re-key after "the deletion of a recipient's
/// account"), § 11 ("Deletion").
pub(crate) fn end_for_deleted(
    tx: &Transaction<'_>,
    user_id: i64,
    by: &Actor,
    now: i64,
) -> rusqlite::Result<Vec<VaultId>> {
    let Some(account) = account_of(tx, user_id)? else {
        return Ok(Vec::new());
    };
    let due = store::mark_received_due(tx, &account)?;
    let others = store::counterparts_of(tx, &account)?;
    for (other, _) in &others {
        log::record(tx, *other, EventKind::SharesEnded, by, now)?;
    }
    if !others.is_empty() {
        tracing::info!(
            user_id,
            counterparts = others.len(),
            rekey_due = due,
            "the shares of a deleted account end"
        );
    }
    Ok(others.into_iter().map(|(_, vault)| vault).collect())
}

/// Pauses every share at `now`, in the sweep of a restore (the caller's
/// transaction, the epoch's). Returns how many shares it paused; one paused
/// before keeps its time and is not counted.
///
/// Spec: Fase 1 § 11 ("Backup and restore").
pub(crate) fn pause_all(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<usize> {
    let paused = store::pause_every_share(tx, now)?;
    if paused > 0 {
        tracing::info!(paused, "the restore paused every share");
    }
    Ok(paused)
}
