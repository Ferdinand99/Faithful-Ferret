//! The recipient's feed: `GET /api/sharing/inbox` and `GET
//! /api/sharing/rows/{share_id}`.
//!
//! The inbox lists every active share to the caller whose item lives, with
//! the item's newest **signed** revision and the sharer's current public keys
//! ([`store::inbox`]). A paused share, a stopped one and a share of a deleted
//! item are not in it.
//!
//! The row of a share is the item's current row when that is its newest
//! signed revision, with the sharer's signature (`200`). While a newer write
//! waits for the sharer's signature the answer is `409 {error:
//! "row_unsigned", signed_rev}`: keep what you have. A share that is not the
//! caller's, is paused or stopped, whose item is deleted, or that does not
//! exist gets one and the same `404 not_found`, so the route tells a caller
//! nothing about the shares of other accounts. A share id that is not 32
//! lower-case hexadecimal characters is `400 bad_request`.
//!
//! Spec: Fase 1 § 8.9 (the table, "The recipient's feed", "Refuse, keep the
//! last good").

use axum::extract::rejection::PathRejection;
use axum::extract::{FromRef, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Json, Router};
use ferret_core::ShareId;

use super::store::{self, SharedRowAnswer};
use crate::error::ApiError;
use crate::http::extract::{SessionAuth, VaultCaller};
use crate::state::VaultDb;
use crate::wire::{InboxRes, RowUnsignedRes, hex16};

/// The path of the inbox.
pub const INBOX_PATH: &str = "/api/sharing/inbox";
/// The path of the row of one share.
pub const ROWS_PATH: &str = "/api/sharing/rows/{share_id}";

/// The routes of the feed.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
{
    Router::new()
        .route(INBOX_PATH, get(get_inbox))
        .route(ROWS_PATH, get(get_row))
}

/// `GET /api/sharing/inbox`.
async fn get_inbox(
    caller: VaultCaller,
    State(db): State<VaultDb>,
) -> Result<Json<InboxRes>, ApiError> {
    let account = caller.account();
    let shares = db
        .with_conn(move |conn| store::inbox(conn, &account))
        .await?;
    Ok(Json(InboxRes { shares }))
}

/// `GET /api/sharing/rows/{share_id}`.
async fn get_row(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    share: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(share) = share.map_err(|_| ApiError::coded("bad_request"))?;
    let share =
        ShareId::from_bytes(hex16::decode(&share).map_err(|_| ApiError::coded("bad_request"))?);
    let account = caller.account();
    let answer = db
        .with_conn(move |conn| store::shared_row(conn, &account, &share))
        .await?;
    match answer {
        Some(SharedRowAnswer::Row(row)) => Ok(Json(*row).into_response()),
        Some(SharedRowAnswer::Unsigned(signed_rev)) => {
            Ok((StatusCode::CONFLICT, Json(RowUnsignedRes::new(signed_rev))).into_response())
        }
        None => Err(ApiError::not_found()),
    }
}
