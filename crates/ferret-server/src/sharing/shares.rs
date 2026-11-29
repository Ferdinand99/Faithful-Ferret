//! The sharer's routes: `POST /api/sharing/shares` (a new share), `GET
//! /api/sharing/outgoing` (her list) and `PUT /api/sharing/row-sig` (the
//! signature of a new revision of a shared item).
//!
//! `POST shares {share_id, item_id, recipient_id, key_generation, ik_seal,
//! grant_sig, rev, ik_commit, row_sig}` is checked in this order:
//!
//! 1. the caller (`VaultCaller`): `401`;
//! 2. the body, at most [`SHARE_BODY_LIMIT`] bytes (`413 too_large`), then its
//!    JSON (`400`);
//! 3. a turn at the write gate (`503 busy`);
//! 4. in one `BEGIN IMMEDIATE` transaction ([`store::create_share`]): the item
//!    is live in the caller's vault (`404`); the recipient is an active
//!    account other than the caller (`404`) with user keys of exactly
//!    `key_generation` (`409 key_changed`); `grant_sig` under the caller's
//!    stored `pk_s` (`422 grant_invalid`); `row_sig` for the item's current
//!    revision (`409 {current_rev}`, `422 row_sig_invalid`); the limits
//!    (`413 quota_exceeded`); not shared with her already (`409 conflict`).
//!    Then `201 {share_id}`, and the recipient's streams hear `shared`.
//!
//! `PUT row-sig {item_id, rev, ik_commit, row_sig}`: the same steps 1 to 3,
//! then ([`store::put_row_sig`]) the item is live in the caller's vault and
//! is or was shared (`404`), `rev` is its current revision (`409
//! {current_rev}`), and the signature verifies (`422 row_sig_invalid`). Then
//! `200`, and the streams of the active recipients hear `shared`: a new
//! revision is announced only once its signature is stored.
//!
//! `GET outgoing` answers [`OutgoingRes`]: the caller's shares and her live
//! items that are or were shared.
//!
//! Nothing of a seal, a signature or an e-mail is logged.
//!
//! Spec: Fase 1 § 4.4 ("Sharing IK", "The sharer signs every shared row"),
//! § 8.9 ("Making a share", "Writes of the sharer", "The event `shared`"),
//! § 11 ("Limits").

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, FromRef, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ferret_server_auth::Clock;

use super::store::{self, RowSigOutcome, ShareRefusal};
use super::{now_of, parse_json, read_body};
use crate::error::ApiError;
use crate::http::extract::{SessionAuth, VaultCaller};
use crate::state::VaultDb;
use crate::vault::notify::SyncEvents;
use crate::vault::rate::{WriteGate, busy};
use crate::wire::{CurrentRevRes, OutgoingRes, RowSigReq, ShareCreateReq, ShareCreateRes};

/// The path of a new share.
pub const SHARES_PATH: &str = "/api/sharing/shares";
/// The path of the sharer's list.
pub const OUTGOING_PATH: &str = "/api/sharing/outgoing";
/// The path of a row signature.
pub const ROW_SIG_PATH: &str = "/api/sharing/row-sig";

/// The most bytes of a share: its fields have fixed sizes and come to about
/// 560 bytes of JSON, so 2 KiB holds it with room for spacing.
pub const SHARE_BODY_LIMIT: usize = 2 * 1024;

/// The most bytes of a row signature: about 250 bytes of JSON.
pub const ROW_SIG_BODY_LIMIT: usize = 1024;

/// The sharer's routes.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
    Arc<dyn Clock>: FromRef<S>,
    WriteGate: FromRef<S>,
    SyncEvents: FromRef<S>,
{
    Router::new()
        .route(
            SHARES_PATH,
            post(post_share).layer(DefaultBodyLimit::max(SHARE_BODY_LIMIT)),
        )
        .route(OUTGOING_PATH, get(get_outgoing))
        .route(
            ROW_SIG_PATH,
            put(put_row_sig).layer(DefaultBodyLimit::max(ROW_SIG_BODY_LIMIT)),
        )
}

/// The answer to a share that was not made.
fn refused(refusal: ShareRefusal) -> Response {
    let code = match refusal {
        ShareRefusal::NotFound => "not_found",
        ShareRefusal::Conflict => "conflict",
        ShareRefusal::KeyChanged => "key_changed",
        ShareRefusal::Quota => "quota_exceeded",
        ShareRefusal::GrantInvalid => "grant_invalid",
        ShareRefusal::RowSigInvalid => "row_sig_invalid",
        ShareRefusal::CurrentRev(current_rev) => {
            tracing::info!(code = "current_rev", "share not made");
            return (StatusCode::CONFLICT, Json(CurrentRevRes { current_rev })).into_response();
        }
        ShareRefusal::Store(e) => return ApiError::from(e).into_response(),
    };
    tracing::info!(code, "share not made");
    ApiError::coded(code).into_response()
}

/// `POST /api/sharing/shares`.
async fn post_share(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    State(clock): State<Arc<dyn Clock>>,
    State(gate): State<WriteGate>,
    State(events): State<SyncEvents>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = read_body(body)?;
    let req: ShareCreateReq = parse_json(&raw)?;
    drop(raw);
    let now = now_of(clock.as_ref())?;
    let permit = gate.enter().await.map_err(busy)?;
    let account = caller.account();
    let share_id = req.share_id;
    let outcome = db
        .with_conn(move |conn| {
            // The turn and the wake-up live with the write: a dropped request
            // neither frees the turn early nor loses the wake-up.
            let _turn = permit;
            let outcome = store::create_share(conn, &account, &req, now);
            if let Ok(wake) = &outcome {
                for vault in wake {
                    events.notify_shared(*vault);
                }
            }
            Ok(outcome)
        })
        .await?;
    match outcome {
        Ok(_) => {
            tracing::info!("share made");
            Ok((StatusCode::CREATED, Json(ShareCreateRes { share_id })).into_response())
        }
        Err(refusal) => Ok(refused(refusal)),
    }
}

/// `GET /api/sharing/outgoing`.
async fn get_outgoing(
    caller: VaultCaller,
    State(db): State<VaultDb>,
) -> Result<Json<OutgoingRes>, ApiError> {
    let account = caller.account();
    let list = db
        .with_conn(move |conn| store::outgoing(conn, &account))
        .await?;
    Ok(Json(list))
}

/// `PUT /api/sharing/row-sig`.
async fn put_row_sig(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    State(gate): State<WriteGate>,
    State(events): State<SyncEvents>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = read_body(body)?;
    let req: RowSigReq = parse_json(&raw)?;
    drop(raw);
    let permit = gate.enter().await.map_err(busy)?;
    let account = caller.account();
    let outcome = db
        .with_conn(move |conn| {
            let _turn = permit;
            let outcome = store::put_row_sig(conn, &account, &req)?;
            if let RowSigOutcome::Stored { wake } = &outcome {
                for vault in wake {
                    events.notify_shared(*vault);
                }
            }
            Ok(outcome)
        })
        .await?;
    match outcome {
        RowSigOutcome::Stored { .. } => {
            tracing::info!("row signature stored");
            Ok(StatusCode::OK.into_response())
        }
        RowSigOutcome::NotFound => Err(ApiError::not_found()),
        RowSigOutcome::CurrentRev(current_rev) => {
            tracing::info!(code = "current_rev", "row signature not stored");
            Ok((StatusCode::CONFLICT, Json(CurrentRevRes { current_rev })).into_response())
        }
        RowSigOutcome::Invalid => {
            tracing::info!(code = "row_sig_invalid", "row signature not stored");
            Err(ApiError::coded("row_sig_invalid"))
        }
    }
}
