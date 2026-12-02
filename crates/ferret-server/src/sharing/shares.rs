//! The sharer's routes: `POST /api/sharing/shares` (a new share), `GET
//! /api/sharing/outgoing` (the sharer's list), `PUT /api/sharing/row-sig` (the
//! signature of a new revision of a shared item) and `POST
//! /api/sharing/shares/{share_id}/resume` ("Continue sharing").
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
//!    (`413 quota_exceeded`; 200 shares to that recipient already, `413
//!    pair_quota_exceeded`); not shared with that recipient already (`409
//!    conflict`).
//!    Then `201 {share_id}`, and the recipient's streams hear `shared`.
//!
//! `PUT row-sig {item_id, rev, ik_commit, row_sig}`: the same steps 1 to 3,
//! then ([`store::put_row_sig`]) the item is live in the caller's vault and
//! is or was shared (`404`), `rev` is its current revision (`409
//! {current_rev}`), and the signature verifies (`422 row_sig_invalid`). Then
//! `200`, and the streams of the active recipients hear `shared`: a new
//! revision is announced only once its signature is stored.
//!
//! `GET outgoing` answers [`OutgoingRes`]: the caller's shares and their live
//! items that are or were shared.
//!
//! `POST shares/{share_id}/resume` takes the body of a re-key (`{item_id,
//! write, ik_commit, row_sig, reseal}`) and is checked as a stop is
//! (`super::stop`): the caller, a share id of 32 lower-case hexadecimal
//! characters (`400 bad_request`), the body (at most the stop's
//! [`stop::BODY_LIMIT`], `413`; its JSON and 1 to 10 shares in `reseal`, each
//! once, `400`), the envelope, the rate limit and the write gate; then in one
//! transaction ([`store::resume`]) the `idem`, a paused share of the caller's
//! of that item (`404` for any other share, an active one included), the
//! item and `base_rev`, `reseal` exactly the item's active shares and the
//! resumed one (`409 shares_changed`), the signatures and generations. The
//! item is written under its new item key, the resumed share and the active
//! ones are sealed again, and the resumed share is active from then on. The
//! answer is `200 {rev, seq}`; the caller's streams hear `sync` and the
//! recipients of the active shares `shared`. The request hash of the `idem`
//! is `SHA-256("ferret/v1/sharing-resume" || share_id || raw body)`.
//!
//! Nothing of a seal, a signature or an e-mail is logged.
//!
//! Spec: Fase 1 § 4.4 ("Sharing IK", "The sharer signs every shared row"),
//! § 8.9 ("Making a share", "Writes of the sharer", "The event `shared`",
//! "Pause and resume"), § 11 ("Limits").

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::{BytesRejection, PathRejection};
use axum::extract::{DefaultBodyLimit, FromRef, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ferret_core::ShareId;
use ferret_server_auth::Clock;
use sha2::{Digest as _, Sha256};

use super::store::{self, RowSigOutcome, ShareRefusal, StopOutcome};
use super::{now_of, parse_json, read_body, stop};
use crate::error::ApiError;
use crate::http::extract::{SessionAuth, VaultCaller};
use crate::state::VaultDb;
use crate::vault::notify::SyncEvents;
use crate::vault::quota::Limits;
use crate::vault::rate::{SyncLimits, WriteGate, busy, throttled};
use crate::vault::validate::check_envelope;
use crate::wire::{
    CurrentRevRes, OutgoingRes, ResumeReq, RowSigReq, ShareCreateReq, ShareCreateRes, hex16,
};

/// The path of a new share.
pub const SHARES_PATH: &str = "/api/sharing/shares";
/// The path of the sharer's list.
pub const OUTGOING_PATH: &str = "/api/sharing/outgoing";
/// The path of a row signature.
pub const ROW_SIG_PATH: &str = "/api/sharing/row-sig";
/// The path of "Continue sharing".
pub const RESUME_PATH: &str = "/api/sharing/shares/{share_id}/resume";

/// Domain separator of the request hash of a resume.
const RESUME_HASH_LABEL: &[u8] = b"ferret/v1/sharing-resume";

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
    Arc<SyncLimits>: FromRef<S>,
{
    Router::new()
        .route(
            SHARES_PATH,
            post(post_share).layer(DefaultBodyLimit::max(SHARE_BODY_LIMIT)),
        )
        .route(
            RESUME_PATH,
            post(post_resume).layer(DefaultBodyLimit::max(stop::BODY_LIMIT)),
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
        ShareRefusal::PairQuota => "pair_quota_exceeded",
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

/// `POST /api/sharing/shares/{share_id}/resume`.
async fn post_resume(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    State(limits): State<Arc<SyncLimits>>,
    State(gate): State<WriteGate>,
    State(events): State<SyncEvents>,
    share: Result<Path<String>, PathRejection>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let Path(share) = share.map_err(|_| ApiError::coded("bad_request"))?;
    let share =
        ShareId::from_bytes(hex16::decode(&share).map_err(|_| ApiError::coded("bad_request"))?);
    let raw = read_body(body)?;
    let req: ResumeReq = parse_json(&raw)?;
    req.validate().map_err(|_| ApiError::coded("bad_request"))?;
    check_envelope(&req.write.blob)?;
    // The share is in the hash: the same body and `idem` for another share
    // is another request.
    let mut hasher = Sha256::new();
    hasher.update(RESUME_HASH_LABEL);
    hasher.update(share.as_bytes());
    hasher.update(&raw);
    let mut request_hash = [0u8; 32];
    request_hash.copy_from_slice(&hasher.finalize());
    let body_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    drop(raw);

    let vault = caller.vault();
    let device = caller.device();
    limits
        .admit(&vault, &device, 1, body_len)
        .map_err(throttled)?;
    let permit = gate.enter().await.map_err(busy)?;
    let account = caller.account();
    let now = caller.now();
    let outcome = db
        .with_conn(move |conn| {
            // The turn and the wake-ups live with the write, as for a stop.
            let _turn = permit;
            let outcome = store::resume(
                conn,
                &account,
                &device,
                &share,
                &req,
                &request_hash,
                &Limits::DEFAULT,
                now,
            )?;
            if let StopOutcome::Stored {
                seq,
                replayed: false,
                wake,
                ..
            } = &outcome
            {
                events.notify(vault, *seq);
                for recipient in wake {
                    events.notify_shared(*recipient);
                }
            }
            Ok(outcome)
        })
        .await?;
    stop::answer(outcome, "resume")
}
