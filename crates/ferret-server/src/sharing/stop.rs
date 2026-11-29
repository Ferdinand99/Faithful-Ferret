//! `POST /api/sharing/stop`: a stop of shares, or with an empty `stop` a
//! re-key, in one request and one transaction.
//!
//! `{item_id, stop: [share_id], write: {base_rev, blob, tag, idem}, ik_commit,
//! row_sig, reseal: [{share_id, key_generation, ik_seal, grant_sig}]}` is
//! checked in this order:
//!
//! 1. the caller (`VaultCaller`): `401`;
//! 2. the body, at most [`BODY_LIMIT`] bytes (`413 too_large`), then its JSON
//!    (`400`), with `stop` and `reseal` naming at most 10 shares, each once
//!    (`400`);
//! 3. the envelope of the write, as for an item write (`422
//!    unsupported_envelope`, `413 too_large`);
//! 4. the rate limit of the device, one operation and the bytes of the body
//!    (`429 throttled`), and a turn at the write gate (`503 busy`): the stop
//!    is an item write;
//! 5. in one `BEGIN IMMEDIATE` transaction ([`store::stop`]): the `idem` (a
//!    replay answers as it was, another body is `422 idem_reuse`); the item
//!    is live in the caller's vault and is or was shared (`404`; a tombstone
//!    is never re-keyed); `write.base_rev` (the ordinary `409 {current_rev,
//!    blob?, tag?, deleted}`); `stop` names shares of the item, active or
//!    paused, and `reseal` exactly its active shares that are not stopped (a
//!    paused share is never resealed here; one that is not named keeps its
//!    old seal) (`409 shares_changed`); the new row's signature (`422
//!    row_sig_invalid`) and each new grant (`409 key_changed` for another
//!    generation than the recipient's, `422 grant_invalid`); then the item is
//!    written under its new item key as an ordinary write, the shares in
//!    `stop` are deleted, those in `reseal` sealed again, and the signature
//!    stored with `rekey_due` cleared. Nothing is written unless all of it is.
//!
//! The answer is `200 {rev, seq}`. The caller's own streams hear `sync`, and
//! the streams of every recipient whose share ended (a stopped paused share
//! included) or was sealed again hear `shared`.
//!
//! The request hash of the `idem` is `SHA-256("ferret/v1/sharing-stop" ||
//! raw body)`: the same `idem` in an item write is another request
//! (`idem_reuse`), and a replay can only ever answer this very stop.
//!
//! Spec: Fase 1 § 4.4 ("A stop gives the item a new IK", "Re-key"), § 8.9
//! ("Stopping a share, and re-keying"), § 8.3 (idempotency).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, FromRef, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use axum::{Json, Router};
use sha2::{Digest as _, Sha256};

use super::store::{self, StopOutcome};
use super::{parse_json, read_body};
use crate::error::ApiError;
use crate::http::extract::{SessionAuth, VaultCaller};
use crate::state::VaultDb;
use crate::vault::items;
use crate::vault::notify::SyncEvents;
use crate::vault::quota::Limits;
use crate::vault::rate::{SyncLimits, WriteGate, busy, throttled};
use crate::vault::validate::check_envelope;
use crate::wire::{ConflictRes, StopReq, StopRes};

/// The path of the route.
pub const PATH: &str = "/api/sharing/stop";

/// The most bytes of a body: an item write's (the envelope of at most 64 KiB)
/// and room for ten new grants and the signatures.
pub const BODY_LIMIT: usize = items::BODY_LIMIT + 8 * 1024;

/// Domain separator of the request hash.
const REQUEST_HASH_LABEL: &[u8] = b"ferret/v1/sharing-stop";

/// The route of a stop.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
    WriteGate: FromRef<S>,
    SyncEvents: FromRef<S>,
    Arc<SyncLimits>: FromRef<S>,
{
    Router::new().route(
        PATH,
        post(post_stop).layer(DefaultBodyLimit::max(BODY_LIMIT)),
    )
}

/// `POST /api/sharing/stop`.
async fn post_stop(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    State(limits): State<Arc<SyncLimits>>,
    State(gate): State<WriteGate>,
    State(events): State<SyncEvents>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = read_body(body)?;
    let req: StopReq = parse_json(&raw)?;
    req.validate().map_err(|_| ApiError::coded("bad_request"))?;
    check_envelope(&req.write.blob)?;
    let mut hasher = Sha256::new();
    hasher.update(REQUEST_HASH_LABEL);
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
            // The turn and the wake-ups live with the write: a dropped request
            // neither frees the turn early nor loses a wake-up.
            let _turn = permit;
            let outcome = store::stop(
                conn,
                &account,
                &device,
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
    answer(outcome, "stop")
}

/// The answer to a stop, a re-key or a resume (`what` names it in the log).
pub(super) fn answer(outcome: StopOutcome, what: &'static str) -> Result<Response, ApiError> {
    let code = match outcome {
        StopOutcome::Stored { rev, seq, .. } => {
            tracing::info!(rev, what, "re-key stored");
            return Ok(Json(StopRes { rev, seq }).into_response());
        }
        StopOutcome::Conflict(conflict) => {
            tracing::info!(code = "conflict", what, "re-key refused");
            return Ok((
                StatusCode::CONFLICT,
                Json(ConflictRes {
                    current_rev: conflict.current_rev,
                    blob: conflict.blob,
                    tag: conflict.tag,
                    deleted: conflict.deleted,
                }),
            )
                .into_response());
        }
        StopOutcome::SharesChanged => "shares_changed",
        StopOutcome::IdemMismatch => "idem_reuse",
        StopOutcome::NotFound => "not_found",
        StopOutcome::RowSigInvalid => "row_sig_invalid",
        StopOutcome::GrantInvalid => "grant_invalid",
        StopOutcome::KeyChanged => "key_changed",
        StopOutcome::QuotaExceeded => "quota_exceeded",
    };
    tracing::info!(code, what, "re-key refused");
    Err(ApiError::coded(code))
}
