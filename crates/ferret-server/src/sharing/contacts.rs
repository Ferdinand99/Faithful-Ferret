//! The contact book: `GET` and `PUT /api/sharing/contacts`.
//!
//! The book is sealed under the account's `K_contacts` by its clients; the
//! server stores it as it comes and cannot open it. A full session of the web
//! vault and a device's token both read and write it (the browser extension
//! confirms contacts too).
//!
//! `GET` answers `200 {rev, blob}`, or `200 {rev: 0}` with no blob when the
//! account has no book.
//!
//! `PUT {base_rev, blob}` is checked in this order:
//!
//! 1. the caller (`VaultCaller`): `401`;
//! 2. the body, at most [`BODY_LIMIT`] bytes (`413 too_large`), then its JSON
//!    (`400`), with a blob of 1 to 65 536 bytes (`413 too_large` above);
//! 3. a turn at the write gate, as every write of the vault listener takes
//!    (`503 busy` with `Retry-After` when the queue is full), so a client in
//!    a loop cannot keep the other writes from the database;
//! 4. in one `BEGIN IMMEDIATE` transaction: `base_rev` must be the stored
//!    revision (0 when there is none), else `409 {current_rev}` and nothing is
//!    written; then the book is stored at exactly `base_rev + 1`, the revision
//!    the client sealed it for (its AAD binds it), and the answer is
//!    `200 {rev}`.
//!
//! Nothing of the book is logged.
//!
//! Spec: Fase 1 § 4.5 (the contact book), § 8.9, § 11 ("Sharing").

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, FromRef, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Json, Router};
use ferret_server_auth::Clock;

use super::store::{self, PutContacts};
use crate::error::ApiError;
use crate::http::extract::{SessionAuth, VaultCaller};
use crate::state::VaultDb;
use crate::vault::rate::{WriteGate, busy};
use crate::wire::{
    ContactsPutReq, ContactsPutRes, ContactsRes, CurrentRevRes, MAX_JSON_INT, refusal_code,
};

/// The path of both routes.
pub const PATH: &str = "/api/sharing/contacts";

/// The most bytes of a `PUT` body: a book of 65 536 bytes is 87 382
/// characters of base64url, and the rest of the JSON is a few dozen bytes, so
/// 88 KiB holds the largest book and nothing much larger is read.
pub const BODY_LIMIT: usize = 88 * 1024;

/// The routes of the contact book.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
    Arc<dyn Clock>: FromRef<S>,
    WriteGate: FromRef<S>,
{
    Router::new().route(
        PATH,
        get(get_contacts)
            .put(put_contacts)
            .layer(DefaultBodyLimit::max(BODY_LIMIT)),
    )
}

/// `GET /api/sharing/contacts`.
async fn get_contacts(
    caller: VaultCaller,
    State(db): State<VaultDb>,
) -> Result<Json<ContactsRes>, ApiError> {
    let account = caller.account();
    let (rev, blob) = db
        .with_conn(move |conn| store::contacts_of(conn, &account))
        .await?;
    Ok(Json(ContactsRes { rev, blob }))
}

/// `PUT /api/sharing/contacts`.
async fn put_contacts(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    State(clock): State<Arc<dyn Clock>>,
    State(gate): State<WriteGate>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::coded("too_large")
        } else {
            ApiError::coded("bad_request")
        }
    })?;
    let req: ContactsPutReq =
        serde_json::from_slice(&raw).map_err(|e| ApiError::coded(refusal_code(&e.to_string())))?;
    drop(raw);
    // The next revision must still be a number a JavaScript client can hold.
    if req.base_rev >= MAX_JSON_INT {
        return Err(ApiError::coded("bad_request"));
    }
    let now = clock.now_unix();
    if now == u64::MAX {
        tracing::error!("the clock failed; no contact book is stored");
        return Err(ApiError::internal());
    }
    let now = i64::try_from(now).map_err(|_| ApiError::internal())?;
    let account = caller.account();
    let base_rev = req.base_rev;
    let permit = gate.enter().await.map_err(busy)?;
    let outcome = db
        .with_conn(move |conn| {
            // The turn is held until the write has committed, even if this
            // handler is dropped while it waits.
            let _turn = permit;
            store::put_contacts(conn, &account, base_rev, &req.blob, now)
        })
        .await?;
    match outcome {
        PutContacts::Stored { rev } => {
            tracing::info!(rev, "contact book stored");
            Ok(Json(ContactsPutRes { rev }).into_response())
        }
        PutContacts::Conflict { current_rev } => {
            tracing::info!(
                base_rev,
                current_rev,
                "contact book not stored: another revision"
            );
            Ok((StatusCode::CONFLICT, Json(CurrentRevRes { current_rev })).into_response())
        }
    }
}
