//! Finding the recipient: `POST /api/sharing/lookup`.
//!
//! The body is `{email}`: the address goes in the body, never in a path or a
//! query string, and never into a log (not even when the request is refused).
//! The server compares it as it compares a sign-in name: normalized the same
//! way, then equal to the stored name, never a prefix, a pattern or a list.
//!
//! Checked in this order:
//!
//! 1. the caller (`VaultCaller`, a full session or a device's token): `401`;
//! 2. the body, at most [`BODY_LIMIT`] bytes (`413 too_large`), and its JSON
//!    (`400`; an e-mail of more than 254 bytes is `400`);
//! 3. the limit of the account (`auth::throttle::LookupLimit`, 20 a minute,
//!    the session and every token of the account in one bucket): `429
//!    throttled` with `Retry-After`;
//! 4. the lookup: `200 {account_id, email, keys}` with the public part of the
//!    keys; the same `404 not_found` for an unknown address, a disabled
//!    account and the caller's own; `409 no_sharing_keys` for an account that
//!    has never published user keys ("They need to open their vault once").
//!
//! It tells a signed-in account, or a device's token, whether an e-mail has an
//! account on the server: a deliberate leak inside the server, bounded by the
//! limit (Spec: Fase 1 § 8.8).
//!
//! Spec: Fase 1 § 8.9 ("Finding the recipient"), § 11 ("Sharing").

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, FromRef, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use axum::{Json, Router};
use ferret_server_auth::{Clock, normalize_login_name};

use super::store::{self, Lookup};
use crate::auth::throttle::LookupLimit;
use crate::error::ApiError;
use crate::http::extract::{SessionAuth, VaultCaller};
use crate::state::VaultDb;
use crate::wire::{LookupReq, LookupRes, UserKeysJson, refusal_code};

/// The path of the route.
pub const PATH: &str = "/api/sharing/lookup";

/// The most bytes of a body: an e-mail of at most 254 bytes in JSON, escaped
/// at worst six bytes for one, fits.
pub const BODY_LIMIT: usize = 2 * 1024;

/// The route of the lookup.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
    Arc<LookupLimit>: FromRef<S>,
    Arc<dyn Clock>: FromRef<S>,
{
    Router::new().route(PATH, post(lookup).layer(DefaultBodyLimit::max(BODY_LIMIT)))
}

/// `POST /api/sharing/lookup`.
async fn lookup(
    caller: VaultCaller,
    State(db): State<VaultDb>,
    State(limit): State<Arc<LookupLimit>>,
    State(clock): State<Arc<dyn Clock>>,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let raw = body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::coded("too_large")
        } else {
            ApiError::coded("bad_request")
        }
    })?;
    // The error text of the JSON parser may quote the body: only its code
    // goes on, and nothing of it reaches the log.
    let req: LookupReq =
        serde_json::from_slice(&raw).map_err(|e| ApiError::coded(refusal_code(&e.to_string())))?;
    drop(raw);

    let now = clock.now_unix();
    if now == u64::MAX {
        tracing::error!("the clock failed; no lookup is made");
        return Err(ApiError::internal());
    }
    let me = caller.account();
    limit.admit(&me, now).map_err(|wait| {
        tracing::info!("sharing lookup throttled");
        ApiError::throttled(wait.secs())
    })?;

    // A text that is no sign-in name is no account's name either.
    let Ok(name) = normalize_login_name(&req.email) else {
        tracing::info!(outcome = "not_found", "sharing lookup");
        return Err(ApiError::not_found());
    };
    drop(req);
    let found = db
        .with_conn(move |conn| store::account_by_email_for_sharing(conn, name.as_str(), &me))
        .await?;
    match found {
        Lookup::Found {
            account,
            email,
            keys,
        } => {
            tracing::info!(outcome = "found", "sharing lookup");
            Ok(Json(LookupRes {
                account_id: *account.as_bytes(),
                email,
                keys: UserKeysJson {
                    key_generation: keys.key_generation,
                    sign_public: keys.sign_public,
                    seal_public: keys.seal_public,
                    self_sig: keys.self_sig,
                },
            })
            .into_response())
        }
        Lookup::NotFound => {
            tracing::info!(outcome = "not_found", "sharing lookup");
            Err(ApiError::not_found())
        }
        Lookup::NoKeys => {
            tracing::info!(outcome = "no_sharing_keys", "sharing lookup");
            Err(ApiError::coded("no_sharing_keys"))
        }
    }
}
