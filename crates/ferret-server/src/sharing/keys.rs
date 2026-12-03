//! The account's own user keys: `GET` and `PUT /api/sharing/keys/self`.
//!
//! `GET` answers the caller's keys with the sealed seeds (`keys_wrap`) and
//! their `vk_epoch`, or `404 not_found` when the account has none. This is the
//! only answer that carries `keys_wrap`; every other answer that names keys
//! carries the public part.
//!
//! `PUT` publishes the first keys or rotates them. It is the signed operation
//! `user-keys.put` (Spec: Fase 1 § 4.6): a proof by `sk_a` over the exact body,
//! with no new master password and no fresh re-authentication, so a client can
//! make the keys right after an unlock. It takes a full session of the web
//! vault or a device's token, never a reset or partial session (`401
//! unauthorized`). Checked in this order:
//!
//! 1. the caller (`VaultCaller`): `401` for no valid session or token;
//! 2. the proof headers and the raw body of at most [`BODY_LIMIT`] bytes
//!    (`400 malformed_nonce`, `400 malformed_proof`, `413 too_large`), which
//!    burn no nonce;
//! 3. in one `BEGIN IMMEDIATE` transaction, against the account as it is read
//!    there: the caller still counts (`401 unauthorized`); the library uses up
//!    the nonce, which must have been issued to this session or, for a token,
//!    to this device, and checks the proof of `user-keys.put` over the exact
//!    body and the stored `vk_epoch` (`401 denied`); only then is the body
//!    read (`400`, or `422 user_keys_invalid` for a field of the wrong size or
//!    a generation outside 1 to 2^32 - 1);
//! 4. `vk_epoch` must be the vault's and the self-signature must verify under
//!    `sign_public` over the caller's account, the generation and
//!    `seal_public` (`422 user_keys_invalid`);
//! 5. the generation: the first keys at any generation from 1 (`201`), a
//!    rotation at any generation above the stored one (`200`), and anything
//!    else is `409 conflict` and changes nothing.
//!
//! It changes no wrap and no manifest, ends no session and asks for no backup.
//! Nothing of the body is logged.
//!
//! Spec: Fase 1 § 4.5 ("Where they live", "When they are made", "Rotation"),
//! § 4.6, § 8.9.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRef, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use ferret_core::sharing::{UserKeysPublic, verify_user_keys_public};
use ferret_core::{AuthPublicKey, RecoveryPublicKey};
use ferret_server_auth::{Clock, SignedAccount};
use rusqlite::{OptionalExtension as _, TransactionBehavior, params};

use super::store::{self, PutUserKeys, UserKeysRow};
use crate::auth::throttle::caller_from;
use crate::error::{ApiError, StoreError};
use crate::http::extract::{SessionAuth, SignedBody, SignedBodyLimit, VaultCaller};
use crate::state::{Proofs, VaultDb};
use crate::wire::{UserKeysPutReq, UserKeysSelfRes};

/// The path of both routes.
pub const PATH: &str = "/api/sharing/keys/self";

/// The most bytes of a `PUT` body. The JSON of the keys is about 450 bytes
/// (every field has a fixed size), so 1 KiB holds it with room for spacing.
pub const BODY_LIMIT: usize = 1024;

/// The routes of the user keys.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
    Proofs: FromRef<S>,
    Arc<dyn Clock>: FromRef<S>,
{
    Router::new().route(
        PATH,
        get(get_keys)
            .put(put_keys)
            .layer(Extension(SignedBodyLimit(BODY_LIMIT))),
    )
}

/// The stored row as the caller's own answer.
fn self_res(row: &UserKeysRow) -> UserKeysSelfRes {
    UserKeysSelfRes {
        key_generation: row.key_generation,
        sign_public: row.sign_public,
        seal_public: row.seal_public,
        self_sig: row.self_sig,
        keys_wrap: row.keys_wrap,
        vk_epoch: row.vk_epoch,
    }
}

/// `GET /api/sharing/keys/self`.
async fn get_keys(caller: VaultCaller, State(db): State<VaultDb>) -> Result<Response, ApiError> {
    let account = caller.account();
    let row = db
        .with_conn(move |conn| store::user_keys_of(conn, &account))
        .await?;
    match row {
        Some(row) => Ok(Json(self_res(&row)).into_response()),
        None => Err(ApiError::not_found()),
    }
}

/// `PUT /api/sharing/keys/self`.
async fn put_keys(
    State(proofs): State<Proofs>,
    State(db): State<VaultDb>,
    State(clock): State<Arc<dyn Clock>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    caller: VaultCaller,
    body: SignedBody,
) -> Result<Response, ApiError> {
    let now = clock.now_unix();
    if now == u64::MAX {
        tracing::error!("the clock failed; no user keys are stored");
        return Err(ApiError::internal());
    }
    let now = i64::try_from(now).map_err(|_| ApiError::internal())?;
    let net = caller_from(&headers, Some(peer));
    let outcome = db
        .with_conn(move |conn| Ok(store_keys(conn, &proofs, &caller, &body, net, now)))
        .await??;
    let (status, generation, what) = match outcome {
        (PutUserKeys::First, generation) => (StatusCode::CREATED, generation, "first"),
        (PutUserKeys::Rotated, generation) => (StatusCode::OK, generation, "rotated"),
        (PutUserKeys::NotHigher, generation) => {
            tracing::info!(
                key_generation = generation,
                "user keys not above the stored ones"
            );
            return Err(ApiError::coded("conflict"));
        }
    };
    tracing::info!(key_generation = generation, what, "user keys stored");
    Ok(status.into_response())
}

/// The account as the proof is checked against it: its keys and its epoch,
/// read in the write transaction. `None` when the account is no longer the
/// caller's user's.
fn signed_account(
    conn: &rusqlite::Connection,
    caller: &VaultCaller,
) -> Result<Option<SignedAccount>, StoreError> {
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = conn
        .query_row(
            "SELECT pk_a, pk_r, vk_epoch FROM ferret_accounts
             WHERE account_id = ?1 AND user_id = ?2",
            params![caller.account().as_bytes().as_slice(), caller.user_id()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((pk_a, pk_r, vk_epoch)) = row else {
        return Ok(None);
    };
    let corrupt = |what: &'static str| {
        tracing::error!(what, "a stored account does not read back");
        StoreError::Invalid("a stored account does not read back")
    };
    Ok(Some(SignedAccount {
        account_id: caller.account(),
        pk_a: AuthPublicKey::new(pk_a.try_into().map_err(|_| corrupt("pk_a"))?),
        pk_r: RecoveryPublicKey::new(pk_r.try_into().map_err(|_| corrupt("pk_r"))?),
        vk_epoch: u64::try_from(vk_epoch).map_err(|_| corrupt("vk_epoch"))?,
        row_version: 0,
    }))
}

/// Steps 3 to 5 of the module documentation, in one transaction. Gives what
/// was done and the generation of the upload; a refusal writes nothing.
fn store_keys(
    conn: &mut rusqlite::Connection,
    proofs: &Proofs,
    caller: &VaultCaller,
    body: &SignedBody,
    net: ferret_server_auth::Caller,
    now: i64,
) -> Result<(PutUserKeys, u64), ApiError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(StoreError::from)?;
    if !caller.still_valid(&tx, now).map_err(StoreError::from)? {
        return Err(ApiError::unauthorized());
    }
    let account = signed_account(&tx, caller)?.ok_or_else(ApiError::unauthorized)?;
    let permit = proofs.user_keys_put(caller, body, net, &account)?;
    if permit.basis.account_id != account.account_id || permit.basis.vk_epoch != account.vk_epoch {
        tracing::error!("user keys were authorized against another row than the one read");
        return Err(ApiError::internal());
    }
    let req: UserKeysPutReq = body.parse(&permit)?;
    if req.vk_epoch != account.vk_epoch {
        return Err(ApiError::coded("user_keys_invalid"));
    }
    let public = UserKeysPublic {
        account_id: caller.account(),
        key_generation: req.key_generation,
        sign_public: req.sign_public,
        seal_public: req.seal_public,
        self_sig: req.self_sig,
    };
    if verify_user_keys_public(&public).is_err() {
        return Err(ApiError::coded("user_keys_invalid"));
    }
    let row = UserKeysRow {
        key_generation: req.key_generation,
        sign_public: req.sign_public,
        seal_public: req.seal_public,
        self_sig: req.self_sig,
        keys_wrap: req.keys_wrap,
        vk_epoch: req.vk_epoch,
    };
    let done = store::put_user_keys(&tx, &caller.account(), &row, now)?;
    if done != PutUserKeys::NotHigher {
        tx.commit().map_err(StoreError::from)?;
    }
    Ok((done, row.key_generation))
}
