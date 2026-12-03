//! Nonces for signed requests: `POST /api/auth/challenge` on the vault
//! listener. Spec: Fase 1 § 4.6 (the signature, step 1, and the challenge row
//! of the endpoint table).
//!
//! A session whose scope allows `Challenge` (a `full` session, and an
//! `account_reset` session for its recovery) gets `{nonce, expires_in: 300}`.
//! The nonce is 32 random bytes from the OPAQUE library's `issue_challenge`,
//! which keeps only `SHA-256(binding ‖ nonce)` in the in-memory store, where
//! the binding is the hash of this session's id (`session_binding`). A nonce is
//! therefore bound to the session it was issued to, is used once (the library
//! consumes it before it checks a proof), and expires after 300 seconds.
//!
//! **A device's token** (delivery 2) gets a nonce too, for the signed upload
//! of the user keys (`user-keys.put`) and nothing else: the nonce is bound to
//! the device (`device_binding`) instead of a session, and only the one signed
//! route that takes a token, `PUT /api/sharing/keys/self`, checks a proof
//! against a device's binding. Every sensitive route takes a session and
//! checks against the session's binding, so a device's nonce is of no use
//! there.
//!
//! The order of the checks:
//!
//! 1. The caller. With a token header (`Authorization: DPoP`): the token path
//!    of `VaultCaller` (its refusals, `401 token_expired`, `401
//!    dpop_invalid`, ...). Without one: the session
//!    (`ScopedSession<caps::Challenge>`): `401 unauthorized` for no valid
//!    session, `403 forbidden` for a scope without the capability.
//! 2. The clock: one that failed refuses (`500 internal`).
//! 3. The limit (`auth::throttle::ChallengeLimit`, 30 per minute) of the
//!    session, or of the device for a token: `429 throttled` with
//!    `Retry-After`.
//! 4. The library: the scope again (the full one for a token), its throttle
//!    by address and account, the nonce drawn and stored.
//!
//! The admin listener has no such route.

use std::net::SocketAddr;
use std::sync::{OnceLock, PoisonError};

use axum::Json;
use axum::Router;
use axum::extract::{ConnectInfo, FromRef, FromRequestParts, State};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use ferret_core::OsRng;
use ferret_server_auth::{
    AuthContext, ProfileRules, SessionBinding, SessionScope, issue_challenge,
};

use crate::auth::login::no_store;
use crate::auth::throttle::caller_from;
use crate::error::ApiError;
use crate::http::extract::{ScopedSession, VaultCaller, caps};
use crate::http::origin_guard::{TokenHeaders, token_headers};
use crate::ids::AccountId;
use crate::state::FerretState;
use crate::wire::ChallengeRes;

/// The routes of the challenge: `POST /api/auth/challenge`, for the vault
/// listener only.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    FerretState: FromRef<S>,
{
    Router::new().route("/api/auth/challenge", post(challenge))
}

/// The rules of the key stretching profiles. The library's context needs
/// them; issuing a nonce does not read them.
fn profiles() -> &'static ProfileRules {
    static RULES: OnceLock<ProfileRules> = OnceLock::new();
    RULES.get_or_init(ProfileRules::ferret_v1)
}

/// Who asks for the nonce, as far as the library and the limit care.
struct Asker {
    scope: SessionScope,
    binding: SessionBinding,
    account: AccountId,
}

async fn challenge(
    State(state): State<FerretState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut parts: Parts,
) -> Response {
    // A token header (or one that reads several ways) takes the token path;
    // `VaultCaller` refuses a token next to a cookie and an ambiguous one.
    let token = token_headers(&parts.headers) != TokenHeaders::Absent;
    let (asker, limited) = if token {
        let caller = match VaultCaller::from_request_parts(&mut parts, &state).await {
            Ok(caller) => caller,
            Err(refused) => return refused,
        };
        let asker = Asker {
            scope: SessionScope::Full,
            binding: caller.binding(),
            account: caller.account(),
        };
        (asker, Limited::Device(caller.device()))
    } else {
        let scoped =
            match ScopedSession::<caps::Challenge>::from_request_parts(&mut parts, &state).await {
                Ok(scoped) => scoped,
                Err(refused) => return refused.into_response(),
            };
        let asker = Asker {
            scope: scoped.scope(),
            binding: scoped.binding(),
            account: scoped.session().account(),
        };
        (asker, Limited::Session(scoped.session().sid()))
    };
    issue(&state, peer, &parts, &asker, limited).unwrap_or_else(IntoResponse::into_response)
}

/// Steps 2 to 4 of the module documentation, for a caller that passed step 1.
fn issue(
    state: &FerretState,
    peer: SocketAddr,
    parts: &Parts,
    asker: &Asker,
    limited: Limited,
) -> Result<Response, ApiError> {
    let now = state.clock.now_unix();
    if now == u64::MAX {
        tracing::error!("the clock failed; no nonce is issued");
        return Err(ApiError::internal());
    }
    let limit = state.challenges.limit();
    match limited {
        Limited::Session(sid) => limit.admit(&sid, now),
        Limited::Device(device) => limit.admit_device(&device, now),
    }
    .map_err(|wait| ApiError::throttled(wait.secs()))?;

    let caller = caller_from(&parts.headers, Some(peer));
    let policy = state
        .prelogin
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let cx = AuthContext::new(
        &state.secrets.keys,
        &state.secrets.prelogin,
        &state.secrets.seal,
        state.clock.as_ref(),
        state.throttle.as_ref(),
        &policy,
        profiles(),
    );
    let issued = issue_challenge(
        &cx,
        state.challenges.store(),
        &mut OsRng,
        &caller,
        asker.scope,
        &asker.binding,
        &asker.account,
    )
    .map_err(|error| {
        // The reason is for this log only; the answer carries the public code.
        tracing::info!(reason = ?error, "nonce refused");
        ApiError::from(error)
    })?;
    let expires_in = u32::try_from(issued.expires_in).map_err(|_| ApiError::internal())?;
    Ok(no_store(
        Json(ChallengeRes {
            nonce: issued.nonce,
            expires_in,
        })
        .into_response(),
    ))
}

/// Whose limit a request for a nonce counts against.
enum Limited {
    /// The session's, by the hash of its id.
    Session(crate::ids::SidHash),
    /// The device's, for a token.
    Device(crate::ids::DeviceId),
}
