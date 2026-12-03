//! Sharing between accounts (delivery 2): the routes under `/api/sharing` and
//! the rows behind them.
//!
//! * [`keys`]: `GET` and `PUT /api/sharing/keys/self`, the account's own user
//!   keys; the `PUT` is the signed operation `user-keys.put`.
//! * [`lookup`]: `POST /api/sharing/lookup`, an account by its exact e-mail.
//! * [`contacts`]: `GET` and `PUT /api/sharing/contacts`, the sealed contact
//!   book.
//! * [`shares`]: `POST /api/sharing/shares` (a new share), `GET
//!   /api/sharing/outgoing` (the sharer's list), `PUT /api/sharing/row-sig`
//!   (the signature of a new revision) and `POST
//!   /api/sharing/shares/{share_id}/resume` ("Continue sharing" after a
//!   restore, a re-key).
//! * [`inbox`]: `GET /api/sharing/inbox` and `GET /api/sharing/rows/{share_id}`,
//!   the recipient's feed.
//! * [`stop`]: `POST /api/sharing/stop`, a stop or a re-key.
//! * [`lifecycle`]: no route; what a deletion of an account and the sweep of
//!   a restore do to the shares, and the counts of the deletion page.
//! * [`store`]: the SQL of all of them.
//!
//! Every route takes a full session of the web vault or a device's token
//! ([`VaultCaller`](crate::http::extract::VaultCaller)), needs
//! `Ferret-Protocol: 1` on every method, `GET` included (`400
//! protocol_header_missing`), refuses a request with a cookie whose browser
//! says it comes from another site (`403 forbidden_origin`), and answers
//! `Cache-Control: no-store`. Every write with a cookie is also checked for
//! its `Origin` by the guard of the vault listener. Each route caps its body
//! before anything is decoded: the caps of the wire shapes are checked only
//! after a full decode, so the route's cap is what bounds the memory a
//! request can take.
//!
//! **Narrow state**, as in `vault/`: nothing here names the application state,
//! the kit's core state, its cookie key or its crypto; the routes are generic
//! over the state and take the database and the other handles through
//! `FromRef`. `tests/arch.rs` checks the names.
//!
//! Integers that come from a client use checked arithmetic; the lint below is
//! `deny`.
//!
//! Spec: Fase 1 § 4.5, § 4.6 (`user-keys.put`), § 8.2 ("Device tokens and
//! sharing"), § 8.9 and § 11 ("Sharing").

#![deny(clippy::arithmetic_side_effects)]

pub mod contacts;
pub mod inbox;
pub mod keys;
pub mod lifecycle;
pub mod lookup;
pub mod shares;
pub mod stop;
pub mod store;

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRef, Request};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn, map_response};
use axum::response::{IntoResponse as _, Response};
use ferret_server_auth::Clock;

use crate::auth::throttle::LookupLimit;
use crate::error::ApiError;
use crate::http::extract::SessionAuth;
use crate::http::origin_guard::{PROTOCOL_HEADER, PROTOCOL_VERSION};
use crate::state::{Proofs, VaultDb};
use crate::vault::notify::SyncEvents;
use crate::vault::rate::{SyncLimits, WriteGate};
use crate::wire::refusal_code;

/// The sharing routes of the vault listener.
///
/// The state needs the database handle, the session handle that the
/// `VaultCaller` extractor reads (`SessionAuth: FromRef<S>` is the bound a
/// route needs to take one; nothing here calls it), the proof checks of
/// signed requests, the clock, the limit of the lookup, the write gate and
/// the rate limits of the sync writes, and the channel of the event streams.
pub fn routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    VaultDb: FromRef<S>,
    SessionAuth: FromRef<S>,
    Proofs: FromRef<S>,
    Arc<LookupLimit>: FromRef<S>,
    Arc<dyn Clock>: FromRef<S>,
    WriteGate: FromRef<S>,
    SyncEvents: FromRef<S>,
    Arc<SyncLimits>: FromRef<S>,
{
    Router::new()
        .merge(keys::routes())
        .merge(lookup::routes())
        .merge(contacts::routes())
        .merge(shares::routes())
        .merge(inbox::routes())
        .merge(stop::routes())
        .layer(from_fn(require_protocol))
        .layer(map_response(no_store))
}

/// The raw body of a request under the route's cap: a body over it is `413
/// too_large`, one that could not be read `400 bad_request`.
pub(crate) fn read_body(body: Result<Bytes, BytesRejection>) -> Result<Bytes, ApiError> {
    body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::coded("too_large")
        } else {
            ApiError::coded("bad_request")
        }
    })
}

/// The JSON of a body, strictly: an unknown, repeated or mistyped field is
/// refused with the code the wire shape gives it (`bad_request` unless the
/// shape says otherwise).
pub(crate) fn parse_json<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(raw).map_err(|e| ApiError::coded(refusal_code(&e.to_string())))
}

/// The clock's time as SQLite stores it; a clock that failed writes nothing.
pub(crate) fn now_of(clock: &dyn Clock) -> Result<i64, ApiError> {
    let now = clock.now_unix();
    if now == u64::MAX {
        tracing::error!("the clock failed; nothing is stored");
        return Err(ApiError::internal());
    }
    i64::try_from(now).map_err(|_| ApiError::internal())
}

/// Marks every answer of the sharing routes `Cache-Control: no-store`: keys,
/// sealed seeds and contact books are not for a browser or proxy cache, and
/// neither are the errors.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The checks of every sharing request before its extractors run (see
/// [`check_request`]).
async fn require_protocol(request: Request, next: Next) -> Response {
    if let Err(refused) = check_request(request.headers()) {
        return refused.into_response();
    }
    next.run(request).await
}

/// The only value of a header: `Ok(None)` if there is none, `Err` if there are
/// several or the value is not text.
fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

/// `Ferret-Protocol: 1` on every method (`400 protocol_header_missing`), a
/// `GET` included, which the `Origin` guard of mutations does not see; and,
/// for a request with a cookie, a browser that says the request is from
/// another site, or from no page at all, is refused (`403
/// forbidden_origin`). A device's request has a token and no cookie, so
/// `Sec-Fetch-Site` is not read for it.
///
/// Spec: Fase 1 § 8.2, § 8.9.
fn check_request(headers: &HeaderMap) -> Result<(), ApiError> {
    let protocol = single(headers, &HeaderName::from_static(PROTOCOL_HEADER));
    if protocol != Ok(Some(PROTOCOL_VERSION)) {
        return Err(ApiError::bad_request("protocol_header_missing"));
    }
    if !headers.contains_key(header::COOKIE) {
        return Ok(());
    }
    match single(headers, &HeaderName::from_static("sec-fetch-site")) {
        Ok(None | Some("same-origin")) => Ok(()),
        _ => Err(ApiError::forbidden_origin()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    fn code(pairs: &[(&'static str, &'static str)]) -> Result<(), &'static str> {
        check_request(&headers(pairs)).map_err(|e| e.code)
    }

    #[test]
    fn the_protocol_header_is_needed_once_with_the_value_1() {
        assert_eq!(code(&[]), Err("protocol_header_missing"));
        assert_eq!(
            code(&[("ferret-protocol", "2")]),
            Err("protocol_header_missing")
        );
        assert_eq!(
            code(&[("ferret-protocol", "1"), ("ferret-protocol", "1")]),
            Err("protocol_header_missing")
        );
        assert_eq!(code(&[("ferret-protocol", "1")]), Ok(()));
    }

    #[test]
    fn a_cookie_from_another_site_is_refused_and_a_token_is_not_asked() {
        for site in ["cross-site", "same-site", "none", ""] {
            assert_eq!(
                code(&[
                    ("ferret-protocol", "1"),
                    ("cookie", "a=b"),
                    ("sec-fetch-site", site)
                ]),
                Err("forbidden_origin"),
                "{site:?}"
            );
        }
        assert_eq!(
            code(&[
                ("ferret-protocol", "1"),
                ("cookie", "a=b"),
                ("sec-fetch-site", "same-origin")
            ]),
            Ok(())
        );
        assert_eq!(code(&[("ferret-protocol", "1"), ("cookie", "a=b")]), Ok(()));
        assert_eq!(
            code(&[("ferret-protocol", "1"), ("sec-fetch-site", "cross-site")]),
            Ok(())
        );
    }
}
