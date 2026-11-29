//! Helpers for the sharing routes: accounts made by the client of
//! `ferret-core` (with a session, and a device that signed in for tokens),
//! their user keys as the core makes them, and the signed upload of those
//! keys with a session's nonce or a device's.
//!
//! Every request goes to the vault listener of an app that trusts the test
//! peer as a proxy ([`super::device::device_app`]), over `https`.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use ferret_core::sharing::{SealedUserKeys, new_user_keys};
use ferret_core::{AuthOp, auth_sign};
use ferret_server::wire::{UserKeysPutReq, b64url};
use ferret_server_auth::SessionScope;

use super::accounts::{CLIENT_PASSWORD, Client, client_account, client_session};
use super::device::DeviceClient;
use super::session::Issued;
use super::{Req, Res, TestApp, Which};

/// The path of the user keys.
pub const KEYS: &str = "/api/sharing/keys/self";
/// The path of the lookup.
pub const LOOKUP: &str = "/api/sharing/lookup";
/// The path of the contact book.
pub const CONTACTS: &str = "/api/sharing/contacts";
/// The path of the challenge.
pub const CHALLENGE: &str = "/api/auth/challenge";

/// The e-mail of client account `n`.
pub fn email(n: u8) -> String {
    format!("client{n}@example.com")
}

/// An account with a full session of the web vault, and a device that signed
/// in for tokens.
pub struct Member {
    pub client: Client,
    pub session: Issued,
    pub device: DeviceClient,
}

/// Client account `n` with a full session (device `n`) and a device that
/// signed in with key `n`.
pub async fn member(app: &TestApp, n: u8) -> Member {
    let client = client_account(app, n).await;
    let session = client_session(app, &client, SessionScope::Full, n).await;
    let mut device = DeviceClient::new(n);
    let res = device.sign_in(app, &email(n), CLIENT_PASSWORD).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    Member {
        client,
        session,
        device,
    }
}

/// A request of the web vault with the cookies of `session`, as a page sends
/// it: its `Origin`, the protocol header, over `https`.
pub fn cookie_req(session: &Issued, method: Method, path: &str) -> Req {
    Req::new(method, path)
        .page_fetch(Which::Vault)
        .header("x-forwarded-proto", "https")
        .header("cookie", &session.jar.header().expect("a cookie"))
}

/// The error code of an answer, or "" when it has none.
pub fn code(res: &Res) -> String {
    serde_json::from_slice::<serde_json::Value>(&res.body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The status and the error code of an answer.
pub fn status_code(res: &Res) -> (u16, String) {
    (res.status.as_u16(), code(res))
}

/// New user keys of `client` at `generation`, as the core makes them.
pub fn new_keys(client: &mut Client, generation: u64) -> SealedUserKeys {
    let (_keys, sealed) =
        new_user_keys(&mut client.rng, &client.vault, generation).expect("user keys");
    sealed
}

/// The body of `PUT /api/sharing/keys/self` for `sealed`.
pub fn keys_req(sealed: &SealedUserKeys) -> UserKeysPutReq {
    UserKeysPutReq {
        key_generation: sealed.public.key_generation,
        sign_public: sealed.public.sign_public,
        seal_public: sealed.public.seal_public,
        self_sig: sealed.public.self_sig,
        keys_wrap: sealed.keys_wrap,
        vk_epoch: sealed.vk_epoch,
    }
}

/// The bytes of a body as the client sends them.
pub fn bytes_of<T: serde::Serialize>(body: &T) -> Vec<u8> {
    serde_json::to_vec(body).expect("a JSON body")
}

fn nonce_of(res: &Res) -> [u8; 32] {
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let text = res.json()["nonce"].as_str().expect("a nonce").to_string();
    b64url::decode(&text)
        .expect("base64url")
        .try_into()
        .expect("32 bytes")
}

/// A nonce for the session.
pub async fn session_nonce(app: &TestApp, session: &Issued) -> [u8; 32] {
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(session, Method::POST, CHALLENGE).build(),
        )
        .await;
    nonce_of(&res)
}

/// A nonce for the device, asked for with its token.
pub async fn device_nonce(app: &TestApp, device: &DeviceClient) -> [u8; 32] {
    let res = device
        .send(app, device.token_req(app, Method::POST, CHALLENGE))
        .await;
    nonce_of(&res)
}

/// `client`'s proof of `user-keys.put` over `body` with `nonce`.
pub fn proof(client: &Client, nonce: &[u8; 32], body: &[u8]) -> [u8; 64] {
    auth_sign(&client.vault, AuthOp::UserKeysPut, nonce, body).expect("a proof")
}

/// Adds the proof headers and the exact `body` to `req`.
pub fn signed(req: Req, nonce: &[u8; 32], proof: &[u8; 64], body: Vec<u8>) -> Request<Body> {
    let mut request = req
        .header("ferret-nonce", &b64url::encode(nonce))
        .header("ferret-proof", &b64url::encode(proof))
        .header(header::CONTENT_TYPE.as_str(), "application/json")
        .build();
    *request.body_mut() = Body::from(body);
    request
}

/// `PUT /api/sharing/keys/self` with `body`, signed by `client` over a fresh
/// nonce of the session.
pub async fn put_keys_by_session(app: &TestApp, member: &Member, body: Vec<u8>) -> Res {
    let nonce = session_nonce(app, &member.session).await;
    let proof = proof(&member.client, &nonce, &body);
    let req = cookie_req(&member.session, Method::PUT, KEYS);
    app.call_raw(Which::Vault, signed(req, &nonce, &proof, body))
        .await
}

/// `PUT /api/sharing/keys/self` with `body`, signed by `client` over a fresh
/// nonce of the device, with the device's token.
pub async fn put_keys_by_device(app: &TestApp, member: &Member, body: Vec<u8>) -> Res {
    let nonce = device_nonce(app, &member.device).await;
    let proof = proof(&member.client, &nonce, &body);
    let req = member.device.token_req(app, Method::PUT, KEYS);
    app.call_raw(Which::Vault, signed(req, &nonce, &proof, body))
        .await
}

/// Publishes fresh keys of `member` at `generation` with its session, and
/// gives them.
pub async fn publish(app: &TestApp, member: &mut Member, generation: u64) -> SealedUserKeys {
    let sealed = new_keys(&mut member.client, generation);
    let res = put_keys_by_session(app, member, bytes_of(&keys_req(&sealed))).await;
    assert!(res.status.is_success(), "{}", res.text());
    sealed
}

/// Sets `active` of the kit user of `client`.
pub async fn set_active(app: &TestApp, client: &Client, active: bool) {
    let user_id = client.ids.user_id;
    app.state
        .vault_db
        .with_conn(move |conn| {
            conn.execute(
                "UPDATE users SET active = ?1 WHERE id = ?2",
                rusqlite::params![active, user_id],
            )?;
            Ok(())
        })
        .await
        .expect("an update");
}
