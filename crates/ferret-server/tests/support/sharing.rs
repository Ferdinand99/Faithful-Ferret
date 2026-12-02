//! Helpers for the sharing routes: accounts made by the client of
//! `ferret-core` (with a session, and a device that signed in for tokens),
//! their user keys as the core makes them, and the signed upload of those
//! keys with a session's nonce or a device's.
//!
//! Every request goes to the vault listener of an app that trusts the test
//! peer as a proxy ([`super::device::device_app`]), over `https`.

use std::sync::atomic::{AtomicU32, Ordering};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use ferret_core::sharing::{
    ContactBook, ItemRow, OwnShare, RemainingShare, SealedUserKeys, ShareGrant, ShareRekey,
    SharerKeys, SharingRecord, SignedRow, UserKeys, UserKeysPublic, new_user_keys,
    rekey_shared_item, seal_share, sign_shared_row,
};
use ferret_core::{
    AccountId, AuthOp, ItemBody, ItemId, ItemType, OsRng, SealedItem, ShareId, VaultId, auth_sign,
    encrypt_item, make_tombstone,
};
use ferret_server::wire::{UserKeysPutReq, b64url, hex16};
use ferret_server_auth::SessionScope;
use rusqlite::OptionalExtension as _;
use serde_json::{Value, json};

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

// ------------------------------------------------- shares, inbox, rows, stop

/// The path of a new share.
pub const SHARES: &str = "/api/sharing/shares";
/// The path of the sharer's list.
pub const OUTGOING: &str = "/api/sharing/outgoing";
/// The path of the recipient's list.
pub const INBOX: &str = "/api/sharing/inbox";
/// The path of a stop or a re-key.
pub const STOP: &str = "/api/sharing/stop";
/// The path of a row signature.
pub const ROW_SIG: &str = "/api/sharing/row-sig";

/// The path of the row of `share`.
pub fn rows_path(share: &[u8; 16]) -> String {
    format!("/api/sharing/rows/{}", hex16::encode(share))
}

/// The path of the write of one item.
pub fn item_path(id: ItemId) -> String {
    format!("/api/sync/items/{}", hex16::encode(id.as_bytes()))
}

/// How a request is sent: with the cookies of the web vault's session, or
/// with the device's token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Session,
    Device,
}

/// A request of `member` by `by`, with a JSON body when there is one.
pub async fn send(
    app: &TestApp,
    member: &Member,
    by: By,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Res {
    let req = match by {
        By::Session => cookie_req(&member.session, method, path),
        By::Device => member.device.token_req(app, method, path),
    };
    let req = match body {
        Some(body) => req.json(body),
        None => req,
    };
    app.call_raw(Which::Vault, req.build()).await
}

/// An account with its user keys published (generation 1), as its client
/// holds them.
pub struct Party {
    pub n: u8,
    pub m: Member,
    pub keys: UserKeys,
    pub public: UserKeysPublic,
}

impl Party {
    /// The account.
    pub fn account(&self) -> AccountId {
        self.m.client.ids.account_id
    }

    /// The account's vault.
    pub fn vault_id(&self) -> VaultId {
        self.m.client.ids.vault_id
    }

    /// The keys that sign the party's grants and rows.
    pub fn sharer_keys(&self) -> SharerKeys<'_> {
        SharerKeys {
            keys: &self.keys,
            public: &self.public,
        }
    }

    /// Publishes new keys at `generation` (a rotation), and keeps them.
    pub async fn rotate(&mut self, app: &TestApp, generation: u64) {
        let (keys, sealed) =
            new_user_keys(&mut self.m.client.rng, &self.m.client.vault, generation)
                .expect("user keys");
        let res = put_keys_by_session(app, &self.m, bytes_of(&keys_req(&sealed))).await;
        assert!(res.status.is_success(), "{}", res.text());
        self.keys = keys;
        self.public = sealed.public;
    }
}

/// Client account `n` with its first user keys published.
pub async fn party(app: &TestApp, n: u8) -> Party {
    let mut m = member(app, n).await;
    let (keys, sealed) = new_user_keys(&mut m.client.rng, &m.client.vault, 1).expect("user keys");
    let res = put_keys_by_session(app, &m, bytes_of(&keys_req(&sealed))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    Party {
        n,
        m,
        keys,
        public: sealed.public,
    }
}

/// A contact book in which every one of `contacts` is confirmed.
pub fn book_of(contacts: &[&Party]) -> ContactBook {
    let mut book = ContactBook::empty();
    for contact in contacts {
        book.confirm(&email(contact.n), contact.public.clone(), 0)
            .expect("a contact");
    }
    book
}

static IDEM: AtomicU32 = AtomicU32::new(1);

/// An `idem` no other write of the test process uses.
pub fn fresh_idem() -> [u8; 16] {
    let mut bytes = [0xab; 16];
    bytes[12..].copy_from_slice(&IDEM.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    bytes
}

/// Seals the item `id` of `party` at `rev` (the edit of `existing` keeps its
/// item key).
pub fn seal(
    party: &Party,
    id: ItemId,
    rev: u64,
    name: &str,
    existing: Option<&[u8]>,
) -> SealedItem {
    let mut body = ItemBody::new(ItemType::Login, name, 1);
    body.notes = Some(format!("notes of {name}"));
    encrypt_item(&mut OsRng, &party.m.client.vault, id, rev, &body, existing)
        .expect("a sealed item")
}

/// The body of a live write of `sealed` on top of `base_rev`.
pub fn live_write(sealed: &SealedItem, base_rev: u64) -> Value {
    json!({
        "base_rev": base_rev,
        "blob": b64url::encode(&sealed.envelope),
        "tag": b64url::encode(&sealed.tag),
        "idem": hex16::encode(&fresh_idem()),
    })
}

/// The body of a deletion of `id` of `party` on top of `base_rev`.
pub fn tomb_write(party: &Party, id: ItemId, base_rev: u64) -> Value {
    let tomb =
        make_tombstone(&mut OsRng, &party.m.client.vault, id, base_rev + 1).expect("a tombstone");
    json!({
        "base_rev": base_rev,
        "deleted": true,
        "tomb": b64url::encode(&tomb.tomb),
        "idem": hex16::encode(&fresh_idem()),
    })
}

/// Writes item `id` of `party` (new at `rev` 1, or an edit of `existing`
/// that keeps its key) with the session, and gives the sealed row.
pub async fn write(
    app: &TestApp,
    party: &Party,
    id: ItemId,
    existing: Option<&SealedItem>,
    name: &str,
) -> SealedItem {
    let base_rev = existing.map_or(0, |e| e.rev);
    let sealed = seal(
        party,
        id,
        base_rev + 1,
        name,
        existing.map(|e| e.envelope.as_slice()),
    );
    let res = send(
        app,
        &party.m,
        By::Session,
        Method::PUT,
        &item_path(id),
        Some(&live_write(&sealed, base_rev)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    sealed
}

/// The row of a sealed item, for the core.
pub fn row_of(id: ItemId, sealed: &SealedItem) -> ItemRow<'_> {
    ItemRow {
        item_id: id,
        rev: sealed.rev,
        envelope: &sealed.envelope,
        tag: &sealed.tag,
    }
}

/// A share of item `id` (at `sealed`) of `sharer` to `recipient`, sealed and
/// signed by the sharer's core: the grant and the row signature.
pub fn make_share(
    sharer: &Party,
    id: ItemId,
    sealed: &SealedItem,
    recipient: &Party,
    share_id: [u8; 16],
) -> (ShareGrant, SignedRow) {
    let book = book_of(&[recipient]);
    let row = row_of(id, sealed);
    let grant = seal_share(
        &mut OsRng,
        &sharer.m.client.vault,
        &sharer.keys,
        &book,
        &SharingRecord::empty(),
        &row,
        &recipient.public,
        ShareId::from_bytes(share_id),
    )
    .expect("a grant");
    let signed = sign_shared_row(&sharer.m.client.vault, &sharer.sharer_keys(), &row)
        .expect("a row signature");
    (grant, signed)
}

/// The body of `POST /api/sharing/shares` for `grant` and `signed`.
pub fn share_body(grant: &ShareGrant, signed: &SignedRow) -> Value {
    json!({
        "share_id": hex16::encode(grant.share_id.as_bytes()),
        "item_id": hex16::encode(grant.item_id.as_bytes()),
        "recipient_id": hex16::encode(grant.recipient.as_bytes()),
        "key_generation": grant.key_generation,
        "ik_seal": b64url::encode(&grant.ik_seal),
        "grant_sig": b64url::encode(&grant.grant_sig),
        "rev": signed.rev,
        "ik_commit": b64url::encode(&signed.ik_commit),
        "row_sig": b64url::encode(&signed.row_sig),
    })
}

/// Shares item `id` (at `sealed`) of `sharer` with `recipient` as share
/// `share_id`, by `by`; the share must be made.
pub async fn share(
    app: &TestApp,
    sharer: &Party,
    by: By,
    id: ItemId,
    sealed: &SealedItem,
    recipient: &Party,
    share_id: [u8; 16],
) -> ShareGrant {
    let (grant, signed) = make_share(sharer, id, sealed, recipient, share_id);
    let res = send(
        app,
        &sharer.m,
        by,
        Method::POST,
        SHARES,
        Some(&share_body(&grant, &signed)),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json(), json!({ "share_id": hex16::encode(&share_id) }));
    grant
}

/// The body of `PUT /api/sharing/row-sig` for `signed` of item `id`.
pub fn row_sig_body(id: ItemId, signed: &SignedRow) -> Value {
    json!({
        "item_id": hex16::encode(id.as_bytes()),
        "rev": signed.rev,
        "ik_commit": b64url::encode(&signed.ik_commit),
        "row_sig": b64url::encode(&signed.row_sig),
    })
}

/// A re-key of item `id` (at `sealed`) of `sharer`: the new row and the new
/// grants of `remaining` (each confirmed).
pub fn make_rekey(
    sharer: &Party,
    id: ItemId,
    sealed: &SealedItem,
    remaining: &[(&Party, [u8; 16])],
) -> ShareRekey {
    let parties: Vec<&Party> = remaining.iter().map(|(p, _)| *p).collect();
    let mut book = book_of(&parties);
    let remaining: Vec<RemainingShare<'_>> = remaining
        .iter()
        .map(|(p, share)| RemainingShare {
            share_id: ShareId::from_bytes(*share),
            recipient: &p.public,
        })
        .collect();
    // The remaining shares are the sharer's own: the sharer's book holds them,
    // with grants for the row's key.
    let commit = ferret_core::testing::item::row_ik_commit(
        &sharer.m.client.vault,
        id,
        sealed.rev,
        &sealed.envelope,
        &sealed.tag,
    )
    .expect("the row opens");
    for r in &remaining {
        book.add_share(OwnShare {
            share_id: r.share_id,
            item_id: id,
            recipient: r.recipient.account_id,
            key_generation: r.recipient.key_generation,
            ik_commit: commit,
            prev_commit: commit,
        })
        .expect("an own share");
    }
    rekey_shared_item(
        &mut OsRng,
        &sharer.m.client.vault,
        &sharer.sharer_keys(),
        &book,
        &SharingRecord::empty(),
        &row_of(id, sealed),
        &remaining,
        None,
    )
    .expect("a re-key")
}

/// The body of `POST /api/sharing/stop` that ends `stop` and carries
/// `rekey`, on top of `base_rev`, with `idem`.
pub fn stop_body(
    id: ItemId,
    stop: &[[u8; 16]],
    rekey: &ShareRekey,
    base_rev: u64,
    idem: [u8; 16],
) -> Value {
    let reseal: Vec<Value> = rekey
        .reseal
        .iter()
        .map(|g| {
            json!({
                "share_id": hex16::encode(g.share_id.as_bytes()),
                "key_generation": g.key_generation,
                "ik_seal": b64url::encode(&g.ik_seal),
                "grant_sig": b64url::encode(&g.grant_sig),
            })
        })
        .collect();
    json!({
        "item_id": hex16::encode(id.as_bytes()),
        "stop": stop.iter().map(hex16::encode).collect::<Vec<_>>(),
        "write": {
            "base_rev": base_rev,
            "blob": b64url::encode(&rekey.item.envelope),
            "tag": b64url::encode(&rekey.item.tag),
            "idem": hex16::encode(&idem),
        },
        "ik_commit": b64url::encode(&rekey.row.ik_commit),
        "row_sig": b64url::encode(&rekey.row.row_sig),
        "reseal": reseal,
    })
}

/// One stored item row: its revision, whether it is a tombstone, and its
/// envelope.
pub async fn item_row(
    app: &TestApp,
    vault: VaultId,
    id: ItemId,
) -> Option<(i64, bool, Option<Vec<u8>>)> {
    app.state
        .vault_db
        .with_conn(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT rev, deleted, blob FROM ferret_items \
                     WHERE vault_id = ?1 AND item_id = ?2",
                    rusqlite::params![vault.as_bytes().as_slice(), id.as_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?)
        })
        .await
        .expect("a read")
}

/// Every row of a table, each as its columns in text, sorted: what a test
/// compares to say "nothing changed".
pub async fn dump_table(app: &TestApp, table: &'static str) -> Vec<String> {
    app.state
        .vault_db
        .with_conn(move |conn| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
            let columns = stmt.column_count();
            let mut rows: Vec<String> = stmt
                .query_map([], |r| {
                    let mut parts = Vec::with_capacity(columns);
                    for i in 0..columns {
                        let value: rusqlite::types::Value = r.get(i)?;
                        parts.push(format!("{value:?}"));
                    }
                    Ok(parts.join("|"))
                })?
                .collect::<Result<_, _>>()?;
            rows.sort();
            Ok(rows)
        })
        .await
        .expect("a dump")
}

/// Runs one statement on the app's database.
pub async fn exec(app: &TestApp, sql: &'static str, args: Vec<rusqlite::types::Value>) {
    app.state
        .vault_db
        .with_conn(move |conn| {
            conn.execute(sql, rusqlite::params_from_iter(args))?;
            Ok(())
        })
        .await
        .expect("a statement");
}

/// One integer the app's database answers to `sql`.
pub async fn count(app: &TestApp, sql: &'static str, args: Vec<rusqlite::types::Value>) -> i64 {
    app.state
        .vault_db
        .with_conn(move |conn| {
            Ok(conn.query_row(sql, rusqlite::params_from_iter(args), |r| r.get(0))?)
        })
        .await
        .expect("a count")
}

/// A blob value for [`exec`].
pub fn blob(bytes: &[u8]) -> rusqlite::types::Value {
    rusqlite::types::Value::Blob(bytes.to_vec())
}

/// An integer value for [`exec`].
pub fn int(n: i64) -> rusqlite::types::Value {
    rusqlite::types::Value::Integer(n)
}

/// The path of the resume of `share`.
pub fn resume_path(share: &[u8; 16]) -> String {
    format!("/api/sharing/shares/{}/resume", hex16::encode(share))
}

/// The body of `POST /api/sharing/shares/{share_id}/resume` that carries
/// `rekey` (the resumed share and every active one in its `reseal`), on top
/// of `base_rev`, with `idem`: the body of a stop without its `stop`.
pub fn resume_body(id: ItemId, rekey: &ShareRekey, base_rev: u64, idem: [u8; 16]) -> Value {
    let mut body = stop_body(id, &[], rekey, base_rev, idem);
    body.as_object_mut().expect("an object").remove("stop");
    body
}

// ------------------------------------------------------------- raw rows

/// User keys of `account` straight into `conn`, unless it has some: values of
/// the right sizes that nothing verifies, for the tests of the counts, the
/// pause and the backup sets, which read the rows and open nothing.
pub fn raw_keys(conn: &rusqlite::Connection, account: &AccountId) {
    conn.execute(
        "INSERT OR IGNORE INTO ferret_user_keys
           (account_id, key_generation, sign_public, seal_public, self_sig, keys_wrap,
            vk_epoch, created_at)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, 1, 1)",
        rusqlite::params![
            account.as_bytes().as_slice(),
            [0x5au8; 32].as_slice(),
            [0x5bu8; 32].as_slice(),
            [0x5cu8; 64].as_slice(),
            [0x5du8; 104].as_slice(),
        ],
    )
    .expect("user keys");
}

/// A contact book of `account` straight into `conn` (see [`raw_keys`]).
pub fn raw_book(conn: &rusqlite::Connection, account: &AccountId) {
    conn.execute(
        "INSERT INTO ferret_contact_books (account_id, rev, blob, updated_at)
         VALUES (?1, 3, ?2, 1)",
        rusqlite::params![account.as_bytes().as_slice(), [0xbcu8; 300].as_slice()],
    )
    .expect("a contact book");
}

/// Share `share_id` of the item `item` of `sharer` to `recipient`, straight
/// into `conn` (see [`raw_keys`]), with the keys of both accounts and the
/// item's signatures row when they are missing.
pub fn raw_share(
    conn: &rusqlite::Connection,
    share_id: [u8; 16],
    sharer: &AccountId,
    item: [u8; 16],
    recipient: &AccountId,
) {
    raw_keys(conn, sharer);
    raw_keys(conn, recipient);
    conn.execute(
        "INSERT OR IGNORE INTO ferret_shared_rows
           (sharer_id, item_id, rev, key_generation, ik_commit, row_sig, rekey_due)
         VALUES (?1, ?2, 1, 1, ?3, ?4, 0)",
        rusqlite::params![
            sharer.as_bytes().as_slice(),
            item.as_slice(),
            [0x1cu8; 32].as_slice(),
            [0x5au8; 64].as_slice(),
        ],
    )
    .expect("a signatures row");
    conn.execute(
        "INSERT INTO ferret_shares
           (share_id, sharer_id, item_id, recipient_id, key_generation, ik_seal, grant_sig,
            created_at, paused_at)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, 1, NULL)",
        rusqlite::params![
            share_id.as_slice(),
            sharer.as_bytes().as_slice(),
            item.as_slice(),
            recipient.as_bytes().as_slice(),
            [0x5eu8; 80].as_slice(),
            [0x6au8; 64].as_slice(),
        ],
    )
    .expect("a share");
}
