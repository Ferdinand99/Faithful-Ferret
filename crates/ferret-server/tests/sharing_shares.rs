//! Making a share and the sharer's list: `POST /api/sharing/shares` and `GET
//! /api/sharing/outgoing`, through the real routers, with a session of the web
//! vault and a device's token.
//!
//! Spec: Fase 1 § 4.4 (sharing IK, the row signature), § 8.9 ("Making a
//! share"), § 11 ("Sharing": the limits).

mod support;

use axum::http::{Method, StatusCode};
use ferret_core::ItemId;
use ferret_server::wire::{
    MAX_RECIPIENTS_PER_ITEM, MAX_SHARES_IN, MAX_SHARES_OUT, MAX_SHARES_PER_PAIR, b64url, hex16,
};
use serde_json::{Value, json};
use support::accounts::add_account_to_app;
use support::device::device_app;
use support::sharing::{
    By, OUTGOING, Party, SHARES, blob, count, dump_table, email, exec, item_path, make_share,
    party, send, set_active, share, share_body, status_code, tomb_write, write,
};
use support::sync::item;
use support::{Res, TestApp};

fn share_id(n: u8) -> [u8; 16] {
    let mut id = [0x5a; 16];
    id[15] = n;
    id
}

async fn post_share(app: &TestApp, sharer: &Party, by: By, body: &Value) -> Res {
    send(app, &sharer.m, by, Method::POST, SHARES, Some(body)).await
}

async fn outgoing(app: &TestApp, sharer: &Party, by: By) -> Value {
    let res = send(app, &sharer.m, by, Method::GET, OUTGOING, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.header("cache-control"), "no-store");
    res.json()
}

/// `body` with `field` replaced.
fn with(body: &Value, field: &str, value: Value) -> Value {
    let mut body = body.clone();
    body[field] = value;
    body
}

/// A base64url field of `body` with its first byte flipped.
fn flipped(body: &Value, field: &str) -> Value {
    let mut bytes = b64url::decode(body[field].as_str().expect("a field")).expect("base64url");
    bytes[0] ^= 1;
    with(body, field, json!(b64url::encode(&bytes)))
}

#[tokio::test]
async fn a_share_is_created_for_a_live_item_of_the_sharer_only() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let one = item(1);
    let sealed = write(&app, &alice, one, None, "one").await;
    let (grant, signed) = make_share(&alice, one, &sealed, &bob, share_id(1));
    let body = share_body(&grant, &signed);
    let shares_before = dump_table(&app, "ferret_shares").await;

    // The manifest, an item the vault does not have, a tombstone and an item
    // of another account's vault: the same 404, and nothing is stored.
    let deleted = item(2);
    let gone = write(&app, &alice, deleted, None, "two").await;
    let res = send(
        &app,
        &alice.m,
        By::Session,
        Method::PUT,
        &item_path(deleted),
        Some(&tomb_write(&alice, deleted, gone.rev)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let bobs = item(3);
    write(&app, &bob, bobs, None, "bob's").await;
    let mut refusals = Vec::new();
    for id in [ItemId::MANIFEST, item(9), deleted, bobs] {
        let res = post_share(
            &app,
            &alice,
            By::Session,
            &with(&body, "item_id", json!(hex16::encode(id.as_bytes()))),
        )
        .await;
        assert_eq!(status_code(&res), (404, "not_found".into()), "{id:?}");
        refusals.push(res.body);
    }
    assert!(refusals.windows(2).all(|w| w[0] == w[1]), "one answer");

    // The recipient must be an active account other than the sharer.
    for recipient in [
        alice.account(),
        ferret_core::AccountId::from_bytes([0x77; 16]),
    ] {
        let res = post_share(
            &app,
            &alice,
            By::Session,
            &with(
                &body,
                "recipient_id",
                json!(hex16::encode(recipient.as_bytes())),
            ),
        )
        .await;
        assert_eq!(status_code(&res), (404, "not_found".into()));
    }
    set_active(&app, &bob.m.client, false).await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));
    set_active(&app, &bob.m.client, true).await;
    assert_eq!(dump_table(&app, "ferret_shares").await, shares_before);

    // The live item of the sharer's own vault is shared.
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.header("cache-control"), "no-store");
    assert_eq!(
        res.json(),
        json!({ "share_id": hex16::encode(&share_id(1)) })
    );
    // Once only: the same share again, or another share of the item to the
    // same recipient, is a conflict.
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    let (again, signed_again) = make_share(&alice, one, &sealed, &bob, share_id(2));
    let res = post_share(
        &app,
        &alice,
        By::Session,
        &share_body(&again, &signed_again),
    )
    .await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    assert_eq!(
        count(&app, "SELECT COUNT(*) FROM ferret_shares", vec![]).await,
        1
    );
}

#[tokio::test]
async fn create_checks_the_grant_signature_against_the_stored_key() {
    let app = device_app().await;
    let mut alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let one = item(1);
    let sealed = write(&app, &alice, one, None, "one").await;
    let (grant, signed) = make_share(&alice, one, &sealed, &bob, share_id(1));
    let body = share_body(&grant, &signed);

    // Another seal under the signature, a signature that is not the
    // sharer's, or another share id than the one signed: 422 grant_invalid.
    for bad in [
        flipped(&body, "ik_seal"),
        flipped(&body, "grant_sig"),
        with(&body, "share_id", json!(hex16::encode(&share_id(7)))),
    ] {
        let res = post_share(&app, &alice, By::Session, &bad).await;
        assert_eq!(status_code(&res), (422, "grant_invalid".into()));
    }
    // A row signature that does not verify: 422 row_sig_invalid; one for
    // another revision than the item's current one: 409 {current_rev}.
    for bad in [flipped(&body, "row_sig"), flipped(&body, "ik_commit")] {
        let res = post_share(&app, &alice, By::Session, &bad).await;
        assert_eq!(status_code(&res), (422, "row_sig_invalid".into()));
    }
    let res = post_share(&app, &alice, By::Session, &with(&body, "rev", json!(2))).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.json(), json!({ "current_rev": 1 }));
    assert_eq!(
        count(&app, "SELECT COUNT(*) FROM ferret_shares", vec![]).await,
        0
    );
    assert_eq!(
        count(&app, "SELECT COUNT(*) FROM ferret_shared_rows", vec![]).await,
        0
    );

    // After a rotation the stored key is the new one: a grant signed with
    // the old key no longer counts, a new one does.
    alice.rotate(&app, 2).await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (422, "grant_invalid".into()));
    share(&app, &alice, By::Session, one, &sealed, &bob, share_id(1)).await;
}

#[tokio::test]
async fn a_stale_key_generation_is_key_changed() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let mut bob = party(&app, 2).await;
    let one = item(1);
    let sealed = write(&app, &alice, one, None, "one").await;
    // Sealed to Bob's first keys; Bob then rotates.
    let (grant, signed) = make_share(&alice, one, &sealed, &bob, share_id(1));
    bob.rotate(&app, 2).await;
    let res = post_share(&app, &alice, By::Session, &share_body(&grant, &signed)).await;
    assert_eq!(status_code(&res), (409, "key_changed".into()));
    // A generation above the one Bob has is no better.
    let res = post_share(
        &app,
        &alice,
        By::Session,
        &with(&share_body(&grant, &signed), "key_generation", json!(3)),
    )
    .await;
    assert_eq!(status_code(&res), (409, "key_changed".into()));
    // Sealed to his current keys, it is a share.
    share(&app, &alice, By::Session, one, &sealed, &bob, share_id(1)).await;
}

#[tokio::test]
async fn ten_recipients_per_item_and_a_thousand_each_way() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let one = item(1);
    let sealed = write(&app, &alice, one, None, "one").await;

    // Ten other accounts already have the item: the eleventh is refused.
    let mut others = Vec::new();
    for n in 0..u8::try_from(MAX_RECIPIENTS_PER_ITEM).expect("small") {
        others.push(add_account_to_app(&app, 100 + n).await.account_id);
    }
    for (n, other) in others.iter().enumerate() {
        exec(
            &app,
            "INSERT INTO ferret_shares (share_id, sharer_id, item_id, recipient_id, key_generation, \
             ik_seal, grant_sig, created_at) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, 0)",
            vec![
                blob(&share_id(100 + u8::try_from(n).expect("small"))),
                blob(alice.account().as_bytes()),
                blob(one.as_bytes()),
                blob(other.as_bytes()),
                blob(&[1; 80]),
                blob(&[2; 64]),
            ],
        )
        .await;
    }
    let (grant, signed) = make_share(&alice, one, &sealed, &bob, share_id(1));
    let body = share_body(&grant, &signed);
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (413, "quota_exceeded".into()));
    exec(
        &app,
        "DELETE FROM ferret_shares WHERE share_id = ?1",
        vec![blob(&share_id(100))],
    )
    .await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

    // A thousand out: Alice has shared 1 000 items (here, rows of items she
    // does not hold; only the count matters), so another share is refused.
    exec(&app, "DELETE FROM ferret_shares", vec![]).await;
    fill(
        &app,
        *alice.account().as_bytes(),
        *carol.account().as_bytes(),
        MAX_SHARES_OUT,
    )
    .await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (413, "quota_exceeded".into()));

    // A thousand in: Bob already receives 1 000 shares, so Alice's is refused
    // although she is below her own limit.
    exec(&app, "DELETE FROM ferret_shares", vec![]).await;
    fill(
        &app,
        *carol.account().as_bytes(),
        *bob.account().as_bytes(),
        MAX_SHARES_IN,
    )
    .await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (413, "quota_exceeded".into()));
    exec(
        &app,
        "DELETE FROM ferret_shares WHERE recipient_id = ?1 AND rowid IN \
         (SELECT rowid FROM ferret_shares WHERE recipient_id = ?1 LIMIT 1)",
        vec![blob(bob.account().as_bytes())],
    )
    .await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

    // Two hundred from one sharer to one recipient: no one sharer fills a
    // recipient's inbox; another sharer can still share with that recipient.
    exec(&app, "DELETE FROM ferret_shares", vec![]).await;
    fill(
        &app,
        *alice.account().as_bytes(),
        *bob.account().as_bytes(),
        MAX_SHARES_PER_PAIR,
    )
    .await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(status_code(&res), (413, "pair_quota_exceeded".into()));
    let carols = item(2);
    let sealed = write(&app, &carol, carols, None, "Carol's").await;
    let (grant, signed) = make_share(&carol, carols, &sealed, &bob, share_id(2));
    let res = post_share(&app, &carol, By::Session, &share_body(&grant, &signed)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    exec(
        &app,
        "DELETE FROM ferret_shares WHERE sharer_id = ?1 AND rowid IN          (SELECT rowid FROM ferret_shares WHERE sharer_id = ?1 LIMIT 1)",
        vec![blob(alice.account().as_bytes())],
    )
    .await;
    let res = post_share(&app, &alice, By::Session, &body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
}

/// Stores `n` shares from `sharer` to `recipient` straight into the table, of
/// items that need not exist: only the count matters.
async fn fill(app: &TestApp, sharer: [u8; 16], recipient: [u8; 16], n: usize) {
    app.state
        .vault_db
        .with_conn(move |conn| {
            let tx = conn.transaction()?;
            for i in 0..n {
                let mut item = [0x30; 16];
                item[12..].copy_from_slice(&u32::try_from(i).expect("small").to_be_bytes());
                let mut share = item;
                share[0] = sharer[0] ^ 0x80;
                share[1] = recipient[0];
                tx.execute(
                    "INSERT INTO ferret_shares (share_id, sharer_id, item_id, recipient_id, \
                     key_generation, ik_seal, grant_sig, created_at) \
                     VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, 0)",
                    rusqlite::params![
                        share.as_slice(),
                        sharer.as_slice(),
                        item.as_slice(),
                        recipient.as_slice(),
                        [1u8; 80].as_slice(),
                        [2u8; 64].as_slice(),
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
        .expect("the shares");
}

#[tokio::test]
async fn outgoing_lists_the_shares_and_the_live_items_that_are_or_were_shared() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let mut bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let (one, two) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    assert_eq!(
        outgoing(&app, &alice, By::Session).await,
        json!({ "shares": [], "items": [] })
    );
    let (_, s1) = super_share(&app, &alice, one, &first, &bob, 1).await;
    super_share(&app, &alice, one, &first, &carol, 2).await;
    super_share(&app, &alice, two, &second, &bob, 3).await;
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE share_id = ?1",
        vec![blob(&share_id(3))],
    )
    .await;
    // Bob's current keys are the ones listed, whatever the share was sealed
    // to.
    bob.rotate(&app, 2).await;

    let list = outgoing(&app, &alice, By::Session).await;
    assert_eq!(list, outgoing(&app, &alice, By::Device).await);
    let shares = list["shares"].as_array().expect("shares");
    assert_eq!(shares.len(), 3);
    let first_share = shares
        .iter()
        .find(|s| s["share_id"] == json!(hex16::encode(&share_id(1))))
        .expect("share one");
    assert_eq!(
        first_share,
        &json!({
            "share_id": hex16::encode(&share_id(1)),
            "item_id": hex16::encode(one.as_bytes()),
            "recipient_id": hex16::encode(bob.account().as_bytes()),
            "recipient_email": email(2),
            "key_generation": 1,
            "recipient_keys": {
                "key_generation": 2,
                "sign_public": b64url::encode(&bob.public.sign_public),
                "seal_public": b64url::encode(&bob.public.seal_public),
                "self_sig": b64url::encode(&bob.public.self_sig),
            },
            "paused": false,
            "created_at": first_share["created_at"],
        })
    );
    assert!(
        shares
            .iter()
            .any(|s| s["share_id"] == json!(hex16::encode(&share_id(3)))
                && s["paused"] == json!(true))
    );
    let mut items = list["items"].as_array().expect("items").clone();
    items.sort_by_key(|i| i["item_id"].as_str().expect("an id").to_string());
    assert_eq!(
        items[0],
        json!({
            "item_id": hex16::encode(one.as_bytes()),
            "signed_rev": 1,
            "ik_commit": b64url::encode(&s1.ik_commit),
            "rekey_due": false,
        })
    );
    assert_eq!(items.len(), 2);

    // A tombstone ends the shares of its item, and a tombstoned item is no
    // longer listed; another account sees none of it.
    let res = send(
        &app,
        &alice.m,
        By::Session,
        Method::PUT,
        &item_path(two),
        Some(&tomb_write(&alice, two, 1)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let list = outgoing(&app, &alice, By::Session).await;
    assert_eq!(list["shares"].as_array().expect("shares").len(), 2);
    assert_eq!(list["items"].as_array().expect("items").len(), 1);
    assert_eq!(
        outgoing(&app, &carol, By::Session).await,
        json!({ "shares": [], "items": [] })
    );
}

/// Shares and gives the grant and the row signature.
async fn super_share(
    app: &TestApp,
    sharer: &Party,
    id: ItemId,
    sealed: &ferret_core::SealedItem,
    recipient: &Party,
    n: u8,
) -> (
    ferret_core::sharing::ShareGrant,
    ferret_core::sharing::SignedRow,
) {
    let (grant, signed) = make_share(sharer, id, sealed, recipient, share_id(n));
    let res = post_share(app, sharer, By::Session, &share_body(&grant, &signed)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    (grant, signed)
}

#[tokio::test]
async fn a_device_token_shares_and_stops_like_a_session() {
    use support::sharing::{STOP, fresh_idem, make_rekey, stop_body};
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let one = item(1);
    let sealed = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Device, one, &sealed, &bob, share_id(1)).await;
    share(&app, &alice, By::Device, one, &sealed, &carol, share_id(2)).await;
    let list = outgoing(&app, &alice, By::Device).await;
    assert_eq!(list["shares"].as_array().expect("shares").len(), 2);

    // The token stops Bob's share and reseals Carol's.
    let rekey = make_rekey(&alice, one, &sealed, &[(&carol, share_id(2))]);
    let res = send(
        &app,
        &alice.m,
        By::Device,
        Method::POST,
        STOP,
        Some(&stop_body(one, &[share_id(1)], &rekey, 1, fresh_idem())),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], json!(2));
    let list = outgoing(&app, &alice, By::Device).await;
    let shares = list["shares"].as_array().expect("shares");
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["share_id"], json!(hex16::encode(&share_id(2))));
}
