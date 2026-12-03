//! The recipient's feed and the sharer's row signatures: `GET
//! /api/sharing/inbox`, `GET /api/sharing/rows/{share_id}` and `PUT
//! /api/sharing/row-sig`, through the real routers.
//!
//! Spec: Fase 1 § 4.4 ("The sharer signs every shared row"), § 8.9 ("The
//! recipient's feed", "Writes of the sharer").

mod support;

use axum::http::{Method, StatusCode};
use ferret_core::sharing::{
    SharedRow, SharingRecord, open_share, sign_shared_row, verify_shared_row,
};
use ferret_core::{ItemId, ShareId};
use ferret_server::wire::{b64url, hex16};
use serde_json::{Value, json};
use support::device::device_app;
use support::sharing::{
    By, INBOX, Party, ROW_SIG, blob, book_of, email, exec, item_path, party, row_of, row_sig_body,
    rows_path, send, share, status_code, write,
};
use support::sync::item;
use support::{Res, TestApp};

fn share_id(n: u8) -> [u8; 16] {
    let mut id = [0x6b; 16];
    id[15] = n;
    id
}

async fn inbox(app: &TestApp, who: &Party, by: By) -> Value {
    let res = send(app, &who.m, by, Method::GET, INBOX, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.header("cache-control"), "no-store");
    res.json()
}

async fn row(app: &TestApp, who: &Party, by: By, share: &[u8; 16]) -> Res {
    send(app, &who.m, by, Method::GET, &rows_path(share), None).await
}

async fn put_row_sig(app: &TestApp, who: &Party, body: &Value) -> Res {
    send(app, &who.m, By::Session, Method::PUT, ROW_SIG, Some(body)).await
}

fn keys_json(p: &Party) -> Value {
    json!({
        "key_generation": p.public.key_generation,
        "sign_public": b64url::encode(&p.public.sign_public),
        "seal_public": b64url::encode(&p.public.seal_public),
        "self_sig": b64url::encode(&p.public.self_sig),
    })
}

#[tokio::test]
async fn the_inbox_lists_active_shares_with_the_sharers_current_keys() {
    let app = device_app().await;
    let mut alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let (one, two) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    assert_eq!(
        inbox(&app, &bob, By::Session).await,
        json!({ "shares": [] })
    );

    let grant = share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(2)).await;
    // The second share is paused: it is not in the feed.
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE share_id = ?1",
        vec![blob(&share_id(2))],
    )
    .await;

    let list = inbox(&app, &bob, By::Session).await;
    assert_eq!(list, inbox(&app, &bob, By::Device).await);
    let shares = list["shares"].as_array().expect("shares");
    assert_eq!(shares.len(), 1);
    assert_eq!(
        shares[0],
        json!({
            "share_id": hex16::encode(&share_id(1)),
            "sharer_id": hex16::encode(alice.account().as_bytes()),
            "sharer_vault_id": hex16::encode(alice.vault_id().as_bytes()),
            "sharer_email": email(1),
            "sharer_keys": keys_json(&alice),
            "item_id": hex16::encode(one.as_bytes()),
            "rev": 1,
            "key_generation": 1,
            "ik_seal": b64url::encode(&grant.ik_seal),
            "grant_sig": b64url::encode(&grant.grant_sig),
            "created_at": shares[0]["created_at"],
        })
    );
    // Bob opens it with his keys, the sharer confirmed in his book.
    let opened = open_share(
        &bob.keys,
        &bob.account(),
        &book_of(&[&alice]),
        &SharingRecord::empty(),
        &grant,
        &alice.public,
    )
    .expect("the share opens");
    assert_eq!(opened.item_id(), one);

    // The row of the paused share is the 404 of an unknown id.
    let unknown = row(&app, &bob, By::Session, &share_id(9)).await;
    assert_eq!(status_code(&unknown), (404, "not_found".into()));
    for by in [By::Session, By::Device] {
        let paused = row(&app, &bob, by, &share_id(2)).await;
        assert_eq!(paused.status, unknown.status);
        assert_eq!(paused.body, unknown.body);
    }

    // Nobody else sees it, the sharer included.
    assert_eq!(
        inbox(&app, &carol, By::Session).await,
        json!({ "shares": [] })
    );
    assert_eq!(
        inbox(&app, &alice, By::Session).await,
        json!({ "shares": [] })
    );

    // After a rotation the feed shows the sharer's current keys.
    alice.rotate(&app, 2).await;
    let list = inbox(&app, &bob, By::Session).await;
    assert_eq!(list["shares"][0]["sharer_keys"], keys_json(&alice));
}

#[tokio::test]
async fn rows_serve_the_newest_envelope_only_to_the_recipient() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    let grant = share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;

    // Bob gets the row with the sharer's signature, which he checks.
    for by in [By::Session, By::Device] {
        let res = row(&app, &bob, by, &share_id(1)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.header("cache-control"), "no-store");
        let body = res.json();
        assert_eq!(body["share_id"], json!(hex16::encode(&share_id(1))));
        assert_eq!(body["item_id"], json!(hex16::encode(one.as_bytes())));
        assert_eq!(body["rev"], json!(1));
        assert_eq!(body["blob"], json!(b64url::encode(&first.envelope)));
        assert_eq!(body["tag"], json!(b64url::encode(&first.tag)));
    }
    let body = row(&app, &bob, By::Session, &share_id(1)).await.json();
    let bytes = |field: &str| b64url::decode(body[field].as_str().expect("a field")).expect("b64");
    let commit: [u8; 32] = bytes("ik_commit").try_into().expect("32");
    let sig: [u8; 64] = bytes("row_sig").try_into().expect("64");
    verify_shared_row(
        &alice.public.pinned(),
        &alice.vault_id(),
        one,
        &SharedRow {
            rev: 1,
            envelope: &first.envelope,
            tag: &first.tag,
            ik_commit: &commit,
            row_sig: Some(&sig),
        },
    )
    .expect("the row signature verifies");
    assert_eq!(ShareId::from_bytes(share_id(1)), grant.share_id);

    // A third account, the sharer herself, an unknown id: the same 404.
    let unknown = row(&app, &bob, By::Session, &share_id(9)).await;
    assert_eq!(status_code(&unknown), (404, "not_found".into()));
    for res in [
        row(&app, &carol, By::Session, &share_id(1)).await,
        row(&app, &carol, By::Device, &share_id(1)).await,
        row(&app, &alice, By::Session, &share_id(1)).await,
    ] {
        assert_eq!(res.status, unknown.status);
        assert_eq!(res.body, unknown.body);
    }
    // A malformed id is a bad request, not a lookup.
    let res = send(
        &app,
        &bob.m,
        By::Session,
        Method::GET,
        "/api/sharing/rows/zz",
        None,
    )
    .await;
    assert_eq!(status_code(&res), (400, "bad_request".into()));

    // An edit that is not signed yet: the feed keeps the signed revision, and
    // the row says "keep what you have".
    let second = write(&app, &alice, one, Some(&first), "one, edited").await;
    assert_eq!(
        inbox(&app, &bob, By::Session).await["shares"][0]["rev"],
        json!(1)
    );
    let res = row(&app, &bob, By::Session, &share_id(1)).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(
        res.json(),
        json!({ "error": "row_unsigned", "signed_rev": 1 })
    );

    // Signed, the new revision is served.
    let signed = sign_shared_row(
        &alice.m.client.vault,
        &alice.sharer_keys(),
        &row_of(one, &second),
    )
    .expect("a signature");
    let res = put_row_sig(&app, &alice, &row_sig_body(one, &signed)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        inbox(&app, &bob, By::Session).await["shares"][0]["rev"],
        json!(2)
    );
    let body = row(&app, &bob, By::Session, &share_id(1)).await.json();
    assert_eq!(body["rev"], json!(2));
    assert_eq!(body["blob"], json!(b64url::encode(&second.envelope)));
    assert_eq!(body["row_sig"], json!(b64url::encode(&signed.row_sig)));
}

#[tokio::test]
async fn a_row_signature_is_for_the_current_revision_of_the_callers_shared_item() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let (one, two) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let lone = write(&app, &alice, two, None, "two").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    let second = write(&app, &alice, one, Some(&first), "edited").await;
    let sign = |sealed: &ferret_core::SealedItem, id: ItemId| {
        sign_shared_row(
            &alice.m.client.vault,
            &alice.sharer_keys(),
            &row_of(id, sealed),
        )
        .expect("a signature")
    };
    let rows_before = support::sharing::dump_table(&app, "ferret_shared_rows").await;

    // An item that was never shared, and another account's: 404.
    let res = put_row_sig(&app, &alice, &row_sig_body(two, &sign(&lone, two))).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));
    let res = put_row_sig(&app, &bob, &row_sig_body(one, &sign(&second, one))).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));
    // An old revision: 409 {current_rev}.
    let res = put_row_sig(&app, &alice, &row_sig_body(one, &sign(&first, one))).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.json(), json!({ "current_rev": 2 }));
    // A signature that does not verify under the stored key: 422.
    let mut bad = sign(&second, one);
    bad.row_sig[0] ^= 1;
    let res = put_row_sig(&app, &alice, &row_sig_body(one, &bad)).await;
    assert_eq!(status_code(&res), (422, "row_sig_invalid".into()));
    assert_eq!(
        support::sharing::dump_table(&app, "ferret_shared_rows").await,
        rows_before,
        "nothing was stored"
    );
    // The good one is stored, and a repeat of it is fine.
    for _ in 0..2 {
        let res = put_row_sig(&app, &alice, &row_sig_body(one, &sign(&second, one))).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    // A tombstoned item has nothing to sign.
    let res = send(
        &app,
        &alice.m,
        By::Session,
        Method::PUT,
        &item_path(one),
        Some(&support::sharing::tomb_write(&alice, one, 2)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = put_row_sig(&app, &alice, &row_sig_body(one, &sign(&second, one))).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));
}

#[tokio::test]
async fn a_stored_signature_newer_than_the_item_is_refused_and_nothing_changes() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    let second = write(&app, &alice, one, Some(&first), "edited").await;
    // A signatures row this server cannot have written: above the item.
    exec(&app, "UPDATE ferret_shared_rows SET rev = 9", vec![]).await;
    let rows_before = support::sharing::dump_table(&app, "ferret_shared_rows").await;
    let signed = sign_shared_row(
        &alice.m.client.vault,
        &alice.sharer_keys(),
        &row_of(one, &second),
    )
    .expect("a signature");
    // The newer stored signature is never replaced, and the request fails
    // instead of answering 200 for a write it did not make.
    let res = put_row_sig(&app, &alice, &row_sig_body(one, &signed)).await;
    assert_eq!(status_code(&res), (500, "internal".into()));
    assert_eq!(
        support::sharing::dump_table(&app, "ferret_shared_rows").await,
        rows_before
    );
}

#[tokio::test]
async fn the_feeds_fail_closed_on_a_missing_keys_row() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    // Keys go only with the account, so only a database this server did
    // not write lacks them: the inbox does not hide the share, it fails, as
    // the outgoing list does.
    for (gone, reader) in [(&alice, &bob), (&bob, &alice)] {
        exec(
            &app,
            "DELETE FROM ferret_user_keys WHERE account_id = ?1",
            vec![blob(gone.account().as_bytes())],
        )
        .await;
        let path = if gone.n == 1 {
            INBOX
        } else {
            support::sharing::OUTGOING
        };
        let res = send(&app, &reader.m, By::Session, Method::GET, path, None).await;
        assert_eq!(status_code(&res), (500, "internal".into()), "{path}");
    }
}
