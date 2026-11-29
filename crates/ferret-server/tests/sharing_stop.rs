//! Ending shares: a stop or a re-key (`POST /api/sharing/stop`), a tombstone
//! of a shared item (by `PUT` and by batch), and the recipient who tries to
//! write the sharer's item (a resume among the routes).
//!
//! Spec: Fase 1 § 4.4 ("A stop gives the item a new IK", "Re-key"), § 8.9
//! ("Stopping a share, and re-keying", "Writes of the sharer", "The recipient
//! never writes"), § 11 ("Sharing": the signatures row and the purge).

mod support;

use axum::http::{Method, StatusCode};
use ferret_core::ItemId;
use ferret_core::sharing::{SharingRecord, ik_commit, open_share};
use ferret_server::wire::{b64url, hex16};
use ferret_server_auth::Clock as _;
use serde_json::{Value, json};
use support::device::device_app;
use support::sharing::{
    By, INBOX, OUTGOING, Party, ROW_SIG, SHARES, STOP, blob, book_of, count, dump_table, exec,
    fresh_idem, item_path, item_row, live_write, make_rekey, make_share, party, resume_body,
    resume_path, row_sig_body, rows_path, seal, send, share, share_body, status_code, stop_body,
    tomb_write, write,
};
use support::sync::{as_op, item};
use support::{Res, TestApp};

fn share_id(n: u8) -> [u8; 16] {
    let mut id = [0x7c; 16];
    id[15] = n;
    id
}

async fn post_stop(app: &TestApp, sharer: &Party, body: &Value) -> Res {
    send(app, &sharer.m, By::Session, Method::POST, STOP, Some(body)).await
}

async fn inbox(app: &TestApp, who: &Party) -> Value {
    let res = send(app, &who.m, By::Session, Method::GET, INBOX, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

async fn outgoing(app: &TestApp, who: &Party) -> Value {
    let res = send(app, &who.m, By::Session, Method::GET, OUTGOING, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

async fn seq_of(app: &TestApp, who: &Party) -> i64 {
    count(
        app,
        "SELECT seq FROM ferret_vaults WHERE vault_id = ?1",
        vec![blob(who.vault_id().as_bytes())],
    )
    .await
}

/// Everything of the sharing tables and of `who`'s item `id`: what must not
/// move when a request is refused.
async fn state(app: &TestApp, who: &Party, id: ItemId) -> (Vec<String>, Vec<String>, String, i64) {
    (
        dump_table(app, "ferret_shares").await,
        dump_table(app, "ferret_shared_rows").await,
        format!("{:?}", item_row(app, who.vault_id(), id).await),
        seq_of(app, who).await,
    )
}

async fn batch(app: &TestApp, who: &Party, by: By, ops: Vec<Value>) -> Res {
    send(
        app,
        &who.m,
        by,
        Method::POST,
        "/api/sync/batch",
        Some(&json!({ "ops": ops })),
    )
    .await
}

#[tokio::test]
async fn the_recipient_cannot_write_the_sharers_item_by_any_route() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    let before = state(&app, &alice, one).await;

    // Bodies only the sharer's core can make, sent by the recipient.
    let rekey = make_rekey(&alice, one, &first, &[]);
    let stop = stop_body(one, &[share_id(1)], &rekey, 1, fresh_idem());
    let (grant, signed) = make_share(&alice, one, &first, &carol, share_id(2));
    for by in [By::Session, By::Device] {
        // A stop, a re-key, a share to another account and a row signature of
        // the sharer's item: the recipient's vault has no such item.
        for (method, path, body) in [
            (Method::POST, STOP, stop.clone()),
            (
                Method::POST,
                STOP,
                stop_body(one, &[], &rekey, 1, fresh_idem()),
            ),
            (Method::POST, SHARES, share_body(&grant, &signed)),
            (Method::PUT, ROW_SIG, row_sig_body(one, &signed)),
        ] {
            let res = send(&app, &bob.m, by, method, path, Some(&body)).await;
            assert_eq!(
                status_code(&res),
                (404, "not_found".into()),
                "{path} {by:?}"
            );
        }
    }
    assert_eq!(state(&app, &alice, one).await, before);

    // The sync routes write the caller's own vault only: an edit or a
    // deletion of that id on top of the sharer's revision is a conflict in
    // Bob's vault, and a new row lands in Bob's vault, never in Alice's.
    let edit = seal(&alice, one, 2, "Bob's version", Some(&first.envelope));
    let ops_for = |by: By| match by {
        By::Session => vec![as_op(one, &live_write(&edit, 1))],
        By::Device => vec![as_op(one, &tomb_write(&bob, one, 1))],
    };
    for by in [By::Session, By::Device] {
        let res = send(
            &app,
            &bob.m,
            by,
            Method::PUT,
            &item_path(one),
            Some(&live_write(&edit, 1)),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        let res = batch(&app, &bob, by, ops_for(by)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["results"][0]["status"], json!(409));
    }
    let own = seal(&bob, one, 1, "Bob's own", None);
    let res = send(
        &app,
        &bob.m,
        By::Device,
        Method::PUT,
        &item_path(one),
        Some(&live_write(&own, 0)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(state(&app, &alice, one).await, before);
    // Bob still reads what Alice signed.
    let res = send(
        &app,
        &bob.m,
        By::Session,
        Method::GET,
        &rows_path(&share_id(1)),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["blob"], json!(b64url::encode(&first.envelope)));

    // "Continue sharing" is the sharer's alone: the body that resumes the
    // paused share, sent by the recipient, is 404 by either credential, and
    // the same body resumes it when the sharer sends it.
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE share_id = ?1",
        vec![blob(&share_id(1))],
    )
    .await;
    let paused = state(&app, &alice, one).await;
    let resume = make_rekey(&alice, one, &first, &[(&bob, share_id(1))]);
    let body = resume_body(one, &resume, 1, fresh_idem());
    for by in [By::Session, By::Device] {
        let res = send(
            &app,
            &bob.m,
            by,
            Method::POST,
            &resume_path(&share_id(1)),
            Some(&body),
        )
        .await;
        assert_eq!(
            status_code(&res),
            (404, "not_found".into()),
            "resume {by:?}"
        );
    }
    assert_eq!(state(&app, &alice, one).await, paused);
    let res = send(
        &app,
        &alice.m,
        By::Session,
        Method::POST,
        &resume_path(&share_id(1)),
        Some(&body),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test]
async fn a_tombstone_of_a_shared_item_ends_every_share_of_it() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let (one, two, kept) = (item(1), item(2), item(3));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    let third = write(&app, &alice, kept, None, "kept").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(3)).await;
    share(&app, &alice, By::Session, kept, &third, &carol, share_id(4)).await;
    exec(&app, "UPDATE ferret_shared_rows SET rekey_due = 1", vec![]).await;
    let res = |item: ItemId| vec![blob(alice.account().as_bytes()), blob(item.as_bytes())];

    // By PUT: both shares of the item end in the write's transaction, and
    // `rekey_due` is cleared; the signatures row stays until the purge.
    let r = send(
        &app,
        &alice.m,
        By::Session,
        Method::PUT,
        &item_path(one),
        Some(&tomb_write(&alice, one, 1)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shares WHERE sharer_id = ?1 AND item_id = ?2",
            res(one)
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &app,
            "SELECT rekey_due FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2",
            res(one)
        )
        .await,
        0
    );
    for (who, share) in [(&bob, share_id(1)), (&carol, share_id(2))] {
        let r = send(
            &app,
            &who.m,
            By::Session,
            Method::GET,
            &rows_path(&share),
            None,
        )
        .await;
        assert_eq!(status_code(&r), (404, "not_found".into()));
    }

    // By batch, the same.
    let r = batch(
        &app,
        &alice,
        By::Device,
        vec![as_op(two, &tomb_write(&alice, two, 1))],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["results"][0]["status"], json!(200));
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shares WHERE sharer_id = ?1 AND item_id = ?2",
            res(two)
        )
        .await,
        0
    );
    // Bob's feed is empty; Carol keeps the share of the item that lives.
    assert_eq!(inbox(&app, &bob).await, json!({ "shares": [] }));
    let carols = inbox(&app, &carol).await;
    assert_eq!(carols["shares"].as_array().expect("shares").len(), 1);
    assert_eq!(
        carols["shares"][0]["share_id"],
        json!(hex16::encode(&share_id(4)))
    );
    assert_eq!(
        count(
            &app,
            "SELECT rekey_due FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2",
            res(kept)
        )
        .await,
        1,
        "a live item keeps its mark"
    );
    // The outgoing list names the item that lives only.
    let list = outgoing(&app, &alice).await;
    assert_eq!(list["items"].as_array().expect("items").len(), 1);
    assert_eq!(
        list["items"][0]["item_id"],
        json!(hex16::encode(kept.as_bytes()))
    );

    // A re-key of a tombstone is 404: it is never re-keyed.
    let rekey = make_rekey(&alice, kept, &third, &[]);
    let mut body = stop_body(one, &[], &rekey, 2, fresh_idem());
    body["item_id"] = json!(hex16::encode(one.as_bytes()));
    let r = post_stop(&app, &alice, &body).await;
    assert_eq!(status_code(&r), (404, "not_found".into()));

    // The purge of the tombstones drops their signatures rows.
    let vault = alice.vault_id();
    let horizon = i64::try_from(app.clock.now_unix()).expect("a time") + 1;
    app.state
        .vault_db
        .with_conn(move |conn| {
            ferret_server::vault::store::purge_tombstones(conn, &vault, horizon, u64::MAX)
        })
        .await
        .expect("a purge");
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shared_rows WHERE sharer_id = ?1",
            vec![blob(alice.account().as_bytes())]
        )
        .await,
        1,
        "only the live item keeps its row"
    );
}

#[tokio::test]
async fn stop_removes_the_shares_writes_the_new_ik_and_reseals_the_rest_at_once() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let mut dave = party(&app, 4).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    let old = share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, one, &first, &dave, share_id(3)).await;
    exec(&app, "UPDATE ferret_shared_rows SET rekey_due = 1", vec![]).await;
    let seq = seq_of(&app, &alice).await;

    // Bob's share ends; Carol and Dave get the new item key in the same
    // request.
    let rekey = make_rekey(
        &alice,
        one,
        &first,
        &[(&carol, share_id(2)), (&dave, share_id(3))],
    );
    let res = post_stop(
        &app,
        &alice,
        &stop_body(one, &[share_id(1)], &rekey, 1, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.header("cache-control"), "no-store");
    assert_eq!(res.json(), json!({ "rev": 2, "seq": seq + 1 }));
    let (rev, deleted, stored) = item_row(&app, alice.vault_id(), one)
        .await
        .expect("the row");
    assert_eq!((rev, deleted), (2, false));
    assert_eq!(stored, Some(rekey.item.envelope.clone()));

    // Bob reads nothing any more.
    assert_eq!(inbox(&app, &bob).await, json!({ "shares": [] }));
    let r = send(
        &app,
        &bob.m,
        By::Session,
        Method::GET,
        &rows_path(&share_id(1)),
        None,
    )
    .await;
    assert_eq!(status_code(&r), (404, "not_found".into()));

    // Carol's grant is the new one, and opens the new item key that the new
    // row is under.
    let carols = inbox(&app, &carol).await;
    let entry = &carols["shares"][0];
    assert_eq!(entry["rev"], json!(2));
    let new_grant = &rekey.reseal[0];
    assert_eq!(entry["ik_seal"], json!(b64url::encode(&new_grant.ik_seal)));
    assert_ne!(new_grant.ik_seal, old.ik_seal);
    let opened = open_share(
        &carol.keys,
        &carol.account(),
        &book_of(&[&alice]),
        &SharingRecord::empty(),
        new_grant,
        &alice.public,
    )
    .expect("the new grant opens");
    assert_eq!(
        ik_commit(opened.item_key()).expect("a commit"),
        rekey.row.ik_commit
    );
    let r = send(
        &app,
        &carol.m,
        By::Session,
        Method::GET,
        &rows_path(&share_id(2)),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json()["rev"], json!(2));
    assert_eq!(
        r.json()["ik_commit"],
        json!(b64url::encode(&rekey.row.ik_commit))
    );

    // The outgoing list: two shares, the new signature, `rekey_due` cleared.
    let list = outgoing(&app, &alice).await;
    assert_eq!(list["shares"].as_array().expect("shares").len(), 2);
    assert_eq!(
        list["items"],
        json!([{
            "item_id": hex16::encode(one.as_bytes()),
            "signed_rev": 2,
            "ik_commit": b64url::encode(&rekey.row.ik_commit),
            "rekey_due": false,
        }])
    );

    // A re-key (no share ends) after Dave was confirmed again under a new
    // key: his share now names his new generation.
    dave.rotate(&app, 2).await;
    let current = ferret_core::SealedItem {
        envelope: rekey.item.envelope.clone(),
        tag: rekey.item.tag,
        rev: 2,
    };
    let again = make_rekey(
        &alice,
        one,
        &current,
        &[(&carol, share_id(2)), (&dave, share_id(3))],
    );
    let res = post_stop(&app, &alice, &stop_body(one, &[], &again, 2, fresh_idem())).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], json!(3));
    assert_eq!(
        inbox(&app, &dave).await["shares"][0]["key_generation"],
        json!(2)
    );

    // Stopping the last shares leaves the item unshared: no shares, and its
    // signatures row is gone.
    let current = ferret_core::SealedItem {
        envelope: again.item.envelope.clone(),
        tag: again.item.tag,
        rev: 3,
    };
    let last = make_rekey(&alice, one, &current, &[]);
    let res = post_stop(
        &app,
        &alice,
        &stop_body(one, &[share_id(2), share_id(3)], &last, 3, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        outgoing(&app, &alice).await,
        json!({ "shares": [], "items": [] })
    );
    assert_eq!(inbox(&app, &carol).await, json!({ "shares": [] }));
}

#[tokio::test]
async fn stop_with_a_wrong_set_or_base_rev_changes_nothing() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let dave = party(&app, 4).await;
    let (one, lone) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let unshared = write(&app, &alice, lone, None, "lone").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, one, &first, &dave, share_id(3)).await;
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE share_id = ?1",
        vec![blob(&share_id(3))],
    )
    .await;
    let before = state(&app, &alice, one).await;
    let good = make_rekey(&alice, one, &first, &[(&carol, share_id(2))]);

    // The lists do not fit the item's shares: Carol left out, an unknown
    // share, the paused share resealed, the paused share stopped while an
    // active one is left out, and a re-key that leaves Bob out.
    let none = make_rekey(&alice, one, &first, &[]);
    let with_dave = make_rekey(
        &alice,
        one,
        &first,
        &[(&carol, share_id(2)), (&dave, share_id(3))],
    );
    let only_bob = make_rekey(&alice, one, &first, &[(&bob, share_id(1))]);
    for body in [
        stop_body(one, &[share_id(1)], &none, 1, fresh_idem()),
        stop_body(one, &[share_id(1), share_id(9)], &good, 1, fresh_idem()),
        stop_body(one, &[share_id(1)], &with_dave, 1, fresh_idem()),
        stop_body(one, &[share_id(3)], &only_bob, 1, fresh_idem()),
        stop_body(one, &[], &good, 1, fresh_idem()),
    ] {
        let res = post_stop(&app, &alice, &body).await;
        assert_eq!(status_code(&res), (409, "shares_changed".into()), "{body}");
    }
    assert_eq!(state(&app, &alice, one).await, before);

    // A wrong `base_rev`: the ordinary conflict, with the row as it is.
    let res = post_stop(
        &app,
        &alice,
        &stop_body(one, &[share_id(1)], &good, 4, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(
        res.json(),
        json!({
            "current_rev": 1,
            "blob": b64url::encode(&first.envelope),
            "tag": b64url::encode(&first.tag),
            "deleted": false,
        })
    );

    // A row signature or a new grant that does not verify.
    let mut body = stop_body(one, &[share_id(1)], &good, 1, fresh_idem());
    body["row_sig"] = json!(b64url::encode(&[0u8; 64]));
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(status_code(&res), (422, "row_sig_invalid".into()));
    let mut body = stop_body(one, &[share_id(1)], &good, 1, fresh_idem());
    body["reseal"][0]["grant_sig"] = json!(b64url::encode(&[0u8; 64]));
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(status_code(&res), (422, "grant_invalid".into()));
    let mut body = stop_body(one, &[share_id(1)], &good, 1, fresh_idem());
    body["reseal"][0]["key_generation"] = json!(2);
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(status_code(&res), (409, "key_changed".into()));
    assert_eq!(state(&app, &alice, one).await, before);

    // An item that is not shared, or not the caller's: 404.
    let rekey = make_rekey(&alice, lone, &unshared, &[]);
    let res = post_stop(&app, &alice, &stop_body(lone, &[], &rekey, 1, fresh_idem())).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));

    // A write that fails half way (a trigger refuses the end of the share):
    // the whole stop is undone, the item included.
    exec(
        &app,
        "CREATE TRIGGER refuse_end BEFORE DELETE ON ferret_shares \
         BEGIN SELECT RAISE(ABORT, 'refused by the test'); END",
        vec![],
    )
    .await;
    let idem = fresh_idem();
    let body = stop_body(one, &[share_id(1)], &good, 1, idem);
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(status_code(&res), (500, "internal".into()));
    assert_eq!(state(&app, &alice, one).await, before);
    exec(&app, "DROP TRIGGER refuse_end", vec![]).await;
    // Nothing was recorded either: the same request now goes through.
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test]
async fn stop_replays_by_idem_and_refuses_another_body_with_422() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    let rekey = make_rekey(&alice, one, &first, &[(&carol, share_id(2))]);
    let idem = fresh_idem();
    let body = stop_body(one, &[share_id(1)], &rekey, 1, idem);
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let answer = res.json();
    let after = state(&app, &alice, one).await;

    // The answer was lost: the same request gets the same answer, and
    // nothing more is written (the shares have changed since, which a replay
    // does not look at).
    let res = post_stop(&app, &alice, &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), answer);
    assert_eq!(state(&app, &alice, one).await, after);

    // The same `idem` with another body: 422, nothing written.
    let other = make_rekey(&alice, one, &first, &[(&carol, share_id(2))]);
    let res = post_stop(
        &app,
        &alice,
        &stop_body(one, &[share_id(1)], &other, 1, idem),
    )
    .await;
    assert_eq!(status_code(&res), (422, "idem_reuse".into()));
    assert_eq!(state(&app, &alice, one).await, after);
}

#[tokio::test]
async fn a_paused_share_is_stopped_with_the_active_ones_resealed() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let dave = party(&app, 4).await;
    let eve = party(&app, 5).await;
    let (one, two) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, one, &first, &dave, share_id(3)).await;
    share(&app, &alice, By::Session, two, &second, &dave, share_id(4)).await;
    let eves = share(&app, &alice, By::Session, one, &first, &eve, share_id(5)).await;
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE share_id IN (?1, ?2, ?3)",
        vec![blob(&share_id(3)), blob(&share_id(4)), blob(&share_id(5))],
    )
    .await;

    // A paused share is never resealed by a stop or a re-key.
    let with_dave = make_rekey(
        &alice,
        one,
        &first,
        &[
            (&bob, share_id(1)),
            (&carol, share_id(2)),
            (&dave, share_id(3)),
        ],
    );
    let res = post_stop(
        &app,
        &alice,
        &stop_body(one, &[], &with_dave, 1, fresh_idem()),
    )
    .await;
    assert_eq!(status_code(&res), (409, "shares_changed".into()));

    // "Stop sharing" on the paused share: it ends, and the active ones get
    // the new item key in the same request.
    let rekey = make_rekey(
        &alice,
        one,
        &first,
        &[(&bob, share_id(1)), (&carol, share_id(2))],
    );
    let res = post_stop(
        &app,
        &alice,
        &stop_body(one, &[share_id(3)], &rekey, 1, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], json!(2));
    let list = outgoing(&app, &alice).await;
    let mut ids: Vec<String> = list["shares"]
        .as_array()
        .expect("shares")
        .iter()
        .map(|s| s["share_id"].as_str().expect("an id").to_string())
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            hex16::encode(&share_id(1)),
            hex16::encode(&share_id(2)),
            hex16::encode(&share_id(4)),
            hex16::encode(&share_id(5)),
        ]
    );
    for (who, n) in [(&bob, 0), (&carol, 1)] {
        let entry = &inbox(&app, who).await["shares"][0];
        assert_eq!(entry["rev"], json!(2));
        assert_eq!(
            entry["ik_seal"],
            json!(b64url::encode(&rekey.reseal[n].ik_seal))
        );
    }
    // The paused share of the item that was not named keeps its old seal
    // and stays paused.
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shares \
             WHERE share_id = ?1 AND paused_at = 5 AND ik_seal = ?2 AND grant_sig = ?3",
            vec![
                blob(&share_id(5)),
                blob(&eves.ik_seal),
                blob(&eves.grant_sig)
            ],
        )
        .await,
        1
    );

    // Stopping the only (paused) share of an item leaves it unshared: its
    // signatures row goes too.
    let last = make_rekey(&alice, two, &second, &[]);
    let res = post_stop(
        &app,
        &alice,
        &stop_body(two, &[share_id(4)], &last, 1, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2",
            vec![blob(alice.account().as_bytes()), blob(two.as_bytes())],
        )
        .await,
        0
    );
    assert_eq!(
        count(&app, "SELECT COUNT(*) FROM ferret_shares", vec![]).await,
        3
    );
}
