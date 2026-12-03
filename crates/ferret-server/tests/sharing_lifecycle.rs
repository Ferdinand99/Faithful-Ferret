//! Shares over the life of an account and of the server: a deletion ends
//! every share of the account both ways and logs `shares_ended` for each
//! counterpart; a disable keeps them; the sweep of a restore pauses every
//! share; and "Continue sharing" (`POST /api/sharing/shares/{share_id}/resume`)
//! brings one back, for its sharer only.
//!
//! Spec: Fase 1 § 8.9 ("Pause and resume"), § 11 ("Sharing": disable,
//! deletion, backup and restore).

mod support;

use axum::http::{Method, StatusCode};
use ferret_core::{ItemId, SealedItem, VaultId};
use ferret_server::accounts::actions;
use ferret_server::accounts::log::Actor;
use ferret_server::sharing::lifecycle::{ShareCounts, counts_for};
use ferret_server::vault::reconcile;
use ferret_server::wire::{b64url, hex16};
use ferret_server_auth::{Clock as _, SessionScope};
use serde_json::{Value, json};
use support::accounts::{client_session, insert_user};
use support::device::device_app;
use support::sharing::{
    By, INBOX, OUTGOING, Party, STOP, blob, count, dump_table, email, exec, fresh_idem, item_row,
    make_rekey, party, resume_body, resume_path, rows_path, send, share, status_code, stop_body,
    write,
};
use support::sync::item;
use support::{Res, TestApp};

const ADMIN: &str = "admin@example.com";

fn share_id(n: u8) -> [u8; 16] {
    let mut id = [0x7d; 16];
    id[15] = n;
    id
}

fn now(app: &TestApp) -> i64 {
    i64::try_from(app.clock.now_unix()).expect("a time")
}

/// An administrator, as the Users page acts.
async fn admin(app: &TestApp) -> Actor {
    let id = app
        .state
        .vault_db
        .with_conn(|conn| {
            let id = insert_user(conn, ADMIN);
            conn.execute("UPDATE users SET role = 'admin' WHERE id = ?1", [id])?;
            Ok(id)
        })
        .await
        .expect("an administrator");
    Actor::Admin {
        user_id: Some(id),
        name: ADMIN.into(),
    }
}

fn user_of(who: &Party) -> i64 {
    who.m.client.ids.user_id
}

async fn disable(app: &TestApp, by: &Actor, who: &Party) {
    let (by, user, at) = (by.clone(), user_of(who), now(app));
    app.state
        .vault_db
        .with_conn(move |conn| Ok(actions::disable(conn, user, &by, at)))
        .await
        .expect("the database")
        .expect("disabled");
}

async fn enable(app: &TestApp, by: &Actor, who: &Party) {
    let (by, user, at) = (by.clone(), user_of(who), now(app));
    app.state
        .vault_db
        .with_conn(move |conn| Ok(actions::enable(conn, user, &by, at)))
        .await
        .expect("the database")
        .expect("enabled");
}

/// Disables `who` and deletes it for good, as the Users page does; gives the
/// vaults the deletion says to wake.
async fn delete(app: &TestApp, by: &Actor, who: &Party) -> Vec<VaultId> {
    disable(app, by, who).await;
    let (by, user, at, typed) = (by.clone(), user_of(who), now(app), email(who.n));
    let wake = app
        .state
        .vault_db
        .with_conn(move |conn| Ok(actions::delete(conn, user, &by, &typed, Some(i64::MAX), at)))
        .await
        .expect("the database")
        .expect("deleted");
    sorted(wake)
}

fn sorted(mut vaults: Vec<VaultId>) -> Vec<VaultId> {
    vaults.sort_unstable_by_key(|v| *v.as_bytes());
    vaults
}

/// The `shares_ended` events of `user`: actor and actor name.
async fn shares_ended(app: &TestApp, user: i64) -> Vec<(String, String)> {
    app.state
        .vault_db
        .with_conn(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT actor, actor_name FROM ferret_account_events
                 WHERE user_id = ?1 AND kind = 'shares_ended' ORDER BY id",
            )?;
            let rows = stmt
                .query_map([user], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .expect("the events")
}

fn by_admin() -> Vec<(String, String)> {
    vec![("admin".to_string(), ADMIN.to_string())]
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

async fn row(app: &TestApp, who: &Party, share: [u8; 16]) -> Res {
    send(
        app,
        &who.m,
        By::Session,
        Method::GET,
        &rows_path(&share),
        None,
    )
    .await
}

/// The share ids of a list, sorted.
fn ids_of(list: &Value) -> Vec<String> {
    let mut ids: Vec<String> = list["shares"]
        .as_array()
        .expect("shares")
        .iter()
        .map(|s| s["share_id"].as_str().expect("an id").to_string())
        .collect();
    ids.sort();
    ids
}

fn hex(share: [u8; 16]) -> String {
    hex16::encode(&share)
}

/// `rekey_due` of the sharer's item.
async fn rekey_due(app: &TestApp, sharer: &Party, id: ItemId) -> i64 {
    count(
        app,
        "SELECT rekey_due FROM ferret_shared_rows WHERE sharer_id = ?1 AND item_id = ?2",
        vec![blob(sharer.account().as_bytes()), blob(id.as_bytes())],
    )
    .await
}

/// A new session for `who` (a disable or a restore ended the old one).
async fn sign_in_again(app: &TestApp, who: &mut Party) {
    who.m.session = client_session(app, &who.m.client, SessionScope::Full, who.n).await;
}

// ------------------------------------------------------------------ rotation

#[tokio::test]
async fn a_rotation_marks_every_shared_item_of_the_sharer_for_a_re_key() {
    let app = device_app().await;
    let mut alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let (one, two, bobs) = (item(1), item(2), item(3));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    let own = write(&app, &bob, bobs, None, "Bob's").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(2)).await;
    share(&app, &bob, By::Session, bobs, &own, &alice, share_id(3)).await;
    assert_eq!(rekey_due(&app, &alice, one).await, 0);

    // Alice replaces the keys: every grant and row signature of Alice's was
    // made with the retired ones, so each item Alice shares is due for a
    // re-key, which any device of Alice's sees in the outgoing list. Bob's is
    // not.
    let res = rotate(&app, &mut alice, 2).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(rekey_due(&app, &alice, one).await, 1);
    assert_eq!(rekey_due(&app, &alice, two).await, 1);
    assert_eq!(rekey_due(&app, &bob, bobs).await, 0);
    let list = outgoing(&app, &alice).await;
    for entry in list["items"].as_array().expect("items") {
        assert_eq!(entry["rekey_due"], json!(true), "{entry}");
    }

    // An upload that is not higher marks nothing.
    exec(&app, "UPDATE ferret_shared_rows SET rekey_due = 0", vec![]).await;
    let res = rotate(&app, &mut alice, 2).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(rekey_due(&app, &alice, one).await, 0);
}

/// New keys of `who` at `generation`, uploaded with the session.
async fn rotate(app: &TestApp, who: &mut Party, generation: u64) -> Res {
    let sealed = support::sharing::new_keys(&mut who.m.client, generation);
    support::sharing::put_keys_by_session(
        app,
        &who.m,
        support::sharing::bytes_of(&support::sharing::keys_req(&sealed)),
    )
    .await
}

// ------------------------------------------------------------------ deletion

#[tokio::test]
async fn deleting_the_sharer_ends_its_shares_and_logs_shares_ended_for_each_recipient() {
    let app = device_app().await;
    let by = admin(&app).await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let dave = party(&app, 4).await;
    let (one, two, bobs) = (item(1), item(2), item(3));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    let own = write(&app, &bob, bobs, None, "Bob's").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(3)).await;
    share(&app, &bob, By::Session, bobs, &own, &alice, share_id(4)).await;
    share(&app, &bob, By::Session, bobs, &own, &dave, share_id(5)).await;
    assert_eq!(rekey_due(&app, &bob, bobs).await, 0);

    // The vaults to tell: everyone who shared with Alice or received from
    // her, each once.
    let wake = delete(&app, &by, &alice).await;
    assert_eq!(wake, sorted(vec![bob.vault_id(), carol.vault_id()]));

    // Her shares went both ways, with her signatures rows; Bob's share to
    // Dave stays.
    assert_eq!(
        dump_table(&app, "ferret_shares").await.len(),
        1,
        "only Bob's share to Dave"
    );
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shares WHERE share_id = ?1",
            vec![blob(&share_id(5))]
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shared_rows WHERE sharer_id = ?1",
            vec![blob(alice.account().as_bytes())]
        )
        .await,
        0
    );

    // `shares_ended` once in the log of each counterpart (Bob had three
    // shares with her), by the administrator; nothing for anyone else.
    assert_eq!(shares_ended(&app, user_of(&bob)).await, by_admin());
    assert_eq!(shares_ended(&app, user_of(&carol)).await, by_admin());
    assert!(shares_ended(&app, user_of(&dave)).await.is_empty());

    // The recipients drop her items: nothing in the feed, every row 404.
    assert_eq!(inbox(&app, &bob).await, json!({ "shares": [] }));
    assert_eq!(inbox(&app, &carol).await, json!({ "shares": [] }));
    for (who, share) in [(&bob, 1), (&carol, 2), (&bob, 3)] {
        assert_eq!(
            status_code(&row(&app, who, share_id(share)).await),
            (404, "not_found".into())
        );
    }
    assert_eq!(ids_of(&inbox(&app, &dave).await), [hex(share_id(5))]);

    // The item Alice received is due for a re-key by Bob.
    assert_eq!(rekey_due(&app, &bob, bobs).await, 1);
    let list = outgoing(&app, &bob).await;
    assert_eq!(ids_of(&list), [hex(share_id(5))]);
    assert_eq!(list["items"][0]["rekey_due"], json!(true));
}

#[tokio::test]
async fn deleting_a_recipient_ends_shares_to_it_and_logs_it_for_each_sharer() {
    let app = device_app().await;
    let by = admin(&app).await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let dave = party(&app, 4).await;
    let (one, two, carols) = (item(1), item(2), item(3));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    let third = write(&app, &carol, carols, None, "Carol's").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &dave, share_id(2)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(3)).await;
    share(&app, &carol, By::Session, carols, &third, &bob, share_id(4)).await;

    let wake = delete(&app, &by, &bob).await;
    assert_eq!(wake, sorted(vec![alice.vault_id(), carol.vault_id()]));

    assert_eq!(shares_ended(&app, user_of(&alice)).await, by_admin());
    assert_eq!(shares_ended(&app, user_of(&carol)).await, by_admin());
    assert!(shares_ended(&app, user_of(&dave)).await.is_empty());

    // Every item Bob received is due for a re-key, so the old item key he
    // holds opens no version written after it.
    assert_eq!(rekey_due(&app, &alice, one).await, 1);
    assert_eq!(rekey_due(&app, &alice, two).await, 1);
    assert_eq!(rekey_due(&app, &carol, carols).await, 1);
    let list = outgoing(&app, &alice).await;
    assert_eq!(ids_of(&list), [hex(share_id(2))]);
    for entry in list["items"].as_array().expect("items") {
        assert_eq!(entry["rekey_due"], json!(true), "{entry}");
    }
    // Dave keeps his share.
    assert_eq!(ids_of(&inbox(&app, &dave).await), [hex(share_id(2))]);

    // Alice's client re-keys: the item with no share left loses its
    // signatures row, the other one is re-keyed with Dave sealed again.
    let rekey = make_rekey(&alice, two, &second, &[]);
    let res = send(
        &app,
        &alice.m,
        By::Session,
        Method::POST,
        STOP,
        Some(&stop_body(two, &[], &rekey, 1, fresh_idem())),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rekey = make_rekey(&alice, one, &first, &[(&dave, share_id(2))]);
    let res = send(
        &app,
        &alice.m,
        By::Session,
        Method::POST,
        STOP,
        Some(&stop_body(one, &[], &rekey, 1, fresh_idem())),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        outgoing(&app, &alice).await["items"],
        json!([{
            "item_id": hex16::encode(one.as_bytes()),
            "signed_rev": 2,
            "ik_commit": b64url::encode(&rekey.row.ik_commit),
            "rekey_due": false,
        }])
    );
}

#[tokio::test]
async fn the_share_counts_are_per_item_person_and_received() {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let (one, two, bobs) = (item(1), item(2), item(3));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    let own = write(&app, &bob, bobs, None, "Bob's").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(3)).await;
    share(&app, &bob, By::Session, bobs, &own, &alice, share_id(4)).await;
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE share_id = ?1",
        vec![blob(&share_id(3))],
    )
    .await;
    let counts = |who: &Party| {
        let user = user_of(who);
        app.state
            .vault_db
            .with_conn(move |conn| Ok(counts_for(conn, user)?))
    };
    // A paused share counts: it ends with the account as well.
    assert_eq!(
        counts(&alice).await.expect("counts"),
        ShareCounts {
            items_out: 2,
            people_out: 2,
            items_in: 1
        }
    );
    assert_eq!(
        counts(&bob).await.expect("counts"),
        ShareCounts {
            items_out: 1,
            people_out: 1,
            items_in: 2
        }
    );
    assert_eq!(
        counts(&carol).await.expect("counts"),
        ShareCounts {
            items_out: 0,
            people_out: 0,
            items_in: 1
        }
    );
}

// ------------------------------------------------------------------- disable

#[tokio::test]
async fn disabling_either_side_keeps_the_shares() {
    let app = device_app().await;
    let by = admin(&app).await;
    let mut alice = party(&app, 1).await;
    let mut bob = party(&app, 2).await;
    let one = item(1);
    let first = write(&app, &alice, one, None, "one").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    let shares = dump_table(&app, "ferret_shares").await;
    let rows = dump_table(&app, "ferret_shared_rows").await;

    // The sharer is disabled: the recipient keeps the item at its last
    // version.
    disable(&app, &by, &alice).await;
    assert_eq!(dump_table(&app, "ferret_shares").await, shares);
    assert_eq!(ids_of(&inbox(&app, &bob).await), [hex(share_id(1))]);
    let res = row(&app, &bob, share_id(1)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["blob"], json!(b64url::encode(&first.envelope)));
    enable(&app, &by, &alice).await;
    sign_in_again(&app, &mut alice).await;

    // The recipient is disabled: the share stands, but she reads nothing,
    // by her old session, her device's token or a session made after the
    // disable; it is hers again once she is enabled.
    disable(&app, &by, &bob).await;
    assert_eq!(dump_table(&app, "ferret_shares").await, shares);
    assert_eq!(dump_table(&app, "ferret_shared_rows").await, rows);
    assert_eq!(ids_of(&outgoing(&app, &alice).await), [hex(share_id(1))]);
    // A session is `unauthorized`; the device's token was revoked with it.
    let refused = |res: Res| assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    for pass in 0..2 {
        if pass == 1 {
            sign_in_again(&app, &mut bob).await;
        }
        for by in [By::Session, By::Device] {
            refused(send(&app, &bob.m, by, Method::GET, INBOX, None).await);
            refused(
                send(
                    &app,
                    &bob.m,
                    by,
                    Method::GET,
                    &rows_path(&share_id(1)),
                    None,
                )
                .await,
            );
        }
    }
    assert_eq!(dump_table(&app, "ferret_shares").await, shares);
    assert_eq!(dump_table(&app, "ferret_shared_rows").await, rows);
    enable(&app, &by, &bob).await;
    sign_in_again(&app, &mut bob).await;
    assert_eq!(ids_of(&inbox(&app, &bob).await), [hex(share_id(1))]);
    assert!(shares_ended(&app, user_of(&alice)).await.is_empty());
    assert!(shares_ended(&app, user_of(&bob)).await.is_empty());
}

// ------------------------------------------------------------------- restore

#[tokio::test]
async fn restore_pauses_every_share_and_the_recipient_drops_it() {
    let app = device_app().await;
    let mut alice = party(&app, 1).await;
    let mut bob = party(&app, 2).await;
    let mut carol = party(&app, 3).await;
    let (one, carols) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let third = write(&app, &carol, carols, None, "Carol's").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &carol, By::Session, carols, &third, &bob, share_id(3)).await;
    assert_eq!(
        inbox(&app, &bob).await["shares"].as_array().unwrap().len(),
        2
    );

    // The sweep of a restore (both `ferret backup restore` and `ferret
    // restore-epoch bump` run it) pauses every share in its transaction.
    let at = now(&app);
    let bumped = app
        .state
        .vault_db
        .with_conn(move |conn| reconcile::bump(conn, None, at))
        .await
        .expect("a bump");
    assert_eq!(bumped.swept.shares_paused, 3);
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shares WHERE paused_at IS NULL",
            vec![]
        )
        .await,
        0
    );
    for who in [&mut alice, &mut bob, &mut carol] {
        sign_in_again(&app, who).await;
    }

    // The recipients drop them: the feed is empty and every row is 404.
    assert_eq!(inbox(&app, &bob).await, json!({ "shares": [] }));
    assert_eq!(inbox(&app, &carol).await, json!({ "shares": [] }));
    for (who, share) in [(&bob, 1), (&carol, 2), (&bob, 3)] {
        assert_eq!(
            status_code(&row(&app, who, share_id(share)).await),
            (404, "not_found".into())
        );
    }
    // The sharers see each one paused.
    for (who, n) in [(&alice, 2), (&carol, 1)] {
        let list = outgoing(&app, who).await;
        let shares = list["shares"].as_array().expect("shares");
        assert_eq!(shares.len(), n);
        assert!(shares.iter().all(|s| s["paused"] == json!(true)), "{list}");
    }

    // A second sweep pauses nothing more, and keeps the time of the first.
    let paused = dump_table(&app, "ferret_shares").await;
    let at = now(&app) + 100;
    let bumped = app
        .state
        .vault_db
        .with_conn(move |conn| reconcile::bump(conn, None, at))
        .await
        .expect("a bump");
    assert_eq!(bumped.swept.shares_paused, 0);
    assert_eq!(dump_table(&app, "ferret_shares").await, paused);
}

// -------------------------------------------------------------------- resume

async fn post_resume(app: &TestApp, who: &Party, by: By, share: [u8; 16], body: &Value) -> Res {
    send(
        app,
        &who.m,
        by,
        Method::POST,
        &resume_path(&share),
        Some(body),
    )
    .await
}

/// Everything a refused resume must leave as it was.
async fn state(app: &TestApp, who: &Party, id: ItemId) -> (Vec<String>, Vec<String>, String) {
    (
        dump_table(app, "ferret_shares").await,
        dump_table(app, "ferret_shared_rows").await,
        format!("{:?}", item_row(app, who.vault_id(), id).await),
    )
}

#[tokio::test]
async fn resume_brings_a_paused_share_back_and_only_for_its_sharer() {
    for by in [By::Session, By::Device] {
        resume_by(by).await;
    }
}

async fn resume_by(by: By) {
    let app = device_app().await;
    let alice = party(&app, 1).await;
    let bob = party(&app, 2).await;
    let carol = party(&app, 3).await;
    let mut dave = party(&app, 4).await;
    let (one, two) = (item(1), item(2));
    let first = write(&app, &alice, one, None, "one").await;
    let second = write(&app, &alice, two, None, "two").await;
    share(&app, &alice, By::Session, one, &first, &bob, share_id(1)).await;
    let carols = share(&app, &alice, By::Session, one, &first, &carol, share_id(2)).await;
    share(&app, &alice, By::Session, one, &first, &dave, share_id(3)).await;
    share(&app, &alice, By::Session, two, &second, &bob, share_id(4)).await;
    exec(
        &app,
        "UPDATE ferret_shares SET paused_at = 5 WHERE item_id = ?1",
        vec![blob(one.as_bytes())],
    )
    .await;
    exec(&app, "UPDATE ferret_shared_rows SET rekey_due = 1", vec![]).await;
    assert_eq!(ids_of(&inbox(&app, &bob).await), [hex(share_id(4))]);
    let before = state(&app, &alice, one).await;

    // The body that resumes Bob's share: a re-key of the item with his share
    // (the only one that is to be active) in `reseal`.
    let good = make_rekey(&alice, one, &first, &[(&bob, share_id(1))]);
    let idem = fresh_idem();
    let body = resume_body(one, &good, 1, idem);

    // Not the sharer (the recipient, or anyone else), an unknown share, an
    // active share, or a share of another item than the body's: all 404.
    for who in [&bob, &carol] {
        let res = post_resume(&app, who, by, share_id(1), &body).await;
        assert_eq!(status_code(&res), (404, "not_found".into()), "{by:?}");
    }
    let res = post_resume(&app, &alice, by, share_id(9), &body).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));
    let of_two = make_rekey(&alice, two, &second, &[(&bob, share_id(4))]);
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(4),
        &resume_body(two, &of_two, 1, fresh_idem()),
    )
    .await;
    assert_eq!(status_code(&res), (404, "not_found".into()), "not paused");
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(1),
        &resume_body(two, &of_two, 1, fresh_idem()),
    )
    .await;
    assert_eq!(status_code(&res), (404, "not_found".into()), "another item");
    let res = send(
        &app,
        &alice.m,
        by,
        Method::POST,
        "/api/sharing/shares/not-an-id/resume",
        Some(&body),
    )
    .await;
    assert_eq!(status_code(&res), (400, "bad_request".into()));

    // The sets: the resumed share must be in `reseal`, and no other paused
    // one; an empty `reseal` is no resume at all.
    let other = make_rekey(&alice, one, &first, &[(&carol, share_id(2))]);
    let both = make_rekey(
        &alice,
        one,
        &first,
        &[(&bob, share_id(1)), (&carol, share_id(2))],
    );
    for rekey in [&other, &both] {
        let res = post_resume(
            &app,
            &alice,
            by,
            share_id(1),
            &resume_body(one, rekey, 1, fresh_idem()),
        )
        .await;
        assert_eq!(status_code(&res), (409, "shares_changed".into()));
    }
    let none = make_rekey(&alice, one, &first, &[]);
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(1),
        &resume_body(one, &none, 1, fresh_idem()),
    )
    .await;
    assert_eq!(status_code(&res), (400, "bad_request".into()));
    // A wrong `base_rev`, a bad row signature, a grant for another
    // generation.
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(1),
        &resume_body(one, &good, 3, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.json()["current_rev"], json!(1));
    let mut bad = resume_body(one, &good, 1, fresh_idem());
    bad["row_sig"] = json!(b64url::encode(&[0u8; 64]));
    let res = post_resume(&app, &alice, by, share_id(1), &bad).await;
    assert_eq!(status_code(&res), (422, "row_sig_invalid".into()));
    let mut bad = resume_body(one, &good, 1, fresh_idem());
    bad["reseal"][0]["key_generation"] = json!(2);
    let res = post_resume(&app, &alice, by, share_id(1), &bad).await;
    assert_eq!(status_code(&res), (409, "key_changed".into()));
    assert_eq!(state(&app, &alice, one).await, before);

    // The sharer resumes it: the item is re-keyed, Bob has it again under
    // the new item key, the others stay paused with their old seal.
    let seq = count(
        &app,
        "SELECT seq FROM ferret_vaults WHERE vault_id = ?1",
        vec![blob(alice.vault_id().as_bytes())],
    )
    .await;
    let res = post_resume(&app, &alice, by, share_id(1), &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.header("cache-control"), "no-store");
    assert_eq!(res.json(), json!({ "rev": 2, "seq": seq + 1 }));
    let answer = res.json();
    let bobs = inbox(&app, &bob).await;
    assert_eq!(ids_of(&bobs), [hex(share_id(1)), hex(share_id(4))]);
    let entry = bobs["shares"]
        .as_array()
        .expect("shares")
        .iter()
        .find(|s| s["share_id"] == json!(hex(share_id(1))))
        .expect("the resumed share")
        .clone();
    assert_eq!(entry["rev"], json!(2));
    assert_eq!(
        entry["ik_seal"],
        json!(b64url::encode(&good.reseal[0].ik_seal))
    );
    let res = row(&app, &bob, share_id(1)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json()["blob"],
        json!(b64url::encode(&good.item.envelope))
    );
    assert_eq!(inbox(&app, &carol).await, json!({ "shares": [] }));
    assert_eq!(
        count(
            &app,
            "SELECT COUNT(*) FROM ferret_shares \
             WHERE share_id = ?1 AND paused_at = 5 AND ik_seal = ?2",
            vec![blob(&share_id(2)), blob(&carols.ik_seal)],
        )
        .await,
        1
    );
    let list = outgoing(&app, &alice).await;
    let paused: Vec<(String, bool)> = list["shares"]
        .as_array()
        .expect("shares")
        .iter()
        .map(|s| {
            (
                s["share_id"].as_str().expect("an id").to_string(),
                s["paused"].as_bool().expect("a flag"),
            )
        })
        .collect();
    for (share, want) in [(1, false), (2, true), (3, true), (4, false)] {
        assert!(paused.contains(&(hex(share_id(share)), want)), "{paused:?}");
    }
    assert_eq!(rekey_due(&app, &alice, one).await, 0);

    // The answer was lost: the same request answers the same, and writes
    // nothing more.
    let after = state(&app, &alice, one).await;
    let res = post_resume(&app, &alice, by, share_id(1), &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), answer);
    assert_eq!(state(&app, &alice, one).await, after);

    // Dave was confirmed again under a new key: a grant to his old one is
    // `key_changed`, one to the new one resumes his share (with Bob's, which
    // is active now, sealed again).
    let current = SealedItem {
        envelope: good.item.envelope.clone(),
        tag: good.item.tag,
        rev: 2,
    };
    let stale = make_rekey(
        &alice,
        one,
        &current,
        &[(&bob, share_id(1)), (&dave, share_id(3))],
    );
    dave.rotate(&app, 2).await;
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(3),
        &resume_body(one, &stale, 2, fresh_idem()),
    )
    .await;
    assert_eq!(status_code(&res), (409, "key_changed".into()));
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(3),
        &resume_body(one, &good, 2, fresh_idem()),
    )
    .await;
    assert_eq!(
        status_code(&res),
        (409, "shares_changed".into()),
        "Bob's active share is left out"
    );
    let fresh = make_rekey(
        &alice,
        one,
        &current,
        &[(&bob, share_id(1)), (&dave, share_id(3))],
    );
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(3),
        &resume_body(one, &fresh, 2, fresh_idem()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], json!(3));
    assert_eq!(
        inbox(&app, &dave).await["shares"][0]["key_generation"],
        json!(2)
    );

    // A recipient with no keys at all (a row this server never leaves) is
    // `key_changed` too, and the sharer's list fails closed.
    let current = SealedItem {
        envelope: fresh.item.envelope.clone(),
        tag: fresh.item.tag,
        rev: 3,
    };
    let with_carol = make_rekey(
        &alice,
        one,
        &current,
        &[
            (&bob, share_id(1)),
            (&carol, share_id(2)),
            (&dave, share_id(3)),
        ],
    );
    exec(
        &app,
        "DELETE FROM ferret_user_keys WHERE account_id = ?1",
        vec![blob(carol.account().as_bytes())],
    )
    .await;
    let res = post_resume(
        &app,
        &alice,
        by,
        share_id(2),
        &resume_body(one, &with_carol, 3, fresh_idem()),
    )
    .await;
    assert_eq!(status_code(&res), (409, "key_changed".into()));
    let res = send(&app, &alice.m, By::Session, Method::GET, OUTGOING, None).await;
    assert_eq!(status_code(&res), (500, "internal".into()));
}
