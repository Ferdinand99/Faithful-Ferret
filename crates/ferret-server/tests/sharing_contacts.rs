//! Finding a recipient and keeping the contact book: `POST
//! /api/sharing/lookup` and `GET`/`PUT /api/sharing/contacts`, through the
//! real routers, with a session of the web vault and a device's token.
//!
//! Spec: Fase 1 § 4.5 (the contact book), § 8.8 (the lookup), § 8.9, § 11
//! ("Sharing": the limits, the canary of the e-mail).

mod support;

use std::sync::OnceLock;

use axum::http::{Method, StatusCode};
use ferret_server::wire::{MAX_CONTACTS_BLOB, b64url};
use serde_json::{Value, json};
use support::backup::LogBuffer;
use support::device::device_app;
use support::session::hex;
use support::sharing::{
    CONTACTS, LOOKUP, Member, cookie_req, email, keys_req, member, publish, set_active, status_code,
};
use support::{Res, TestApp, Which};

/// The log of the whole process, from the first call of any test of this
/// file on: every level, every thread (the blocking pool of the database
/// included).
fn log() -> &'static LogBuffer {
    static LOG: OnceLock<LogBuffer> = OnceLock::new();
    LOG.get_or_init(|| {
        let buffer = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
        buffer
    })
}

/// An app for these tests, with the log in place first.
async fn app() -> TestApp {
    log();
    device_app().await
}

async fn lookup_by_session(app: &TestApp, member: &Member, email: &str) -> Res {
    app.call_raw(
        Which::Vault,
        cookie_req(&member.session, Method::POST, LOOKUP)
            .json(&json!({ "email": email }))
            .build(),
    )
    .await
}

async fn lookup_by_device(app: &TestApp, member: &Member, email: &str) -> Res {
    member
        .device
        .send(
            app,
            member
                .device
                .token_req(app, Method::POST, LOOKUP)
                .json(&json!({ "email": email })),
        )
        .await
}

async fn get_contacts_by_session(app: &TestApp, member: &Member) -> Res {
    app.call_raw(
        Which::Vault,
        cookie_req(&member.session, Method::GET, CONTACTS).build(),
    )
    .await
}

async fn get_contacts_by_device(app: &TestApp, member: &Member) -> Res {
    member
        .device
        .send(app, member.device.token_req(app, Method::GET, CONTACTS))
        .await
}

fn contacts_body(base_rev: u64, blob: &[u8]) -> Value {
    json!({ "base_rev": base_rev, "blob": b64url::encode(blob) })
}

async fn put_contacts_by_session(app: &TestApp, member: &Member, body: &Value) -> Res {
    app.call_raw(
        Which::Vault,
        cookie_req(&member.session, Method::PUT, CONTACTS)
            .json(body)
            .build(),
    )
    .await
}

async fn put_contacts_by_device(app: &TestApp, member: &Member, body: &Value) -> Res {
    member
        .device
        .send(
            app,
            member
                .device
                .token_req(app, Method::PUT, CONTACTS)
                .json(body),
        )
        .await
}

/// What another account learns of `found`: its id, its e-mail and the public
/// part of its keys.
fn lookup_answer(found: &Member, n: u8, keys: &ferret_core::sharing::SealedUserKeys) -> Value {
    let public = serde_json::to_value(keys_req(keys)).expect("JSON");
    json!({
        "account_id": hex(found.client.ids.account_id.as_bytes()),
        "email": email(n),
        "keys": {
            "key_generation": public["key_generation"],
            "sign_public": public["sign_public"],
            "seal_public": public["seal_public"],
            "self_sig": public["self_sig"],
        },
    })
}

// ------------------------------------------------------------------ lookup

#[tokio::test]
async fn lookup_finds_by_exact_email_only_and_answers_404_for_unknown_disabled_and_self() {
    let app = app().await;
    let mut alice = member(&app, 1).await;
    let mut bob = member(&app, 2).await;
    let mut carol = member(&app, 3).await;
    publish(&app, &mut alice, 1).await;
    let bobs = publish(&app, &mut bob, 1).await;
    let carols = publish(&app, &mut carol, 1).await;

    // The exact address: the account, its e-mail and the public part only.
    let res = lookup_by_session(&app, &alice, &email(2)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), lookup_answer(&bob, 2, &bobs));
    assert!(!res.text().contains("keys_wrap"));
    assert_eq!(res.header("cache-control"), "no-store");
    // A device's token finds the same.
    let res = lookup_by_device(&app, &alice, &email(2)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), lookup_answer(&bob, 2, &bobs));

    // Never a prefix, a pattern, a longer or a shorter address: one 404 for
    // each, with the same body as for an unknown address.
    let unknown = lookup_by_session(&app, &alice, "nobody@example.com").await;
    assert_eq!(status_code(&unknown), (404, "not_found".into()));
    for near in [
        "client2",
        "client2@",
        "client2@example.co",
        "client2@example.comm",
        "xclient2@example.com",
        "client_@example.com",
        "client%@example.com",
        "%",
        "*",
        "client2@example.com,client3@example.com",
    ] {
        let res = lookup_by_session(&app, &alice, near).await;
        assert_eq!(
            res.status,
            StatusCode::NOT_FOUND,
            "{near:?}: {}",
            res.text()
        );
        assert_eq!(res.body, unknown.body, "{near:?}");
    }

    // The caller's own address: the same 404.
    let res = lookup_by_session(&app, &alice, &email(1)).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(res.body, unknown.body);
    let res = lookup_by_device(&app, &alice, &email(1)).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    // A disabled account: the same 404, and found again once it is enabled.
    set_active(&app, &carol.client, false).await;
    let res = lookup_by_session(&app, &alice, &email(3)).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(res.body, unknown.body);
    set_active(&app, &carol.client, true).await;
    let res = lookup_by_session(&app, &alice, &email(3)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), lookup_answer(&carol, 3, &carols));

    // An empty or an over-long address, and a field the shape does not have:
    // 400. The address is never read from the query string.
    for body in [
        json!({ "email": "" }),
        json!({ "email": format!("{}@example.com", "a".repeat(250)) }),
        json!({ "email": email(2), "prefix": true }),
        json!({}),
    ] {
        let res = app
            .call_raw(
                Which::Vault,
                cookie_req(&alice.session, Method::POST, LOOKUP)
                    .json(&body)
                    .build(),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
    }
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(
                &alice.session,
                Method::POST,
                &format!("{LOOKUP}?email={}", email(2)),
            )
            .json(&json!({}))
            .build(),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    // A body over the cap: 413.
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(&alice.session, Method::POST, LOOKUP)
                .json(&json!({ "email": "a".repeat(4096) }))
                .build(),
        )
        .await;
    assert_eq!(status_code(&res), (413, "too_large".into()));
}

#[tokio::test]
async fn lookup_says_no_sharing_keys_for_an_account_without_them() {
    let app = app().await;
    let alice = member(&app, 1).await;
    let mut dave = member(&app, 4).await;
    let res = lookup_by_session(&app, &alice, &email(4)).await;
    assert_eq!(status_code(&res), (409, "no_sharing_keys".into()));
    let res = lookup_by_device(&app, &alice, &email(4)).await;
    assert_eq!(status_code(&res), (409, "no_sharing_keys".into()));
    // A disabled account without keys is still the 404 of an unknown one.
    set_active(&app, &dave.client, false).await;
    let res = lookup_by_session(&app, &alice, &email(4)).await;
    assert_eq!(status_code(&res), (404, "not_found".into()));
    set_active(&app, &dave.client, true).await;
    // Once it has opened Ferret and made its keys, it is found.
    let daves = publish(&app, &mut dave, 1).await;
    let res = lookup_by_session(&app, &alice, &email(4)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), lookup_answer(&dave, 4, &daves));
}

#[tokio::test]
async fn lookup_is_throttled_at_20_per_minute_per_account() {
    let app = app().await;
    let alice = member(&app, 1).await;
    let bob = member(&app, 2).await;
    // Ten by the session and ten by the token: one bucket of twenty.
    for i in 0..20 {
        let res = if i % 2 == 0 {
            lookup_by_session(&app, &alice, "nobody@example.com").await
        } else {
            lookup_by_device(&app, &alice, "nobody@example.com").await
        };
        assert_eq!(
            res.status,
            StatusCode::NOT_FOUND,
            "lookup {i}: {}",
            res.text()
        );
    }
    for res in [
        lookup_by_session(&app, &alice, "nobody@example.com").await,
        lookup_by_device(&app, &alice, "nobody@example.com").await,
    ] {
        assert_eq!(status_code(&res), (429, "throttled".into()));
        let wait: u64 = res.header("retry-after").parse().expect("a wait");
        assert!((1..=60).contains(&wait), "{wait}");
    }
    // Another account has a bucket of its own.
    let res = lookup_by_session(&app, &bob, "nobody@example.com").await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_refused_lookup_is_not_counted() {
    let app = app().await;
    let alice = member(&app, 1).await;
    // Twenty lookups at the start of the window fill the bucket.
    for _ in 0..20 {
        let res = lookup_by_session(&app, &alice, "nobody@example.com").await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    }
    // Half a minute later, twenty more are refused. Were they counted, the
    // bucket would stay full until a minute after them.
    app.clock.advance(30);
    for i in 0..20 {
        let res = if i % 2 == 0 {
            lookup_by_session(&app, &alice, "nobody@example.com").await
        } else {
            lookup_by_device(&app, &alice, "nobody@example.com").await
        };
        assert_eq!(status_code(&res), (429, "throttled".into()), "lookup {i}");
    }
    // A minute after the first ones (and half a minute after the refused
    // ones), the bucket is empty again: the refusals left nothing in it.
    app.clock.advance(31);
    for _ in 0..20 {
        let res = lookup_by_device(&app, &alice, "nobody@example.com").await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    }
    let res = lookup_by_session(&app, &alice, "nobody@example.com").await;
    assert_eq!(status_code(&res), (429, "throttled".into()));
}

#[tokio::test]
async fn contacts_put_waits_its_turn_at_the_write_gate() {
    log();
    let app = support::device::device_app_builder()
        .gate(1, 0)
        .build()
        .await;
    let alice = member(&app, 1).await;
    let permit = app.state.write_gate.enter().await.expect("a free turn");
    let res = put_contacts_by_session(&app, &alice, &contacts_body(0, &[7; 64])).await;
    assert_eq!(status_code(&res), (503, "busy".into()));
    assert_ne!(res.header("retry-after"), "");
    let res = get_contacts_by_session(&app, &alice).await;
    assert_eq!(res.json(), json!({ "rev": 0 }), "nothing was stored");
    drop(permit);
    let res = put_contacts_by_device(&app, &alice, &contacts_body(0, &[7; 64])).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 1 }));
}

#[tokio::test]
async fn the_email_never_reaches_the_log() {
    const CANARY: &str = "canary-lookup-7f3a";
    let app = app().await;
    let alice = member(&app, 1).await;
    let mut bob = member(&app, 2).await;
    let carol = member(&app, 3).await;
    publish(&app, &mut bob, 1).await;
    // Bob's address carries the canary; Carol's too, and she has no keys.
    let rename = |user_id: i64, name: String| {
        app.state.vault_db.with_conn(move |conn| {
            conn.execute(
                "UPDATE users SET username = ?1 WHERE id = ?2",
                rusqlite::params![name, user_id],
            )?;
            Ok(())
        })
    };
    let found = format!("{CANARY}-found@example.com");
    let no_keys = format!("{CANARY}-nokeys@example.com");
    rename(bob.client.ids.user_id, found.clone())
        .await
        .expect("rename");
    rename(carol.client.ids.user_id, no_keys.clone())
        .await
        .expect("rename");

    let unknown = format!("{CANARY}-unknown@example.com");
    let long = format!("{CANARY}-{}@example.com", "x".repeat(300));
    assert_eq!(
        lookup_by_session(&app, &alice, &found).await.status,
        StatusCode::OK
    );
    assert_eq!(
        lookup_by_device(&app, &alice, &no_keys).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        lookup_by_session(&app, &alice, &unknown).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        lookup_by_session(&app, &alice, &long).await.status,
        StatusCode::BAD_REQUEST
    );
    // A name with a control character is no sign-in name.
    assert_eq!(
        lookup_by_session(&app, &alice, &format!("{CANARY}\u{7}@example.com"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // Throttled lookups carry the canary too.
    for _ in 0..25 {
        lookup_by_device(&app, &alice, &unknown).await;
    }
    let throttled = lookup_by_session(&app, &alice, &found).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    // The canary in an unknown field of a request the route refuses.
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(&alice.session, Method::POST, LOOKUP)
                .json(&json!({ "email": found, "extra": CANARY }))
                .build(),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    let text = log().text();
    // An empty log proves nothing: the lookups left their lines.
    assert!(text.contains("sharing lookup"), "the lookups were logged");
    assert!(text.contains("found"));
    assert!(text.contains("throttled"));
    for piece in [CANARY, "canary-lookup", "-found@", "-nokeys@", "-unknown@"] {
        assert!(!text.contains(piece), "{piece:?} is in the log");
    }
}

// ---------------------------------------------------------------- contacts

#[tokio::test]
async fn contacts_put_is_base_rev_checked_and_capped_at_65536_bytes() {
    let app = app().await;
    let alice = member(&app, 1).await;
    let bob = member(&app, 2).await;

    // No book: rev 0 and no blob.
    let res = get_contacts_by_session(&app, &alice).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 0 }));

    // A first book must build on 0.
    let res = put_contacts_by_session(&app, &alice, &contacts_body(1, b"book one")).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json(), json!({ "current_rev": 0 }));
    assert_eq!(res.header("cache-control"), "no-store");
    let res = put_contacts_by_session(&app, &alice, &contacts_body(0, b"book one")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 1 }));
    let res = get_contacts_by_session(&app, &alice).await;
    assert_eq!(
        res.json(),
        json!({ "rev": 1, "blob": b64url::encode(b"book one") })
    );

    // Building on an older revision again: 409 with the stored one, and the
    // book stays.
    let res = put_contacts_by_session(&app, &alice, &contacts_body(0, b"book two")).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.json(), json!({ "current_rev": 1 }));
    let res = put_contacts_by_session(&app, &alice, &contacts_body(7, b"book two")).await;
    assert_eq!(res.json(), json!({ "current_rev": 1 }));

    // The largest book: 65 536 bytes, at base_rev + 1.
    let largest = vec![0xa5u8; MAX_CONTACTS_BLOB];
    let res = put_contacts_by_session(&app, &alice, &contacts_body(1, &largest)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 2 }));
    // One byte more: 413, and nothing changes.
    let larger = vec![0xa5u8; MAX_CONTACTS_BLOB + 1];
    let res = put_contacts_by_session(&app, &alice, &contacts_body(2, &larger)).await;
    assert_eq!(status_code(&res), (413, "too_large".into()));
    // A body far over the route's cap: 413 before it is decoded.
    let huge = vec![0x5au8; 4 * MAX_CONTACTS_BLOB];
    let res = put_contacts_by_session(&app, &alice, &contacts_body(2, &huge)).await;
    assert_eq!(status_code(&res), (413, "too_large".into()));
    // An empty book, a blob that is not base64url, an unknown field: 400.
    for body in [
        contacts_body(2, b""),
        json!({ "base_rev": 2, "blob": "not base64url!" }),
        json!({ "base_rev": 2, "blob": b64url::encode(b"x"), "rev": 3 }),
        json!({ "base_rev": -1, "blob": b64url::encode(b"x") }),
        json!({ "base_rev": 9_007_199_254_740_991_u64, "blob": b64url::encode(b"x") }),
    ] {
        let res = put_contacts_by_session(&app, &alice, &body).await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
    }
    let res = get_contacts_by_session(&app, &alice).await;
    let book = res.json();
    assert_eq!(book["rev"], 2);
    assert_eq!(
        b64url::decode(book["blob"].as_str().expect("a blob")).expect("base64url"),
        largest
    );

    // Each account has a book of its own.
    let res = get_contacts_by_session(&app, &bob).await;
    assert_eq!(res.json(), json!({ "rev": 0 }));
    let res = put_contacts_by_session(&app, &bob, &contacts_body(0, b"bob's")).await;
    assert_eq!(res.json(), json!({ "rev": 1 }));
    assert_eq!(get_contacts_by_session(&app, &alice).await.json()["rev"], 2);
}

#[tokio::test]
async fn a_token_reads_and_writes_contacts_at_base_rev_plus_one() {
    let app = app().await;
    let alice = member(&app, 1).await;

    let res = get_contacts_by_device(&app, &alice).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 0 }));

    let res = put_contacts_by_device(&app, &alice, &contacts_body(0, b"from the device")).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 1 }));
    assert_eq!(res.header("cache-control"), "no-store");
    // The web vault reads what the device wrote, and builds on it.
    let res = get_contacts_by_session(&app, &alice).await;
    assert_eq!(
        res.json(),
        json!({ "rev": 1, "blob": b64url::encode(b"from the device") })
    );
    let res = put_contacts_by_session(&app, &alice, &contacts_body(1, b"from the vault")).await;
    assert_eq!(res.json(), json!({ "rev": 2 }));
    // A device that built on the old revision is told the new one.
    let res = put_contacts_by_device(&app, &alice, &contacts_body(1, b"stale")).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.json(), json!({ "current_rev": 2 }));
    let res = put_contacts_by_device(&app, &alice, &contacts_body(2, b"merged")).await;
    assert_eq!(res.json(), json!({ "rev": 3 }));
    let res = get_contacts_by_device(&app, &alice).await;
    assert_eq!(
        res.json(),
        json!({ "rev": 3, "blob": b64url::encode(b"merged") })
    );
}
