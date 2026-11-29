//! The account's own user keys: `GET` and `PUT /api/sharing/keys/self`, the
//! signed operation `user-keys.put`, the challenge of a device's token, and
//! the checks every sharing route shares (`Ferret-Protocol`, `no-store`).
//! Driven through the real routers, with accounts made by the client of
//! `ferret-core`, a full session of the web vault and a device that signed in
//! for tokens.
//!
//! Spec: Fase 1 § 4.5, § 4.6 (`user-keys.put`, the challenge row), § 8.2
//! ("Device tokens and sharing"), § 8.9.

mod support;

use axum::http::{Method, StatusCode};
use ferret_server::auth::session::Origin;
use ferret_server::sharing::keys::BODY_LIMIT;
use ferret_server_auth::SessionScope;
use serde_json::{Value, json};
use support::device::device_app;
use support::session::{issue, set_reauth_at};
use support::sharing::{
    CHALLENGE, CONTACTS, KEYS, LOOKUP, Member, bytes_of, cookie_req, device_nonce, keys_req,
    member, new_keys, proof, put_keys_by_device, put_keys_by_session, session_nonce, signed,
    status_code,
};
use support::{Req, Res, TestApp, Which};

async fn get_keys_by_session(app: &TestApp, member: &Member) -> Res {
    app.call_raw(
        Which::Vault,
        cookie_req(&member.session, Method::GET, KEYS).build(),
    )
    .await
}

async fn get_keys_by_device(app: &TestApp, member: &Member) -> Res {
    member
        .device
        .send(app, member.device.token_req(app, Method::GET, KEYS))
        .await
}

/// The stored keys of `member`, as its session reads them, or `None`.
async fn stored(app: &TestApp, member: &Member) -> Option<Value> {
    let res = get_keys_by_session(app, member).await;
    match res.status {
        StatusCode::OK => Some(res.json()),
        StatusCode::NOT_FOUND => None,
        other => panic!("{other}: {}", res.text()),
    }
}

/// The body of `sealed` as JSON, to change a field of.
fn json_of(body: &impl serde::Serialize) -> Value {
    serde_json::to_value(body).expect("JSON")
}

#[tokio::test]
async fn keys_self_is_404_then_201_then_409_and_a_token_can_read_them() {
    let app = device_app().await;
    let mut alice = member(&app, 1).await;

    // No keys yet: the same 404 for the session and the token.
    let none = get_keys_by_session(&app, &alice).await;
    assert_eq!(status_code(&none), (404, "not_found".into()));
    let none = get_keys_by_device(&app, &alice).await;
    assert_eq!(status_code(&none), (404, "not_found".into()));

    // The first keys: 201 with no body, and both read them back whole.
    let first = new_keys(&mut alice.client, 1);
    let body = bytes_of(&keys_req(&first));
    let res = put_keys_by_session(&app, &alice, body.clone()).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert!(res.body.is_empty());
    let want = json_of(&keys_req(&first));
    assert_eq!(stored(&app, &alice).await, Some(want.clone()));
    let by_token = get_keys_by_device(&app, &alice).await;
    assert_eq!(by_token.status, StatusCode::OK, "{}", by_token.text());
    assert_eq!(by_token.json(), want);

    // The same upload again, and other keys at the same generation: 409,
    // and nothing changes.
    let res = put_keys_by_session(&app, &alice, body).await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    let other = new_keys(&mut alice.client, 1);
    let res = put_keys_by_session(&app, &alice, bytes_of(&keys_req(&other))).await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    assert_eq!(stored(&app, &alice).await, Some(want));

    // A rotation from the device: 200, and the new keys are the stored ones.
    let second = new_keys(&mut alice.client, 2);
    let res = put_keys_by_device(&app, &alice, bytes_of(&keys_req(&second))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.body.is_empty());
    let rotated = json_of(&keys_req(&second));
    assert_eq!(stored(&app, &alice).await, Some(rotated.clone()));

    // Back to a lower generation, or the same one again: 409.
    let older = new_keys(&mut alice.client, 1);
    let res = put_keys_by_device(&app, &alice, bytes_of(&keys_req(&older))).await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    let res = put_keys_by_session(&app, &alice, bytes_of(&keys_req(&second))).await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    assert_eq!(stored(&app, &alice).await, Some(rotated));

    // A forward rotation jumps any number of generations.
    let far = new_keys(&mut alice.client, 9);
    let res = put_keys_by_session(&app, &alice, bytes_of(&keys_req(&far))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // The first keys of another account may start above 1 (a device that
    // rotates forward after a restore that took them away).
    let mut bob = member(&app, 2).await;
    let first_at_5 = new_keys(&mut bob.client, 5);
    let res = put_keys_by_device(&app, &bob, bytes_of(&keys_req(&first_at_5))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(
        stored(&app, &bob).await,
        Some(json_of(&keys_req(&first_at_5)))
    );
    // Each account reads its own keys only.
    assert_eq!(stored(&app, &alice).await, Some(json_of(&keys_req(&far))));
}

#[tokio::test]
async fn put_keys_needs_an_sk_a_proof_and_a_full_session() {
    let app = device_app().await;
    let mut alice = member(&app, 1).await;
    let mut bob = member(&app, 2).await;
    let keys = new_keys(&mut alice.client, 1);
    let body = bytes_of(&keys_req(&keys));

    // Neither a session nor a token: 401, before anything else.
    let res = app
        .call_raw(
            Which::Vault,
            Req::put(KEYS)
                .page_fetch(Which::Vault)
                .header("x-forwarded-proto", "https")
                .json(&json!({}))
                .build(),
        )
        .await;
    assert_eq!(status_code(&res), (401, "unauthorized".into()));

    // No proof headers, or only the nonce: 400, and the nonce is not spent.
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(&alice.session, Method::PUT, KEYS)
                .json(&json_of(&keys_req(&keys)))
                .build(),
        )
        .await;
    assert_eq!(status_code(&res), (400, "malformed_nonce".into()));
    let nonce = session_nonce(&app, &alice.session).await;
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(&alice.session, Method::PUT, KEYS)
                .header("ferret-nonce", &ferret_server::wire::b64url::encode(&nonce))
                .json(&json_of(&keys_req(&keys)))
                .build(),
        )
        .await;
    assert_eq!(status_code(&res), (400, "malformed_proof".into()));

    // A body over the cap: 413, and the nonce is still there.
    let padded = format!(
        "{}{}",
        " ".repeat(BODY_LIMIT),
        String::from_utf8(body.clone()).expect("UTF-8")
    )
    .into_bytes();
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                cookie_req(&alice.session, Method::PUT, KEYS),
                &nonce,
                &proof(&alice.client, &nonce, &padded),
                padded,
            ),
        )
        .await;
    assert_eq!(status_code(&res), (413, "too_large".into()));

    // A proof over other bytes: 401 denied, and that nonce is gone.
    let wrong = proof(&alice.client, &nonce, b"{}");
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                cookie_req(&alice.session, Method::PUT, KEYS),
                &nonce,
                &wrong,
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "denied".into()));
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                cookie_req(&alice.session, Method::PUT, KEYS),
                &nonce,
                &proof(&alice.client, &nonce, &body),
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "denied".into()), "a spent nonce");

    // A proof by another account's `sk_a`: 401 denied.
    let nonce = session_nonce(&app, &alice.session).await;
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                cookie_req(&alice.session, Method::PUT, KEYS),
                &nonce,
                &proof(&bob.client, &nonce, &body),
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "denied".into()));

    // A session's nonce with the device's token, and the device's nonce with
    // the session: each is bound to where it was issued, 401 denied.
    let nonce = session_nonce(&app, &alice.session).await;
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                alice.device.token_req(&app, Method::PUT, KEYS),
                &nonce,
                &proof(&alice.client, &nonce, &body),
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "denied".into()));
    let nonce = device_nonce(&app, &alice.device).await;
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                cookie_req(&alice.session, Method::PUT, KEYS),
                &nonce,
                &proof(&alice.client, &nonce, &body),
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "denied".into()));
    // Another device's nonce does not count for this one either.
    let nonce = device_nonce(&app, &bob.device).await;
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                alice.device.token_req(&app, Method::PUT, KEYS),
                &nonce,
                &proof(&alice.client, &nonce, &body),
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "denied".into()));

    // A reset session gets a nonce (for its recovery) but never reaches the
    // upload: 401 unauthorized, and nothing is stored.
    let reset = issue(
        &app,
        alice.client.ids.user_id,
        Origin::Vault,
        SessionScope::AccountReset,
        9,
    )
    .await;
    let nonce = session_nonce(&app, &reset).await;
    let res = app
        .call_raw(
            Which::Vault,
            signed(
                cookie_req(&reset, Method::PUT, KEYS),
                &nonce,
                &proof(&alice.client, &nonce, &body),
                body.clone(),
            ),
        )
        .await;
    assert_eq!(status_code(&res), (401, "unauthorized".into()));
    assert_eq!(stored(&app, &alice).await, None);

    // A full session that never proved the master password again needs
    // nothing more: the upload is not a sensitive operation.
    set_reauth_at(&app, alice.session.sid, None).await;
    let res = put_keys_by_session(&app, &alice, body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    // And a device that has only its token publishes too.
    let bobs = new_keys(&mut bob.client, 1);
    let res = put_keys_by_device(&app, &bob, bytes_of(&keys_req(&bobs))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
}

#[tokio::test]
async fn the_nonce_survives_a_400_and_a_413_for_a_session_and_a_device() {
    let app = device_app().await;
    let mut alice = member(&app, 1).await;
    for by_device in [false, true] {
        let keys = new_keys(&mut alice.client, if by_device { 2 } else { 1 });
        let body = bytes_of(&keys_req(&keys));
        let nonce = if by_device {
            device_nonce(&app, &alice.device).await
        } else {
            session_nonce(&app, &alice.session).await
        };
        let req = |method: Method| {
            if by_device {
                alice.device.token_req(&app, method, KEYS)
            } else {
                cookie_req(&alice.session, method, KEYS)
            }
        };
        // The nonce without a proof: 400.
        let res = app
            .call_raw(
                Which::Vault,
                req(Method::PUT)
                    .header("ferret-nonce", &ferret_server::wire::b64url::encode(&nonce))
                    .json(&json_of(&keys_req(&keys)))
                    .build(),
            )
            .await;
        assert_eq!(status_code(&res), (400, "malformed_proof".into()));
        // A body over the cap with a good proof of it: 413.
        let padded = format!(
            "{}{}",
            " ".repeat(BODY_LIMIT),
            String::from_utf8(body.clone()).expect("UTF-8")
        )
        .into_bytes();
        let res = app
            .call_raw(
                Which::Vault,
                signed(
                    req(Method::PUT),
                    &nonce,
                    &proof(&alice.client, &nonce, &padded),
                    padded,
                ),
            )
            .await;
        assert_eq!(status_code(&res), (413, "too_large".into()));
        // The same nonce with the right proof still counts.
        let res = app
            .call_raw(
                Which::Vault,
                signed(
                    req(Method::PUT),
                    &nonce,
                    &proof(&alice.client, &nonce, &body),
                    body.clone(),
                ),
            )
            .await;
        let wanted = if by_device {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        };
        assert_eq!(res.status, wanted, "{}", res.text());
        // And only once.
        let res = app
            .call_raw(
                Which::Vault,
                signed(
                    req(Method::PUT),
                    &nonce,
                    &proof(&alice.client, &nonce, &body),
                    body,
                ),
            )
            .await;
        assert_eq!(status_code(&res), (401, "denied".into()));
    }
}

#[tokio::test]
async fn put_keys_refuses_a_bad_self_signature_a_wrong_epoch_or_a_generation_not_higher() {
    let app = device_app().await;
    let mut alice = member(&app, 1).await;
    let mut bob = member(&app, 2).await;
    let keys = new_keys(&mut alice.client, 1);
    let good = json_of(&keys_req(&keys));

    let mut cases: Vec<(&str, Value)> = Vec::new();
    // A self-signature with one bit changed.
    let mut sig = keys.public.self_sig;
    sig[5] ^= 1;
    let mut bad = good.clone();
    bad["self_sig"] = json!(ferret_server::wire::b64url::encode(&sig));
    cases.push(("self_sig", bad));
    // Another seal key under the same signature.
    let other = new_keys(&mut alice.client, 1);
    let mut bad = good.clone();
    bad["seal_public"] = json!(ferret_server::wire::b64url::encode(
        &other.public.seal_public
    ));
    cases.push(("seal_public", bad));
    // Keys that another account signed for itself.
    let bobs = new_keys(&mut bob.client, 1);
    cases.push(("another account's keys", json_of(&keys_req(&bobs))));
    // An epoch that is not the vault's.
    let mut bad = good.clone();
    bad["vk_epoch"] = json!(keys.vk_epoch + 1);
    cases.push(("vk_epoch", bad));
    // A generation outside 1 to 2^32 - 1, and fields of the wrong size.
    for generation in [json!(0), json!(4_294_967_296_u64)] {
        let mut bad = good.clone();
        bad["key_generation"] = generation;
        cases.push(("key_generation", bad));
    }
    for (field, len) in [
        ("sign_public", 31),
        ("seal_public", 33),
        ("self_sig", 63),
        ("keys_wrap", 103),
    ] {
        let mut bad = good.clone();
        bad[field] = json!(ferret_server::wire::b64url::encode(&vec![7u8; len]));
        cases.push((field, bad));
    }

    for (what, body) in cases {
        let res = put_keys_by_session(&app, &alice, bytes_of(&body)).await;
        assert_eq!(
            status_code(&res),
            (422, "user_keys_invalid".into()),
            "{what}: {}",
            res.text()
        );
    }
    // A field the shape does not have: 400.
    let mut extra = good.clone();
    extra["seed_s"] = json!("AAAA");
    let res = put_keys_by_session(&app, &alice, bytes_of(&extra)).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(stored(&app, &alice).await, None, "nothing was stored");

    // The good keys go in, and a generation that is not higher is 409.
    let res = put_keys_by_session(&app, &alice, bytes_of(&good)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let same_generation = new_keys(&mut alice.client, 1);
    let res = put_keys_by_device(&app, &alice, bytes_of(&keys_req(&same_generation))).await;
    assert_eq!(status_code(&res), (409, "conflict".into()));
    assert_eq!(stored(&app, &alice).await, Some(good));
}

#[tokio::test]
async fn a_device_token_gets_a_nonce_bound_to_the_device_30_times_a_minute() {
    let app = device_app().await;
    let alice = member(&app, 1).await;
    for _ in 0..30 {
        device_nonce(&app, &alice.device).await;
    }
    let res = alice
        .device
        .send(&app, alice.device.token_req(&app, Method::POST, CHALLENGE))
        .await;
    assert_eq!(status_code(&res), (429, "throttled".into()));
    assert!(!res.header("retry-after").is_empty());
    // The session of the same account has a limit of its own.
    session_nonce(&app, &alice.session).await;
    // A minute later the device asks again.
    app.clock.advance(60);
    device_nonce(&app, &alice.device).await;

    // A token together with a cookie is no caller.
    let res = app
        .call_raw(
            Which::Vault,
            alice
                .device
                .token_req(&app, Method::POST, CHALLENGE)
                .header("cookie", &alice.session.jar.header().expect("a cookie"))
                .build(),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
}

#[tokio::test]
async fn every_sharing_route_answers_no_store_and_needs_ferret_protocol() {
    let app = device_app().await;
    let alice = member(&app, 1).await;
    let routes = [
        (Method::GET, KEYS),
        (Method::PUT, KEYS),
        (Method::POST, LOOKUP),
        (Method::GET, CONTACTS),
        (Method::PUT, CONTACTS),
    ];
    for (method, path) in &routes {
        let with_body = |req: Req| {
            if *method == Method::GET {
                req
            } else {
                req.json(&json!({}))
            }
        };
        // A session without the header, a `GET` too.
        let req = Req::new(method.clone(), path)
            .header("origin", support::VAULT_URL)
            .header("x-forwarded-proto", "https")
            .header("cookie", &alice.session.jar.header().expect("a cookie"));
        let res = app.call_raw(Which::Vault, with_body(req).build()).await;
        assert_eq!(
            status_code(&res),
            (400, "protocol_header_missing".into()),
            "{method} {path}"
        );
        assert_eq!(res.header("cache-control"), "no-store", "{method} {path}");
        // A token without the header.
        let token = alice.device.token_req(&app, method.clone(), path);
        let mut request = with_body(token).build();
        request.headers_mut().remove("ferret-protocol");
        let res = app.call_raw(Which::Vault, request).await;
        assert_eq!(
            status_code(&res),
            (400, "protocol_header_missing".into()),
            "{method} {path} with a token"
        );
        // A session whose browser says the request is from another site.
        let req =
            cookie_req(&alice.session, method.clone(), path).header("sec-fetch-site", "cross-site");
        let res = app.call_raw(Which::Vault, with_body(req).build()).await;
        assert_eq!(
            status_code(&res),
            (403, "forbidden_origin".into()),
            "{method} {path}"
        );
        // With the header, every answer is `no-store`, the session's and the
        // token's, success or not.
        let req = cookie_req(&alice.session, method.clone(), path);
        let res = app.call_raw(Which::Vault, with_body(req).build()).await;
        assert_eq!(res.header("cache-control"), "no-store", "{method} {path}");
        let token = alice.device.token_req(&app, method.clone(), path);
        let res = alice.device.send(&app, with_body(token)).await;
        assert_eq!(res.header("cache-control"), "no-store", "{method} {path}");
        assert_ne!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{method} {path} takes a token: {}",
            res.text()
        );
    }
    // The routes exist: an answer of the route itself, not the listener's 404.
    let res = app
        .call_raw(
            Which::Vault,
            cookie_req(&alice.session, Method::GET, CONTACTS).build(),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({"rev": 0}));
    assert_eq!(res.header("cache-control"), "no-store");
}
