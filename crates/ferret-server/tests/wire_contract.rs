//! The wire contract: the JSON shapes of the server API, as the fixtures in
//! `tests/fixtures/wire/` write them, and the inputs in `invalid.json` that
//! must be refused. `web/test/unit/wire.test.mjs` reads the same files.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use ferret_server::error::ApiError;
use ferret_server::wire::{
    self, BatchOpForm, BatchOpJson, BatchReq, BatchRes, BatchResultJson, CHECKPOINT_ENTRY_LEN,
    ChallengeRes, ChangeJson, ChangesRes, CheckpointHeadJson, CheckpointJson, CheckpointPutReq,
    CheckpointPutRes, CheckpointStaleRes, ConflictRes, ERROR_CODES, ErrorRes, HandoffRedeemReq,
    HandoffRedeemRes, HandoffReq, HandoffRes, ImportWindowReq, ImportWindowRes, ItemsRes,
    LoginFinishReq, LoginFinishRes, LoginPurposeJson, LoginStartReq, LoginStartRes,
    MAX_BATCH_BYTES, MAX_BATCH_OPS, MAX_CHECKPOINT_ENTRIES, MAX_SIGNED_BODY, MethodsRes, NONCE_LEN,
    PASSWORD_WRAP_LEN, PROOF_LEN, PasswordPutReq, PasswordPutRes, PutItemForm, PutItemReq,
    PutItemRes, RECOVERY_WRAP_LEN, RecoverReq, RecoverRes, RecoveryPutReq, RecoveryPutRes,
    RecoveryRes, RedeemReq, RedeemRes, RegisterFinishReq, RegisterFinishRes, RegisterStartReq,
    RegisterStartRes, ReregisterStartReq, ReregisterStartRes, RestoreEpochChangedRes,
    RestoreRowsRes, SESSION_SCOPES, SealedRowJson, SessionRes, SyncEventJson, WireError, WrapJson,
    b64url, hex16, parse_handoff_code, refusal_code,
};
use ferret_server::wire::{
    ACCESS_TOKEN_SECS, DeviceJson, DeviceKindJson, DeviceLoginFinishReq, DeviceLoginFinishRes,
    DevicesRes, LoginFinishBody, MAX_DEVICE_LIST, MAX_DEVICES, PLATFORMS, PlatformJson,
    RevokeAllRes, TOKEN_CHARS, TokenJson, TokenRefreshReq, TokenRes, TokenRevokeReq, TokenTypeJson,
};
use ferret_server::wire::{
    AccountEventJson, AccountEventsRes, ActorJson, INVITE_CHARS, InviteCheckReq, InviteCheckRes,
    InviteToken, MAX_ACTOR_NAME, MAX_EVENTS_PAGE,
};
use ferret_server::wire::{
    ContactsPutReq, ContactsPutRes, ContactsRes, CurrentRevRes, IK_COMMIT_LEN, IK_SEAL_LEN,
    InboxRes, KEYS_WRAP_LEN, LookupReq, LookupRes, MAX_CONTACTS_BLOB, MAX_EMAIL_BYTES,
    MAX_KEY_GENERATION, MAX_OUTGOING_ITEMS, MAX_RECIPIENTS_PER_ITEM, MAX_SHARES_IN, MAX_SHARES_OUT,
    OutgoingRes, ROW_UNSIGNED, ResealJson, ResumeReq, RowSigReq, RowUnsignedRes, SIGNATURE_LEN,
    ShareCreateReq, ShareCreateRes, SharedRowRes, StopReq, StopRes, UserKeysJson, UserKeysPutReq,
    UserKeysSelfRes,
};
use ferret_server_auth::{AuthError, DenyReason, Malformed, SessionScope};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wire")
}

fn read(name: &str) -> String {
    fs::read_to_string(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn parse<T: DeserializeOwned>(name: &str) -> T {
    serde_json::from_str(&read(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn json_of(name: &str) -> Value {
    serde_json::from_str(&read(name)).unwrap()
}

/// Files in the directory that are not fixtures of one shape.
const NOT_SHAPES: &[&str] = &[
    "headers.json",
    "generate.mjs",
    "error_codes.json",
    "error_statuses.json",
    "invalid.json",
    "dpop_jwk.json",
];

/// The shape of a fixture file: the name before the first dot, for a
/// `<shape>.device.json` the device form `<shape>_device`, and for a
/// `<shape>.invite.json` the form with an invitation `<shape>_invite`.
fn shape_of(name: &str) -> String {
    let mut parts = name.split('.');
    let shape = parts.next().unwrap();
    match parts.next() {
        Some(variant @ ("device" | "invite")) => format!("{shape}_{variant}"),
        _ => shape.to_string(),
    }
}

/// All fixture files: (file name, shape name before the first dot).
fn fixtures() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fs::read_dir(dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !NOT_SHAPES.contains(&name.as_str()))
        .map(|name| {
            let shape = shape_of(&name);
            (name, shape)
        })
        .collect();
    out.sort();
    out
}

/// Reads `text` as `T` and writes it back.
fn through<T: DeserializeOwned + Serialize>(text: &str) -> Result<String, serde_json::Error> {
    serde_json::to_string(&serde_json::from_str::<T>(text)?)
}

/// Reads and writes `text` as the shape `shape`.
fn round_trip(shape: &str, text: &str) -> Result<String, serde_json::Error> {
    match shape {
        "sealed_row" => through::<SealedRowJson>(text),
        "wrap" => through::<WrapJson>(text),
        "checkpoint" => through::<CheckpointJson>(text),
        "checkpoint_head" => through::<CheckpointHeadJson>(text),
        "register_start_req" => through::<RegisterStartReq>(text),
        "register_start_res" => through::<RegisterStartRes>(text),
        "register_finish_req" => through::<RegisterFinishReq>(text),
        "register_finish_res" => through::<RegisterFinishRes>(text),
        "login_start_req" => through::<LoginStartReq>(text),
        "login_start_res" => through::<LoginStartRes>(text),
        "login_finish_req" => through::<LoginFinishReq>(text),
        "login_finish_res" => through::<LoginFinishRes>(text),
        "handoff_req" => through::<HandoffReq>(text),
        "handoff_res" => through::<HandoffRes>(text),
        "handoff_redeem_req" => through::<HandoffRedeemReq>(text),
        "handoff_redeem_res" => through::<HandoffRedeemRes>(text),
        "session_res" => through::<SessionRes>(text),
        "methods_res" => through::<MethodsRes>(text),
        "change" => through::<ChangeJson>(text),
        "changes_res" => through::<ChangesRes>(text),
        "put_item_req" => through::<PutItemReq>(text),
        "put_item_res" => through::<PutItemRes>(text),
        "conflict_res" => through::<ConflictRes>(text),
        "error_res" => through::<ErrorRes>(text),
        "batch_req" => through::<BatchReq>(text),
        "batch_res" => through::<BatchRes>(text),
        "checkpoint_put_req" => through::<CheckpointPutReq>(text),
        "checkpoint_put_res" => through::<CheckpointPutRes>(text),
        "checkpoint_stale_res" => through::<CheckpointStaleRes>(text),
        "restore_epoch_changed_res" => through::<RestoreEpochChangedRes>(text),
        "restore_rows_res" => through::<RestoreRowsRes>(text),
        "items_res" => through::<ItemsRes>(text),
        "sync_event" => through::<SyncEventJson>(text),
        "batch_req_import" => through::<BatchReq>(text),
        "challenge_res" => through::<ChallengeRes>(text),
        "reregister_start_req" => through::<ReregisterStartReq>(text),
        "reregister_start_res" => through::<ReregisterStartRes>(text),
        "password_put_req" => through::<PasswordPutReq>(text),
        "password_put_res" => through::<PasswordPutRes>(text),
        "recovery_put_res" => through::<RecoveryPutRes>(text),
        "recovery_put_req" => through::<RecoveryPutReq>(text),
        "recovery_res" => through::<RecoveryRes>(text),
        "recover_req" => through::<RecoverReq>(text),
        "recover_res" => through::<RecoverRes>(text),
        "redeem_req" => through::<RedeemReq>(text),
        "redeem_res" => through::<RedeemRes>(text),
        "import_window_req" => through::<ImportWindowReq>(text),
        "import_window_res" => through::<ImportWindowRes>(text),
        "login_finish_req_device" => through::<DeviceLoginFinishReq>(text),
        "login_finish_res_device" => through::<DeviceLoginFinishRes>(text),
        "token_refresh_req" => through::<TokenRefreshReq>(text),
        "token_res" => through::<TokenRes>(text),
        "token_revoke_req" => through::<TokenRevokeReq>(text),
        "devices_res" => through::<DevicesRes>(text),
        "revoke_all_res" => through::<RevokeAllRes>(text),
        "register_start_req_invite" => through::<RegisterStartReq>(text),
        "invite_check_req" => through::<InviteCheckReq>(text),
        "invite_check_res" => through::<InviteCheckRes>(text),
        "account_events_res" => through::<AccountEventsRes>(text),
        "user_keys_self_res" => through::<UserKeysSelfRes>(text),
        "user_keys_put_req" => through::<UserKeysPutReq>(text),
        "lookup_req" => through::<LookupReq>(text),
        "lookup_res" => through::<LookupRes>(text),
        "contacts_res" => through::<ContactsRes>(text),
        "contacts_put_req" => through::<ContactsPutReq>(text),
        "contacts_put_res" => through::<ContactsPutRes>(text),
        "current_rev_res" => through::<CurrentRevRes>(text),
        "share_create_req" => through::<ShareCreateReq>(text),
        "share_create_res" => through::<ShareCreateRes>(text),
        "outgoing_res" => through::<OutgoingRes>(text),
        "inbox_res" => through::<InboxRes>(text),
        "shared_row_res" => through::<SharedRowRes>(text),
        "row_unsigned_res" => through::<RowUnsignedRes>(text),
        "stop_req" => through::<StopReq>(text),
        "resume_req" => through::<ResumeReq>(text),
        "stop_res" => through::<StopRes>(text),
        "row_sig_req" => through::<RowSigReq>(text),
        other => panic!("no shape for the fixture kind {other}"),
    }
}

const SHAPES: &[&str] = &[
    "sealed_row",
    "wrap",
    "checkpoint",
    "checkpoint_head",
    "register_start_req",
    "register_start_res",
    "register_finish_req",
    "register_finish_res",
    "login_start_req",
    "login_start_res",
    "login_finish_req",
    "login_finish_res",
    "handoff_req",
    "handoff_res",
    "handoff_redeem_req",
    "handoff_redeem_res",
    "session_res",
    "methods_res",
    "change",
    "changes_res",
    "put_item_req",
    "put_item_res",
    "conflict_res",
    "error_res",
    "batch_req",
    "batch_res",
    "checkpoint_put_req",
    "checkpoint_put_res",
    "checkpoint_stale_res",
    "restore_epoch_changed_res",
    "restore_rows_res",
    "items_res",
    "sync_event",
    "batch_req_import",
    "challenge_res",
    "reregister_start_req",
    "reregister_start_res",
    "password_put_req",
    "password_put_res",
    "recovery_put_req",
    "recovery_put_res",
    "recovery_res",
    "recover_req",
    "recover_res",
    "redeem_req",
    "redeem_res",
    "import_window_req",
    "import_window_res",
    "login_finish_req_device",
    "login_finish_res_device",
    "token_refresh_req",
    "token_res",
    "token_revoke_req",
    "devices_res",
    "revoke_all_res",
    "register_start_req_invite",
    "invite_check_req",
    "invite_check_res",
    "account_events_res",
    "user_keys_self_res",
    "user_keys_put_req",
    "lookup_req",
    "lookup_res",
    "contacts_res",
    "contacts_put_req",
    "contacts_put_res",
    "current_rev_res",
    "share_create_req",
    "share_create_res",
    "outgoing_res",
    "inbox_res",
    "shared_row_res",
    "row_unsigned_res",
    "stop_req",
    "resume_req",
    "stop_res",
    "row_sig_req",
];

/// The shapes of sharing (`/api/sharing/*`).
const L2_SHAPES: &[&str] = &[
    "user_keys_self_res",
    "user_keys_put_req",
    "lookup_req",
    "lookup_res",
    "contacts_res",
    "contacts_put_req",
    "contacts_put_res",
    "current_rev_res",
    "share_create_req",
    "share_create_res",
    "outgoing_res",
    "inbox_res",
    "shared_row_res",
    "row_unsigned_res",
    "stop_req",
    "resume_req",
    "stop_res",
    "row_sig_req",
];

/// The fixtures of sharing, in name order.
const L2_FIXTURES: &[&str] = &[
    "contacts_put_req.json",
    "contacts_put_res.json",
    "contacts_res.empty.json",
    "contacts_res.json",
    "current_rev_res.json",
    "inbox_res.empty.json",
    "inbox_res.json",
    "lookup_req.json",
    "lookup_res.json",
    "outgoing_res.empty.json",
    "outgoing_res.json",
    "resume_req.json",
    "row_sig_req.json",
    "row_unsigned_res.json",
    "share_create_req.json",
    "share_create_res.json",
    "shared_row_res.json",
    "stop_req.json",
    "stop_req.rekey.json",
    "stop_res.json",
    "user_keys_put_req.json",
    "user_keys_put_req.rotation.json",
    "user_keys_self_res.json",
];

/// The shapes of several accounts: registration with an invitation, the check
/// of a link, and the account log.
const L1_SHAPES: &[&str] = &[
    "register_start_req_invite",
    "invite_check_req",
    "invite_check_res",
    "account_events_res",
];

/// The fixtures of several accounts.
const L1_FIXTURES: &[&str] = &[
    "account_events_res.empty.json",
    "account_events_res.json",
    "account_events_res.more.json",
    "invite_check_req.json",
    "invite_check_res.json",
    "register_start_req.invite.json",
];

/// The shapes of devices and their tokens.
const M5A_SHAPES: &[&str] = &[
    "login_finish_req_device",
    "login_finish_res_device",
    "token_refresh_req",
    "token_res",
    "token_revoke_req",
    "devices_res",
    "revoke_all_res",
];

/// The fixtures of devices and their tokens.
const M5A_FIXTURES: &[&str] = &[
    "devices_res.empty.json",
    "devices_res.json",
    "devices_res.more.json",
    "login_finish_req.device.json",
    "login_finish_res.device.json",
    "revoke_all_res.json",
    "token_refresh_req.json",
    "token_res.json",
    "token_revoke_req.json",
];

/// The shapes that came with the third milestone.
const M3_SHAPES: &[&str] = &[
    "batch_req_import",
    "challenge_res",
    "reregister_start_req",
    "reregister_start_res",
    "password_put_req",
    "password_put_res",
    "recovery_put_req",
    "recovery_put_res",
    "recovery_res",
    "recover_req",
    "recover_res",
    "redeem_req",
    "redeem_res",
    "import_window_req",
    "import_window_res",
];

/// The fixtures that came with the third milestone (the shapes above, and the
/// session answer that grew a field).
const M3_FIXTURES: &[&str] = &[
    "batch_req_import.json",
    "challenge_res.json",
    "import_window_req.json",
    "import_window_res.json",
    "password_put_req.json",
    "password_put_res.json",
    "recover_req.json",
    "recover_res.json",
    "recovery_put_req.json",
    "recovery_put_res.json",
    "recovery_res.json",
    "redeem_req.json",
    "redeem_res.json",
    "reregister_start_req.json",
    "reregister_start_res.json",
    "session_res.json",
];

/// The shapes that came with the second milestone.
const M2_SHAPES: &[&str] = &[
    "batch_req",
    "batch_res",
    "checkpoint_put_req",
    "checkpoint_put_res",
    "checkpoint_stale_res",
    "restore_epoch_changed_res",
    "restore_rows_res",
    "items_res",
    "sync_event",
];

#[test]
fn every_fixture_roundtrips_byte_for_byte() {
    let all = fixtures();
    assert!(all.len() >= 30, "found only {} fixtures", all.len());
    for (name, shape) in &all {
        let text = read(name);
        let written = round_trip(shape, text.trim_end_matches('\n'))
            .unwrap_or_else(|e| panic!("{name} does not parse: {e}"));
        assert_eq!(
            written,
            text.trim_end_matches('\n'),
            "{name} changes when it is read and written"
        );
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"), "{name}");
    }
    // Every shape has a fixture, and every fixture a shape.
    let covered: BTreeSet<&str> = all.iter().map(|(_, shape)| shape.as_str()).collect();
    let known: BTreeSet<&str> = SHAPES.iter().copied().collect();
    assert_eq!(covered, known);
}

#[test]
fn optional_fields_have_a_fixture_with_and_without() {
    // Left out when empty, so the text above is what a client may send.
    assert!(json_of("register_start_req.json")["setup_token"].is_string());
    assert!(json_of("register_start_req.no_token.json")["setup_token"].is_null());
    assert!(json_of("register_start_req.json")["invite"].is_null());
    assert!(json_of("register_start_req.invite.json")["invite"].is_string());
    assert!(json_of("register_start_req.invite.json")["setup_token"].is_null());
    assert!(json_of("login_start_req.json")["purpose"].is_null());
    assert_eq!(json_of("login_start_req.reauth.json")["purpose"], "reauth");
    assert!(json_of("login_finish_req.json")["purpose"].is_null());
    assert_eq!(json_of("login_finish_req.reauth.json")["purpose"], "reauth");
    let finish: LoginFinishReq = parse("login_finish_req.reauth.json");
    assert_eq!(finish.purpose, Some(LoginPurposeJson::Reauth));
    assert!(json_of("session_res.admin.json")["account_id"].is_null());
    assert!(json_of("session_res.admin.json")["reauth_until"].is_null());
    assert!(json_of("session_res.json")["reauth_until"].is_u64());
    assert!(json_of("batch_req.json")["import_window"].is_null());
    assert!(json_of("batch_req_import.json")["import_window"].is_string());
    assert!(json_of("changes_res.empty.json")["checkpoint"].is_null());
    assert!(json_of("wrap.passkey.json")["credential_id"].is_string());
    assert!(json_of("wrap.password.json")["credential_id"].is_null());
    assert!(json_of("put_item_req.live.json")["resurrect"].is_null());
    assert_eq!(json_of("put_item_req.resurrect.json")["resurrect"], true);
}

#[test]
fn b64url_rejects_padding_standard_alphabet_and_whitespace() {
    assert_eq!(b64url::decode("").unwrap(), Vec::<u8>::new());
    assert_eq!(b64url::decode("AAEC").unwrap(), vec![0, 1, 2]);
    assert_eq!(b64url::decode("-_8").unwrap(), vec![0xfb, 0xff]);
    for bad in [
        "AA==",   // padding
        "AAE=",   // padding
        "+/8",    // standard alphabet
        "-_8=",   // padding after the right alphabet
        "AA EC",  // space
        " AAEC",  // leading space
        "AAEC ",  // trailing space
        "AAEC\n", // newline
        "AA\tEC", // tab
        "AB",     // spare bits that are not zero
        "A",      // one character is never a whole byte
        "AAEC\u{e9}",
    ] {
        assert_eq!(b64url::decode(bad), Err(WireError::Base64), "{bad:?}");
    }
    for len in 0..70usize {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let text = b64url::encode(&bytes);
        assert!(!text.contains(['=', '+', '/']));
        assert_eq!(b64url::decode(&text).unwrap(), bytes);
    }
}

#[test]
fn hex16_rejects_uppercase_short_and_long() {
    let id = [
        0x00, 0x01, 0x0a, 0x0f, 0x10, 0xa0, 0xf0, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf0,
    ];
    let text = hex16::encode(&id);
    assert_eq!(text, "00010a0f10a0f0ff123456789abcdef0");
    assert_eq!(hex16::decode(&text).unwrap(), id);
    for bad in [
        "00010A0F10A0F0FF123456789ABCDEF0",  // upper case
        "00010a0f10a0f0ff123456789abcdeF0",  // one upper-case digit
        "00010a0f10a0f0ff123456789abcde",    // short
        "00010a0f10a0f0ff123456789abcdef",   // one short
        "00010a0f10a0f0ff123456789abcdef00", // one long
        "",                                  // empty
        "0x010a0f10a0f0ff123456789abcdef0",  // prefix
        "00010a0f10a0f0ff123456789abcdef ",  // space
        "00010a0f10a0f0ff123456789abcdeg0",  // not hexadecimal
        "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}", // 32 bytes of text
    ] {
        assert_eq!(hex16::decode(bad), Err(WireError::Hex), "{bad:?}");
    }
}

/// Puts `"x": 1` into the object at the top of `value`.
fn with_unknown(value: &Value) -> String {
    let mut value = value.clone();
    value.as_object_mut().unwrap().insert("x".into(), json!(1));
    value.to_string()
}

#[test]
fn unknown_fields_are_rejected_in_every_request_type() {
    for (name, shape) in fixtures() {
        let text = with_unknown(&json_of(&name));
        assert!(
            round_trip(&shape, &text).is_err(),
            "{name} accepts an unknown field"
        );
    }
    // Also inside the parts of a request.
    let base = json_of("register_finish_req.json");
    for path in ["manifest", "checkpoint"] {
        let mut value = base.clone();
        value[path]
            .as_object_mut()
            .unwrap()
            .insert("x".into(), json!(1));
        assert!(
            serde_json::from_value::<RegisterFinishReq>(value).is_err(),
            "{path}"
        );
    }
    let mut value = base;
    value["wraps"][0]
        .as_object_mut()
        .unwrap()
        .insert("x".into(), json!(1));
    assert!(serde_json::from_value::<RegisterFinishReq>(value).is_err());
}

#[test]
fn a_repeated_field_is_rejected() {
    let text = r#"{"base_rev":1,"base_rev":2,"deleted":true,"tomb":"AAAA","idem":"00000000000000000000000000000000"}"#;
    assert!(serde_json::from_str::<PutItemReq>(text).is_err());
}

fn put_item(value: Value) -> PutItemReq {
    let mut base = json!({ "base_rev": 1, "idem": hex16::encode(&[7; 16]) });
    base.as_object_mut()
        .unwrap()
        .extend(value.as_object().unwrap().clone());
    serde_json::from_value(base).unwrap()
}

#[test]
fn put_item_requires_exactly_one_form() {
    let blob = b64url::encode(&[1, 1, 1, 9, 9]);
    let tag = b64url::encode(&[3; 32]);
    let tomb = b64url::encode(&[4; 40]);

    // The two good forms.
    let live = put_item(json!({ "blob": blob, "tag": tag }));
    assert!(matches!(live.validate(), Ok(PutItemForm::Live { .. })));
    let live_false = put_item(json!({ "blob": blob, "tag": tag, "deleted": false }));
    assert!(matches!(
        live_false.validate(),
        Ok(PutItemForm::Live { .. })
    ));
    let deleted = put_item(json!({ "deleted": true, "tomb": tomb }));
    match deleted.validate().unwrap() {
        PutItemForm::Deleted { tomb } => assert_eq!(tomb, &[4; 40][..]),
        PutItemForm::Live { .. } => panic!("a tombstone is not live"),
    }
    for fixture in ["put_item_req.live.json", "put_item_req.tombstone.json"] {
        assert!(parse::<PutItemReq>(fixture).validate().is_ok(), "{fixture}");
    }

    // Everything else is refused.
    let bad = [
        (
            "both blob and tomb",
            json!({ "blob": blob, "tag": tag, "tomb": tomb }),
        ),
        (
            "blob, tag, tomb and deleted",
            json!({ "blob": blob, "tag": tag, "deleted": true, "tomb": tomb }),
        ),
        ("neither", json!({})),
        ("deleted only", json!({ "deleted": true })),
        (
            "deleted:false with tomb",
            json!({ "deleted": false, "tomb": tomb }),
        ),
        ("tomb without deleted", json!({ "tomb": tomb })),
        ("blob without tag", json!({ "blob": blob })),
        ("tag without blob", json!({ "tag": tag })),
        (
            "deleted:true with blob",
            json!({ "deleted": true, "blob": blob, "tag": tag }),
        ),
        (
            "deleted:true, tomb and tag",
            json!({ "deleted": true, "tomb": tomb, "tag": tag }),
        ),
        (
            "deleted:true, tomb and blob",
            json!({ "deleted": true, "tomb": tomb, "blob": blob }),
        ),
        (
            "live with null tomb",
            json!({ "blob": blob, "tag": tag, "tomb": null }),
        ),
    ];
    for (label, value) in bad {
        let request = put_item(value);
        if label == "live with null tomb" {
            // `null` is the same as a field that is left out.
            assert!(request.validate().is_ok(), "{label}");
        } else {
            assert!(request.validate().is_err(), "{label}");
        }
    }
}

fn len_of(value: &Value) -> usize {
    b64url::decode(value.as_str().unwrap()).unwrap().len()
}

#[test]
fn lengths_match_the_spec() {
    // OPAQUE messages (Spec: Fase 1 § 4).
    assert_eq!(len_of(&json_of("login_start_req.json")["ke1"]), 96);
    assert_eq!(len_of(&json_of("login_start_res.json")["ke2"]), 320);
    assert_eq!(len_of(&json_of("login_finish_req.json")["ke3"]), 64);
    assert_eq!(len_of(&json_of("register_start_req.json")["request"]), 32);
    assert_eq!(len_of(&json_of("register_start_res.json")["response"]), 64);
    let finish: RegisterFinishReq = parse("register_finish_req.json");
    assert_eq!(finish.record.len(), 192);

    // Wraps: password 104, recovery 72 (Spec: Fase 1 § 3).
    assert_eq!(finish.wraps.len(), 2);
    for wrap in finish
        .wraps
        .iter()
        .chain(parse::<MethodsRes>("methods_res.json").methods.iter())
    {
        match wrap.method_type {
            1 => assert_eq!(wrap.wrap.len(), 104),
            2 => assert_eq!(wrap.wrap.len(), 72),
            3 => {
                assert_eq!(wrap.wrap.len(), 104);
                assert_eq!(wrap.credential_id.as_ref().unwrap().len(), 32);
                assert!(wrap.prf_salt.is_some());
            }
            other => panic!("method type {other}"),
        }
    }
    assert_eq!(parse::<WrapJson>("wrap.password.json").wrap.len(), 104);
    assert_eq!(parse::<WrapJson>("wrap.recovery.json").wrap.len(), 72);

    // Checkpoint: 56 bytes for each row, the digest is the SHA-256 of them.
    let checkpoint = finish.checkpoint;
    assert_eq!(checkpoint.entries.len(), 56);
    assert_eq!(
        checkpoint.digest[..],
        Sha256::digest(&checkpoint.entries)[..]
    );
    assert_eq!(checkpoint.seq, 1);
    assert_eq!(checkpoint.mac.len(), 32);

    // Tombstone 40, tag 32, public keys 32, handoff challenge 32.
    let tombstone: PutItemReq = parse("put_item_req.tombstone.json");
    assert_eq!(tombstone.tomb.as_ref().unwrap().len(), 40);
    let live: PutItemReq = parse("put_item_req.live.json");
    assert_eq!(live.tag.unwrap().len(), 32);
    let deleted: ChangeJson = parse("change.deleted.json");
    assert_eq!(deleted.tomb.as_ref().unwrap().len(), 40);
    assert!(deleted.blob.is_none() && deleted.tag.is_none());
    let alive: ChangeJson = parse("change.live.json");
    assert_eq!(alive.tag.unwrap().len(), 32);
    assert!(alive.tomb.is_none());
    assert_eq!(finish.pk_a.len(), 32);
    assert_eq!(finish.pk_r.len(), 32);
    assert_eq!(finish.manifest.tag.len(), 32);
    assert_eq!(finish.manifest.rev, 1);
    assert_eq!(len_of(&json_of("handoff_req.json")["challenge"]), 32);
    let head: CheckpointHeadJson = parse("checkpoint_head.json");
    assert_eq!((head.digest.len(), head.mac.len()), (32, 32));
    assert_eq!(len_of(&json_of("methods_res.json")["pk_a"]), 32);

    // Ids are 32 hex characters.
    for (name, key) in [
        ("register_start_res.json", "registration_id"),
        ("register_start_res.json", "account_id"),
        ("register_start_res.json", "vault_id"),
        ("register_finish_req.json", "device_id"),
        ("login_start_res.json", "login_id"),
        ("put_item_req.live.json", "idem"),
        ("change.live.json", "id"),
    ] {
        let text = json_of(name)[key].as_str().unwrap().to_string();
        assert_eq!(text.len(), 32, "{name} {key}");
        assert!(hex16::decode(&text).is_ok(), "{name} {key}");
    }
}

#[test]
fn error_statuses_json_matches_code_status() {
    // The same file is read by the web vault, which decides what to do with an
    // error from its status; both sides must agree on every code.
    let golden: serde_json::Map<String, Value> =
        serde_json::from_str(&read("error_statuses.json")).unwrap();
    assert_eq!(
        golden.len(),
        ERROR_CODES.len(),
        "the file lists every code once"
    );
    for code in ERROR_CODES {
        let status = golden
            .get(*code)
            .unwrap_or_else(|| panic!("{code} has no status in error_statuses.json"));
        assert_eq!(
            u64::from(ferret_server::error::status_of(code).as_u16()),
            status.as_u64().unwrap(),
            "{code}"
        );
    }
}

#[test]
fn error_codes_are_stable_and_unique() {
    let golden: Vec<String> = serde_json::from_str(&read("error_codes.json")).unwrap();
    assert_eq!(
        ERROR_CODES,
        golden.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let unique: BTreeSet<&str> = ERROR_CODES.iter().copied().collect();
    assert_eq!(unique.len(), ERROR_CODES.len(), "a code is listed twice");
    for code in ERROR_CODES {
        assert!(
            !code.is_empty()
                && code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{code}"
        );
    }
    // Codes that later endpoints rely on.
    for needed in [
        "manifest_not_writable",
        "tombstone_invalid",
        "insecure_transport",
        "handoff_invalid",
        "registration_closed",
        "idem_reuse",
        "protocol_header_missing",
    ] {
        assert!(ERROR_CODES.contains(&needed), "{needed}");
    }
    // The codes of the OPAQUE library and of the server's own constructors.
    let listed = |code: &str| ERROR_CODES.contains(&code);
    for kind in [
        Malformed::RegistrationRequest,
        Malformed::RegistrationRecord,
        Malformed::Ke1,
        Malformed::Ke3,
        Malformed::LoginId,
        Malformed::Nonce,
        Malformed::Proof,
        Malformed::LoginName,
        Malformed::RecoveryKey,
    ] {
        assert!(listed(kind.public_code()), "{}", kind.public_code());
    }
    for error in [
        AuthError::ProfileRejected,
        AuthError::Denied(DenyReason::Ke3),
        AuthError::Denied(DenyReason::ScopeForbids),
        AuthError::Throttled {
            retry_after_secs: 1,
        },
    ] {
        assert!(listed(error.public_code()), "{}", error.public_code());
    }
    for error in [
        ApiError::unauthorized(),
        ApiError::forbidden_origin(),
        ApiError::not_found(),
        ApiError::internal(),
        ApiError::throttled(1),
    ] {
        assert!(listed(error.code), "{}", error.code);
    }
    // An error body is the code and nothing else.
    let body: ErrorRes = parse("error_res.json");
    assert!(listed(&body.error));
}

#[test]
fn device_id_is_required_and_device_name_is_optional_and_at_most_64_chars() {
    let finish = json_of("register_finish_req.json");
    let login = json_of("login_finish_req.json");
    fn register(v: Value) -> Result<(), serde_json::Error> {
        serde_json::from_value::<RegisterFinishReq>(v).map(|_| ())
    }
    fn sign_in(v: Value) -> Result<(), serde_json::Error> {
        serde_json::from_value::<LoginFinishReq>(v).map(|_| ())
    }
    type ParseFn = fn(Value) -> Result<(), serde_json::Error>;
    let cases: [(&Value, ParseFn); 2] = [(&finish, register), (&login, sign_in)];
    for (value, parse) in cases {
        // The device id is required.
        let mut without = value.clone();
        without.as_object_mut().unwrap().remove("device_id");
        assert!(parse(without).is_err());
        // A device id is an id.
        let mut upper = value.clone();
        upper["device_id"] = json!("00000000000000000000000000000000".replace('0', "A"));
        assert!(parse(upper).is_err());
        // The name is optional, and `null` is a name that is left out.
        let mut none = value.clone();
        none.as_object_mut().unwrap().remove("device_name");
        assert!(parse(none).is_ok());
        let mut null = value.clone();
        null["device_name"] = Value::Null;
        assert!(parse(null).is_ok());
        // 64 characters: yes. 65: no. Characters, not bytes.
        for (name, ok) in [
            ("a".repeat(64), true),
            ("a".repeat(65), false),
            ("\u{e5}".repeat(64), true), // 128 bytes, 64 characters
            ("\u{e5}".repeat(65), false),
            (String::new(), true),
            ("tab\there".into(), false),
            ("line\nbreak".into(), false),
            ("nul\u{0}".into(), false),
            ("phone\u{202e}knil".into(), false), // right-to-left override
            ("phone\u{2066}x".into(), false),    // bidirectional isolate
            ("pho\u{200b}ne".into(), false),     // zero-width space
            ("\u{feff}phone".into(), false),     // byte order mark
            ("a\u{200d}b".into(), true),         // zero-width joiner stays: it is part of scripts
        ] {
            let mut named = value.clone();
            named["device_name"] = json!(name);
            assert_eq!(parse(named).is_ok(), ok, "{name:?}");
        }
        // A name is a string.
        let mut number = value.clone();
        number["device_name"] = json!(5);
        assert!(parse(number).is_err());
    }
    let minimal: LoginFinishReq = parse("login_finish_req.minimal.json");
    assert!(minimal.device_name.is_none());
    let minimal: RegisterFinishReq = parse("register_finish_req.minimal.json");
    assert!(minimal.device_name.is_none());
}

#[test]
fn handoff_code_is_43_chars_base64url() {
    let res: HandoffRes = parse("handoff_res.json");
    assert_eq!(res.code.len(), 43);
    assert_eq!(res.expires_in, 60);
    assert_eq!(parse_handoff_code(&res.code).unwrap().len(), 32);
    let redeem: HandoffRedeemReq = parse("handoff_redeem_req.json");
    assert_eq!(redeem.code, res.code);
    assert!(parse_handoff_code(&redeem.code).is_ok());

    let good = res.code.clone();
    for bad in [
        good[..42].to_string(),
        format!("{good}A"),
        format!("{good}="),
        good.replace(&good[..1], "+"),
        format!(" {}", &good[1..]),
        format!("{}B", &good[..42]), // spare bits are not zero
        String::new(),
    ] {
        assert!(parse_handoff_code(&bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        parse_handoff_code(&"A".repeat(42)),
        Err(WireError::Length {
            expected: 43,
            got: 42
        })
    );
}

#[test]
fn integers_are_whole_and_at_most_2_pow_53_minus_1() {
    let base = |n: &str| format!(r#"{{"rev":{n},"seq":1,"replayed":false}}"#);
    let max = wire::MAX_JSON_INT;
    assert_eq!(max, 9_007_199_254_740_991);
    assert!(serde_json::from_str::<PutItemRes>(&base("9007199254740991")).is_ok());
    for bad in [
        "9007199254740992",
        "18446744073709551615",
        "-1",
        "1.5",
        "1e3",
        "\"1\"",
    ] {
        assert!(
            serde_json::from_str::<PutItemRes>(&base(bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn purposes_are_the_lower_case_words() {
    let start: LoginStartReq = parse("login_start_req.reauth.json");
    assert_eq!(start.purpose, Some(LoginPurposeJson::Reauth));
    let mut value = json_of("login_start_req.json");
    value["purpose"] = json!("Login");
    assert!(serde_json::from_value::<LoginStartReq>(value.clone()).is_err());
    value["purpose"] = json!("login");
    assert_eq!(
        serde_json::from_value::<LoginStartReq>(value)
            .unwrap()
            .purpose,
        Some(LoginPurposeJson::Login)
    );
    let mut value = json_of("handoff_req.json");
    value["purpose"] = json!("delete");
    assert!(serde_json::from_value::<HandoffReq>(value).is_err());
}

#[test]
fn types_with_ciphertext_never_print_it() {
    let finish: RegisterFinishReq = parse("register_finish_req.json");
    let shown = format!("{finish:?}");
    assert_eq!(shown, "RegisterFinishReq([redacted])");
    for (name, shown) in [
        (
            "put_item_req.live.json",
            format!("{:?}", parse::<PutItemReq>("put_item_req.live.json")),
        ),
        (
            "login_start_req.json",
            format!("{:?}", parse::<LoginStartReq>("login_start_req.json")),
        ),
        (
            "handoff_res.json",
            format!("{:?}", parse::<HandoffRes>("handoff_res.json")),
        ),
        (
            "handoff_redeem_req.json",
            format!("{:?}", parse::<HandoffRedeemReq>("handoff_redeem_req.json")),
        ),
        (
            "changes_res.json",
            format!("{:?}", parse::<ChangesRes>("changes_res.json")),
        ),
        (
            "methods_res.json",
            format!("{:?}", parse::<MethodsRes>("methods_res.json")),
        ),
        (
            "conflict_res.live.json",
            format!("{:?}", parse::<ConflictRes>("conflict_res.live.json")),
        ),
    ] {
        assert!(shown.ends_with("([redacted])"), "{name}: {shown}");
    }
    let put: PutItemReq = parse("put_item_req.live.json");
    assert_eq!(
        format!("{:?}", put.validate().unwrap()),
        "PutItemForm::Live([redacted])"
    );
}

#[derive(serde::Deserialize)]
struct Invalid {
    name: String,
    shape: String,
    json: String,
    layer: String,
    error: String,
    why: String,
}

/// The check that comes with a shape after it is read; the answer is its code.
fn check_step(shape: &str, text: &str) -> Result<(), &'static str> {
    match shape {
        "put_item_req" => serde_json::from_str::<PutItemReq>(text)
            .unwrap()
            .validate()
            .map(|_| ())
            .map_err(|e| e.code()),
        "handoff_redeem_req" => {
            let request: HandoffRedeemReq = serde_json::from_str(text).unwrap();
            parse_handoff_code(&request.code)
                .map(|_| ())
                .map_err(|_| "handoff_invalid")
        }
        "recovery_res" => {
            let answer: RecoveryRes = serde_json::from_str(text).unwrap();
            answer.validate().map_err(|e| e.code())
        }
        "batch_req" | "batch_req_import" => {
            let request: BatchReq = serde_json::from_str(text).unwrap();
            request.validate().map_err(|e| e.code())?;
            request
                .ops
                .iter()
                .try_for_each(|op| op.validate().map(|_| ()))
                .map_err(|e| e.code())
        }
        "batch_res" => {
            let answer: BatchRes = serde_json::from_str(text).unwrap();
            answer.validate().map_err(|e| e.code())
        }
        "conflict_res" => {
            let answer: ConflictRes = serde_json::from_str(text).unwrap();
            answer.validate().map_err(|e| e.code())
        }
        "items_res" => {
            let page: ItemsRes = serde_json::from_str(text).unwrap();
            page.validate().map_err(|e| e.code())
        }
        "devices_res" => {
            let list: DevicesRes = serde_json::from_str(text).unwrap();
            list.validate().map_err(|e| e.code())
        }
        "restore_rows_res" => {
            let page: RestoreRowsRes = serde_json::from_str(text).unwrap();
            page.validate().map_err(|e| e.code())
        }
        "contacts_res" => {
            let book: ContactsRes = serde_json::from_str(text).unwrap();
            book.validate().map_err(|e| e.code())
        }
        "stop_req" => {
            let stop: StopReq = serde_json::from_str(text).unwrap();
            stop.validate().map_err(|e| e.code())
        }
        "resume_req" => {
            let resume: ResumeReq = serde_json::from_str(text).unwrap();
            resume.validate().map_err(|e| e.code())
        }
        _ => Ok(()),
    }
}

/// Asserts that `case` is refused at its layer with its code.
fn assert_refused(case: &Invalid) {
    let label = format!("{} ({})", case.name, case.why);
    assert!(!case.why.is_empty(), "{label}");
    assert!(
        ERROR_CODES.contains(&case.error.as_str()),
        "{label}: {} is not a listed code",
        case.error
    );
    match round_trip(&case.shape, &case.json) {
        Err(error) => {
            assert_eq!(case.layer, "parse", "{label}: refused at parse time");
            assert_eq!(
                refusal_code(&error.to_string()),
                case.error,
                "{label}: {error}"
            );
        }
        Ok(_) => {
            assert_eq!(case.layer, "validate", "{label}: read without error");
            assert_eq!(
                check_step(&case.shape, &case.json),
                Err(case.error.as_str()),
                "{label}: check passed"
            );
        }
    }
}

#[test]
fn invalid_inputs_are_refused_at_their_layer_with_their_code() {
    let cases: Vec<Invalid> = parse("invalid.json");
    assert!(cases.len() >= 200, "found only {} cases", cases.len());
    let names: BTreeSet<&str> = cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names.len(), cases.len(), "a case name is used twice");
    for case in &cases {
        assert_refused(case);
    }
    // Both layers and every code the parse layer can give are covered.
    let layers: BTreeSet<&str> = cases.iter().map(|c| c.layer.as_str()).collect();
    assert_eq!(layers, BTreeSet::from(["parse", "validate"]));
    let codes: BTreeSet<&str> = cases.iter().map(|c| c.error.as_str()).collect();
    for code in [
        "bad_request",
        "handoff_invalid",
        "malformed_ke1",
        "malformed_ke3",
        "malformed_registration_request",
        "malformed_registration_record",
        "tombstone_invalid",
    ] {
        assert!(codes.contains(code), "no case for {code}");
    }
    // Every shape has an invalid case.
    let shapes: BTreeSet<&str> = cases.iter().map(|c| c.shape.as_str()).collect();
    for shape in SHAPES {
        assert!(shapes.contains(shape), "no invalid case for {shape}");
    }
}

#[test]
fn every_fixture_passes_its_own_check() {
    for (name, shape) in fixtures() {
        let text = read(&name);
        assert_eq!(check_step(&shape, &text), Ok(()), "{name}");
    }
}

#[test]
fn resurrect_is_accepted_only_with_a_live_body() {
    let blob = b64url::encode(&[1, 1, 1, 9]);
    let tag = b64url::encode(&[3; 32]);
    let tomb = b64url::encode(&[4; 40]);
    let live = |resurrect: Value| {
        let mut fields = json!({ "blob": blob, "tag": tag });
        if !resurrect.is_null() {
            fields["resurrect"] = resurrect;
        }
        put_item(fields)
    };
    let gone = |resurrect: Value| {
        let mut fields = json!({ "deleted": true, "tomb": tomb });
        if !resurrect.is_null() {
            fields["resurrect"] = resurrect;
        }
        put_item(fields)
    };
    // A live row may ask, and the answer to `resurrect_requested` follows.
    for (value, asked) in [
        (Value::Null, false),
        (json!(false), false),
        (json!(true), true),
    ] {
        let request = live(value);
        assert!(matches!(request.validate(), Ok(PutItemForm::Live { .. })));
        assert_eq!(request.resurrect_requested(), asked);
    }
    // A tombstone may carry `false`, never `true`.
    assert!(gone(Value::Null).validate().is_ok());
    assert!(gone(json!(false)).validate().is_ok());
    assert_eq!(
        gone(json!(true)).validate(),
        Err(WireError::Field("resurrect"))
    );
    assert!(!gone(json!(false)).resurrect_requested());
    // The fixture is a live row that asks, and it reads back as it came.
    let text = read("put_item_req.resurrect.json");
    let request: PutItemReq = serde_json::from_str(&text).unwrap();
    assert_eq!(request.resurrect, Some(true));
    assert!(matches!(request.validate(), Ok(PutItemForm::Live { .. })));
    assert!(request.resurrect_requested());
    // The same request with a tombstone is one of the invalid cases.
    let cases: Vec<Invalid> = parse("invalid.json");
    let case = cases
        .iter()
        .find(|c| c.name == "put resurrect true on a tombstone")
        .expect("a case for a tombstone that asks to be brought back");
    assert_eq!(case.shape, "put_item_req");
    assert_refused(case);
}

#[test]
fn refusal_codes_come_from_the_message_prefix_only() {
    assert_eq!(
        refusal_code("malformed_ke1: expected 96 bytes, got 95"),
        "malformed_ke1"
    );
    assert_eq!(
        refusal_code("tombstone_invalid: not base64url"),
        "tombstone_invalid"
    );
    assert_eq!(refusal_code("unknown field `x`"), "bad_request");
    assert_eq!(refusal_code("nonsense: expected 96 bytes"), "bad_request");
    assert_eq!(refusal_code(""), "bad_request");
    // A value in the message after the prefix does not count.
    assert_eq!(
        refusal_code("invalid type: string \"malformed_ke1: x\""),
        "bad_request"
    );
}

// ------------------------------------------------------------ the sync shapes

/// A batch operation with the fields of `value` on top of an id, a base
/// revision and an idem.
fn batch_op(value: Value) -> BatchOpJson {
    let mut base = json!({
        "id": hex16::encode(&[9; 16]),
        "base_rev": 1,
        "idem": hex16::encode(&[7; 16]),
    });
    base.as_object_mut()
        .unwrap()
        .extend(value.as_object().unwrap().clone());
    serde_json::from_value(base).unwrap()
}

/// The names of the fields of an object.
fn keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

/// Whether a `null` is anywhere in `value`.
fn has_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(has_null),
        Value::Object(fields) => fields.values().any(has_null),
        _ => false,
    }
}

#[test]
fn m2_fixtures_roundtrip_byte_for_byte() {
    let all = fixtures();
    let m2: Vec<&(String, String)> = all
        .iter()
        .filter(|(_, shape)| M2_SHAPES.contains(&shape.as_str()))
        .collect();
    let names: BTreeSet<&str> = m2.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "batch_req.json",
            "batch_res.json",
            "batch_res.restore_epoch_changed.json",
            "checkpoint_put_req.json",
            "checkpoint_put_req.restore_epoch.json",
            "checkpoint_put_res.json",
            "checkpoint_stale_res.json",
            "items_res.json",
            "items_res.last.json",
            "restore_epoch_changed_res.json",
            "restore_rows_res.empty.json",
            "restore_rows_res.json",
            "restore_rows_res.last.json",
            "sync_event.json",
        ])
    );
    for (name, shape) in m2 {
        let text = read(name);
        let text = text.trim_end_matches('\n');
        assert_eq!(
            round_trip(shape, text).unwrap_or_else(|e| panic!("{name}: {e}")),
            text,
            "{name} changes when it is read and written"
        );
        assert_eq!(check_step(shape, text), Ok(()), "{name}");
    }
}

#[test]
fn a_checkpoint_upload_has_whole_sorted_entries_and_the_digest_of_them() {
    let upload: CheckpointPutReq = parse("checkpoint_put_req.json");
    assert_eq!(upload.restore_epoch, None);
    let entries = &upload.entries;
    assert_eq!(entries.len() % CHECKPOINT_ENTRY_LEN, 0);
    assert!(!entries.is_empty() && entries.len() <= MAX_CHECKPOINT_ENTRIES * CHECKPOINT_ENTRY_LEN);
    assert_eq!(upload.digest[..], Sha256::digest(entries)[..]);
    let mut last: Option<&[u8]> = None;
    for entry in entries.chunks(CHECKPOINT_ENTRY_LEN) {
        let (id, rest) = entry.split_at(16);
        assert!(last.is_none_or(|before| before < id), "ids rise strictly");
        last = Some(id);
        let rev = u64::from_be_bytes(rest[..8].try_into().unwrap());
        assert!(rev >= 1, "a revision starts at 1");
    }
    assert_eq!(
        (MAX_BATCH_OPS, MAX_BATCH_BYTES, CHECKPOINT_ENTRY_LEN),
        (100, 6 * 1024 * 1024, 56)
    );
}

#[test]
fn batch_op_resurrect_is_accepted_only_with_a_live_body() {
    let blob = b64url::encode(&[1, 1, 1, 9, 9]);
    let tag = b64url::encode(&[3; 32]);
    let tomb = b64url::encode(&[4; 40]);
    let resurrects = |op: &BatchOpJson| match op.validate().unwrap() {
        BatchOpForm::Live { resurrect, .. } => resurrect,
        BatchOpForm::Deleted { .. } => panic!("a live row is not a tombstone"),
    };
    // A live row may ask; `false` and a left-out field are the same.
    assert!(resurrects(&batch_op(
        json!({ "blob": blob, "tag": tag, "resurrect": true })
    )));
    assert!(!resurrects(&batch_op(
        json!({ "blob": blob, "tag": tag, "resurrect": false })
    )));
    assert!(!resurrects(&batch_op(json!({ "blob": blob, "tag": tag }))));
    let fixture: BatchReq = parse("batch_req.json");
    assert!(resurrects(&fixture.ops[1]));
    assert_eq!(fixture.ops[1].resurrect, Some(true));
    // A tombstone may not.
    assert_eq!(
        batch_op(json!({ "deleted": true, "tomb": tomb, "resurrect": true })).validate(),
        Err(WireError::Field("resurrect"))
    );
    match batch_op(json!({ "deleted": true, "tomb": tomb, "resurrect": false }))
        .validate()
        .unwrap()
    {
        BatchOpForm::Deleted { tomb } => assert_eq!(tomb, &[4; 40][..]),
        BatchOpForm::Live { .. } => panic!("a tombstone is not live"),
    }
    assert!(matches!(
        fixture.ops[2].validate(),
        Ok(BatchOpForm::Deleted { .. })
    ));
}

#[test]
fn batch_req_rejects_zero_and_101_ops_unknown_fields_and_an_op_with_both_forms() {
    let fixture: BatchReq = parse("batch_req.json");
    assert_eq!(fixture.validate(), Ok(()));
    assert!(fixture.ops.iter().all(|op| op.validate().is_ok()));

    // The number of operations: 1 to 100.
    let with_ops = |n: usize| BatchReq {
        ops: (0..n).map(|_| fixture.ops[0].clone()).collect(),
        import_window: None,
    };
    assert_eq!(with_ops(0).validate(), Err(WireError::Field("ops")));
    assert_eq!(with_ops(1).validate(), Ok(()));
    assert_eq!(with_ops(MAX_BATCH_OPS).validate(), Ok(()));
    assert_eq!(
        with_ops(MAX_BATCH_OPS + 1).validate(),
        Err(WireError::Field("ops"))
    );

    // Unknown fields, in the batch and in an operation.
    let base = json_of("batch_req.json");
    let mut value = base.clone();
    value["x"] = json!(1);
    assert!(serde_json::from_value::<BatchReq>(value).is_err());
    let mut value = base.clone();
    value["ops"][0]["x"] = json!(1);
    assert!(serde_json::from_value::<BatchReq>(value).is_err());
    // An operation needs its item id, its base revision and its idem.
    for field in ["id", "idem", "base_rev"] {
        let mut value = base.clone();
        value["ops"][0].as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<BatchReq>(value).is_err(),
            "{field}"
        );
    }

    // An operation with both forms, or with neither, is refused as one op.
    let blob = b64url::encode(&[1, 1, 1, 9, 9]);
    let tag = b64url::encode(&[3; 32]);
    let tomb = b64url::encode(&[4; 40]);
    for (label, fields) in [
        ("both", json!({ "blob": blob, "tag": tag, "tomb": tomb })),
        (
            "all four",
            json!({ "blob": blob, "tag": tag, "deleted": true, "tomb": tomb }),
        ),
        ("neither", json!({})),
        ("deleted only", json!({ "deleted": true })),
        ("tomb only", json!({ "tomb": tomb })),
        ("blob only", json!({ "blob": blob })),
        (
            "deleted false with a tomb",
            json!({ "deleted": false, "tomb": tomb }),
        ),
    ] {
        let op = batch_op(fields);
        assert!(op.validate().is_err(), "{label}");
        // The count is fine; the bad operation is answered in its own place.
        let request = BatchReq {
            ops: vec![fixture.ops[0].clone(), op],
            import_window: None,
        };
        assert_eq!(request.validate(), Ok(()), "{label}");
    }
}

#[test]
fn batch_result_has_exactly_one_form_and_no_null_fields() {
    let live_conflict = ConflictRes {
        current_rev: 4,
        blob: Some(vec![1, 1, 1, 9]),
        tag: Some([3; 32]),
        deleted: false,
    };
    let deleted_conflict = ConflictRes {
        current_rev: 5,
        blob: None,
        tag: None,
        deleted: true,
    };
    let stored = vec!["status", "rev", "seq", "replayed"];
    let refused = vec!["status", "error"];
    let made = [
        (BatchResultJson::stored(2, 5, false), 200, stored.clone()),
        (BatchResultJson::stored(3, 6, true), 200, stored),
        (
            BatchResultJson::conflict(live_conflict),
            409,
            vec!["status", "current_rev", "blob", "tag", "deleted"],
        ),
        (
            BatchResultJson::conflict(deleted_conflict),
            409,
            vec!["status", "current_rev", "deleted"],
        ),
        (BatchResultJson::refused("idem_reuse"), 422, refused.clone()),
        (
            BatchResultJson::refused("bad_request"),
            400,
            refused.clone(),
        ),
        (BatchResultJson::refused("busy"), 503, refused.clone()),
        (BatchResultJson::refused("tombstone_invalid"), 422, refused),
    ];
    for (result, status, fields) in &made {
        assert_eq!(result.validate(), Ok(()), "{status} {fields:?}");
        assert_eq!(result.status, *status);
        let value = serde_json::to_value(result).unwrap();
        assert!(!has_null(&value), "{value}");
        assert_eq!(
            keys(&value),
            fields.iter().copied().collect::<BTreeSet<&str>>(),
            "{value}"
        );
        // It reads back as it was written.
        let back: BatchResultJson = serde_json::from_value(value).unwrap();
        assert!(back == *result);
    }
    // The error of a refusal is the code.
    assert_eq!(
        BatchResultJson::refused("busy").error.as_deref(),
        Some("busy")
    );

    // The results of the fixture have one form each and no null.
    let fixture: BatchRes = parse("batch_res.json");
    assert_eq!(fixture.results.len(), 6);
    assert!(fixture.results.iter().all(|r| r.validate().is_ok()));
    assert!(!has_null(&json_of("batch_res.json")));

    // A result that mixes forms, or has a field that is not its form's, is refused.
    let bad = |value: Value| {
        serde_json::from_value::<BatchResultJson>(value)
            .unwrap()
            .validate()
            .is_err()
    };
    assert!(bad(json!({ "status": 200 })));
    assert!(bad(json!({ "status": 200, "rev": 2, "seq": 5 })));
    assert!(bad(
        json!({ "status": 409, "rev": 2, "seq": 5, "replayed": false })
    ));
    assert!(bad(
        json!({ "status": 200, "rev": 2, "seq": 5, "replayed": false, "error": "internal" })
    ));
    assert!(bad(
        json!({ "status": 409, "current_rev": 4, "deleted": false })
    ));
    assert!(bad(
        json!({ "status": 409, "current_rev": 4, "deleted": true, "blob": "AAAA" })
    ));
    assert!(bad(
        json!({ "status": 200, "current_rev": 4, "deleted": true })
    ));
    assert!(bad(json!({ "status": 200, "error": "internal" })));
    assert!(bad(json!({ "status": 422, "error": "" })));
    assert!(bad(
        json!({ "status": 422, "error": "idem_reuse", "rev": 2 })
    ));
    // A revision starts at 1.
    assert!(bad(
        json!({ "status": 200, "rev": 0, "seq": 5, "replayed": false })
    ));
    // A refusal has one of the codes and the status of that code.
    assert!(bad(json!({ "status": 400, "error": "idem_reuse" })));
    assert!(bad(json!({ "status": 422, "error": "bad_request" })));
    assert!(bad(json!({ "status": 400, "error": "not_a_code" })));
    assert!(bad(json!({ "status": 500, "error": "not_a_code" })));
    // 409 is the conflict form, so no refusal has it, whatever the code.
    assert!(bad(json!({ "status": 409, "error": "conflict" })));
    assert!(bad(json!({ "status": 409, "error": "checkpoint_stale" })));
    assert!(bad(
        json!({ "status": 409, "error": "registration_closed" })
    ));
    // Every other code is a good refusal with its own status.
    for code in ERROR_CODES {
        let status = ferret_server::error::status_of(code).as_u16();
        let refusal: BatchResultJson =
            serde_json::from_value(json!({ "status": status, "error": code })).unwrap();
        assert_eq!(refusal.validate().is_ok(), status != 409, "{code}");
    }
}

#[test]
fn a_conflict_against_a_row_that_is_not_there_is_valid_and_carries_no_row() {
    let blob = b64url::encode(&[1, 1, 1, 9]);
    let tag = b64url::encode(&[3; 32]);
    let conflict = |fields: Value| -> ConflictRes { serde_json::from_value(fields).unwrap() };
    let result = |fields: Value| -> BatchResultJson {
        let mut value = json!({ "status": 409 });
        value
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    };

    // The fixture is what the store answers: revision 0, not deleted, no row.
    let absent: ConflictRes = parse("conflict_res.absent.json");
    assert_eq!(absent.current_rev, 0);
    assert!(!absent.deleted && absent.blob.is_none() && absent.tag.is_none());
    assert_eq!(absent.validate(), Ok(()));
    assert_eq!(
        BatchResultJson::conflict(absent).validate(),
        Ok(()),
        "the same answer inside a batch"
    );
    assert!(
        result(json!({ "current_rev": 0, "deleted": false }))
            .validate()
            .is_ok()
    );

    // Revision 0 never carries a row.
    for fields in [
        json!({ "current_rev": 0, "deleted": false, "blob": blob }),
        json!({ "current_rev": 0, "deleted": false, "tag": tag }),
        json!({ "current_rev": 0, "deleted": false, "blob": blob, "tag": tag }),
    ] {
        assert!(conflict(fields.clone()).validate().is_err(), "{fields}");
        assert!(result(fields.clone()).validate().is_err(), "{fields}");
    }
    // A live row from revision 1 on has both, and a tombstone has neither.
    for fields in [
        json!({ "current_rev": 4, "deleted": false }),
        json!({ "current_rev": 4, "deleted": false, "blob": blob }),
        json!({ "current_rev": 4, "deleted": false, "tag": tag }),
        json!({ "current_rev": 5, "deleted": true, "blob": blob, "tag": tag }),
        // A tombstone has a revision: deleted at 0 is no row at all.
        json!({ "current_rev": 0, "deleted": true }),
    ] {
        assert!(conflict(fields.clone()).validate().is_err(), "{fields}");
        assert!(result(fields.clone()).validate().is_err(), "{fields}");
    }
    for fields in [
        json!({ "current_rev": 4, "deleted": false, "blob": blob, "tag": tag }),
        json!({ "current_rev": 5, "deleted": true }),
    ] {
        assert!(conflict(fields.clone()).validate().is_ok(), "{fields}");
        assert!(result(fields.clone()).validate().is_ok(), "{fields}");
    }
}

#[test]
fn batch_res_has_one_to_100_valid_results() {
    let one = BatchResultJson::stored(2, 5, false);
    let with = |n: usize| BatchRes {
        results: vec![one.clone(); n],
    };
    assert_eq!(with(0).validate(), Err(WireError::Field("results")));
    assert_eq!(with(1).validate(), Ok(()));
    assert_eq!(with(MAX_BATCH_OPS).validate(), Ok(()));
    assert_eq!(
        with(MAX_BATCH_OPS + 1).validate(),
        Err(WireError::Field("results"))
    );
    let mut mixed = with(2);
    mixed.results[1].error = Some("internal".to_owned());
    assert!(mixed.validate().is_err());
    assert_eq!(parse::<BatchRes>("batch_res.json").validate(), Ok(()));
}

#[test]
fn null_counts_as_absent_for_batch_ops() {
    let live = json!({
        "id": hex16::encode(&[9; 16]),
        "base_rev": 1,
        "blob": b64url::encode(&[1, 1, 1, 9]),
        "tag": b64url::encode(&[3; 32]),
        "deleted": null,
        "tomb": null,
        "idem": hex16::encode(&[7; 16]),
        "resurrect": null,
    });
    let op: BatchOpJson = serde_json::from_value(live).unwrap();
    assert_eq!(
        (op.deleted, op.tomb.as_ref(), op.resurrect),
        (None, None, None)
    );
    assert!(matches!(
        op.validate(),
        Ok(BatchOpForm::Live {
            resurrect: false,
            ..
        })
    ));
    // Written back, the nulls are left out.
    let text = serde_json::to_string(&op).unwrap();
    assert!(!text.contains("null"), "{text}");

    let gone = json!({
        "id": hex16::encode(&[9; 16]),
        "base_rev": 2,
        "blob": null,
        "tag": null,
        "deleted": true,
        "tomb": b64url::encode(&[4; 40]),
        "idem": hex16::encode(&[7; 16]),
        "resurrect": null,
    });
    let op: BatchOpJson = serde_json::from_value(gone).unwrap();
    assert!(matches!(op.validate(), Ok(BatchOpForm::Deleted { .. })));
    assert!(!serde_json::to_string(&op).unwrap().contains("null"));
}

#[test]
fn items_res_next_after_is_32_lower_hex_or_absent() {
    let page: ItemsRes = parse("items_res.json");
    let value = json_of("items_res.json");
    let next = value["next_after"].as_str().unwrap();
    assert_eq!(next.len(), 32);
    assert!(next.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(page.next_after, Some(hex16::decode(next).unwrap()));
    assert!(page.has_more);
    // The last page leaves it out; written back, the field is not there.
    let last: ItemsRes = parse("items_res.last.json");
    assert_eq!(last.next_after, None);
    assert!(!last.has_more);
    assert!(json_of("items_res.last.json")["next_after"].is_null());
    assert!(!serde_json::to_string(&last).unwrap().contains("next_after"));
    // Anything else is refused.
    for bad in [
        next.to_uppercase(),
        next[1..].to_string(),
        format!("{next}0"),
        String::new(),
        format!("0x{}", &next[2..]),
    ] {
        let mut changed = value.clone();
        changed["next_after"] = json!(bad);
        assert!(
            serde_json::from_value::<ItemsRes>(changed).is_err(),
            "{bad:?}"
        );
    }
    let mut number = value.clone();
    number["next_after"] = json!(5);
    assert!(serde_json::from_value::<ItemsRes>(number).is_err());
    // The page holds changes the same way /changes does.
    assert_eq!(page.items.len(), 2);
    assert!(page.items.iter().any(|row| row.deleted));
    // `next_after` is there exactly when `has_more` is true.
    assert_eq!(page.validate(), Ok(()));
    assert_eq!(last.validate(), Ok(()));
    let mut more_without_next = page.clone();
    more_without_next.next_after = None;
    assert!(more_without_next.validate().is_err());
    let mut next_on_the_last = last.clone();
    next_on_the_last.next_after = page.next_after;
    assert!(next_on_the_last.validate().is_err());
}

#[test]
fn sync_event_payload_is_seq_only() {
    let event: SyncEventJson = parse("sync_event.json");
    assert_eq!(event.seq, 7);
    assert_eq!(keys(&json_of("sync_event.json")), BTreeSet::from(["seq"]));
    assert_eq!(
        serde_json::to_string(&SyncEventJson { seq: 12 }).unwrap(),
        r#"{"seq":12}"#
    );
    for bad in [
        r#"{"seq":7,"vault":"x"}"#,
        r#"{"seq":7,"x":1}"#,
        r#"{}"#,
        r#"{"seq":"7"}"#,
        r#"{"seq":-1}"#,
        r#"{"seq":9007199254740992}"#,
        r#"{"seq":1.5}"#,
    ] {
        assert!(serde_json::from_str::<SyncEventJson>(bad).is_err(), "{bad}");
    }
}

#[test]
fn checkpoint_answers_are_the_seq_and_the_stale_code() {
    let stored: CheckpointPutRes = parse("checkpoint_put_res.json");
    assert_eq!(stored.seq, 7);
    let stale: CheckpointStaleRes = parse("checkpoint_stale_res.json");
    assert_eq!(
        (stale.error.as_str(), stale.stored_seq),
        ("checkpoint_stale", 9)
    );
    assert_eq!(CheckpointStaleRes::new(9), stale);
    assert!(ERROR_CODES.contains(&stale.error.as_str()));
    // Only that code, and only those two fields.
    for bad in [
        r#"{"error":"conflict","stored_seq":9}"#,
        r#"{"error":"","stored_seq":9}"#,
        r#"{"error":"checkpoint_stale"}"#,
        r#"{"error":"checkpoint_stale","stored_seq":9,"x":1}"#,
    ] {
        assert!(
            serde_json::from_str::<CheckpointStaleRes>(bad).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn new_codes_have_their_status() {
    let golden: serde_json::Map<String, Value> =
        serde_json::from_str(&read("error_statuses.json")).unwrap();
    for (code, status) in [
        ("busy", 503),
        ("checkpoint_stale", 409),
        ("checkpoint_invalid", 422),
        ("restore_epoch_changed", 409),
        ("reauth_required", 403),
        ("second_factor_required", 403),
        ("write_conflict", 409),
        ("import_window_open", 409),
        ("import_window_invalid", 409),
    ] {
        assert!(ERROR_CODES.contains(&code), "{code}");
        assert_eq!(ferret_server::error::status_of(code).as_u16(), status);
        assert_eq!(ApiError::coded(code).status.as_u16(), status);
        assert_eq!(golden[code], status, "{code} in error_statuses.json");
    }
    // They come after the codes of the first version, so that list is unchanged.
    let at = |code: &str| ERROR_CODES.iter().position(|c| *c == code).unwrap();
    assert!(at("gone") < at("busy") && at("busy") < at("checkpoint_stale"));
    assert!(at("checkpoint_stale") < at("checkpoint_invalid"));
    assert!(at("checkpoint_invalid") < at("restore_epoch_changed"));
    // The codes of the third milestone follow, in this order (the codes of
    // device tokens come after them).
    let m3 = at("reauth_required");
    assert_eq!(
        &ERROR_CODES[m3..m3 + 5],
        [
            "reauth_required",
            "second_factor_required",
            "write_conflict",
            "import_window_open",
            "import_window_invalid",
        ]
    );
    assert!(at("restore_epoch_changed") < at("reauth_required"));
}

#[test]
fn restore_epoch_changed_has_status_409_on_both_sides() {
    let golden: serde_json::Map<String, Value> =
        serde_json::from_str(&read("error_statuses.json")).unwrap();
    assert!(ERROR_CODES.contains(&"restore_epoch_changed"));
    assert_eq!(golden["restore_epoch_changed"], 409);
    let status = ferret_server::error::status_of("restore_epoch_changed");
    assert_eq!(status.as_u16(), 409);
    assert_eq!(ApiError::coded("restore_epoch_changed").status, status);
    // The answer to a single write and to a checkpoint upload.
    let answer: RestoreEpochChangedRes = parse("restore_epoch_changed_res.json");
    assert_eq!(answer, RestoreEpochChangedRes::new(3));
    assert_eq!(
        serde_json::to_string(&answer).unwrap(),
        r#"{"error":"restore_epoch_changed","restore_epoch":3}"#
    );
    for bad in [
        r#"{"error":"conflict","restore_epoch":3}"#,
        r#"{"error":"","restore_epoch":3}"#,
        r#"{"error":"restore_epoch_changed"}"#,
        r#"{"error":"restore_epoch_changed","restore_epoch":-1}"#,
        r#"{"error":"restore_epoch_changed","restore_epoch":9007199254740992}"#,
        r#"{"error":"restore_epoch_changed","restore_epoch":3,"x":1}"#,
    ] {
        assert!(
            serde_json::from_str::<RestoreEpochChangedRes>(bad).is_err(),
            "{bad}"
        );
    }
    // In a batch it is its own form: 409, the code and the epoch, and no field of another form.
    let batch: BatchRes = parse("batch_res.restore_epoch_changed.json");
    assert_eq!(batch.validate(), Ok(()));
    assert_eq!(batch.results[1], BatchResultJson::restore_epoch_changed(3));
    let value = serde_json::to_value(&batch.results[1]).unwrap();
    assert_eq!(
        keys(&value),
        BTreeSet::from(["status", "error", "restore_epoch"])
    );
    assert!(!has_null(&value));
    let bad = |value: Value| {
        serde_json::from_value::<BatchResultJson>(value)
            .unwrap()
            .validate()
            .is_err()
    };
    assert!(bad(
        json!({ "status": 422, "error": "restore_epoch_changed", "restore_epoch": 3 })
    ));
    assert!(bad(
        json!({ "status": 200, "error": "restore_epoch_changed", "restore_epoch": 3 })
    ));
    assert!(bad(
        json!({ "status": 409, "error": "restore_epoch_changed" })
    ));
    assert!(bad(
        json!({ "status": 409, "error": "restore_epoch_changed", "restore_epoch": 3, "rev": 2 })
    ));
    assert!(bad(
        json!({ "status": 409, "error": "restore_epoch_changed", "restore_epoch": 3, "current_rev": 2 })
    ));
    assert!(bad(
        json!({ "status": 409, "error": "restore_epoch_changed", "restore_epoch": 3, "deleted": true })
    ));
    assert!(bad(
        json!({ "status": 422, "error": "idem_reuse", "restore_epoch": 3 })
    ));
    assert!(bad(
        json!({ "status": 200, "rev": 2, "seq": 5, "replayed": false, "restore_epoch": 3 })
    ));
    assert!(bad(
        json!({ "status": 409, "current_rev": 5, "deleted": true, "restore_epoch": 3 })
    ));
    assert!(bad(json!({ "status": 409, "restore_epoch": 3 })));
    // A refusal never has the code of this form without its epoch.
    assert!(bad(
        json!({ "status": 409, "error": "restore_epoch_changed" })
    ));
}

#[test]
fn m2_fixtures_with_restore_seq_roundtrip_in_rust_and_js() {
    // `web/test/unit/wire.test.mjs` runs the same checks under the same name.
    let changes: ChangesRes = parse("changes_res.json");
    assert_eq!((changes.restore_epoch, changes.restore_seq), (2, 4));
    let empty: ChangesRes = parse("changes_res.empty.json");
    assert_eq!((empty.restore_epoch, empty.restore_seq), (0, 0));
    let listing: ItemsRes = parse("items_res.json");
    assert_eq!((listing.restore_epoch, listing.restore_seq), (2, 4));
    let last_page: ItemsRes = parse("items_res.last.json");
    assert_eq!((last_page.restore_epoch, last_page.restore_seq), (0, 0));
    // The field sits after restore_epoch, and a missing or bad one is refused.
    let text = read("changes_res.json");
    assert!(text.contains(r#""restore_epoch":2,"restore_seq":4"#));
    for name in ["changes_res.json", "items_res.json"] {
        let value = json_of(name);
        let mut without = value.clone();
        without.as_object_mut().unwrap().remove("restore_seq");
        let refused = |value: Value| {
            if name == "changes_res.json" {
                serde_json::from_value::<ChangesRes>(value).is_err()
            } else {
                serde_json::from_value::<ItemsRes>(value).is_err()
            }
        };
        assert!(refused(without), "{name} without restore_seq");
        for bad in [
            json!(-1),
            json!(1.5),
            json!("4"),
            json!(9_007_199_254_740_992_u64),
        ] {
            let mut changed = value.clone();
            changed["restore_seq"] = bad.clone();
            assert!(refused(changed), "{name} {bad}");
        }
    }

    // The frozen rows: a live row has a hash, a tombstone has none.
    let page: RestoreRowsRes = parse("restore_rows_res.json");
    assert_eq!((page.restore_epoch, page.restore_seq), (2, 4));
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.rows.iter().filter(|row| row.hash.is_some()).count(), 1);
    assert!(page.rows[0].id < page.rows[1].id, "item id order");
    assert!(page.rows.iter().all(|row| row.rev >= 1 && row.seq >= 1));
    assert_eq!(page.next_after, Some(page.rows[1].id));
    assert!(page.has_more);
    assert_eq!(page.validate(), Ok(()));
    let last: RestoreRowsRes = parse("restore_rows_res.last.json");
    assert_eq!(last.next_after, None);
    assert!(!serde_json::to_string(&last).unwrap().contains("next_after"));
    assert_eq!(last.validate(), Ok(()));
    let never: RestoreRowsRes = parse("restore_rows_res.empty.json");
    assert_eq!(
        serde_json::to_string(&never).unwrap(),
        r#"{"restore_epoch":0,"restore_seq":0,"rows":[],"has_more":false}"#
    );
    assert_eq!(never.validate(), Ok(()));
    let mut more_without_next = page.clone();
    more_without_next.next_after = None;
    assert!(more_without_next.validate().is_err());
    let mut next_on_the_last = last.clone();
    next_on_the_last.next_after = page.next_after;
    assert!(next_on_the_last.validate().is_err());
    // A tombstone's hash is left out when written, and a hash is 32 bytes.
    let value = json_of("restore_rows_res.json");
    let rows = value["rows"].as_array().unwrap();
    assert_eq!(
        rows.iter().filter(|row| row.get("hash").is_some()).count(),
        1
    );
    assert!(!has_null(&value));
    for hash in [
        b64url::encode(&[1; 31]),
        b64url::encode(&[1; 33]),
        format!("{}=", b64url::encode(&[1; 32])),
    ] {
        let mut changed = value.clone();
        changed["rows"][0]["hash"] = json!(hash);
        assert!(serde_json::from_value::<RestoreRowsRes>(changed).is_err());
    }
    let mut unknown = value.clone();
    unknown["rows"][0]["x"] = json!(1);
    assert!(serde_json::from_value::<RestoreRowsRes>(unknown).is_err());
}

#[test]
fn put_batch_and_checkpoint_requests_carry_an_optional_restore_epoch() {
    let put: PutItemReq = parse("put_item_req.restore_epoch.json");
    assert_eq!(put.restore_epoch, Some(2));
    assert!(put.validate().is_ok());
    let plain: PutItemReq = parse("put_item_req.live.json");
    assert_eq!(
        plain.restore_epoch, None,
        "a client without the condition still works"
    );
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("restore_epoch")
    );
    // null is a field that is left out.
    let mut with_null = json_of("put_item_req.live.json");
    with_null["restore_epoch"] = Value::Null;
    let read_back: PutItemReq = serde_json::from_value(with_null).unwrap();
    assert_eq!(read_back.restore_epoch, None);

    let batch: BatchReq = parse("batch_req.json");
    assert_eq!(batch.ops[0].restore_epoch, Some(2));
    assert_eq!(batch.ops[1].restore_epoch, None);
    let upload: CheckpointPutReq = parse("checkpoint_put_req.restore_epoch.json");
    assert_eq!(upload.restore_epoch, Some(2));
    let bare: CheckpointPutReq = parse("checkpoint_put_req.json");
    assert_eq!(bare.restore_epoch, None);

    for bad in [
        json!(-1),
        json!(1.5),
        json!("2"),
        json!(true),
        json!([2]),
        json!(9_007_199_254_740_992_u64),
    ] {
        let mut put = json_of("put_item_req.restore_epoch.json");
        put["restore_epoch"] = bad.clone();
        assert!(serde_json::from_value::<PutItemReq>(put).is_err(), "{bad}");
        let mut batch = json_of("batch_req.json");
        batch["ops"][0]["restore_epoch"] = bad.clone();
        assert!(serde_json::from_value::<BatchReq>(batch).is_err(), "{bad}");
        let mut upload = json_of("checkpoint_put_req.restore_epoch.json");
        upload["restore_epoch"] = bad.clone();
        assert!(
            serde_json::from_value::<CheckpointPutReq>(upload).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn invalid_cases_are_refused_the_same_way_in_rust_and_js() {
    // `web/test/unit/wire.test.mjs` runs the same cases of the same file under
    // the same name; both sides refuse each at its layer with its code.
    let cases: Vec<Invalid> = parse("invalid.json");
    let m2: Vec<&Invalid> = cases
        .iter()
        .filter(|case| M2_SHAPES.contains(&case.shape.as_str()))
        .collect();
    assert!(m2.len() >= 100, "found only {} cases", m2.len());
    for case in &m2 {
        assert_refused(case);
    }
    // Every new shape has cases, and the two with a second step have it at
    // both layers.
    for shape in M2_SHAPES {
        assert!(m2.iter().any(|case| case.shape == *shape), "{shape}");
    }
    for shape in ["batch_req", "batch_res"] {
        assert!(
            m2.iter()
                .any(|case| case.shape == shape && case.layer == "validate"),
            "{shape}"
        );
    }
    assert!(m2.iter().any(|case| case.error == "tombstone_invalid"));

    // The shapes of the third milestone, the same way.
    let m3: Vec<&Invalid> = cases
        .iter()
        .filter(|case| M3_SHAPES.contains(&case.shape.as_str()))
        .collect();
    assert!(m3.len() >= 150, "found only {} cases", m3.len());
    for case in &m3 {
        assert_refused(case);
    }
    for shape in M3_SHAPES {
        assert!(m3.iter().any(|case| case.shape == *shape), "{shape}");
    }
    for shape in ["recovery_res", "batch_req_import"] {
        assert!(
            m3.iter()
                .any(|case| case.shape == shape && case.layer == "validate"),
            "{shape}"
        );
    }
    for code in [
        "malformed_registration_request",
        "malformed_registration_record",
    ] {
        assert!(m3.iter().any(|case| case.error == code), "{code}");
    }

    // The shapes of devices and their tokens, the same way.
    let m5a: Vec<&Invalid> = cases
        .iter()
        .filter(|case| M5A_SHAPES.contains(&case.shape.as_str()))
        .collect();
    assert!(m5a.len() >= 100, "found only {} cases", m5a.len());
    for case in &m5a {
        assert_refused(case);
    }
    for shape in M5A_SHAPES {
        assert!(m5a.iter().any(|case| case.shape == *shape), "{shape}");
    }
    assert!(
        m5a.iter()
            .any(|case| case.shape == "login_finish_req_device" && case.error == "malformed_ke3")
    );
    // The cases the token shapes need: a token of 42 and 44 characters, with
    // `=` and with spare bits; another `token_type`; an empty and a long
    // device name; an unknown platform; a list over 200; an unknown kind.
    for name in [
        "token_refresh_req refresh_token 42 characters",
        "token_refresh_req refresh_token 44 characters",
        "token_refresh_req refresh_token padded",
        "token_refresh_req refresh_token spare bits",
        "token_res access_token 42 characters",
        "token_res refresh_token spare bits",
        "token_revoke_req refresh_token padded",
        "login_finish_res_device access_token 44 characters",
        "token_res token_type \"Bearer\"",
        "login_finish_res_device token_type \"dpop\"",
        "login_finish_req_device device_name empty",
        "login_finish_req_device device_name 65 characters",
        "login_finish_req_device platform \"freebsd\"",
        "devices_res platform \"freebsd\"",
        "devices_res with 201 devices",
        "devices_res kind \"browser\"",
    ] {
        assert!(
            m5a.iter().any(|case| case.name == name),
            "no case named {name}"
        );
    }

    // The shapes of several accounts, the same way.
    let l1: Vec<&Invalid> = cases
        .iter()
        .filter(|case| L1_SHAPES.contains(&case.shape.as_str()))
        .collect();
    assert!(l1.len() >= 80, "found only {} cases", l1.len());
    for case in &l1 {
        assert_refused(case);
    }
    for shape in L1_SHAPES {
        assert!(l1.iter().any(|case| case.shape == *shape), "{shape}");
    }
    // An invitation of 42 and 44 characters and one with `-`; a kind with a
    // capital letter; a page of more than 100 events.
    for name in [
        "register_start_req_invite invite 42 characters",
        "register_start_req_invite invite 44 characters",
        "register_start_req_invite invite with -",
        "invite_check_req invite 42 characters",
        "invite_check_req invite 44 characters",
        "invite_check_req invite with -",
        "account_events_res kind upper case",
        "account_events_res kind 65 characters",
        "account_events_res kind empty",
        "account_events_res actor \"root\"",
        "account_events_res actor_name 255 characters",
        "account_events_res with 101 events",
        "invite_check_res invited_by 255 characters",
    ] {
        assert!(
            l1.iter().any(|case| case.name == name),
            "no case named {name}"
        );
    }
    assert!(
        l1.iter()
            .any(|case| case.shape == "register_start_req_invite"
                && case.error == "malformed_registration_request")
    );

    // The shapes of sharing, the same way.
    let l2: Vec<&Invalid> = cases
        .iter()
        .filter(|case| L2_SHAPES.contains(&case.shape.as_str()))
        .collect();
    assert!(l2.len() >= 500, "found only {} cases", l2.len());
    for case in &l2 {
        assert_refused(case);
    }
    for shape in L2_SHAPES {
        assert!(l2.iter().any(|case| case.shape == *shape), "{shape}");
    }
    for shape in ["contacts_res", "stop_req", "resume_req"] {
        assert!(
            l2.iter()
                .any(|case| case.shape == shape && case.layer == "validate"),
            "{shape}"
        );
    }
    for code in ["user_keys_invalid", "too_large"] {
        assert!(l2.iter().any(|case| case.error == code), "{code}");
    }
    // An item key sealed in 79 and 81 bytes, 11 shares in `reseal`, an e-mail
    // of 255 characters and a key generation of 0, wherever they occur.
    for name in [
        "share_create_req ik_seal one short",
        "share_create_req ik_seal one long",
        "inbox_res share ik_seal one short",
        "inbox_res share ik_seal one long",
        "stop_req reseal ik_seal one short",
        "stop_req reseal ik_seal one long",
        "stop_req with 11 in reseal",
        "resume_req with 11 in reseal",
        "stop_req with 11 in stop",
        "stop_req: 4 in stop and 7 in reseal",
        "lookup_req email 255 characters",
        "lookup_req email 255 bytes in 128 characters",
        "lookup_res email 255 characters",
        "inbox_res share sharer_email 255 characters",
        "outgoing_res share recipient_email 255 characters",
        "user_keys_put_req key_generation 0",
        "user_keys_put_req key_generation 2^32",
        "lookup_res keys key_generation 0",
        "share_create_req key_generation 0",
        "stop_req reseal key_generation 0",
        "contacts_put_req blob of 65 537 bytes",
        "contacts_res: rev 0 with a book",
        "resume_req: an empty reseal",
        "share_create_req rev 0",
        "row_sig_req rev 0",
        "inbox_res share rev 0",
        "shared_row_res rev 0",
        "outgoing_res item signed_rev 0",
        "row_unsigned_res signed_rev 0",
        "stop_res rev 0",
        "contacts_put_res rev 0",
        "inbox_res share with a repeated field",
        "stop_req reseal with a repeated field",
    ] {
        assert!(
            l2.iter().any(|case| case.name == name),
            "no case named {name}"
        );
    }
    // A repeated field is refused in every shape of sharing.
    for shape in L2_SHAPES {
        assert!(
            l2.iter()
                .any(|case| case.shape == *shape && case.name.ends_with("with a repeated field")),
            "{shape}"
        );
    }
}

#[test]
fn debug_of_the_new_types_is_redacted() {
    let batch: BatchReq = parse("batch_req.json");
    let result: BatchRes = parse("batch_res.json");
    let upload: CheckpointPutReq = parse("checkpoint_put_req.json");
    let page: ItemsRes = parse("items_res.json");
    let rows: RestoreRowsRes = parse("restore_rows_res.json");
    let changed: RestoreEpochChangedRes = parse("restore_epoch_changed_res.json");
    let event: SyncEventJson = parse("sync_event.json");
    let stored: CheckpointPutRes = parse("checkpoint_put_res.json");
    let stale: CheckpointStaleRes = parse("checkpoint_stale_res.json");
    for (shown, expected) in [
        (format!("{batch:?}"), "BatchReq([redacted])"),
        (format!("{:?}", batch.ops[0]), "BatchOpJson([redacted])"),
        (format!("{result:?}"), "BatchRes([redacted])"),
        (
            format!("{:?}", result.results[2]),
            "BatchResultJson([redacted])",
        ),
        (format!("{upload:?}"), "CheckpointPutReq([redacted])"),
        (format!("{page:?}"), "ItemsRes([redacted])"),
        (format!("{rows:?}"), "RestoreRowsRes([redacted])"),
        (format!("{:?}", rows.rows[0]), "RestoreRowJson([redacted])"),
        (format!("{changed:?}"), "RestoreEpochChangedRes([redacted])"),
        (format!("{event:?}"), "SyncEventJson([redacted])"),
        (format!("{stored:?}"), "CheckpointPutRes([redacted])"),
        (format!("{stale:?}"), "CheckpointStaleRes([redacted])"),
        (
            format!("{:?}", batch.ops[0].validate().unwrap()),
            "BatchOpForm::Live([redacted])",
        ),
        (
            format!("{:?}", batch.ops[2].validate().unwrap()),
            "BatchOpForm::Deleted([redacted])",
        ),
    ] {
        assert_eq!(shown, expected);
    }
}

// ---------------------------------------------------------- the third milestone

#[test]
fn m3_fixtures_roundtrip_byte_for_byte() {
    // `web/test/unit/wire.test.mjs` reads the same files under the matching name.
    let all = fixtures();
    let names: BTreeSet<&str> = M3_FIXTURES.iter().copied().collect();
    for name in &names {
        assert!(
            all.iter().any(|(file, _)| file == name),
            "{name} is missing"
        );
    }
    for (name, shape) in all.iter().filter(|(name, _)| names.contains(name.as_str())) {
        let text = read(name);
        let text = text.trim_end_matches('\n');
        assert_eq!(
            round_trip(shape, text).unwrap_or_else(|e| panic!("{name}: {e}")),
            text,
            "{name} changes when it is read and written"
        );
        assert_eq!(check_step(shape, text), Ok(()), "{name}");
        assert!(
            !has_null(&serde_json::from_str::<Value>(text).unwrap()),
            "{name}"
        );
    }
    // Every new shape has a fixture of its own.
    let covered: BTreeSet<&str> = all.iter().map(|(_, shape)| shape.as_str()).collect();
    for shape in M3_SHAPES {
        assert!(covered.contains(shape), "{shape}");
    }
    // The shapes read what a client or the server writes: the first fields in order.
    assert_eq!(
        keys(&json_of("password_put_req.json")),
        BTreeSet::from([
            "registration_record",
            "ksf_profile",
            "wrap",
            "kek_generation",
            "manifest"
        ])
    );
    assert!(read("password_put_req.json").starts_with(r#"{"registration_record":"#));
    assert!(read("recover_req.json").starts_with(r#"{"registration_record":"#));
    assert!(read("recovery_put_req.json").starts_with(r#"{"wrap":"#));
}

#[test]
fn m3_lengths_match_the_spec() {
    // The signed bodies and their limits (Spec: Fase 1 § 4.6).
    assert_eq!(
        (MAX_SIGNED_BODY, NONCE_LEN, PROOF_LEN),
        (256 * 1024, 32, 64)
    );
    assert_eq!((PASSWORD_WRAP_LEN, RECOVERY_WRAP_LEN), (104, 72));
    let challenge: ChallengeRes = parse("challenge_res.json");
    assert_eq!(challenge.nonce.len(), NONCE_LEN);
    assert_eq!(challenge.expires_in, 300);

    // Spec: Fase 1 § 4.3: a password wrap is 104 bytes, a recovery wrap 72.
    let password: PasswordPutReq = parse("password_put_req.json");
    assert_eq!(password.registration_record.len(), 192);
    assert_eq!(password.wrap.len(), 104);
    assert_eq!(password.kek_generation, 2);
    assert_eq!(password.manifest.rev, 2);
    let recovery: RecoveryPutReq = parse("recovery_put_req.json");
    assert_eq!((recovery.wrap.len(), recovery.pk_r.len()), (72, 32));
    // Spec: Fase 1 § 6.3 step 4.
    let recover: RecoverReq = parse("recover_req.json");
    assert_eq!(recover.registration_record.len(), 192);
    assert_eq!((recover.pw_wrap.len(), recover.rk_wrap.len()), (104, 72));
    // The client sends the generations of both new wraps: the AAD binds them.
    assert_eq!(
        (recover.pw_kek_generation, recover.rk_kek_generation),
        (2, 2)
    );
    assert_eq!(recover.pk_r_new.len(), 32);
    assert_eq!(recover.manifest.rev, 2);
    let reregister: ReregisterStartReq = parse("reregister_start_req.json");
    assert_eq!(reregister.registration_request.len(), 32);
    let answer: ReregisterStartRes = parse("reregister_start_res.json");
    assert_eq!(answer.registration_response.len(), 64);

    // The answer to the recovery read: the recovery method, with 72 bytes.
    let read_back: RecoveryRes = parse("recovery_res.json");
    assert_eq!(read_back.validate(), Ok(()));
    assert_eq!(read_back.wrap.method_type, 2);
    assert_eq!(read_back.wrap.wrap.len(), RECOVERY_WRAP_LEN);

    // The answers to the writes.
    assert_eq!(
        parse::<PasswordPutRes>("password_put_res.json"),
        PasswordPutRes {
            kek_generation: 2,
            seq: 9
        }
    );
    // The answer to the recovery write is the same shape.
    assert_eq!(
        parse::<RecoveryPutRes>("recovery_put_res.json"),
        PasswordPutRes {
            kek_generation: 3,
            seq: 10
        }
    );
    assert_eq!(
        parse::<RecoverRes>("recover_res.json"),
        RecoverRes {
            session_ended: true,
            seq: 9
        }
    );
    // The import window: the batch names the window the answer gave.
    let window: ImportWindowRes = parse("import_window_res.json");
    assert_eq!((window.ops, window.expires_in), (250, 1800));
    assert_eq!(parse::<ImportWindowReq>("import_window_req.json").ops, 250);
    let import: BatchReq = parse("batch_req_import.json");
    assert_eq!(import.import_window, Some(window.window_id));
    assert_eq!(import.validate(), Ok(()));
    assert!(import.ops.iter().all(|op| op.validate().is_ok()));
    assert!(ERROR_CODES.contains(&"import_window_invalid"));
}

#[test]
fn password_put_req_refuses_wrong_lengths_and_unknown_fields() {
    // Spec: Fase 1 § 4.3 and § 4.6: record 192, wrap 104.
    let base = json_of("password_put_req.json");
    let with = |field: &str, value: Value| {
        let mut changed = base.clone();
        changed[field] = value;
        serde_json::from_value::<PasswordPutReq>(changed)
    };
    assert!(serde_json::from_value::<PasswordPutReq>(base.clone()).is_ok());
    for (field, size) in [("registration_record", 192usize), ("wrap", 104)] {
        for wrong in [0, size - 1, size + 1, 2 * size] {
            assert!(
                with(field, json!(b64url::encode(&vec![5u8; wrong]))).is_err(),
                "{field} with {wrong} bytes"
            );
        }
        assert!(
            with(
                field,
                json!(format!("{}=", b64url::encode(&vec![5u8; size])))
            )
            .is_err()
        );
        assert!(with(field, json!(5)).is_err());
    }
    // The wrap of a recovery key is not a wrap of a password.
    assert!(with("wrap", json!(b64url::encode(&[5u8; 72]))).is_err());
    // The record has its own code; the wrap is a plain bad request.
    let record_error = with("registration_record", json!(b64url::encode(&[5u8; 191])))
        .unwrap_err()
        .to_string();
    assert_eq!(refusal_code(&record_error), "malformed_registration_record");
    let wrap_error = with("wrap", json!(b64url::encode(&[5u8; 103])))
        .unwrap_err()
        .to_string();
    assert_eq!(refusal_code(&wrap_error), "bad_request");
    // A profile is a byte, a generation is 32 bits.
    for bad in [json!(256), json!(-1), json!("1"), json!(1.5)] {
        assert!(with("ksf_profile", bad.clone()).is_err(), "{bad}");
    }
    assert!(with("ksf_profile", json!(255)).is_ok());
    for bad in [json!(4_294_967_296_u64), json!(-1), json!("2"), json!(1.5)] {
        assert!(with("kek_generation", bad.clone()).is_err(), "{bad}");
    }
    assert!(with("kek_generation", json!(4_294_967_295_u64)).is_ok());
    // Unknown fields, at the top and in the manifest; every field is needed.
    assert!(serde_json::from_str::<PasswordPutReq>(&with_unknown(&base)).is_err());
    let mut nested = base.clone();
    nested["manifest"]["x"] = json!(1);
    assert!(serde_json::from_value::<PasswordPutReq>(nested).is_err());
    for field in base.as_object().unwrap().keys() {
        let mut without = base.clone();
        without.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<PasswordPutReq>(without).is_err(),
            "{field}"
        );
    }
    // The answer has the same two integers, and no other field.
    let answer = json_of("password_put_res.json");
    assert!(serde_json::from_str::<PasswordPutRes>(&with_unknown(&answer)).is_err());
    for bad in [
        r#"{"kek_generation":4294967296,"seq":1}"#,
        r#"{"kek_generation":1,"seq":9007199254740992}"#,
    ] {
        assert!(
            serde_json::from_str::<PasswordPutRes>(bad).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn recovery_put_req_refuses_a_password_sized_wrap() {
    // Spec: Fase 1 § 4.3: a recovery wrap has no key commitment, 72 bytes.
    let base = json_of("recovery_put_req.json");
    let with = |field: &str, value: Value| {
        let mut changed = base.clone();
        changed[field] = value;
        serde_json::from_value::<RecoveryPutReq>(changed)
    };
    assert!(serde_json::from_value::<RecoveryPutReq>(base.clone()).is_ok());
    for wrong in [0, 71, 73, 104] {
        assert!(
            with("wrap", json!(b64url::encode(&vec![5u8; wrong]))).is_err(),
            "a wrap of {wrong} bytes"
        );
    }
    for wrong in [0, 31, 33, 64] {
        assert!(
            with("pk_r", json!(b64url::encode(&vec![5u8; wrong]))).is_err(),
            "a key of {wrong} bytes"
        );
    }
    assert!(with("kek_generation", json!(4_294_967_296_u64)).is_err());
    assert!(serde_json::from_str::<RecoveryPutReq>(&with_unknown(&base)).is_err());
    for field in base.as_object().unwrap().keys() {
        let mut without = base.clone();
        without.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<RecoveryPutReq>(without).is_err(),
            "{field}"
        );
    }
    // The answer of the recovery read: the wrap is the recovery method, 72 bytes.
    let mut answer = json_of("recovery_res.json");
    assert_eq!(
        serde_json::from_value::<RecoveryRes>(answer.clone())
            .unwrap()
            .validate(),
        Ok(())
    );
    // A recovery wrap has no passkey field.
    for field in ["credential_id", "prf_salt"] {
        let mut passkey = answer.clone();
        passkey["wrap"][field] = json!(b64url::encode(&[5u8; 32]));
        let read_back: RecoveryRes = serde_json::from_value(passkey).unwrap();
        assert_eq!(
            read_back.validate(),
            Err(WireError::Field("wrap")),
            "{field}"
        );
    }
    for (method_type, wrap_len) in [(1, 72), (3, 72), (2, 104), (2, 71), (2, 0)] {
        answer["wrap"]["method_type"] = json!(method_type);
        answer["wrap"]["wrap"] = json!(b64url::encode(&vec![5u8; wrap_len]));
        let read_back: RecoveryRes = serde_json::from_value(answer.clone()).unwrap();
        assert_eq!(
            read_back.validate(),
            Err(WireError::Field("wrap")),
            "type {method_type}, {wrap_len} bytes"
        );
    }
}

#[test]
fn recover_req_needs_every_field() {
    // Spec: Fase 1 § 6.3 step 4: `{ registration_record, ksf_profile, pw_wrap,
    // rk_wrap, pk_r_new, manifest }`.
    let base = json_of("recover_req.json");
    assert_eq!(
        keys(&base),
        BTreeSet::from([
            "registration_record",
            "ksf_profile",
            "pw_wrap",
            "rk_wrap",
            "pw_kek_generation",
            "rk_kek_generation",
            "pk_r_new",
            "manifest"
        ])
    );
    assert!(serde_json::from_value::<RecoverReq>(base.clone()).is_ok());
    for field in base.as_object().unwrap().keys() {
        let mut without = base.clone();
        without.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<RecoverReq>(without).is_err(),
            "{field}"
        );
        // A `null` is not a value for a field that is needed.
        let mut null = base.clone();
        null[field] = Value::Null;
        assert!(
            serde_json::from_value::<RecoverReq>(null).is_err(),
            "{field}"
        );
    }
    assert!(serde_json::from_str::<RecoverReq>(&with_unknown(&base)).is_err());
    let with = |field: &str, value: Value| {
        let mut changed = base.clone();
        changed[field] = value;
        serde_json::from_value::<RecoverReq>(changed)
    };
    // The two wraps are not interchangeable.
    assert!(with("pw_wrap", json!(b64url::encode(&[5u8; 72]))).is_err());
    assert!(with("rk_wrap", json!(b64url::encode(&[5u8; 104]))).is_err());
    for (field, size) in [
        ("registration_record", 192usize),
        ("pw_wrap", 104),
        ("rk_wrap", 72),
        ("pk_r_new", 32),
    ] {
        assert!(with(field, json!(b64url::encode(&vec![5u8; size - 1]))).is_err());
        assert!(with(field, json!(b64url::encode(&vec![5u8; size + 1]))).is_err());
    }
    assert!(with("ksf_profile", json!(256)).is_err());
    // The two generations are 32-bit whole numbers.
    for field in ["pw_kek_generation", "rk_kek_generation"] {
        for bad in [json!(4_294_967_296_u64), json!(-1), json!("2"), json!(1.5)] {
            assert!(with(field, bad.clone()).is_err(), "{field} {bad}");
        }
        assert!(with(field, json!(4_294_967_295_u64)).is_ok(), "{field}");
    }
    let answer = json_of("recover_res.json");
    assert!(serde_json::from_str::<RecoverRes>(&with_unknown(&answer)).is_err());
    assert!(serde_json::from_str::<RecoverRes>(r#"{"session_ended":true}"#).is_err());
    assert!(serde_json::from_str::<RecoverRes>(r#"{"session_ended":"yes","seq":1}"#).is_err());
}

#[test]
fn batch_req_without_import_window_is_the_m2_shape() {
    // The batch of the second milestone has no `import_window`, reads as it
    // did, and is written back without the field.
    let plain: BatchReq = parse("batch_req.json");
    assert_eq!(plain.import_window, None);
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("import_window")
    );
    assert_eq!(
        serde_json::to_string(&plain).unwrap(),
        read("batch_req.json").trim_end_matches('\n')
    );
    // `null` is a field that is left out.
    let mut with_null = json_of("batch_req.json");
    with_null["import_window"] = Value::Null;
    let read_back: BatchReq = serde_json::from_value(with_null).unwrap();
    assert_eq!(read_back.import_window, None);
    assert!(!serde_json::to_string(&read_back).unwrap().contains("null"));
    // With the window, the field comes last, as an id.
    let import: BatchReq = parse("batch_req_import.json");
    let window: ImportWindowRes = parse("import_window_res.json");
    assert_eq!(import.import_window, Some(window.window_id));
    let written = serde_json::to_string(&import).unwrap();
    assert!(written.ends_with(&format!(
        r#""import_window":"{}"}}"#,
        hex16::encode(&window.window_id)
    )));
    // The count and the forms of the operations are the same rules.
    assert_eq!(import.validate(), Ok(()));
    let mut empty = import.clone();
    empty.ops.clear();
    assert_eq!(empty.validate(), Err(WireError::Field("ops")));
    // The window is an id: lower-case hexadecimal, 32 characters.
    for bad in [
        json!(hex16::encode(&window.window_id).to_uppercase()),
        json!("00"),
        json!(5),
        json!(""),
    ] {
        let mut changed = json_of("batch_req_import.json");
        changed["import_window"] = bad.clone();
        assert!(
            serde_json::from_value::<BatchReq>(changed).is_err(),
            "{bad}"
        );
    }
    // An unknown field is still refused.
    let mut unknown = json_of("batch_req_import.json");
    unknown["x"] = json!(1);
    assert!(serde_json::from_value::<BatchReq>(unknown).is_err());
}

#[test]
fn session_res_scope_is_one_of_the_four_scopes() {
    // Spec: Fase 1 § 6.3 step 1 and § 4.6: the scopes a session can have.
    assert_eq!(
        SESSION_SCOPES,
        ["full", "pending_2fa", "account_reset", "unverified"]
    );
    // The list is the words of `SessionScope`. The match has no catch-all, so a
    // new scope stops this test from compiling until the list and the web
    // reader know it.
    let words = |scope: SessionScope| match scope {
        SessionScope::Full
        | SessionScope::Pending2fa
        | SessionScope::AccountReset
        | SessionScope::Unverified => scope.as_str(),
    };
    let from_auth = [
        words(SessionScope::Full),
        words(SessionScope::Pending2fa),
        words(SessionScope::AccountReset),
        words(SessionScope::Unverified),
    ];
    assert_eq!(from_auth.len(), SESSION_SCOPES.len());
    for word in from_auth {
        assert!(SESSION_SCOPES.contains(&word), "{word}");
    }
    let base = json_of("session_res.json");
    for scope in SESSION_SCOPES {
        let mut changed = base.clone();
        changed["scope"] = json!(scope);
        let session: SessionRes = serde_json::from_value(changed).unwrap();
        assert_eq!(session.scope, *scope);
    }
    for bad in [
        json!(""),
        json!("Full"),
        json!("FULL"),
        json!("admin"),
        json!("reset"),
        json!("full "),
        json!(1),
        Value::Null,
    ] {
        let mut changed = base.clone();
        changed["scope"] = bad.clone();
        assert!(
            serde_json::from_value::<SessionRes>(changed).is_err(),
            "{bad}"
        );
    }
    // The time of the fresh check is an optional whole number.
    let session: SessionRes = parse("session_res.json");
    assert_eq!(session.reauth_until, Some(1_800_000_300));
    let admin: SessionRes = parse("session_res.admin.json");
    assert_eq!(admin.reauth_until, None);
    // Whether the user is an administrator: true in the vault origin's answer,
    // left out when false (and in the admin origin's answer).
    assert_eq!(session.admin, Some(true));
    assert_eq!(admin.admin, None);
    // `null` is absent, as the web parser has it, and anything but a boolean is refused.
    let mut null = base.clone();
    null["admin"] = Value::Null;
    assert_eq!(
        serde_json::from_value::<SessionRes>(null).unwrap().admin,
        None
    );
    for bad in [json!("true"), json!(1), json!([])] {
        let mut changed = base.clone();
        changed["admin"] = bad.clone();
        assert!(
            serde_json::from_value::<SessionRes>(changed).is_err(),
            "{bad}"
        );
    }
    assert!(!serde_json::to_string(&admin).unwrap().contains("admin\":"));
    assert!(
        serde_json::to_string(&session)
            .unwrap()
            .contains("\"admin\":true")
    );
    assert!(
        !serde_json::to_string(&admin)
            .unwrap()
            .contains("reauth_until")
    );
    let mut null = base.clone();
    null["reauth_until"] = Value::Null;
    assert_eq!(
        serde_json::from_value::<SessionRes>(null)
            .unwrap()
            .reauth_until,
        None
    );
    for bad in [
        json!(-1),
        json!(1.5),
        json!("1800000300"),
        json!(9_007_199_254_740_992_u64),
    ] {
        let mut changed = base.clone();
        changed["reauth_until"] = bad.clone();
        assert!(
            serde_json::from_value::<SessionRes>(changed).is_err(),
            "{bad}"
        );
    }
    // The scope of a redeemed code is the one reset scope.
    assert!(SESSION_SCOPES.contains(&wire::REDEEM_SCOPE));
    let redeemed: RedeemRes = parse("redeem_res.json");
    assert_eq!(redeemed.scope, "account_reset");
    for bad in ["full", "pending_2fa", "unverified", "", "Account_reset"] {
        assert!(
            serde_json::from_value::<RedeemRes>(json!({ "scope": bad })).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn sign_in_code_and_import_window_bodies_have_the_fields_of_the_plan() {
    let redeem: RedeemReq = parse("redeem_req.json");
    assert_eq!(redeem.email, "ada@example.test");
    assert!(!redeem.code.is_empty());
    for bad in [
        r#"{"email":"a@b.c"}"#,
        r#"{"code":"x"}"#,
        r#"{"email":"a@b.c","code":5}"#,
        r#"{"email":"a@b.c","code":"x","x":1}"#,
        r#"{"code":"x","next":"/"}"#,
    ] {
        assert!(serde_json::from_str::<RedeemReq>(bad).is_err(), "{bad}");
    }
    for bad in [
        r#"{}"#,
        r#"{"ops":-1}"#,
        r#"{"ops":4294967296}"#,
        r#"{"ops":"250"}"#,
        r#"{"ops":1.5}"#,
        r#"{"ops":1,"x":1}"#,
    ] {
        assert!(
            serde_json::from_str::<ImportWindowReq>(bad).is_err(),
            "{bad}"
        );
    }
    assert_eq!(
        serde_json::from_str::<ImportWindowReq>(r#"{"ops":4294967295}"#)
            .unwrap()
            .ops,
        u32::MAX
    );
    let window = json_of("import_window_res.json");
    for field in ["window_id", "ops", "expires_in"] {
        let mut without = window.clone();
        without.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<ImportWindowRes>(without).is_err(),
            "{field}"
        );
    }
    // The ids of the new answers are the ids of the old ones.
    assert_eq!(
        json_of("recovery_res.json")["account_id"],
        json_of("login_finish_res.json")["account_id"]
    );
    assert_eq!(
        json_of("recovery_res.json")["vault_id"],
        json_of("login_finish_res.json")["vault_id"]
    );
}

#[test]
fn debug_of_redeem_and_signed_bodies_is_redacted() {
    let redeem: RedeemReq = parse("redeem_req.json");
    let shown = format!("{redeem:?}");
    assert_eq!(shown, "RedeemReq([redacted])");
    assert!(!shown.contains(&redeem.code) && !shown.contains(&redeem.email));
    let password: PasswordPutReq = parse("password_put_req.json");
    let recovery: RecoveryPutReq = parse("recovery_put_req.json");
    let recover: RecoverReq = parse("recover_req.json");
    let read_back: RecoveryRes = parse("recovery_res.json");
    let challenge: ChallengeRes = parse("challenge_res.json");
    let reregister: ReregisterStartReq = parse("reregister_start_req.json");
    let reregistered: ReregisterStartRes = parse("reregister_start_res.json");
    let window: ImportWindowRes = parse("import_window_res.json");
    let asked: ImportWindowReq = parse("import_window_req.json");
    let stored: PasswordPutRes = parse("password_put_res.json");
    let done: RecoverRes = parse("recover_res.json");
    let redeemed: RedeemRes = parse("redeem_res.json");
    let import: BatchReq = parse("batch_req_import.json");
    let session: SessionRes = parse("session_res.json");
    for (shown, expected) in [
        (format!("{password:?}"), "PasswordPutReq([redacted])"),
        (format!("{recovery:?}"), "RecoveryPutReq([redacted])"),
        (format!("{recover:?}"), "RecoverReq([redacted])"),
        (format!("{read_back:?}"), "RecoveryRes([redacted])"),
        (format!("{challenge:?}"), "ChallengeRes([redacted])"),
        (format!("{reregister:?}"), "ReregisterStartReq([redacted])"),
        (
            format!("{reregistered:?}"),
            "ReregisterStartRes([redacted])",
        ),
        (format!("{window:?}"), "ImportWindowRes([redacted])"),
        (format!("{asked:?}"), "ImportWindowReq([redacted])"),
        (format!("{stored:?}"), "PasswordPutRes([redacted])"),
        (format!("{done:?}"), "RecoverRes([redacted])"),
        (format!("{redeemed:?}"), "RedeemRes([redacted])"),
        (format!("{import:?}"), "BatchReq([redacted])"),
        (format!("{session:?}"), "SessionRes([redacted])"),
    ] {
        assert_eq!(shown, expected);
    }
    // No byte of a wrap, a record or a nonce is in any of them.
    let text = format!("{password:?}{recover:?}{challenge:?}");
    assert!(!text.contains(&b64url::encode(&password.wrap)));
    assert!(!text.contains(&b64url::encode(&challenge.nonce)));
}

// ---------------------------------------------------------- devices and tokens

/// A strict token of 32 bytes on the wire, made from `byte`.
fn token_text(byte: u8) -> String {
    b64url::encode(&[byte; 32])
}

#[test]
fn wire_contract_fixtures_cover_token_shapes() {
    // `web/test/unit/wire.test.mjs` reads the same files under the same names.
    let all = fixtures();
    for name in M5A_FIXTURES {
        assert!(
            all.iter().any(|(file, _)| file == name),
            "{name} is missing"
        );
    }
    for (name, shape) in all
        .iter()
        .filter(|(name, _)| M5A_FIXTURES.contains(&name.as_str()))
    {
        assert!(M5A_SHAPES.contains(&shape.as_str()), "{name}: {shape}");
        let text = read(name);
        let text = text.trim_end_matches('\n');
        assert_eq!(
            round_trip(shape, text).unwrap_or_else(|e| panic!("{name}: {e}")),
            text,
            "{name} changes when it is read and written"
        );
        assert_eq!(check_step(shape, text), Ok(()), "{name}");
        assert!(
            !has_null(&serde_json::from_str::<Value>(text).unwrap()),
            "{name}"
        );
    }
    let covered: BTreeSet<&str> = all.iter().map(|(_, shape)| shape.as_str()).collect();
    for shape in M5A_SHAPES {
        assert!(covered.contains(shape), "{shape}");
        assert!(SHAPES.contains(shape), "{shape}");
    }

    // The fields, in the order the server writes them.
    assert!(read("login_finish_req.device.json").starts_with(r#"{"login_id":"#));
    assert_eq!(
        keys(&json_of("login_finish_req.device.json")),
        BTreeSet::from(["login_id", "ke3", "client", "device_name", "platform"])
    );
    let login: DeviceLoginFinishRes = parse("login_finish_res.device.json");
    assert_eq!(login.token_type, TokenTypeJson::DPoP);
    assert_eq!(login.expires_in, ACCESS_TOKEN_SECS);
    assert_eq!(ACCESS_TOKEN_SECS, 900);
    assert_eq!(login.access_token.0.len(), TOKEN_CHARS);
    assert_ne!(login.access_token.0, login.refresh_token.0);
    assert!(read("login_finish_res.device.json").starts_with(r#"{"account_id":"#));
    assert!(
        read("login_finish_res.device.json").contains(r#""token_type":"DPoP","expires_in":900}"#)
    );
    // The account of a device sign-in is the account of the cookie one.
    let cookie: LoginFinishRes = parse("login_finish_res.json");
    assert_eq!(
        (login.account_id, login.vault_id, login.vk_epoch),
        (cookie.account_id, cookie.vault_id, cookie.vk_epoch)
    );
    let renewed: TokenRes = parse("token_res.json");
    assert_eq!(renewed.token_type, TokenTypeJson::DPoP);
    assert_eq!(renewed.expires_in, ACCESS_TOKEN_SECS);
    // The renewal uses the refresh token of the sign-in, and the sign-out the
    // one of the renewal.
    let refresh: TokenRefreshReq = parse("token_refresh_req.json");
    assert_eq!(refresh.refresh_token.0, login.refresh_token.0);
    let revoke: TokenRevokeReq = parse("token_revoke_req.json");
    assert_eq!(revoke.refresh_token.0, renewed.refresh_token.0);

    // The list: a device with tokens (with its platform), browsers (without),
    // one of them with no name, and the one that asks.
    let list: DevicesRes = parse("devices_res.json");
    assert!(list.devices.len() >= 3);
    let device = &list.devices[0];
    assert_eq!(device.kind, DeviceKindJson::Device);
    assert_eq!(device.platform, Some(PlatformJson::Windows));
    assert_eq!(device.id, login.device_id);
    assert!(
        list.devices
            .iter()
            .any(|d| d.kind == DeviceKindJson::Web && d.platform.is_none() && d.current)
    );
    assert!(list.devices.iter().any(|d| d.name.is_empty()));
    assert_eq!(
        list.devices.iter().filter(|d| d.current).count(),
        1,
        "one row is the browser that asks"
    );
    let empty: DevicesRes = parse("devices_res.empty.json");
    assert!(empty.devices.is_empty());
    let revoked: RevokeAllRes = parse("revoke_all_res.json");
    assert!(revoked.revoked > 0);
}

#[test]
fn the_cookie_login_fixtures_are_unchanged_byte_for_byte() {
    // The web vault's sign-in is byte for byte what it was: the files of the
    // cookie shape have the SHA-256 they had before devices came.
    for (name, sha256) in [
        (
            "login_finish_req.json",
            "9266c302d9b93cfcb6551ee73d4bbc2221b0e4338d28f65a68c90b0805be9a0a",
        ),
        (
            "login_finish_req.minimal.json",
            "35e73c9cf5ad3e4c9126cf1b9eaf21f2f40dadcaf620bfea580b213da7e5404b",
        ),
        (
            "login_finish_req.reauth.json",
            "11879deb48a900f769ba189b928e7a61e48590a1434384187640db737eb81208",
        ),
        (
            "login_finish_res.json",
            "fb46417eed46c0d6dc46ffd6ac89bfee471d126e144483762e0c5b854d44482d",
        ),
    ] {
        let bytes = fs::read(dir().join(name)).unwrap();
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, sha256, "{name} changed");
    }
    // And each still reads as the cookie shape, through the body of the
    // sign-in as well as alone.
    for name in [
        "login_finish_req.json",
        "login_finish_req.minimal.json",
        "login_finish_req.reauth.json",
    ] {
        let alone: LoginFinishReq = parse(name);
        match LoginFinishBody::from_json(read(name).as_bytes()).unwrap() {
            LoginFinishBody::Cookie(body) => assert!(body == alone, "{name}"),
            LoginFinishBody::Device(_) => panic!("{name} read as a device body"),
        }
    }
}

#[test]
fn login_finish_body_is_the_cookie_shape_unless_client_is_device() {
    let device = read("login_finish_req.device.json");
    match LoginFinishBody::from_json(device.as_bytes()).unwrap() {
        LoginFinishBody::Device(body) => {
            assert_eq!(
                body,
                parse::<DeviceLoginFinishReq>("login_finish_req.device.json")
            );
            assert_eq!(body.device_name, "Ferret for Firefox (Windows)");
            assert_eq!(body.platform, PlatformJson::Windows);
            assert_eq!(body.ke3.len(), 64);
        }
        LoginFinishBody::Cookie(_) => panic!("the device body read as the cookie body"),
    }
    // The key `client` decides, wherever it is in the object.
    let mut value = json_of("login_finish_req.device.json");
    let client = value.as_object_mut().unwrap().remove("client").unwrap();
    let mut reordered = serde_json::Map::new();
    reordered.insert("client".into(), client);
    reordered.extend(value.as_object().unwrap().clone());
    assert!(matches!(
        LoginFinishBody::from_json(Value::Object(reordered).to_string().as_bytes()),
        Ok(LoginFinishBody::Device(_))
    ));
    // Without the key, a device body is a cookie body that is wrong
    // (`device_id` is missing, `platform` is unknown), never a device body.
    let mut value = json_of("login_finish_req.device.json");
    value.as_object_mut().unwrap().remove("client");
    let error = LoginFinishBody::from_json(value.to_string().as_bytes()).unwrap_err();
    assert_eq!(refusal_code(&error.to_string()), "bad_request");
    // `client: null` and another word are not a device body either.
    for client in [
        Value::Null,
        json!("web"),
        json!("Device"),
        json!(""),
        json!(1),
    ] {
        let mut value = json_of("login_finish_req.device.json");
        value["client"] = client.clone();
        let error = LoginFinishBody::from_json(value.to_string().as_bytes()).unwrap_err();
        assert_eq!(refusal_code(&error.to_string()), "bad_request", "{client}");
    }
    // A cookie body with `client` added is read as a device body, and refused
    // for what the device body has not (`device_id`, `purpose`).
    let mut value = json_of("login_finish_req.json");
    value["client"] = json!("device");
    let error = LoginFinishBody::from_json(value.to_string().as_bytes()).unwrap_err();
    assert_eq!(refusal_code(&error.to_string()), "bad_request");
    // What is not an object is read as the cookie shape and refused by it.
    for text in ["", "[]", "null", "5", "\"client\"", "{"] {
        let body = LoginFinishBody::from_json(text.as_bytes()).unwrap_err();
        let alone = serde_json::from_str::<LoginFinishReq>(text).unwrap_err();
        assert_eq!(body.to_string(), alone.to_string(), "{text:?}");
    }
    // A repeated key `client` is refused.
    let repeated = device.replacen(
        r#""client":"device""#,
        r#""client":"device","client":"device""#,
        1,
    );
    assert_ne!(repeated, device);
    assert!(LoginFinishBody::from_json(repeated.as_bytes()).is_err());
    // Debug shows which shape, and nothing of it.
    let body = LoginFinishBody::from_json(device.as_bytes()).unwrap();
    assert_eq!(format!("{body:?}"), "LoginFinishBody::Device([redacted])");
}

#[test]
fn a_device_body_with_device_id_purpose_or_jwk_is_refused() {
    let base = json_of("login_finish_req.device.json");
    assert!(serde_json::from_value::<DeviceLoginFinishReq>(base.clone()).is_ok());
    // The server gives the id, the key is the proof's, and a device does not
    // re-authenticate.
    for (field, extra) in [
        ("device_id", json!(hex16::encode(&[1; 16]))),
        ("purpose", json!("login")),
        ("purpose", json!("reauth")),
        (
            "jwk",
            json!({"kty": "EC", "crv": "P-256", "x": token_text(1), "y": token_text(2)}),
        ),
        ("device_jwk", json!({})),
        ("x", json!(1)),
    ] {
        let mut value = base.clone();
        value[field] = extra;
        let text = value.to_string();
        let error = serde_json::from_str::<DeviceLoginFinishReq>(&text).unwrap_err();
        assert_eq!(refusal_code(&error.to_string()), "bad_request", "{field}");
        let error = LoginFinishBody::from_json(text.as_bytes()).unwrap_err();
        assert_eq!(refusal_code(&error.to_string()), "bad_request", "{field}");
    }
    // Every field is needed.
    for field in ["login_id", "ke3", "client", "device_name", "platform"] {
        let mut value = base.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<DeviceLoginFinishReq>(value).is_err(),
            "{field}"
        );
    }
    // The name: 1 to 64 characters, none of them hidden.
    for (name, ok) in [
        ("a".to_string(), true),
        ("a".repeat(64), true),
        ("\u{1d11e}".repeat(64), true),
        ("a\u{200d}b".to_string(), true),
        (String::new(), false),
        ("a".repeat(65), false),
        ("\u{1d11e}".repeat(65), false),
        ("tab\there".to_string(), false),
        ("phone\u{202e}knil".to_string(), false),
        ("pho\u{200b}ne".to_string(), false),
    ] {
        let mut value = base.clone();
        value["device_name"] = json!(name);
        assert_eq!(
            serde_json::from_value::<DeviceLoginFinishReq>(value).is_ok(),
            ok,
            "{name:?}"
        );
    }
    // The platforms are the seven words, lower case.
    assert_eq!(
        PLATFORMS,
        [
            "windows", "macos", "linux", "android", "ios", "chromeos", "other"
        ]
    );
    for (word, platform) in PLATFORMS.iter().zip(PlatformJson::ALL) {
        let mut value = base.clone();
        value["platform"] = json!(word);
        let body: DeviceLoginFinishReq = serde_json::from_value(value).unwrap();
        assert_eq!(body.platform, platform);
        assert_eq!(platform.as_str(), *word);
        assert_eq!(PlatformJson::from_word(word), Some(platform));
        assert_eq!(serde_json::to_value(platform).unwrap(), json!(word));
    }
    for word in ["Windows", "freebsd", "", "mac"] {
        assert_eq!(PlatformJson::from_word(word), None);
    }
}

#[test]
fn login_finish_body_keeps_the_field_codes_of_both_shapes() {
    // Every invalid case of the cookie body gives the same code through the
    // body of the sign-in as through the cookie shape alone.
    let cases: Vec<Invalid> = parse("invalid.json");
    let cookie: Vec<&Invalid> = cases
        .iter()
        .filter(|case| case.shape == "login_finish_req")
        .collect();
    assert!(cookie.len() >= 20, "found only {} cases", cookie.len());
    let code =
        |result: Result<(), serde_json::Error>| result.map_err(|e| refusal_code(&e.to_string()));
    for case in &cookie {
        let alone = code(serde_json::from_str::<LoginFinishReq>(&case.json).map(|_| ()));
        let body = code(LoginFinishBody::from_json(case.json.as_bytes()).map(|_| ()));
        assert_eq!(body, alone, "{}", case.name);
        assert_eq!(alone, Err(case.error.as_str()), "{}", case.name);
    }
    assert!(cookie.iter().any(|case| case.error == "malformed_ke3"));
    // The device body keeps them too: a short `ke3` is `malformed_ke3`.
    let mut value = json_of("login_finish_req.device.json");
    value["ke3"] = json!(b64url::encode(&[7; 63]));
    let text = value.to_string();
    assert_eq!(
        code(LoginFinishBody::from_json(text.as_bytes()).map(|_| ())),
        Err("malformed_ke3")
    );
    assert_eq!(
        code(serde_json::from_str::<DeviceLoginFinishReq>(&text).map(|_| ())),
        Err("malformed_ke3")
    );
    for case in cases
        .iter()
        .filter(|case| case.shape == "login_finish_req_device")
    {
        let alone = code(serde_json::from_str::<DeviceLoginFinishReq>(&case.json).map(|_| ()));
        let body = code(LoginFinishBody::from_json(case.json.as_bytes()).map(|_| ()));
        assert_eq!(alone, Err(case.error.as_str()), "{}", case.name);
        if case.json.contains("\"client\":\"device\"") {
            assert_eq!(body, alone, "{}", case.name);
        }
    }
    // The cookie path's codes are the ones it had.
    let mut value = json_of("login_finish_req.json");
    value["ke3"] = json!(b64url::encode(&[7; 65]));
    assert_eq!(
        code(LoginFinishBody::from_json(value.to_string().as_bytes()).map(|_| ())),
        Err("malformed_ke3")
    );
}

#[test]
fn token_codes_are_401_on_both_sides() {
    let golden: serde_json::Map<String, Value> =
        serde_json::from_str(&read("error_statuses.json")).unwrap();
    let codes: Vec<String> = serde_json::from_str(&read("error_codes.json")).unwrap();
    let new = [
        "dpop_invalid",
        "token_expired",
        "token_reused",
        "device_revoked",
    ];
    for code in new {
        assert!(ERROR_CODES.contains(&code), "{code}");
        assert_eq!(
            ferret_server::error::status_of(code).as_u16(),
            401,
            "{code}"
        );
        assert_eq!(ApiError::coded(code).status.as_u16(), 401, "{code}");
        assert_eq!(golden[code], 401, "{code} in error_statuses.json");
    }
    // They come after the codes of the third milestone, so the older list is
    // unchanged; only the codes of several accounts follow them.
    let at = |code: &str| ERROR_CODES.iter().position(|c| *c == code).unwrap();
    assert_eq!(
        &ERROR_CODES[at("dpop_invalid")..at("dpop_invalid") + 4],
        new
    );
    let golden_at = |code: &str| codes.iter().position(|c| c == code).unwrap();
    assert_eq!(
        &codes[golden_at("dpop_invalid")..golden_at("dpop_invalid") + 4],
        new
    );
    assert_eq!(at("import_window_invalid") + 1, at("dpop_invalid"));
    assert_eq!(at("device_revoked") + 1, at("invite_invalid"));
    // A refusal of an operation in a batch may carry them with their status.
    for code in new {
        BatchResultJson::refused(code)
            .validate()
            .unwrap_or_else(|e| panic!("{code}: {e}"));
    }
}

#[test]
fn token_types_have_redacted_debug() {
    let login: DeviceLoginFinishRes = parse("login_finish_res.device.json");
    let request: DeviceLoginFinishReq = parse("login_finish_req.device.json");
    let refresh: TokenRefreshReq = parse("token_refresh_req.json");
    let renewed: TokenRes = parse("token_res.json");
    let revoke: TokenRevokeReq = parse("token_revoke_req.json");
    let list: DevicesRes = parse("devices_res.json");
    let revoked: RevokeAllRes = parse("revoke_all_res.json");
    let shown = [
        (format!("{login:?}"), "DeviceLoginFinishRes([redacted])"),
        (format!("{request:?}"), "DeviceLoginFinishReq([redacted])"),
        (format!("{refresh:?}"), "TokenRefreshReq([redacted])"),
        (format!("{renewed:?}"), "TokenRes([redacted])"),
        (format!("{revoke:?}"), "TokenRevokeReq([redacted])"),
        (format!("{list:?}"), "DevicesRes([redacted])"),
        (format!("{:?}", list.devices[0]), "DeviceJson([redacted])"),
        (format!("{revoked:?}"), "RevokeAllRes([redacted])"),
        (format!("{:?}", login.access_token), "TokenJson([redacted])"),
    ];
    for (shown, expected) in &shown {
        assert_eq!(shown, expected);
    }
    // No token is in any of them.
    let all: String = shown.iter().map(|(text, _)| text.as_str()).collect();
    for token in [
        &login.access_token,
        &login.refresh_token,
        &renewed.access_token,
        &renewed.refresh_token,
    ] {
        assert!(!all.contains(&token.0));
    }
    // A token read from the wire keeps its text for the server, and the
    // server's own secret reads it.
    let secret = ferret_server::ids::TokenSecret::from_wire(&login.access_token.0).unwrap();
    assert_eq!(secret.to_wire(), login.access_token.0);
    assert_eq!(format!("{secret:?}"), "TokenSecret([redacted])");
}

#[test]
fn tokens_on_the_wire_are_43_strict_base64url_characters() {
    let good = token_text(0x5a);
    assert_eq!(good.len(), TOKEN_CHARS);
    let read = |text: &Value| serde_json::from_value::<TokenJson>(text.clone());
    assert_eq!(read(&json!(good)).unwrap().0, good);
    assert_eq!(
        serde_json::to_string(&TokenJson(good.clone())).unwrap(),
        format!("\"{good}\"")
    );
    let last = good.chars().last().unwrap();
    let spare = if last == 'B' { 'C' } else { 'B' };
    for bad in [
        json!(&good[..42]),
        json!(format!("{good}A")),
        json!(format!("{}=", &good[..42])),
        json!(format!("{good}=")),
        json!(format!("{}{spare}", &good[..42])),
        json!(format!("+{}", &good[1..])),
        json!(format!("/{}", &good[1..])),
        json!(format!(" {}", &good[1..])),
        json!(""),
        json!(5),
        Value::Null,
        json!([good]),
    ] {
        let error = read(&bad).unwrap_err();
        assert_eq!(refusal_code(&error.to_string()), "bad_request", "{bad}");
    }
    // In every shape that carries one.
    for (name, field) in [
        ("token_refresh_req.json", "refresh_token"),
        ("token_revoke_req.json", "refresh_token"),
        ("token_res.json", "access_token"),
        ("token_res.json", "refresh_token"),
        ("login_finish_res.device.json", "access_token"),
        ("login_finish_res.device.json", "refresh_token"),
    ] {
        let mut value = json_of(name);
        value[field] = json!(&good[..42]);
        assert!(
            round_trip(&shape_of(name), &value.to_string()).is_err(),
            "{name} {field}"
        );
    }
    // `token_type` is the one word `DPoP`.
    assert_eq!(
        serde_json::to_value(TokenTypeJson::DPoP).unwrap(),
        json!("DPoP")
    );
    for bad in ["dpop", "DPOP", "Bearer", "bearer", "", " DPoP"] {
        assert!(
            serde_json::from_value::<TokenTypeJson>(json!(bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn the_device_list_has_at_most_200_rows_and_names_may_be_empty() {
    assert_eq!((MAX_DEVICES, MAX_DEVICE_LIST), (20, 200));
    let list = json_of("devices_res.json");
    let row = list["devices"][0].clone();
    let with = |n: usize| json!({ "devices": vec![row.clone(); n] });
    assert_eq!(
        serde_json::from_value::<DevicesRes>(with(MAX_DEVICE_LIST))
            .unwrap()
            .devices
            .len(),
        200
    );
    let error = serde_json::from_value::<DevicesRes>(with(MAX_DEVICE_LIST + 1)).unwrap_err();
    assert_eq!(refusal_code(&error.to_string()), "bad_request");
    // A row: the name is never long or hidden; it may be empty for a browser
    // that never gave one, never for a device with tokens; a device has its
    // platform, a browser has none; the kind is one of two.
    let read = |value: Value| serde_json::from_value::<DeviceJson>(value);
    let checked = |value: Value| read(value).unwrap().validate();
    assert_eq!(checked(row.clone()), Ok(()));
    let mut unnamed = row.clone();
    unnamed["name"] = json!("");
    assert!(checked(unnamed).is_err(), "a device with tokens has a name");
    let mut no_platform = row.clone();
    no_platform.as_object_mut().unwrap().remove("platform");
    assert!(
        checked(no_platform).is_err(),
        "a device with tokens has a platform"
    );
    let browser = list["devices"][1].clone();
    assert_eq!(checked(browser.clone()), Ok(()));
    let mut unnamed_browser = browser.clone();
    unnamed_browser["name"] = json!("");
    assert_eq!(
        checked(unnamed_browser),
        Ok(()),
        "a browser may have no name"
    );
    let mut browser_platform = browser.clone();
    browser_platform["platform"] = json!("linux");
    assert!(
        checked(browser_platform).is_err(),
        "a browser has no platform"
    );
    for bad in ["nul\u{0}", "\u{0}"] {
        let mut value = row.clone();
        value["name"] = json!(bad);
        assert!(read(value).is_err(), "{bad:?}");
    }
    for bad in ["a".repeat(65), "pho\u{200b}ne".to_string()] {
        let mut value = row.clone();
        value["name"] = json!(bad);
        assert!(read(value).is_err(), "{bad:?}");
    }
    let mut web = row.clone();
    web.as_object_mut().unwrap().remove("platform");
    web["kind"] = json!("web");
    let parsed = read(web.clone()).unwrap();
    assert_eq!(parsed.platform, None);
    assert_eq!(parsed.kind, DeviceKindJson::Web);
    assert!(!serde_json::to_string(&parsed).unwrap().contains("platform"));
    for kind in ["browser", "Web", "", "token"] {
        let mut value = row.clone();
        value["kind"] = json!(kind);
        assert!(read(value).is_err(), "{kind}");
    }
    for field in ["id", "kind", "name", "created_at", "last_seen", "current"] {
        let mut value = row.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(read(value).is_err(), "{field}");
    }

    // A longer list is cut at 200 rows, and `more` says how many were left
    // out: only on a full list, and at least 1.
    let cut: DevicesRes = parse("devices_res.more.json");
    assert_eq!(cut.devices.len(), MAX_DEVICE_LIST);
    assert!(cut.more.is_some_and(|n| n >= 1));
    assert_eq!(cut.validate(), Ok(()));
    let full = |more: Value| {
        let mut value = with(MAX_DEVICE_LIST);
        value["more"] = more;
        serde_json::from_value::<DevicesRes>(value)
    };
    assert_eq!(full(json!(1)).unwrap().validate(), Ok(()));
    assert_eq!(full(Value::Null).unwrap().more, None);
    assert!(
        full(json!(0)).unwrap().validate().is_err(),
        "more is at least 1"
    );
    for bad in [json!(-1), json!(4_294_967_296_u64), json!("3"), json!(1.5)] {
        assert!(full(bad.clone()).is_err(), "{bad}");
    }
    let short: DevicesRes =
        serde_json::from_value(json!({ "devices": vec![row.clone(); 3], "more": 2 })).unwrap();
    assert!(short.validate().is_err(), "more only on a full list");
    let plain: DevicesRes = parse("devices_res.json");
    assert_eq!(plain.more, None);
    assert!(
        !fs::read_to_string(dir().join("devices_res.json"))
            .unwrap()
            .contains("more")
    );
}

#[test]
fn the_dpop_jwk_fixture_is_a_public_p256_key_and_its_thumbprint() {
    // A fixed public P-256 key and its RFC 7638 thumbprint, for the DPoP check
    // and the client to check their thumbprints against.
    let fixture = json_of("dpop_jwk.json");
    assert_eq!(keys(&fixture), BTreeSet::from(["jwk", "jkt"]));
    let jwk = &fixture["jwk"];
    assert_eq!(keys(jwk), BTreeSet::from(["kty", "crv", "x", "y"]));
    assert_eq!(jwk["kty"], "EC");
    assert_eq!(jwk["crv"], "P-256");
    for member in ["x", "y"] {
        let text = jwk[member].as_str().unwrap();
        assert_eq!(text.len(), 43, "{member}");
        assert_eq!(b64url::decode(text).unwrap().len(), 32, "{member}");
    }
    // RFC 7638 § 3: the required members in lexical order, no white space.
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    let jkt = fixture["jkt"].as_str().unwrap();
    assert_eq!(b64url::encode(&Sha256::digest(canonical.as_bytes())), jkt);
    assert_eq!(b64url::decode(jkt).unwrap().len(), 32);
}

// ---------------------------------------------------------- several accounts

#[test]
fn wire_contract_fixtures_cover_invite_and_event_shapes() {
    // `web/test/unit/wire.test.mjs` reads the same files under the same names.
    let all = fixtures();
    let l1: Vec<&(String, String)> = all
        .iter()
        .filter(|(_, shape)| L1_SHAPES.contains(&shape.as_str()))
        .collect();
    assert_eq!(
        l1.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
        L1_FIXTURES
    );
    for (name, shape) in &l1 {
        let text = read(name);
        let text = text.trim_end_matches('\n');
        assert_eq!(
            round_trip(shape, text).unwrap_or_else(|e| panic!("{name}: {e}")),
            text,
            "{name} changes when it is read and written"
        );
        assert_eq!(check_step(shape, text), Ok(()), "{name}");
        assert!(
            !has_null(&serde_json::from_str::<Value>(text).unwrap()),
            "{name}"
        );
    }
    for shape in L1_SHAPES {
        assert!(SHAPES.contains(shape), "{shape}");
    }
    assert_eq!(
        (INVITE_CHARS, MAX_EVENTS_PAGE, MAX_ACTOR_NAME),
        (43, 100, 254)
    );
    assert_eq!(INVITE_CHARS, vole_kit::auth::invites::TOKEN_LEN);

    // Registration with an invitation: the shape of the first administrator
    // with `invite` in place of `setup_token`, in the order the server writes.
    assert_eq!(
        shape_of("register_start_req.invite.json"),
        "register_start_req_invite"
    );
    assert_eq!(
        shape_of("register_start_req.no_token.json"),
        "register_start_req"
    );
    let start: RegisterStartReq = parse("register_start_req.invite.json");
    assert!(start.setup_token.is_none());
    let token = start.invite.as_ref().expect("an invitation");
    assert_eq!(token.as_str().len(), INVITE_CHARS);
    assert!(vole_kit::auth::invites::is_well_formed(token.as_str()));
    assert!(read("register_start_req.invite.json").starts_with(r#"{"invite":"#));
    assert_eq!(
        keys(&json_of("register_start_req.invite.json")),
        BTreeSet::from(["invite", "email", "request"])
    );
    // The check of that link carries the same token, and its answer when it
    // runs out and who made it.
    let check: InviteCheckReq = parse("invite_check_req.json");
    assert_eq!(check.invite.as_str(), token.as_str());
    let answer: InviteCheckRes = parse("invite_check_res.json");
    assert!(answer.expires_at > 0);
    assert!(!answer.invited_by.is_empty());
    assert!(answer.invited_by.chars().count() <= MAX_ACTOR_NAME);

    // The log: newest first, every actor, and every kind of the first delivery;
    // a name only for an administrator, and none for one whose account is gone.
    let log: AccountEventsRes = parse("account_events_res.json");
    assert!(!log.more);
    assert!(log.events.windows(2).all(|w| w[0].id > w[1].id));
    let kinds: BTreeSet<&str> = log.events.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            "account_created",
            "sign_in_code_issued",
            "sign_in_code_redeemed",
            "account_disabled",
            "account_enabled",
            "signed_out_everywhere",
            "server_restored",
        ])
    );
    for actor in [
        ActorJson::Admin,
        ActorJson::ServerCommand,
        ActorJson::Server,
        ActorJson::Account,
    ] {
        assert!(log.events.iter().any(|e| e.actor == actor), "{actor:?}");
    }
    assert!(
        log.events
            .iter()
            .filter(|e| e.actor != ActorJson::Admin)
            .all(|e| e.actor_name.is_empty())
    );
    assert!(
        log.events
            .iter()
            .any(|e| e.actor == ActorJson::Admin && e.actor_name.is_empty()),
        "an administrator whose account is gone"
    );
    assert!(
        read("account_events_res.json")
            .starts_with(r#"{"events":[{"id":9,"at":1800003600,"kind":"server_restored","actor":"server","actor_name":""}"#)
    );
    for (actor, word) in [
        (ActorJson::Admin, "admin"),
        (ActorJson::ServerCommand, "server_command"),
        (ActorJson::Server, "server"),
        (ActorJson::Account, "account"),
    ] {
        assert_eq!(serde_json::to_value(actor).unwrap(), json!(word));
    }
    let empty: AccountEventsRes = parse("account_events_res.empty.json");
    assert!(empty.events.is_empty() && !empty.more);
    let full: AccountEventsRes = parse("account_events_res.more.json");
    assert_eq!(full.events.len(), MAX_EVENTS_PAGE);
    assert!(full.more);
}

#[test]
fn the_first_admin_register_fixtures_are_unchanged_byte_for_byte() {
    // The registration of the first administrator is byte for byte what it
    // was: the files have the SHA-256 they had before invitations came.
    for (name, sha256) in [
        (
            "register_start_req.json",
            "98950a8e736fe08de4faaa190a8d3c63f87a1f2c164b4f4f08279fcede4bc20e",
        ),
        (
            "register_start_req.no_token.json",
            "06f9b016d30181c9c95dff527762d1798e69c382426207838e748da54e5e56d1",
        ),
        (
            "register_start_res.json",
            "db294fa8f5c5d57d4d5c7b1672c21691faa46bb0b660f2a0035a0c070ce535d1",
        ),
        (
            "register_finish_req.json",
            "c6c1d0325d08ebdcae1c2e6d982de7fe9603e9746fb1480b54389b52b6d52a20",
        ),
        (
            "register_finish_req.minimal.json",
            "4f5cf657a960d6f892b1a2d7af59cdb88f0cb6b1259463b7fcc4f4e68eb3c010",
        ),
        (
            "register_finish_res.json",
            "8953f07a8ef2e339f61e3417d63129e2c4489c894c735712c97b5b1c92af2d55",
        ),
    ] {
        let bytes = fs::read(dir().join(name)).unwrap();
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, sha256, "{name} changed");
    }
    // Each start still reads without an invitation, and is written back as it
    // came: the new field is left out when empty.
    for name in [
        "register_start_req.json",
        "register_start_req.no_token.json",
    ] {
        let start: RegisterStartReq = parse(name);
        assert!(start.invite.is_none(), "{name}");
        let text = read(name);
        assert_eq!(
            serde_json::to_string(&start).unwrap(),
            text.trim_end_matches('\n'),
            "{name}"
        );
        assert!(!text.contains("invite"), "{name}");
    }
}

#[test]
fn invite_codes_have_their_statuses_on_both_sides() {
    let golden: serde_json::Map<String, Value> =
        serde_json::from_str(&read("error_statuses.json")).unwrap();
    let codes: Vec<String> = serde_json::from_str(&read("error_codes.json")).unwrap();
    for (code, status) in [("invite_invalid", 403), ("email_taken", 409)] {
        assert!(ERROR_CODES.contains(&code), "{code}");
        assert_eq!(
            ferret_server::error::status_of(code).as_u16(),
            status,
            "{code}"
        );
        assert_eq!(ApiError::coded(code).status.as_u16(), status, "{code}");
        assert_eq!(golden[code], status, "{code} in error_statuses.json");
    }
    // They follow the codes of devices, so the older list is unchanged; only
    // the codes of sharing come after them.
    let at = ERROR_CODES
        .iter()
        .position(|c| *c == "invite_invalid")
        .unwrap();
    assert_eq!(ERROR_CODES[at - 1], "device_revoked");
    assert_eq!(&ERROR_CODES[at..at + 2], ["invite_invalid", "email_taken"]);
    assert_eq!(ERROR_CODES[at + 2], "no_sharing_keys");
    assert_eq!(codes, ERROR_CODES);
}

#[test]
fn invite_token_has_redacted_debug() {
    let start: RegisterStartReq = parse("register_start_req.invite.json");
    let check: InviteCheckReq = parse("invite_check_req.json");
    let answer: InviteCheckRes = parse("invite_check_res.json");
    let log: AccountEventsRes = parse("account_events_res.json");
    let token = start.invite.as_ref().expect("an invitation");
    let shown = [
        (format!("{token:?}"), "InviteToken([redacted])"),
        (format!("{start:?}"), "RegisterStartReq([redacted])"),
        (format!("{check:?}"), "InviteCheckReq([redacted])"),
        (format!("{answer:?}"), "InviteCheckRes([redacted])"),
        (format!("{log:?}"), "AccountEventsRes([redacted])"),
        (
            format!("{:?}", log.events[1]),
            "AccountEventJson([redacted])",
        ),
    ];
    for (shown, expected) in &shown {
        assert_eq!(shown, expected);
    }
    let all: String = shown.iter().map(|(text, _)| text.as_str()).collect();
    assert!(!all.contains(token.as_str()));
    assert!(!all.contains("ada@example.test"));
    // The token is written back as the text it came as.
    assert_eq!(
        serde_json::to_string(token).unwrap(),
        format!("\"{}\"", token.as_str())
    );
}

#[test]
fn invite_tokens_are_43_base62_characters() {
    let good = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";
    assert_eq!(good.len(), INVITE_CHARS);
    let read = |text: &Value| serde_json::from_value::<InviteToken>(text.clone());
    assert_eq!(read(&json!(good)).unwrap().as_str(), good);
    assert!(read(&json!(vole_kit::auth::invites::generate())).is_ok());
    for bad in [
        json!(&good[..42]),
        json!(format!("{good}A")),
        json!(format!("{}-", &good[..42])),
        json!(format!("{}_", &good[..42])),
        json!(format!("{}=", &good[..42])),
        json!(format!("{}+", &good[..42])),
        json!(format!("{} ", &good[..42])),
        json!(format!("{}\u{e9}", &good[..41])),
        json!(""),
        json!(5),
        Value::Null,
        json!([good]),
    ] {
        let error = read(&bad).unwrap_err();
        assert_eq!(refusal_code(&error.to_string()), "bad_request", "{bad}");
    }
}

#[test]
fn an_event_kind_is_1_to_64_of_a_to_z_and_underscore_and_a_name_at_most_254_characters() {
    let event = |kind: &str, name: &str| {
        serde_json::from_value::<AccountEventJson>(json!({
            "id": 1, "at": 2, "kind": kind, "actor": "admin", "actor_name": name,
        }))
    };
    assert!(event("account_created", "").is_ok());
    assert!(event(&"k".repeat(64), "").is_ok(), "64 characters");
    assert!(event("a_kind_of_a_later_delivery", "").is_ok());
    for bad in [
        "",
        "Account_created",
        "account-created",
        "account created",
        "kind2",
        "\u{e5}",
    ] {
        assert!(event(bad, "").is_err(), "{bad:?}");
    }
    assert!(event(&"k".repeat(65), "").is_err(), "65 characters");
    let clef = "\u{1d11e}";
    assert!(
        event("account_created", &clef.repeat(254)).is_ok(),
        "characters, not bytes"
    );
    assert!(event("account_created", &"a".repeat(254)).is_ok());
    assert!(event("account_created", &"a".repeat(255)).is_err());
    assert!(event("account_created", &clef.repeat(255)).is_err());
    let check = |name: &str| {
        serde_json::from_value::<InviteCheckRes>(json!({"expires_at": 1, "invited_by": name}))
    };
    assert!(check("").is_ok(), "an invitation whose maker is gone");
    assert!(check(&"a".repeat(254)).is_ok());
    assert!(check(&"a".repeat(255)).is_err());
}

// ---------------------------------------------------------- sharing

#[test]
fn wire_contract_fixtures_cover_every_sharing_shape() {
    // `web/test/unit/wire.test.mjs` reads the same files under the same names.
    let all = fixtures();
    let l2: Vec<&(String, String)> = all
        .iter()
        .filter(|(_, shape)| L2_SHAPES.contains(&shape.as_str()))
        .collect();
    assert_eq!(
        l2.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
        L2_FIXTURES
    );
    for (name, shape) in &l2 {
        let text = read(name);
        let text = text.trim_end_matches('\n');
        assert_eq!(
            round_trip(shape, text).unwrap_or_else(|e| panic!("{name}: {e}")),
            text,
            "{name} changes when it is read and written"
        );
        assert_eq!(check_step(shape, text), Ok(()), "{name}");
        assert!(
            !has_null(&serde_json::from_str::<Value>(text).unwrap()),
            "{name}"
        );
    }
    for shape in L2_SHAPES {
        assert!(SHAPES.contains(shape), "{shape}");
    }
    assert_eq!(
        (IK_SEAL_LEN, KEYS_WRAP_LEN, SIGNATURE_LEN, IK_COMMIT_LEN),
        (80, 104, 64, 32)
    );
    assert_eq!(KEYS_WRAP_LEN, 24 + 64 + 16, "nonce, two seeds, tag");
    assert_eq!(IK_SEAL_LEN, 32 + 32 + 16, "enc, the item key, tag");
    assert_eq!(MAX_KEY_GENERATION, u64::from(u32::MAX));
    assert_eq!(
        (
            MAX_RECIPIENTS_PER_ITEM,
            MAX_SHARES_OUT,
            MAX_SHARES_IN,
            MAX_OUTGOING_ITEMS,
            MAX_CONTACTS_BLOB,
            MAX_EMAIL_BYTES
        ),
        (10, 1_000, 1_000, 10_000, 65_536, 254)
    );

    // The caller's own keys, in the order the server writes them; the upload
    // has the same fields, and a rotation a higher generation.
    let own: UserKeysSelfRes = parse("user_keys_self_res.json");
    assert!(read("user_keys_self_res.json").starts_with(r#"{"key_generation":1,"sign_public":""#));
    assert_eq!(
        keys(&json_of("user_keys_self_res.json")),
        BTreeSet::from([
            "key_generation",
            "sign_public",
            "seal_public",
            "self_sig",
            "keys_wrap",
            "vk_epoch"
        ])
    );
    let put: UserKeysPutReq = parse("user_keys_put_req.json");
    assert_eq!(put, own);
    let rotation: UserKeysPutReq = parse("user_keys_put_req.rotation.json");
    assert_eq!(rotation.key_generation, own.key_generation + 1);
    assert_ne!(rotation.sign_public, own.sign_public);
    assert_ne!(rotation.keys_wrap, own.keys_wrap);
    // Another account's keys are the public part only, never `keys_wrap`.
    let public = serde_json::to_value(own.public()).unwrap();
    assert_eq!(
        keys(&public),
        BTreeSet::from(["key_generation", "sign_public", "seal_public", "self_sig"])
    );
    let lookup: LookupRes = parse("lookup_res.json");
    let asked: LookupReq = parse("lookup_req.json");
    assert_eq!(lookup.email, asked.email);
    assert_eq!(keys(&json_of("lookup_res.json")["keys"]), keys(&public));
    for (name, path) in [
        ("inbox_res.json", "/shares/0/sharer_keys"),
        ("outgoing_res.json", "/shares/0/recipient_keys"),
    ] {
        let part = json_of(name).pointer(path).unwrap().clone();
        assert_eq!(keys(&part), keys(&public), "{name}");
        let read: UserKeysJson = serde_json::from_value(part).unwrap();
        assert_eq!(read.key_generation, 1, "{name}");
    }

    // The contact book: none at revision 0; an upload stores `base_rev + 1`.
    let empty: ContactsRes = parse("contacts_res.empty.json");
    assert_eq!((empty.rev, empty.blob.is_none()), (0, true));
    let book: ContactsRes = parse("contacts_res.json");
    let upload: ContactsPutReq = parse("contacts_put_req.json");
    let stored: ContactsPutRes = parse("contacts_put_res.json");
    assert_eq!(upload.base_rev, book.rev);
    assert_eq!(stored.rev, upload.base_rev + 1);
    let current: CurrentRevRes = parse("current_rev_res.json");
    assert_eq!(current.current_rev, stored.rev);

    // A share: the answer names it, and the outgoing list has it with its item.
    let share: ShareCreateReq = parse("share_create_req.json");
    let made: ShareCreateRes = parse("share_create_res.json");
    assert_eq!(made.share_id, share.share_id);
    assert_eq!(share.recipient_id, lookup.account_id);
    let outgoing: OutgoingRes = parse("outgoing_res.json");
    let first = &outgoing.shares[0];
    assert_eq!(
        (first.share_id, first.item_id, first.recipient_id),
        (share.share_id, share.item_id, share.recipient_id)
    );
    assert_eq!(first.recipient_email, lookup.email);
    assert!(outgoing.shares.iter().any(|s| s.paused), "a paused share");
    assert!(
        outgoing
            .shares
            .iter()
            .all(|s| outgoing.items.iter().any(|item| item.item_id == s.item_id))
    );
    let shared = outgoing
        .items
        .iter()
        .find(|item| item.item_id == share.item_id)
        .unwrap();
    assert_eq!(
        (shared.signed_rev, shared.ik_commit, shared.rekey_due),
        (share.rev, share.ik_commit, false)
    );
    assert!(
        outgoing.items.iter().any(
            |item| item.rekey_due && !outgoing.shares.iter().any(|s| s.item_id == item.item_id)
        ),
        "an item whose last share ended without a re-key"
    );
    let none: OutgoingRes = parse("outgoing_res.empty.json");
    assert!(none.shares.is_empty() && none.items.is_empty());

    // The inbox carries the sharer's vault, which the item's AAD names; the
    // row of the share is its newest signed revision.
    let inbox: InboxRes = parse("inbox_res.json");
    let received = &inbox.shares[0];
    assert_ne!(received.sharer_vault_id, received.sharer_id);
    let row: SharedRowRes = parse("shared_row_res.json");
    assert_eq!(
        (row.share_id, row.item_id, row.rev),
        (received.share_id, received.item_id, received.rev)
    );
    assert!(parse::<InboxRes>("inbox_res.empty.json").shares.is_empty());
    let waiting: RowUnsignedRes = parse("row_unsigned_res.json");
    assert_eq!(waiting.error, ROW_UNSIGNED);
    assert_eq!(waiting, RowUnsignedRes::new(waiting.signed_rev));
    assert_eq!(
        serde_json::to_string(&RowUnsignedRes::new(3)).unwrap(),
        r#"{"error":"row_unsigned","signed_rev":3}"#
    );

    // A stop, a re-key and a resume name exactly the shares § 8.9 says, as
    // the outgoing list has them: a stop and a re-key reseal the item's
    // active shares that do not end (a paused share keeps its old seal); a
    // resume reseals the one paused share it resumes and the item's active
    // ones.
    let shares_of = |item: [u8; 16], paused: bool| -> BTreeSet<[u8; 16]> {
        outgoing
            .shares
            .iter()
            .filter(|s| s.item_id == item && s.paused == paused)
            .map(|s| s.share_id)
            .collect()
    };
    let resealed = |reseal: &[ResealJson]| -> BTreeSet<[u8; 16]> {
        reseal.iter().map(|r| r.share_id).collect()
    };
    let stop: StopReq = parse("stop_req.json");
    assert_eq!(stop.stop, [share.share_id]);
    let active = shares_of(stop.item_id, false);
    assert!(stop.stop.iter().all(|id| active.contains(id)));
    let kept: BTreeSet<[u8; 16]> = active
        .iter()
        .filter(|id| !stop.stop.contains(id))
        .copied()
        .collect();
    assert_eq!(resealed(&stop.reseal), kept, "active shares minus stop");
    assert!(!kept.is_empty());
    assert_eq!(stop.reseal[0].key_generation, 2);
    let rekey: StopReq = parse("stop_req.rekey.json");
    assert!(rekey.stop.is_empty());
    assert_eq!(rekey.item_id, stop.item_id);
    assert_eq!(resealed(&rekey.reseal), active, "every active share");
    for request in [&stop, &rekey] {
        let paused = shares_of(request.item_id, true);
        assert!(resealed(&request.reseal).is_disjoint(&paused));
        assert!(!request.stop.iter().any(|id| paused.contains(id)));
    }
    let resume: ResumeReq = parse("resume_req.json");
    let paused = shares_of(resume.item_id, true);
    assert_eq!(paused.len(), 1, "the item has one paused share");
    let mut expected = shares_of(resume.item_id, false);
    expected.extend(paused.iter().copied());
    assert_eq!(
        resealed(&resume.reseal),
        expected,
        "the resumed share and every active one"
    );
    assert_ne!(resume.item_id, stop.item_id);
    assert!(!keys(&json_of("resume_req.json")).contains("stop"));
    assert_eq!(
        keys(&json_of("stop_req.json")["write"]),
        BTreeSet::from(["base_rev", "blob", "tag", "idem"])
    );
    let answer: StopRes = parse("stop_res.json");
    assert_eq!(answer.rev, stop.write.base_rev + 1);
    let signed: RowSigReq = parse("row_sig_req.json");
    assert_eq!(signed.item_id, share.item_id);
    assert_eq!(
        signed.ik_commit, share.ik_commit,
        "an edit keeps the item key"
    );

    // The bytes have the sizes of the spec.
    assert_eq!(
        len_of(&json_of("user_keys_self_res.json")["keys_wrap"]),
        104
    );
    assert_eq!(len_of(&json_of("share_create_req.json")["ik_seal"]), 80);
    assert_eq!(len_of(&json_of("share_create_req.json")["grant_sig"]), 64);
    assert_eq!(len_of(&json_of("shared_row_res.json")["row_sig"]), 64);
    assert_eq!(len_of(&json_of("shared_row_res.json")["ik_commit"]), 32);
    assert!(len_of(&json_of("contacts_res.json")["blob"]) <= MAX_CONTACTS_BLOB);
}

#[test]
fn sharing_codes_have_their_statuses_on_both_sides() {
    let golden: serde_json::Map<String, Value> =
        serde_json::from_str(&read("error_statuses.json")).unwrap();
    let codes: Vec<String> = serde_json::from_str(&read("error_codes.json")).unwrap();
    let sharing = [
        ("no_sharing_keys", 409),
        ("key_changed", 409),
        ("shares_changed", 409),
        ("row_unsigned", 409),
        ("grant_invalid", 422),
        ("row_sig_invalid", 422),
        ("user_keys_invalid", 422),
        ("pair_quota_exceeded", 413),
    ];
    for (code, status) in sharing {
        assert!(ERROR_CODES.contains(&code), "{code}");
        assert_eq!(
            ferret_server::error::status_of(code).as_u16(),
            status,
            "{code}"
        );
        assert_eq!(ApiError::coded(code).status.as_u16(), status, "{code}");
        assert_eq!(golden[code], status, "{code} in error_statuses.json");
    }
    // They close the list, after the codes of several accounts, so every older
    // code keeps its place.
    let new: Vec<&str> = sharing.iter().map(|(code, _)| *code).collect();
    assert_eq!(&ERROR_CODES[ERROR_CODES.len() - new.len()..], &new[..]);
    assert_eq!(&codes[codes.len() - new.len()..], &new[..]);
    assert_eq!(
        ERROR_CODES[ERROR_CODES.len() - new.len() - 1],
        "email_taken"
    );
    assert_eq!(ROW_UNSIGNED, "row_unsigned");
}

#[test]
fn every_existing_fixture_is_unchanged_byte_for_byte() {
    // No wire shape of an older release changes (GC 99): every fixture that
    // was there before sharing has the SHA-256 it had. The lists of codes and
    // of invalid inputs grow at their end, and are checked by their own tests.
    let before: &[(&str, &str)] = &[
        (
            "account_events_res.empty.json",
            "210167aa140b28bbfc2df6c2883df320bca47eca7d43c4913d0fbc9719b235b7",
        ),
        (
            "account_events_res.json",
            "956490147d1091b51412147fb01a0f9b99f9170402d05c129b74751af5dd3e93",
        ),
        (
            "account_events_res.more.json",
            "93e1105f6b8eb04a2c8669b44f43023fea7a59a85a560d4b06ef0987a050d0a8",
        ),
        (
            "batch_req.json",
            "620f09d88011a9a063358f80e88f7b4f7c15f4fd17bae1dae45eb0d97f8eddab",
        ),
        (
            "batch_req_import.json",
            "260438ccd855002e1e4ee137eac4ff272e1e6047b96adacdae7fe71535786b28",
        ),
        (
            "batch_res.json",
            "1def404205199ea50222696215dc5069be60ee16134eb6ea21074ec021faf45e",
        ),
        (
            "batch_res.restore_epoch_changed.json",
            "6d400204beacf7bd1e80875ba300d9cea4a066a219c8b4603e56966f8f399577",
        ),
        (
            "challenge_res.json",
            "3cf9b30e2df723edf96eb43485d67b97562d7ea88bc7c5089eb4eadcbd9b899c",
        ),
        (
            "change.deleted.json",
            "dd35bff6335286ebae38ab17a3785f42e0a43db6fa5044df19f7d8112794eb5b",
        ),
        (
            "change.live.json",
            "a58b761e6e64c5997d8dc53477cfa78b6ff8c20e70e286e124824f7a6ae06372",
        ),
        (
            "changes_res.empty.json",
            "fbbeb9dfe01269f04e9a39daf340b280148f22ffea19aa5a2c0edf8d8ae6aac6",
        ),
        (
            "changes_res.json",
            "526b55027180b2a294f7195de34f17c28bf6e1512ccbfca30ddf42793f256d9d",
        ),
        (
            "checkpoint.json",
            "54d7c83206543f59b935ba7788de0c2938a5d98c1e83395f69fb914373b14856",
        ),
        (
            "checkpoint_head.json",
            "cab7cb824272bdf00f89eafb1be4000df43dca0883a853de08a358665cade3f1",
        ),
        (
            "checkpoint_put_req.json",
            "fa902b63eb198134f1e44e39d180d1d497cc1c6c4a680a597b2774fcf55be294",
        ),
        (
            "checkpoint_put_req.restore_epoch.json",
            "5eb3280cf0b25a926b00e7eb7c4401508d99dea39b2a4845e4b38783dbf4e4d9",
        ),
        (
            "checkpoint_put_res.json",
            "aa540cbfddb7d6cf092068f12a5d0181a6d38c2bb773f132a6915382d464de37",
        ),
        (
            "checkpoint_stale_res.json",
            "681f244eb3865ef432838f656cd53ab0f973f06bb1a89c3b1c3fd6fd97940a76",
        ),
        (
            "conflict_res.absent.json",
            "6a8d8f722a2ad94febab7aff44dd0d735db41e9038f7a77c7cecf57f3adedb28",
        ),
        (
            "conflict_res.deleted.json",
            "35b9d779aa39c592d1c49cf59c6a42e09726044f9fa995ee5fb82d9dea16e8cf",
        ),
        (
            "conflict_res.live.json",
            "78923fa817f45b095f9f37994ee148332b9d39b3162fbe669cbab1f1f61af726",
        ),
        (
            "devices_res.empty.json",
            "29acfbb6109bf6a44bc4998a570f95d220a2840e7eb532580682057dd217478b",
        ),
        (
            "devices_res.json",
            "23fa1555f9fad53db2e0f7607ddf6df844ef0e172d0a14421b0aa6726206c418",
        ),
        (
            "devices_res.more.json",
            "1d5d96e25884bf043bca7802028ca6acdd55f8e31219235cad9a2d016f7b92a5",
        ),
        (
            "dpop_jwk.json",
            "4ec76157d4257a2dbfcf6da42b47ea72b3bd9501af8bd4129c1bae9e96e354b0",
        ),
        (
            "error_res.json",
            "3341bff062d83e3afeb943f83bbb079f5b45cc050e796ec282dde50b5906cb31",
        ),
        (
            "handoff_redeem_req.json",
            "715ff3826f8c3ca4ad98e23fe772c3032a0a07806d8d65be63a1e65694c8befa",
        ),
        (
            "handoff_redeem_res.json",
            "4ea4e9a78a5a250b6c520fbf776561575b071116cc3ac1aefea992424abe98df",
        ),
        (
            "handoff_req.json",
            "998d66d915249090f2bb76398a3deed57690b70322b2afb26841554d5cb4ed91",
        ),
        (
            "handoff_req.reauth.json",
            "19e31e0a93bc379e42b397941b604dd7ef64d5b0192a978533b58ace89b62ba2",
        ),
        (
            "handoff_res.json",
            "bedb0939bc7790da687c04f0ae6a0e417b8863efc049acb74ea84d4c6b78c7eb",
        ),
        (
            "headers.json",
            "b6f38f9b346744e2c81f5800eb77ade251c299129b6526074ab071b5b1ca1940",
        ),
        (
            "import_window_req.json",
            "452a2210718d7fca185b3c61f86417224d8a0fe115cb96971ae5a3365e204f76",
        ),
        (
            "import_window_res.json",
            "068fcabd39047dee3e38da4ca6ef0c2e5f8a81daa3c7f7c56a47bfacc8f2e594",
        ),
        (
            "invite_check_req.json",
            "a6ac7cc19cbfa2b1b91e1441e2d3eb22df9bbe0852dd24c7ac44664eb857b07a",
        ),
        (
            "invite_check_res.json",
            "ae8db0f206bf0f6f7483cc9a65da7dec8c8112389dd8b353cb184f2c3a53e8b0",
        ),
        (
            "items_res.json",
            "a36a3f41be639cc52a64b4901bb5487581e652244f03a07347f0273687e9218a",
        ),
        (
            "items_res.last.json",
            "f001cdb3df3a37c4ea63f88bcbfd922ce77accb428ca9a1142c30da6d44f779f",
        ),
        (
            "login_finish_req.device.json",
            "5495692df050d8c23ca62581f7c4f4897a6e22c5f6249f343c02bd8cc912ea0b",
        ),
        (
            "login_finish_req.json",
            "9266c302d9b93cfcb6551ee73d4bbc2221b0e4338d28f65a68c90b0805be9a0a",
        ),
        (
            "login_finish_req.minimal.json",
            "35e73c9cf5ad3e4c9126cf1b9eaf21f2f40dadcaf620bfea580b213da7e5404b",
        ),
        (
            "login_finish_req.reauth.json",
            "11879deb48a900f769ba189b928e7a61e48590a1434384187640db737eb81208",
        ),
        (
            "login_finish_res.device.json",
            "e9d4d5adb4f1a9fc546d911d6693fdbd7c3ea318380195e978981ed0ed4e52df",
        ),
        (
            "login_finish_res.json",
            "fb46417eed46c0d6dc46ffd6ac89bfee471d126e144483762e0c5b854d44482d",
        ),
        (
            "login_start_req.json",
            "93dc0ae0caf0513d228dbcfa7977118623b57f04278e1dcbc98a10202ccc6d8e",
        ),
        (
            "login_start_req.reauth.json",
            "213ed84992ebb8fb7e27b76dd23e31c921dab5b11a33026f16f9a93b567acf20",
        ),
        (
            "login_start_res.json",
            "59447011872206d81063907e95d201ca5bd7663549db5c391aa70bdf2b48a343",
        ),
        (
            "methods_res.json",
            "ac9d191b66ea0621d8b26b4f68cfdc28944407040f3bcbaedd8c73de498ecb62",
        ),
        (
            "password_put_req.json",
            "1cb6ffc00c5a3d0faa129d8e28e7452109e31ff8cc7dcc075d2aae4fbccd59d9",
        ),
        (
            "password_put_res.json",
            "5faa978b059e64c3335a6220e853ea3d8341fc5acbb9b348a4599d22e60bc68f",
        ),
        (
            "put_item_req.live.json",
            "f83e6bfee98ccef8c7020edf803a8f84e601b16c9f78d737239a5f4a55e612ff",
        ),
        (
            "put_item_req.restore_epoch.json",
            "537b52faaa5d8c4ab34c2267a776cef311453366899b0b6d8a4074410c27db09",
        ),
        (
            "put_item_req.resurrect.json",
            "e07a22e486581fdc8e826f2d14b20bb7a85ef6063e86ec58687c19386e4885b6",
        ),
        (
            "put_item_req.tombstone.json",
            "da5dd3a1abb248154e22fb2843a27815376fc5f698d84876161082e704cc0a9e",
        ),
        (
            "put_item_res.json",
            "8e3b989c3ea87a97e7adaf71ebd6b2116ddcce6feab11e61c0b1fffe0dd024a3",
        ),
        (
            "put_item_res.replayed.json",
            "08a8ad26e2218d6a5054ca8d479fdfea76d14b6ffc83707ab3a15697f20123f6",
        ),
        (
            "recover_req.json",
            "175bb1fc23e71bc27f703acdbaca2bd6aa7773a7274d3ce3a5cc0efde33b9647",
        ),
        (
            "recover_res.json",
            "247c3a246ff97eb2a4788005d24ca807f065569cf4f2ab3b8ad770376824ee20",
        ),
        (
            "recovery_put_req.json",
            "af4ee10b4ee005e5bb84a1bcf59d94435494b9c86ea9af1f3831a468df0465b1",
        ),
        (
            "recovery_put_res.json",
            "e8ee49e5fe510f0a8cb6bb54137de2c03e485446b3cf3bf5009ac4bad698ea43",
        ),
        (
            "recovery_res.json",
            "3553109e07205a8adbcb9ae5a8869895fd6f78e5d140cba4b719bca19df1fe80",
        ),
        (
            "redeem_req.json",
            "10efa9134c90d75b7d006f8db5e830d71424698f1091094d55a1e882dbf5a236",
        ),
        (
            "redeem_res.json",
            "7801afa3360ddce5cce4bce208a0dfbeec0db36d08e392eed4ad377bfc395b4c",
        ),
        (
            "register_finish_req.json",
            "c6c1d0325d08ebdcae1c2e6d982de7fe9603e9746fb1480b54389b52b6d52a20",
        ),
        (
            "register_finish_req.minimal.json",
            "4f5cf657a960d6f892b1a2d7af59cdb88f0cb6b1259463b7fcc4f4e68eb3c010",
        ),
        (
            "register_finish_res.json",
            "8953f07a8ef2e339f61e3417d63129e2c4489c894c735712c97b5b1c92af2d55",
        ),
        (
            "register_start_req.invite.json",
            "7b632303b550f8ff36f1e74ae3308095fe35f234821df6de9256e7cb19938a73",
        ),
        (
            "register_start_req.json",
            "98950a8e736fe08de4faaa190a8d3c63f87a1f2c164b4f4f08279fcede4bc20e",
        ),
        (
            "register_start_req.no_token.json",
            "06f9b016d30181c9c95dff527762d1798e69c382426207838e748da54e5e56d1",
        ),
        (
            "register_start_res.json",
            "db294fa8f5c5d57d4d5c7b1672c21691faa46bb0b660f2a0035a0c070ce535d1",
        ),
        (
            "reregister_start_req.json",
            "14bf87e20963aa08b3445e3188def49ba0a6f3b888cb7dc449155121c408a956",
        ),
        (
            "reregister_start_res.json",
            "b961800713ca1be39db2eb04f6bfa40eaae767d199d55f2d0b6f9aa2e008f313",
        ),
        (
            "restore_epoch_changed_res.json",
            "92bb9e3644b91e890828c5916d33318d8d999953dfcddfa7dfb0e3da0a7e8431",
        ),
        (
            "restore_rows_res.empty.json",
            "f394c01e9d3193790535d872169b744e2c0cdaf06e8fdda8354b5f5e0c3455a2",
        ),
        (
            "restore_rows_res.json",
            "155de6287be32af318bd1c4ef6ab41a6d8ac406dd2975b239f737374b427fd15",
        ),
        (
            "restore_rows_res.last.json",
            "6b24a36a784ad5f83d9561c42a34b4492185ff6709b719293077f93c7e9cf0a8",
        ),
        (
            "revoke_all_res.json",
            "11b6f8422670e1989f4ce9b3b269bed3400e69b36dba84268a76676781bff319",
        ),
        (
            "sealed_row.json",
            "7c31dc6b9f715bcc27e0d992ee9de9fe576e962d7fda0fe1b277bf13e7f2333b",
        ),
        (
            "session_res.admin.json",
            "05dd0981a23ee77d590d98e39cf44f07082b09b94bf419d890354144cbc7fecc",
        ),
        (
            "session_res.json",
            "686621f0fa14024854836835e4505d43d45a0f9471e4fa145dd8d352bcae3660",
        ),
        (
            "sync_event.json",
            "aa540cbfddb7d6cf092068f12a5d0181a6d38c2bb773f132a6915382d464de37",
        ),
        (
            "token_refresh_req.json",
            "479ed51c6f43e6be5f10f5b0faf4a20479cc9607e3f85a9fabad3c65c55a482d",
        ),
        (
            "token_res.json",
            "5bb456dc242170c9e8daecbd4fb9459090f5122244604abcf46de1d28d5edcef",
        ),
        (
            "token_revoke_req.json",
            "4edd9a55e2d5b0fc62b769c355f361cf891a56e9cafb89dbcd52245bd32f49d5",
        ),
        (
            "wrap.passkey.json",
            "d681c0c402c7ee614a96747bfb40b1d5c91fb1716d8aaf1b1fe9bd653c6508fe",
        ),
        (
            "wrap.password.json",
            "e1bdb2ae9bd20135c1635bf6ba118f65c69af5749dd4debaa1c7d965e95441f7",
        ),
        (
            "wrap.recovery.json",
            "36c6e6a2de6d14f5698ff110f6ea211997614fd7c56836ba3e90509b3422c6ad",
        ),
    ];
    assert_eq!(before.len(), 87);
    for (name, sha256) in before {
        let bytes = fs::read(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(&digest, sha256, "{name} changed");
    }
    // Every file is either one of those, one of sharing, or one that grows.
    let known: BTreeSet<&str> = before
        .iter()
        .map(|(name, _)| *name)
        .chain(L2_FIXTURES.iter().copied())
        .chain([
            "generate.mjs",
            "invalid.json",
            "error_codes.json",
            "error_statuses.json",
        ])
        .collect();
    for entry in fs::read_dir(dir()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(known.contains(name.as_str()), "{name} is new");
    }
}

#[test]
fn sharing_lists_have_their_caps() {
    let refused = |error: serde_json::Error| refusal_code(&error.to_string()).to_string();
    // The outgoing list: 1 000 shares and 10 000 items.
    let outgoing = json_of("outgoing_res.json");
    let share = outgoing["shares"][0].clone();
    let item = outgoing["items"][0].clone();
    let with = |shares: usize, items: usize| json!({ "shares": vec![share.clone(); shares], "items": vec![item.clone(); items] });
    assert!(
        serde_json::from_value::<OutgoingRes>(with(MAX_SHARES_OUT, MAX_OUTGOING_ITEMS)).is_ok()
    );
    for (shares, items) in [(MAX_SHARES_OUT + 1, 0), (0, MAX_OUTGOING_ITEMS + 1)] {
        let error = serde_json::from_value::<OutgoingRes>(with(shares, items)).unwrap_err();
        assert_eq!(refused(error), "bad_request", "{shares} {items}");
    }
    // The inbox: 1 000 shares.
    let received = json_of("inbox_res.json")["shares"][0].clone();
    let inbox = |n: usize| json!({ "shares": vec![received.clone(); n] });
    assert!(serde_json::from_value::<InboxRes>(inbox(MAX_SHARES_IN)).is_ok());
    let error = serde_json::from_value::<InboxRes>(inbox(MAX_SHARES_IN + 1)).unwrap_err();
    assert_eq!(refused(error), "bad_request");

    // A stop: 10 shares in `stop` and `reseal` together, each once.
    let stop = json_of("stop_req.json");
    let sealed = stop["reseal"][0].clone();
    let ids = |n: usize, kind: u8| -> Vec<Value> {
        (0..n)
            .map(|i| {
                let mut id = [kind; 16];
                id[15] = u8::try_from(i).unwrap();
                json!(hex16::encode(&id))
            })
            .collect()
    };
    let reseals = |n: usize| -> Vec<Value> {
        ids(n, 0x77)
            .into_iter()
            .map(|id| {
                let mut one = sealed.clone();
                one["share_id"] = id;
                one
            })
            .collect()
    };
    let request = |stopped: usize, kept: usize| {
        let mut value = stop.clone();
        value["stop"] = json!(ids(stopped, 0x66));
        value["reseal"] = json!(reseals(kept));
        serde_json::from_value::<StopReq>(value)
    };
    for (stopped, kept) in [(0, 0), (10, 0), (0, 10), (3, 7), (1, 0)] {
        let read = request(stopped, kept).unwrap();
        assert_eq!(read.validate(), Ok(()), "{stopped} {kept}");
    }
    for (stopped, kept) in [(11, 0), (0, 11)] {
        let error = request(stopped, kept).unwrap_err();
        assert_eq!(refused(error), "bad_request", "{stopped} {kept}");
    }
    for (stopped, kept) in [(4, 7), (10, 1)] {
        let read = request(stopped, kept).unwrap();
        assert_eq!(
            read.validate().map_err(|e| e.code()),
            Err("bad_request"),
            "{stopped} {kept}"
        );
    }
    // A resume reseals 1 to 10 shares.
    let resume = json_of("resume_req.json");
    let resumed = |n: usize| {
        let mut value = resume.clone();
        value["reseal"] = json!(reseals(n));
        serde_json::from_value::<ResumeReq>(value)
    };
    assert_eq!(resumed(1).unwrap().validate(), Ok(()));
    assert_eq!(resumed(10).unwrap().validate(), Ok(()));
    assert!(resumed(0).unwrap().validate().is_err());
    assert!(resumed(11).is_err());
}

#[test]
fn sharing_generations_emails_and_books_have_their_bounds() {
    let refused = |error: serde_json::Error| refusal_code(&error.to_string()).to_string();
    // A key generation is 1 to 2^32 - 1: out of it is `user_keys_invalid` for
    // the user keys and `bad_request` for a share; no wire integer is always
    // `bad_request`.
    let own = json_of("user_keys_put_req.json");
    let keys_at = |generation: Value| {
        let mut value = own.clone();
        value["key_generation"] = generation;
        serde_json::from_value::<UserKeysPutReq>(value)
    };
    for good in [1_u64, MAX_KEY_GENERATION] {
        assert_eq!(keys_at(json!(good)).unwrap().key_generation, good);
    }
    for (bad, code) in [
        (json!(0), "user_keys_invalid"),
        (json!(MAX_KEY_GENERATION + 1), "user_keys_invalid"),
        (json!(1_u64 << 53), "bad_request"),
        (json!(-1), "bad_request"),
        (json!("1"), "bad_request"),
    ] {
        assert_eq!(refused(keys_at(bad.clone()).unwrap_err()), code, "{bad}");
    }
    let share = json_of("share_create_req.json");
    let share_at = |generation: Value| {
        let mut value = share.clone();
        value["key_generation"] = generation;
        serde_json::from_value::<ShareCreateReq>(value)
    };
    assert!(share_at(json!(MAX_KEY_GENERATION)).is_ok());
    for bad in [json!(0), json!(MAX_KEY_GENERATION + 1)] {
        assert_eq!(
            refused(share_at(bad.clone()).unwrap_err()),
            "bad_request",
            "{bad}"
        );
    }

    // An e-mail is 1 to 254 bytes, not characters.
    let lookup = |email: &str| serde_json::from_value::<LookupReq>(json!({ "email": email }));
    assert!(lookup(&"a".repeat(254)).is_ok());
    assert!(lookup(&"\u{e9}".repeat(127)).is_ok(), "254 bytes");
    for bad in ["", &"a".repeat(255), &format!("{}a", "\u{e9}".repeat(127))] {
        assert_eq!(
            refused(lookup(bad).unwrap_err()),
            "bad_request",
            "{}",
            bad.len()
        );
    }

    // A contact book is 1 to 65 536 bytes; a larger one is `too_large`.
    let book = |n: usize| {
        serde_json::from_value::<ContactsPutReq>(
            json!({ "base_rev": 0, "blob": b64url::encode(&vec![7_u8; n]) }),
        )
    };
    assert!(book(1).is_ok());
    assert!(book(MAX_CONTACTS_BLOB).is_ok());
    assert_eq!(refused(book(0).unwrap_err()), "bad_request");
    assert_eq!(
        refused(book(MAX_CONTACTS_BLOB + 1).unwrap_err()),
        "too_large"
    );
}

#[test]
fn sharing_types_have_redacted_debug() {
    let own: UserKeysSelfRes = parse("user_keys_self_res.json");
    let lookup_req: LookupReq = parse("lookup_req.json");
    let lookup: LookupRes = parse("lookup_res.json");
    let book: ContactsRes = parse("contacts_res.json");
    let upload: ContactsPutReq = parse("contacts_put_req.json");
    let share: ShareCreateReq = parse("share_create_req.json");
    let outgoing: OutgoingRes = parse("outgoing_res.json");
    let inbox: InboxRes = parse("inbox_res.json");
    let row: SharedRowRes = parse("shared_row_res.json");
    let stop: StopReq = parse("stop_req.json");
    let resume: ResumeReq = parse("resume_req.json");
    let signed: RowSigReq = parse("row_sig_req.json");
    let shown = [
        (format!("{own:?}"), "UserKeysSelfRes([redacted])"),
        (format!("{:?}", own.public()), "UserKeysJson([redacted])"),
        (format!("{lookup_req:?}"), "LookupReq([redacted])"),
        (format!("{lookup:?}"), "LookupRes([redacted])"),
        (format!("{book:?}"), "ContactsRes([redacted])"),
        (format!("{upload:?}"), "ContactsPutReq([redacted])"),
        (
            format!("{:?}", parse::<ContactsPutRes>("contacts_put_res.json")),
            "ContactsPutRes([redacted])",
        ),
        (
            format!("{:?}", parse::<CurrentRevRes>("current_rev_res.json")),
            "CurrentRevRes([redacted])",
        ),
        (format!("{share:?}"), "ShareCreateReq([redacted])"),
        (
            format!("{:?}", parse::<ShareCreateRes>("share_create_res.json")),
            "ShareCreateRes([redacted])",
        ),
        (format!("{outgoing:?}"), "OutgoingRes([redacted])"),
        (
            format!("{:?}", outgoing.shares[0]),
            "OutgoingShareJson([redacted])",
        ),
        (
            format!("{:?}", outgoing.items[0]),
            "OutgoingItemJson([redacted])",
        ),
        (format!("{inbox:?}"), "InboxRes([redacted])"),
        (
            format!("{:?}", inbox.shares[0]),
            "InboxShareJson([redacted])",
        ),
        (format!("{row:?}"), "SharedRowRes([redacted])"),
        (
            format!("{:?}", parse::<RowUnsignedRes>("row_unsigned_res.json")),
            "RowUnsignedRes([redacted])",
        ),
        (format!("{stop:?}"), "StopReq([redacted])"),
        (format!("{:?}", stop.write), "StopWriteJson([redacted])"),
        (format!("{:?}", stop.reseal[0]), "ResealJson([redacted])"),
        (format!("{resume:?}"), "ResumeReq([redacted])"),
        (
            format!("{:?}", parse::<StopRes>("stop_res.json")),
            "StopRes([redacted])",
        ),
        (format!("{signed:?}"), "RowSigReq([redacted])"),
    ];
    for (shown, expected) in &shown {
        assert_eq!(shown, expected);
    }
    // No e-mail and no byte of a key, a seal or a signature in any of them.
    let all: String = shown.iter().map(|(text, _)| text.as_str()).collect();
    for secret in [
        lookup.email.clone(),
        inbox.shares[0].sharer_email.clone(),
        b64url::encode(&own.keys_wrap),
        hex16::encode(&share.share_id),
    ] {
        assert!(!all.contains(&secret), "{secret}");
    }
}
