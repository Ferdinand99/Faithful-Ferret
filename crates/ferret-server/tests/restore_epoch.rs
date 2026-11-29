//! `restore_epoch` and `ferret restore-epoch bump`. Spec: Fase 1 § 8.6,
//! "Legitimate rollbacks".
//!
//! The command is run as the real binary (`CARGO_BIN_EXE_ferret`) with an empty
//! environment, because what it must not need (a listener, the URL settings) and
//! what it must refuse (a live server, a missing confirmation) are properties of
//! the process.

mod support;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::response::IntoResponse as _;
use axum_extra::extract::cookie::SignedCookieJar;
use ferret_core::{
    ItemBody, ItemType, OsRng, UnlockedVault, VaultContext, VaultKey, encrypt_item, make_tombstone,
};
use ferret_server::auth::session::{Origin, insert_session, new_session, session_cookies};
use ferret_server::backup::set::SECRET_FILES;
use ferret_server::cli::{self, Command as Cmd};
use ferret_server::config::Config;
use ferret_server::data_lock;
use ferret_server::error::StoreError;
use ferret_server::ids::{DeviceId, ItemId};
use ferret_server::product::{self, SESSION_COOKIE};
use ferret_server::server;
use ferret_server::state::FerretState;
use ferret_server::vault::reconcile::{self, bump_restore_epoch};
use ferret_server::wire::{BatchRes, BatchResultJson, MAX_JSON_INT, b64url, hex16};
use ferret_server_auth::{ManualClock, SessionScope};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use support::accounts::{CLIENT_PASSWORD, add_account, add_account_to_app, client_account, id16};
use support::device::{DeviceClient, device_app};
use support::session::issue;
use support::sharing::raw_share;
use support::{ADMIN_URL, Jar, PEER, Res, START, TestApp, VAULT_URL, Which};
use tower::ServiceExt as _;
use vole_kit::db::migrate::apply_migrations;

const BIN: &str = env!("CARGO_BIN_EXE_ferret");
const NOW: i64 = 1_793_491_200;

fn migrated() -> Connection {
    product::install();
    let mut conn = Connection::open_in_memory().expect("open");
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .expect("pragma");
    apply_migrations(&mut conn).expect("migrations apply");
    conn
}

fn epochs(conn: &Connection) -> Vec<i64> {
    let mut stmt = conn
        .prepare("SELECT restore_epoch FROM ferret_vaults ORDER BY vault_id")
        .expect("prepare");
    stmt.query_map([], |row| row.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

fn set_epoch(conn: &Connection, n: u8, epoch: i64) {
    conn.execute(
        "UPDATE ferret_vaults SET restore_epoch = ?2 WHERE vault_id = ?1",
        rusqlite::params![support::accounts::id16(0xb0, n).as_slice(), epoch],
    )
    .expect("set the epoch");
}

// ------------------------------------------------------------------ the bump

#[test]
fn bump_gives_every_vault_one_more_the_time_or_at_least_whichever_is_highest() {
    let mut conn = migrated();
    for n in 1..=3 {
        add_account(&mut conn, n, NOW);
    }
    let now = u64::try_from(NOW).unwrap();
    set_epoch(&conn, 2, NOW + 10);
    assert_eq!(epochs(&conn), [0, NOW + 10, 0]);

    // The time lifts the vaults that are behind it; the one ahead of it goes
    // up by one.
    let bumped = reconcile::bump(&mut conn, None, NOW).expect("a bump");
    assert_eq!(bumped.vaults, 3);
    assert_eq!(bumped.restore_epoch, now + 11, "the highest epoch now");
    assert_eq!(epochs(&conn), [NOW, NOW + 11, NOW]);

    // The same second again: one more than the stored epoch, never the same.
    assert_eq!(
        bump_restore_epoch(&mut conn, None, NOW).expect("a bump"),
        now + 12
    );
    assert_eq!(epochs(&conn), [NOW + 1, NOW + 12, NOW + 1]);

    // `at_least` lifts every vault to it when it is the highest.
    assert_eq!(
        bump_restore_epoch(&mut conn, Some(now + 100), NOW).expect("a bump"),
        now + 100
    );
    assert_eq!(epochs(&conn), [NOW + 100, NOW + 100, NOW + 100]);
    // A lower `at_least` and an older time do not lower anything.
    assert_eq!(
        bump_restore_epoch(&mut conn, Some(5), 7).expect("a bump"),
        now + 101
    );
    // A clock before 1970 counts as 0.
    assert_eq!(
        bump_restore_epoch(&mut conn, None, -5).expect("a bump"),
        now + 102
    );

    // One transaction: a failure on the last vault leaves every vault as it
    // was.
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_one BEFORE UPDATE ON ferret_vaults \
         WHEN NEW.vault_id = x'{}' BEGIN SELECT RAISE(ABORT, 'no'); END;",
        "b003".to_string() + &"00".repeat(14)
    ))
    .expect("a trigger");
    let before = epochs(&conn);
    assert!(reconcile::bump(&mut conn, None, NOW + 1000).is_err());
    assert_eq!(epochs(&conn), before, "nothing was raised");
    conn.execute_batch("DROP TRIGGER fail_one;").expect("drop");
    assert_eq!(
        bump_restore_epoch(&mut conn, None, NOW + 1000).expect("a bump"),
        now + 1000
    );
}

#[test]
fn a_bump_without_vaults_changes_nothing_and_says_zero() {
    let mut conn = migrated();
    let bumped = reconcile::bump(&mut conn, Some(50), NOW).expect("a bump");
    assert_eq!((bumped.vaults, bumped.restore_epoch), (0, 0));
}

#[test]
fn a_vault_at_the_largest_json_integer_refuses_the_whole_bump() {
    let mut conn = migrated();
    add_account(&mut conn, 1, NOW);
    add_account(&mut conn, 2, NOW);
    let max = i64::try_from(MAX_JSON_INT).unwrap();
    set_epoch(&conn, 2, max);
    let err = reconcile::bump(&mut conn, None, NOW).expect_err("at the limit");
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    assert_eq!(epochs(&conn), [0, max], "nothing changed");
}

#[test]
fn an_at_least_or_a_time_above_the_largest_json_integer_is_refused() {
    let mut conn = migrated();
    add_account(&mut conn, 1, NOW);
    for (at_least, now) in [(Some(MAX_JSON_INT + 1), NOW), (None, i64::MAX)] {
        let err = reconcile::bump(&mut conn, at_least, now).expect_err("too large");
        assert!(matches!(err, StoreError::Invalid(_)), "{err}");
        assert_eq!(epochs(&conn), [0], "nothing changed");
    }
    // The largest one itself is fine.
    assert_eq!(
        bump_restore_epoch(&mut conn, Some(MAX_JSON_INT), NOW).expect("a bump"),
        MAX_JSON_INT
    );
}

fn get(uri: &str, jar: &support::Jar) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(cookie) = jar.header() {
        builder = builder.header("cookie", cookie);
    }
    builder.body(Body::empty()).expect("a request")
}

#[tokio::test]
async fn changes_and_listing_show_the_new_restore_epoch() {
    let app = TestApp::new().await;
    let account = add_account_to_app(&app, 1).await;
    let other = add_account_to_app(&app, 2).await;
    let jar = issue(&app, account.user_id, Origin::Vault, SessionScope::Full, 1)
        .await
        .jar;
    let other_jar = issue(&app, other.user_id, Origin::Vault, SessionScope::Full, 2)
        .await
        .jar;
    let read = |uri: &'static str, jar: support::Jar| {
        let app = &app;
        async move {
            let res = app.call_raw(Which::Vault, get(uri, &jar)).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            res.json()
        }
    };
    let field = |value: &Value| value["restore_epoch"].as_u64().expect("an epoch");
    assert_eq!(field(&read("/api/sync/changes", jar.clone()).await), 0);
    assert_eq!(field(&read("/api/sync/items", jar.clone()).await), 0);

    let bumped = app
        .state
        .vault_db
        .with_conn(|conn| support::session::bump_epoch_keeping_sessions(conn, None, NOW))
        .await
        .expect("a bump");
    // The rule: one more than 0, or the time, whichever is higher.
    let now = u64::try_from(NOW).unwrap();
    assert_eq!(bumped, now);

    // Both calls, in both vaults.
    for jar in [&jar, &other_jar] {
        assert_eq!(field(&read("/api/sync/changes", jar.clone()).await), now);
        assert_eq!(field(&read("/api/sync/items", jar.clone()).await), now);
    }
    // The epoch does not move `seq`: a bump is not a change of the feed.
    let changes = read("/api/sync/changes", jar.clone()).await;
    assert_eq!(changes["latest_seq"], serde_json::json!(1));
    // The unlock-methods answer is not the place for it, and stays as it was.
    let methods = read("/api/vault/unlock-methods", jar.clone()).await;
    assert!(methods.get("restore_epoch").is_none());
}

// ------------------------------------------------------------ the command line

/// A temporary directory, removed when dropped.
struct Dir(PathBuf);

impl Dir {
    /// A new, empty directory of its own. Tests run in parallel threads of one
    /// process, so the name takes a number no other call in this process gets,
    /// and `create_dir` fails rather than hand out a folder that is already
    /// there (a leftover of an earlier run with the same process id is skipped).
    fn new(name: &str) -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "ferret-restore-epoch-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Dir(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("a directory: {e}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn db(&self) -> Connection {
        Connection::open(self.0.join(product::DB_FILE)).expect("open the copy")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The time of the machine in Unix seconds, which the command uses.
fn wall_clock() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("a clock")
            .as_secs(),
    )
    .expect("a time")
}

/// Every vault got the epoch of one bump by the command at a time between
/// `before` and now: the vaults were behind the time, so the time is the rule's
/// highest term.
fn assert_bumped_to_the_time(epochs: &[i64], before: i64) {
    let after = wall_clock();
    assert!(!epochs.is_empty());
    for epoch in epochs {
        assert!(
            (before..=after).contains(epoch),
            "{epoch} not in {before}..={after}"
        );
    }
}

/// The epoch in "restore epoch is now <n> (<rest>); <what the bump ended>".
fn said_epoch(stdout: &str, rest: &str) -> i64 {
    stdout
        .trim()
        .strip_prefix("restore epoch is now ")
        .and_then(|tail| tail.split_once(' '))
        .filter(|(_, after)| after.starts_with(&format!("({rest}); ")))
        .and_then(|(n, _)| n.parse().ok())
        .unwrap_or_else(|| panic!("an epoch line: {stdout}"))
}

/// What a run of the binary printed and how it ended.
struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Runs `ferret args` with an empty environment plus `env`, and kills it if it
/// has not ended after a minute (a command that started a server would not).
fn ferret(args: &[&str], env: &[(&str, &Path)]) -> Ran {
    let mut child = Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (*k, v.as_os_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start ferret");
    let started = Instant::now();
    loop {
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ferret {args:?} did not end: it must not start a server");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().expect("output");
    Ran {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// A copy of the database of a running app in a directory of its own, with
/// two accounts in it.
async fn copy_of_a_database() -> (Dir, TestApp) {
    let app = TestApp::new().await;
    add_account_to_app(&app, 1).await;
    add_account_to_app(&app, 2).await;
    let copy = Dir::new("copy");
    let target = copy.path().join(product::DB_FILE);
    let target_text = target.to_string_lossy().into_owned();
    app.state
        .vault_db
        .with_conn(move |conn| {
            conn.execute("VACUUM INTO ?1", [target_text])?;
            Ok(())
        })
        .await
        .expect("copy the database");
    (copy, app)
}

#[tokio::test]
async fn cli_bump_on_a_copy_of_the_database_raises_the_epoch_and_starts_no_listener() {
    let (copy, app) = copy_of_a_database().await;
    assert_eq!(epochs(&copy.db()), [0, 0]);

    // With the flag, and with the variable the server also reads.
    let before = wall_clock();
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    // The command takes the time of the machine for the rule.
    let epoch = said_epoch(&ran.stdout, "2 vaults raised");
    assert_bumped_to_the_time(&epochs(&copy.db()), before);
    assert_eq!(epochs(&copy.db()), [epoch, epoch]);
    assert!(
        !ran.stdout.contains("vault on") && !ran.stderr.contains("vault on"),
        "no server was started"
    );

    let ran = ferret(
        &["restore-epoch", "bump", "--yes", "--at-least", "4000000000"],
        &[("FERRET_DATA_DIR", copy.path())],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert_eq!(
        ran.stdout.trim(),
        "restore epoch is now 4000000000 (2 vaults raised); 0 sessions ended, 0 sign-in codes \
         revoked, 0 invitations revoked, 0 devices signed out, 0 shares paused; the restore is in \
         the log of 2 accounts"
    );
    assert_eq!(epochs(&copy.db()), [4_000_000_000, 4_000_000_000]);

    // The database the copy came from is not touched.
    let original: Vec<i64> = app
        .state
        .vault_db
        .with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT restore_epoch FROM ferret_vaults")?;
            Ok(stmt
                .query_map([], |row| row.get(0))?
                .collect::<Result<_, _>>()?)
        })
        .await
        .expect("read the original");
    assert_eq!(original, [0, 0]);

    // The command leaves its lock file and nothing else behind.
    let mut names: Vec<String> = std::fs::read_dir(copy.path())
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert!(names.contains(&"ferret.lock".to_string()), "{names:?}");
    assert!(
        !names
            .iter()
            .any(|n| n.contains("secret") || n.ends_with(".key")),
        "{names:?}"
    );
}

/// The database and the secret files of a running app, copied into a data
/// directory of their own as a copy by hand would hold them (`0600`): what a
/// stopped server leaves, put back.
async fn copy_of_the_data_directory(app: &TestApp) -> Dir {
    let copy = Dir::new("hand-copy");
    let target = copy.path().join(product::DB_FILE);
    let target_text = target.to_string_lossy().into_owned();
    app.state
        .vault_db
        .with_conn(move |conn| {
            conn.execute("VACUUM INTO ?1", [target_text])?;
            Ok(())
        })
        .await
        .expect("copy the database");
    for name in SECRET_FILES {
        std::fs::copy(app.dir.join(name), copy.path().join(name)).expect("copy a secret file");
    }
    #[cfg(unix)]
    for name in [product::DB_FILE].into_iter().chain(SECRET_FILES) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            copy.path().join(name),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("private");
    }
    copy
}

/// One number out of the copy.
fn one(dir: &Dir, sql: &str) -> i64 {
    dir.db()
        .query_row(sql, [], |row| row.get(0))
        .expect("a number")
}

/// The server's start-up on a data directory, with its clock a minute after
/// the sessions of the app were made: they would still be good by their age.
async fn start_on(dir: &Dir) -> FerretState {
    let config = Config {
        data_dir: dir.path().to_path_buf(),
        host: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vault_port: 3041,
        admin_port: 3040,
        vault_url: VAULT_URL.to_string(),
        admin_url: ADMIN_URL.to_string(),
        trusted_proxies: Vec::new(),
        backup_dir: None,
        backup_every_hours: 24,
        backup_keep_days: 30,
        backup_push_url: None,
    };
    let clock = Arc::new(ManualClock::new(START + 60));
    ferret_server::start(&config, clock)
        .await
        .expect("the server starts on the copy")
}

/// A new vault session for `user_id` on a started server, at the user's
/// `session_version` now, and its cookies. It is made at [`START`], the second
/// the sessions of the app were made, so a kit cookie of theirs differs from
/// its own only in the version.
async fn sign_in_on(state: &FerretState, user_id: i64) -> Jar {
    let version: i64 = state
        .vault_db
        .with_conn(move |conn| {
            Ok(conn.query_row(
                "SELECT session_version FROM users WHERE id = ?1",
                [user_id],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("a session version");
    let (secret, session, claims) = new_session(
        &mut OsRng,
        i64::try_from(START).expect("a time"),
        user_id,
        version,
        Origin::Vault,
        DeviceId(id16(0xd7, 9)),
        "Test browser",
        SessionScope::Full,
    );
    state
        .vault_db
        .with_conn(move |conn| Ok(insert_session(conn, &session)?))
        .await
        .expect("a session");
    let cookies = session_cookies(
        SignedCookieJar::new(state.core.session_key.clone()),
        &secret,
        &claims,
        true,
    )
    .into_response();
    let mut jar = Jar::default();
    jar.absorb(cookies.headers());
    jar
}

/// A `GET` to the vault listener of a started server.
async fn vault_get_on(state: &FerretState, jar: &Jar, uri: &str) -> StatusCode {
    let mut builder = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::HOST, Which::Vault.host());
    if let Some(cookie) = jar.header() {
        builder = builder.header(header::COOKIE, cookie);
    }
    let mut request = builder.body(Body::empty()).expect("a request");
    let peer: SocketAddr = PEER.parse().expect("a peer");
    request.extensions_mut().insert(ConnectInfo(peer));
    server::vault_router(state.clone())
        .oneshot(request)
        .await
        .expect("a response")
        .status()
}

/// A copy of the data directory put back by hand, then `ferret restore-epoch
/// bump`: the bump ends what was live in the copy, in the same transaction as
/// the epoch, as `ferret backup restore` does. Spec: Fase 1 § 8.6 and § 11.
#[tokio::test]
async fn cli_bump_after_a_copy_by_hand_ends_every_session_and_code_of_the_copy() {
    let app = TestApp::new().await;
    let account = add_account_to_app(&app, 1).await;
    let user = account.user_id;
    let vault = issue(&app, user, Origin::Vault, SessionScope::Full, 1).await;
    let admin = issue(&app, user, Origin::Admin, SessionScope::Full, 2).await;
    app.state
        .vault_db
        .with_conn(move |conn| {
            conn.execute(
                "INSERT INTO sign_in_codes (user_id, code_hash, expires_at) \
                 VALUES (?1, randomblob(32), datetime('now', '+1 day'))",
                [user],
            )?;
            Ok(())
        })
        .await
        .expect("a pending code");
    let version = support::session::session_version(&app, user).await;
    // The sessions work when the copy is made.
    let items = get("/api/sync/items", &vault.jar);
    assert_eq!(
        app.call_raw(Which::Vault, items).await.status,
        StatusCode::OK
    );

    let copy = copy_of_the_data_directory(&app).await;
    let live = "SELECT COUNT(*) FROM ferret_sessions WHERE revoked_at IS NULL";
    let pending = "SELECT COUNT(*) FROM sign_in_codes WHERE used_at IS NULL AND revoked_at IS NULL";
    assert_eq!(one(&copy, live), 2, "both sessions are live in the copy");
    assert_eq!(one(&copy, pending), 1, "the code is pending in the copy");

    let before = wall_clock();
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    let epoch = said_epoch(&ran.stdout, "1 vault raised");
    assert!(
        ran.stdout.trim().ends_with(
            "; 2 sessions ended, 1 sign-in code revoked, 0 invitations revoked, 0 devices \
                 signed out, 0 shares paused; the restore is in the log of 1 account"
        ),
        "{}",
        ran.stdout
    );
    // The epoch rule holds: the vault was behind the time.
    assert_bumped_to_the_time(&epochs(&copy.db()), before);
    assert_eq!(epochs(&copy.db()), [epoch]);

    // In the copy: no live session, no pending code, the version one higher,
    // and none of the half-done sign-ins and hand-overs.
    assert_eq!(one(&copy, live), 0);
    for sid in [vault.sid, admin.sid] {
        let revoked: Option<i64> = copy
            .db()
            .query_row(
                "SELECT revoked_at FROM ferret_sessions WHERE sid_hash = ?1",
                [sid.0.as_slice()],
                |row| row.get(0),
            )
            .expect("the row");
        assert!(revoked.is_some(), "the session is revoked");
    }
    assert_eq!(one(&copy, pending), 0, "the pending code is revoked");
    assert_eq!(
        one(
            &copy,
            &format!("SELECT session_version FROM users WHERE id = {user}")
        ),
        version + 1
    );
    for table in [
        "ferret_handoffs",
        "ferret_login_states",
        "ferret_registrations",
    ] {
        assert_eq!(
            one(&copy, &format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table}"
        );
    }

    // On a server started on the copy, the old cookies get nowhere.
    let state = start_on(&copy).await;
    assert_eq!(
        vault_get_on(&state, &vault.jar, "/api/sync/items").await,
        StatusCode::UNAUTHORIZED,
        "the vault session of the copy"
    );
    // A new sign-in gets in; with the kit cookie of the copy in place of its
    // own, it does not: the raised version ends that cookie by itself.
    let mut fresh = sign_in_on(&state, user).await;
    assert_eq!(
        vault_get_on(&state, &fresh, "/api/sync/items").await,
        StatusCode::OK
    );
    fresh.set(
        SESSION_COOKIE,
        vault.jar.get(SESSION_COOKIE).expect("the kit cookie"),
    );
    assert_eq!(
        vault_get_on(&state, &fresh, "/api/sync/items").await,
        StatusCode::UNAUTHORIZED,
        "the kit cookie of the copy"
    );
    drop(state);

    // The rule again, with --at-least and then without: never lower, one more
    // than stored when that is the highest. Each bump ends what is live: the
    // sign-in made after the first one, then nothing.
    for (args, said, ended) in [
        (
            vec!["--at-least", "4000000000"],
            4_000_000_000_i64,
            "1 session",
        ),
        (vec![], 4_000_000_001, "0 sessions"),
    ] {
        let mut full = vec![
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ];
        full.extend(args);
        let ran = ferret(&full, &[]);
        assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
        assert_eq!(
            ran.stdout.trim(),
            format!(
                "restore epoch is now {said} (1 vault raised); {ended} ended, 0 sign-in codes revoked, 0 invitations revoked, 0 devices signed out, 0 shares paused; the restore is in the log of 1 account"
            )
        );
    }
}

/// The bump signs every device with tokens out and deletes their tokens, and
/// its line says how many devices that was.
#[tokio::test]
async fn cli_bump_signs_every_device_out_and_says_how_many() {
    let app = device_app().await;
    client_account(&app, 1).await;
    for key in [1, 2] {
        let mut device = DeviceClient::new(key);
        let res = device
            .sign_in(&app, "client1@example.com", CLIENT_PASSWORD)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    let copy = copy_of_the_data_directory(&app).await;
    let live_devices = "SELECT COUNT(*) FROM ferret_devices WHERE revoked_at IS NULL";
    let tokens =
        "SELECT (SELECT COUNT(*) FROM ferret_access) + (SELECT COUNT(*) FROM ferret_refresh)";
    assert_eq!(
        one(&copy, live_devices),
        2,
        "both devices are live in the copy"
    );
    assert!(one(&copy, tokens) >= 4, "and hold tokens");

    let args = [
        "restore-epoch",
        "bump",
        "--yes",
        "--data-dir",
        copy.path().to_str().unwrap(),
    ];
    let ran = ferret(&args, &[]);
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.trim().contains(", 2 devices signed out, "),
        "{}",
        ran.stdout
    );
    assert_eq!(one(&copy, live_devices), 0);
    assert_eq!(one(&copy, tokens), 0, "no token is left");
    assert_eq!(
        one(&copy, "SELECT COUNT(*) FROM ferret_devices"),
        2,
        "the rows stay, revoked"
    );

    // Nothing left to sign out.
    let ran = ferret(&args, &[]);
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.trim().contains(", 0 devices signed out, "),
        "{}",
        ran.stdout
    );
}

/// The bump of a copy by hand revokes every pending invitation of the copy
/// and writes `server_restored` to the log of every account, as `backup
/// restore` does. Spec: Fase 1 § 8.6 and § 11 (backup and restore).
#[tokio::test]
async fn restore_epoch_bump_does_the_same() {
    let app = TestApp::new().await;
    let first = add_account_to_app(&app, 1).await;
    let second = add_account_to_app(&app, 2).await;
    let by = first.user_id;
    app.state
        .vault_db
        .with_conn(move |conn| {
            for n in 0..3_u8 {
                let hash = vole_kit::auth::invites::hash(&format!("an invitation {n}"));
                let id = vole_kit::db::invites::insert(
                    conn,
                    &hash,
                    vole_kit::db::role::Role::Viewer,
                    "",
                    by,
                )?;
                if n == 2 {
                    conn.execute(
                        "UPDATE invites SET used_at = datetime('now') WHERE id = ?1",
                        [id],
                    )?;
                }
            }
            Ok(())
        })
        .await
        .expect("the invitations");
    let copy = copy_of_the_data_directory(&app).await;
    let pending = "SELECT COUNT(*) FROM invites WHERE used_at IS NULL AND revoked_at IS NULL";
    assert_eq!(one(&copy, pending), 2);

    let before = wall_clock();
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.contains(", 2 invitations revoked, ")
            && ran
                .stdout
                .trim()
                .ends_with("; the restore is in the log of 2 accounts"),
        "{}",
        ran.stdout
    );
    assert_eq!(one(&copy, pending), 0);
    assert_eq!(
        one(
            &copy,
            "SELECT COUNT(*) FROM invites WHERE used_at IS NOT NULL AND revoked_at IS NULL"
        ),
        1,
        "the used one is left as it was"
    );
    // One event per account, by the server, at the time of the bump.
    let conn = copy.db();
    let mut stmt = conn
        .prepare(
            "SELECT user_id, kind, actor, actor_name, at FROM ferret_account_events ORDER BY id",
        )
        .expect("prepare");
    let events: Vec<(i64, String, String, String, i64)> = stmt
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    for ((user, kind, actor, name, at), want) in events.iter().zip([first.user_id, second.user_id])
    {
        assert_eq!(
            (*user, kind.as_str(), actor.as_str(), name.as_str()),
            (want, "server_restored", "server", "")
        );
        assert!(*at >= before && *at <= wall_clock(), "{at}");
    }
}

/// The bump of a copy by hand pauses every share of the copy, as `backup
/// restore` does, and says how many; a share that a restore paused before
/// keeps its time. Spec: Fase 1 § 11 ("Sharing": backup and restore).
#[tokio::test]
async fn restore_epoch_bump_pauses_as_well() {
    let app = TestApp::new().await;
    let first = add_account_to_app(&app, 1).await;
    let second = add_account_to_app(&app, 2).await;
    app.state
        .vault_db
        .with_conn(move |conn| {
            let (a, b) = (first.account_id, second.account_id);
            raw_share(conn, id16(0x7e, 1), &a, id16(0x10, 1), &b);
            raw_share(conn, id16(0x7e, 2), &a, id16(0x10, 2), &b);
            raw_share(conn, id16(0x7e, 3), &b, id16(0x10, 3), &a);
            conn.execute(
                "UPDATE ferret_shares SET paused_at = 5 WHERE share_id = ?1",
                [id16(0x7e, 3).as_slice()],
            )?;
            Ok(())
        })
        .await
        .expect("the shares");
    let copy = copy_of_the_data_directory(&app).await;
    let active = "SELECT COUNT(*) FROM ferret_shares WHERE paused_at IS NULL";
    assert_eq!(one(&copy, active), 2);

    let args = [
        "restore-epoch",
        "bump",
        "--yes",
        "--data-dir",
        copy.path().to_str().unwrap(),
    ];
    let ran = ferret(&args, &[]);
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.trim().contains(", 2 shares paused; "),
        "{}",
        ran.stdout
    );
    assert_eq!(one(&copy, active), 0);
    assert_eq!(
        one(
            &copy,
            "SELECT COUNT(*) FROM ferret_shares WHERE paused_at = 5"
        ),
        1,
        "the share paused before keeps its time"
    );
    assert_eq!(one(&copy, "SELECT COUNT(*) FROM ferret_shares"), 3);

    // Nothing left to pause.
    let ran = ferret(&args, &[]);
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.trim().contains(", 0 shares paused; "),
        "{}",
        ran.stdout
    );
}

/// No public way raises the restore epoch without the sweep: the rule alone is
/// private to its module, and the sweep has one caller, which every bump runs.
/// Nothing in `src/` calls the public wrappers either, so a new caller would
/// have to be added here on purpose.
#[test]
fn nothing_raises_the_epoch_without_the_sweep() {
    use std::collections::BTreeSet;
    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a folder") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    let holding = |needle: &str| -> BTreeSet<String> {
        files
            .iter()
            .filter(|f| {
                std::fs::read_to_string(f)
                    .expect("a source")
                    .contains(needle)
            })
            .map(|f| {
                f.strip_prefix(&src)
                    .expect("under src")
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    };
    let set =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|n| (*n).to_string()).collect() };
    assert_eq!(
        holding("end_everything_after_restore("),
        set(&["auth/session.rs", "vault/reconcile.rs"]),
        "the sweep is called from the bump alone"
    );
    assert_eq!(
        holding("raise_in("),
        set(&["vault/reconcile.rs"]),
        "the rule alone is private to its module"
    );
    assert_eq!(
        holding("bump_in("),
        set(&["backup/restore.rs", "cli.rs", "vault/reconcile.rs"]),
        "a new caller of the bump needs a look: it must report the devices it signs out"
    );
    assert!(
        holding("reconcile::bump(").is_empty()
            && holding("reconcile::bump_restore_epoch").is_empty(),
        "nothing in src/ calls the public wrappers"
    );
}

#[tokio::test]
async fn cli_needs_no_url_flags() {
    let (copy, _app) = copy_of_a_database().await;
    // The server refuses to start without its two URLs; the command does not
    // read them, nor the ports, nor the proxy list.
    let server = ferret(&["--data-dir", copy.path().to_str().unwrap()], &[]);
    assert!(!server.ok, "the server needs its URLs");
    assert!(server.stderr.contains("vault-url") || server.stderr.contains("VAULT_URL"));

    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert_bumped_to_the_time(&epochs(&copy.db()), NOW);
}

#[tokio::test]
async fn cli_refuses_without_the_confirmation_flag() {
    let (copy, _app) = copy_of_a_database().await;
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(!ran.ok);
    assert!(ran.stderr.contains("--yes"), "{}", ran.stderr);
    assert_eq!(epochs(&copy.db()), [0, 0], "nothing was changed");
    assert!(
        !copy.path().join("ferret.lock").exists(),
        "it refused before it touched the directory"
    );
    // The same through the library, with a directory that does not exist.
    let err = cli::run(Cmd::RestoreEpochBump {
        data_dir: copy.path().join("nowhere"),
        confirmed: false,
        at_least: None,
    })
    .expect_err("needs --yes");
    assert!(err.to_string().contains("--yes"), "{err}");
}

#[tokio::test]
async fn cli_refuses_a_directory_without_a_migrated_database() {
    // A directory that is not there, and one that is empty: nothing is made.
    let empty = Dir::new("empty");
    for dir in [empty.path().join("nowhere"), empty.path().to_path_buf()] {
        let ran = ferret(
            &[
                "restore-epoch",
                "bump",
                "--yes",
                "--data-dir",
                dir.to_str().unwrap(),
            ],
            &[],
        );
        assert!(!ran.ok);
        assert!(ran.stderr.contains("no database"), "{}", ran.stderr);
    }
    let left: Vec<_> = std::fs::read_dir(empty.path()).expect("list").collect();
    assert!(left.is_empty(), "nothing was created: {left:?}");
    assert!(!empty.path().join("nowhere").exists());

    // A database file with nothing in it.
    let blank = Dir::new("blank");
    Connection::open(blank.path().join(product::DB_FILE))
        .expect("a blank database")
        .execute_batch("CREATE TABLE unrelated (x INTEGER);")
        .expect("a table");
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            blank.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(!ran.ok);
    assert!(ran.stderr.contains("not a migrated"), "{}", ran.stderr);

    // Something that is not a database at all.
    let junk = Dir::new("junk");
    std::fs::write(junk.path().join(product::DB_FILE), b"this is not sqlite").expect("a file");
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            junk.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(!ran.ok);

    // A database that lacks the last migration: the server must migrate it
    // first, and the vaults are not touched.
    let (copy, _app) = copy_of_a_database().await;
    copy.db()
        .execute(
            "DELETE FROM schema_migrations WHERE name = '0005_sync.sql'",
            [],
        )
        .expect("forget a migration");
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(!ran.ok);
    assert!(ran.stderr.contains("0005_sync.sql"), "{}", ran.stderr);
    assert_eq!(epochs(&copy.db()), [0, 0]);
}

#[tokio::test]
async fn cli_refuses_while_another_process_holds_the_data_directory() {
    let (copy, _app) = copy_of_a_database().await;
    // What the server holds for as long as it runs.
    let held = data_lock::acquire(copy.path()).expect("the lock");

    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(!ran.ok);
    assert!(
        ran.stderr.contains("another ferret process"),
        "{}",
        ran.stderr
    );
    // Through the environment variable a container sets, as `docker exec`
    // inside the live container would.
    let ran = ferret(
        &["restore-epoch", "bump", "--yes"],
        &[("FERRET_DATA_DIR", copy.path())],
    );
    assert!(!ran.ok);
    assert!(
        ran.stderr.contains("another ferret process"),
        "{}",
        ran.stderr
    );
    let err = cli::run(Cmd::RestoreEpochBump {
        data_dir: copy.path().to_path_buf(),
        confirmed: true,
        at_least: None,
    })
    .expect_err("in use");
    assert!(err.to_string().contains("another ferret process"), "{err}");
    assert_eq!(epochs(&copy.db()), [0, 0], "nothing was changed");

    // Released, the same command goes through.
    drop(held);
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            copy.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert_bumped_to_the_time(&epochs(&copy.db()), NOW);
}

/// Two different free ports. Both sockets are held until both ports are known,
/// so the system cannot hand the same port out twice.
fn free_ports() -> (u16, u16) {
    let first = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
    let second = std::net::TcpListener::bind("127.0.0.1:0").expect("another free port");
    let port = |socket: &std::net::TcpListener| socket.local_addr().expect("an address").port();
    (port(&first), port(&second))
}

/// Whether the server on `port` answers `GET /healthz` with `200` and `ok`:
/// an HTTP answer from this server, not just something that takes a connection.
async fn healthz_ok(port: u16) -> bool {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let request = "GET /healthz HTTP/1.1
Host: 127.0.0.1
Connection: close

";
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut answer = Vec::new();
    if stream.read_to_end(&mut answer).await.is_err() {
        return false;
    }
    let answer = String::from_utf8_lossy(&answer);
    answer.starts_with("HTTP/1.1 200") && answer.ends_with("ok")
}

#[tokio::test]
async fn cli_refuses_while_the_server_runs_on_the_same_data_directory() {
    let dir = Dir::new("live");
    let (vault_port, admin_port) = free_ports();
    let config = Config {
        data_dir: dir.path().to_path_buf(),
        host: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vault_port,
        admin_port,
        vault_url: VAULT_URL.to_string(),
        admin_url: ADMIN_URL.to_string(),
        trusted_proxies: Vec::new(),
        backup_dir: None,
        backup_every_hours: 24,
        backup_keep_days: 30,
        backup_push_url: None,
    };
    let server = tokio::spawn(ferret_server::server::run(config.clone()));
    // Up when the vault port answers `/healthz`.
    let started = Instant::now();
    while !healthz_ok(vault_port).await {
        if server.is_finished() {
            panic!("the server ended: {:?}", server.await);
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the server did not start"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let data_dir = dir.path().to_path_buf();
    let ran = tokio::task::spawn_blocking(move || {
        ferret(
            &[
                "restore-epoch",
                "bump",
                "--yes",
                "--data-dir",
                data_dir.to_str().unwrap(),
            ],
            &[],
        )
    })
    .await
    .expect("the command");
    assert!(!ran.ok, "it must not run beside a live server");
    assert!(
        ran.stderr.contains("another ferret process"),
        "{}",
        ran.stderr
    );

    // A second server on the same directory is refused for the same reason.
    let (vault_port, admin_port) = free_ports();
    let second = Config {
        vault_port,
        admin_port,
        ..config
    };
    let err = ferret_server::server::run(second)
        .await
        .expect_err("in use");
    assert!(err.to_string().contains("another ferret process"), "{err}");

    // Stopped, the directory is free again and the command goes through.
    server.abort();
    let _ = server.await;
    let started = Instant::now();
    loop {
        match data_lock::acquire(dir.path()) {
            Ok(lock) => {
                drop(lock);
                break;
            }
            Err(_) => {
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "the lock stayed"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let mut conn = dir.db();
    add_account(&mut conn, 1, NOW);
    drop(conn);
    let ran = ferret(
        &[
            "restore-epoch",
            "bump",
            "--yes",
            "--data-dir",
            dir.path().to_str().unwrap(),
        ],
        &[],
    );
    assert!(ran.ok, "{} {}", ran.stdout, ran.stderr);
    assert!(
        said_epoch(&ran.stdout, "1 vault raised") >= NOW,
        "{}",
        ran.stdout
    );
}

// ------------------------------------- the condition on the restore epoch

/// A signed-in user: the browser's cookies and the vault keys.
struct User {
    jar: support::Jar,
    vault: UnlockedVault,
}

async fn user(app: &TestApp, n: u8) -> User {
    let account = add_account_to_app(app, n).await;
    let issued = issue(app, account.user_id, Origin::Vault, SessionScope::Full, n).await;
    let vault = UnlockedVault::from_vault_key(
        VaultContext {
            account_id: account.account_id,
            vault_id: account.vault_id,
            vk_epoch: 1,
        },
        VaultKey::from_test_bytes([n; 32]),
    )
    .expect("an unlocked vault");
    User {
        jar: issued.jar,
        vault,
    }
}

fn item(n: u8) -> ItemId {
    let mut bytes = [0u8; 16];
    bytes[0] = 0x10;
    bytes[1] = n;
    ItemId::from_bytes(bytes)
}

fn hex(id: ItemId) -> String {
    hex16::encode(id.as_bytes())
}

fn sealed(u: &User, id: ItemId, rev: u64, name: &str) -> ferret_core::SealedItem {
    let mut body = ItemBody::new(ItemType::Note, name, 1);
    body.notes = Some(format!("notes of {name}"));
    encrypt_item(&mut OsRng, &u.vault, id, rev, &body, None).expect("an item")
}

/// The body of a live write (a single write or, with `id`, an operation of a
/// batch). `epoch` is the condition; `None` leaves the field out.
fn live_body(
    s: &ferret_core::SealedItem,
    id: Option<ItemId>,
    base_rev: u64,
    key: u8,
    epoch: Option<u64>,
) -> Value {
    let mut body = json!({
        "base_rev": base_rev,
        "blob": b64url::encode(&s.envelope),
        "tag": b64url::encode(&s.tag),
        "idem": hex16::encode(&[key; 16]),
    });
    if let Some(id) = id {
        body["id"] = json!(hex(id));
    }
    if let Some(epoch) = epoch {
        body["restore_epoch"] = json!(epoch);
    }
    body
}

fn tomb_body(u: &User, id: ItemId, rev: u64, base_rev: u64, key: u8, epoch: Option<u64>) -> Value {
    let t = make_tombstone(&mut OsRng, &u.vault, id, rev).expect("a tombstone");
    let mut body = json!({
        "base_rev": base_rev,
        "deleted": true,
        "tomb": b64url::encode(&t.tomb),
        "idem": hex16::encode(&[key; 16]),
    });
    if let Some(epoch) = epoch {
        body["restore_epoch"] = json!(epoch);
    }
    body
}

/// A tombstone operation of a batch.
fn tomb_op(u: &User, id: ItemId, key: u8, epoch: Option<u64>) -> Value {
    let mut body = tomb_body(u, id, 1, 0, key, epoch);
    body["id"] = json!(hex(id));
    body
}

fn send(method: &str, uri: &str, jar: &support::Jar, body: &Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("origin", VAULT_URL)
        .header("sec-fetch-site", "same-origin")
        .header("ferret-protocol", "1")
        .header("content-type", "application/json");
    if let Some(cookie) = jar.header() {
        builder = builder.header("cookie", cookie);
    }
    builder
        .body(Body::from(body.to_string()))
        .expect("a request")
}

async fn put(app: &TestApp, u: &User, id: ItemId, body: &Value) -> Res {
    app.call_raw(
        Which::Vault,
        send("PUT", &format!("/api/sync/items/{}", hex(id)), &u.jar, body),
    )
    .await
}

async fn post_batch(app: &TestApp, u: &User, ops: &[Value]) -> Res {
    app.call_raw(
        Which::Vault,
        send("POST", "/api/sync/batch", &u.jar, &json!({ "ops": ops })),
    )
    .await
}

async fn upload(app: &TestApp, u: &User, body: &Value) -> Res {
    app.call_raw(
        Which::Vault,
        send("PUT", "/api/sync/checkpoint", &u.jar, body),
    )
    .await
}

async fn read(app: &TestApp, u: &User, uri: &str) -> Value {
    let res = app.call_raw(Which::Vault, get(uri, &u.jar)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    res.json()
}

/// A bump with 0 for the time in its rule (`max(stored + 1, now, at_least)`):
/// the epoch goes up by one, so the epochs of the write tests count bumps.
async fn bump(app: &TestApp) -> u64 {
    app.state
        .vault_db
        .with_conn(|conn| support::session::bump_epoch_keeping_sessions(conn, None, 0))
        .await
        .expect("a bump")
}

/// The ids of the rows the vault holds, from the listing.
async fn listed_ids(app: &TestApp, u: &User) -> Vec<String> {
    read(app, u, "/api/sync/items").await["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|row| row["id"].as_str().expect("an id").to_string())
        .collect()
}

fn stale_answer(epoch: u64) -> Value {
    json!({ "error": "restore_epoch_changed", "restore_epoch": epoch })
}

/// The body of a checkpoint upload for one entry of an item.
fn checkpoint_body(seq: u64, rev: u64, epoch: Option<u64>) -> Value {
    let mut entry = [0x33u8; 16].to_vec();
    entry.extend_from_slice(&rev.to_be_bytes());
    entry.extend_from_slice(&[0x44; 32]);
    let digest: [u8; 32] = Sha256::digest(&entry).into();
    let mut body = json!({
        "seq": seq,
        "digest": b64url::encode(&digest),
        "mac": b64url::encode(&[0x55; 32]),
        "entries": b64url::encode(&entry),
    });
    if let Some(epoch) = epoch {
        body["restore_epoch"] = json!(epoch);
    }
    body
}

#[tokio::test]
async fn put_with_a_stale_restore_epoch_is_409_restore_epoch_changed_and_writes_nothing() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    assert_eq!(bump(&app).await, 1);

    let s = sealed(&u, item(1), 1, "one");
    // The client last saw epoch 0; the vault is at 1. A higher number is as
    // wrong as a lower one: the epoch must be the vault's.
    for (key, seen) in [(1u8, 0u64), (2, 2), (3, 9_007_199_254_740_991)] {
        let res = put(&app, &u, item(1), &live_body(&s, None, 0, key, Some(seen))).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        assert_eq!(res.json(), stale_answer(1), "epoch {seen}");
        assert_eq!(res.header("cache-control"), "no-store");
    }
    // A tombstone is held to the same condition.
    let gone = tomb_body(&u, item(1), 1, 0, 4, Some(0));
    let res = put(&app, &u, item(1), &gone).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json(), stale_answer(1));

    // Nothing was written: no row, no counter moved, and the idem keys were
    // not used up (the same keys go through with the current epoch).
    assert_eq!(listed_ids(&app, &u).await.len(), 1, "only the manifest");
    assert_eq!(read(&app, &u, "/api/sync/changes").await["latest_seq"], 1);
    let res = put(&app, &u, item(1), &live_body(&s, None, 0, 1, Some(1))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], 1);
}

#[tokio::test]
async fn put_with_the_current_restore_epoch_is_stored() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    // Never restored: epoch 0 is the vault's.
    let one = sealed(&u, item(1), 1, "one");
    let res = put(&app, &u, item(1), &live_body(&one, None, 0, 1, Some(0))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 1, "seq": 2, "replayed": false }));

    // After a restore the new epoch is the one that goes through, for a live
    // row and for a tombstone.
    assert_eq!(bump(&app).await, 1);
    let two = sealed(&u, item(1), 2, "two");
    let res = put(&app, &u, item(1), &live_body(&two, None, 1, 2, Some(1))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "rev": 2, "seq": 3, "replayed": false }));
    let gone = tomb_body(&u, item(1), 3, 2, 3, Some(1));
    let res = put(&app, &u, item(1), &gone).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], 3);
}

#[tokio::test]
async fn put_without_restore_epoch_is_accepted_for_old_clients() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    assert_eq!(bump(&app).await, 1);
    // No field: no condition, as before this field existed.
    let one = sealed(&u, item(1), 1, "one");
    let res = put(&app, &u, item(1), &live_body(&one, None, 0, 1, None)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A `null` is the same as a field that is left out.
    let two = sealed(&u, item(1), 2, "two");
    let mut body = live_body(&two, None, 1, 2, None);
    body["restore_epoch"] = Value::Null;
    let res = put(&app, &u, item(1), &body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["rev"], 2);
    // A batch operation and a checkpoint without it work the same way.
    let three = sealed(&u, item(2), 1, "three");
    let res = post_batch(&app, &u, &[live_body(&three, Some(item(2)), 0, 3, None)]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["results"][0]["status"], 200);
    let res = upload(&app, &u, &checkpoint_body(4, 1, None)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

#[tokio::test]
async fn an_idem_replay_is_answered_before_the_restore_epoch_check() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    let one = sealed(&u, item(1), 1, "one");
    let sent = live_body(&one, None, 0, 1, Some(0));
    let first = put(&app, &u, item(1), &sent).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(first.json()["replayed"], false);

    // The server is restored. The retry of the very same request (a lost
    // answer) still gets the answer of the write that was stored.
    assert_eq!(bump(&app).await, 1);
    let again = put(&app, &u, item(1), &sent).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text());
    assert_eq!(
        again.json(),
        json!({ "rev": 1, "seq": 2, "replayed": true })
    );
    // The same key for another request is the idem rule, before the epoch.
    let other = sealed(&u, item(1), 2, "other");
    let reused = put(&app, &u, item(1), &live_body(&other, None, 1, 1, Some(0))).await;
    assert_eq!(
        reused.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        reused.text()
    );
    assert_eq!(reused.json(), json!({ "error": "idem_reuse" }));
    // A fresh key with the old epoch is the epoch rule.
    let fresh = put(&app, &u, item(1), &live_body(&other, None, 1, 2, Some(0))).await;
    assert_eq!(fresh.status, StatusCode::CONFLICT, "{}", fresh.text());
    assert_eq!(fresh.json(), stale_answer(1));

    // The same order in a batch. An operation is hashed by its own text, so
    // the key of a single write is another request there (the idem rule, and
    // never an epoch answer); an operation that was stored by a batch is
    // replayed after the restore, and a fresh stale one gets the epoch answer.
    let two = sealed(&u, item(2), 1, "two");
    let stored_op = live_body(&two, Some(item(2)), 0, 6, Some(1));
    let res = post_batch(&app, &u, std::slice::from_ref(&stored_op)).await;
    assert_eq!(res.json()["results"][0]["status"], 200, "{}", res.text());
    assert_eq!(bump(&app).await, 2);
    let three = sealed(&u, item(3), 1, "three");
    let stale = live_body(&three, Some(item(3)), 0, 7, Some(1));
    let reused_in_a_batch = live_body(&other, Some(item(1)), 1, 1, Some(0));
    let res = post_batch(&app, &u, &[stored_op, stale, reused_in_a_batch]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let results = res.json()["results"].clone();
    assert_eq!(
        results[0],
        json!({ "status": 200, "rev": 1, "seq": 3, "replayed": true }),
        "{results}"
    );
    assert_eq!(
        results[1],
        json!({ "status": 409, "error": "restore_epoch_changed", "restore_epoch": 2 })
    );
    assert_eq!(results[2]["error"], "idem_reuse", "{results}");
}

#[tokio::test]
async fn the_restore_epoch_check_comes_before_base_rev() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    let one = sealed(&u, item(1), 1, "one");
    let res = put(&app, &u, item(1), &live_body(&one, None, 0, 1, None)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(bump(&app).await, 1);

    // Both the epoch and the revision are wrong: the epoch is told.
    let two = sealed(&u, item(1), 1, "two");
    let res = put(&app, &u, item(1), &live_body(&two, None, 0, 2, Some(0))).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json(), stale_answer(1));
    // With the right epoch, the same write is the ordinary conflict.
    let res = put(&app, &u, item(1), &live_body(&two, None, 0, 2, Some(1))).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    let conflict = res.json();
    assert_eq!(conflict["current_rev"], 1, "{conflict}");
    assert!(conflict.get("error").is_none(), "{conflict}");
    // And a stale epoch on an item that is not there at all is the epoch too.
    let three = sealed(&u, item(9), 3, "three");
    let res = put(&app, &u, item(9), &live_body(&three, None, 2, 3, Some(0))).await;
    assert_eq!(res.json(), stale_answer(1));
}

#[tokio::test]
async fn batch_op_with_a_stale_restore_epoch_is_409_in_its_slot_and_the_others_are_stored() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    assert_eq!(bump(&app).await, 1);
    let s1 = sealed(&u, item(1), 1, "one");
    let s2 = sealed(&u, item(2), 1, "two");
    let s3 = sealed(&u, item(3), 1, "three");
    let s5 = sealed(&u, item(5), 1, "five");
    let ops = [
        live_body(&s1, Some(item(1)), 0, 1, Some(1)),
        live_body(&s2, Some(item(2)), 0, 2, Some(0)),
        live_body(&s3, Some(item(3)), 0, 3, None),
        tomb_op(&u, item(4), 4, Some(0)),
        live_body(&s5, Some(item(5)), 0, 5, Some(1)),
    ];
    let res = post_batch(&app, &u, &ops).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let answer: BatchRes = serde_json::from_slice(&res.body).expect("a batch answer");
    answer.validate().expect("every result is valid");
    let results = &answer.results;
    assert_eq!(results.len(), 5);
    assert_eq!(
        results.iter().map(|r| r.status).collect::<Vec<_>>(),
        [200, 409, 200, 409, 200]
    );
    for slot in [1, 3] {
        assert_eq!(
            results[slot],
            BatchResultJson::restore_epoch_changed(1),
            "slot {slot}"
        );
    }
    // The three others are stored in order, and the stale ones are not.
    assert_eq!((results[0].rev, results[0].seq), (Some(1), Some(2)));
    assert_eq!((results[2].rev, results[2].seq), (Some(1), Some(3)));
    assert_eq!((results[4].rev, results[4].seq), (Some(1), Some(4)));
    let ids = listed_ids(&app, &u).await;
    assert_eq!(ids.len(), 4, "the manifest and three items: {ids:?}");
    for stored in [1u8, 3, 5] {
        assert!(ids.contains(&hex(item(stored))), "item {stored}");
    }
    for refused in [2u8, 4] {
        assert!(!ids.contains(&hex(item(refused))), "item {refused}");
    }
    // The wire form of a stale slot is its own, with the epoch now.
    let raw: Value = res.json();
    assert_eq!(
        raw["results"][1],
        json!({ "status": 409, "error": "restore_epoch_changed", "restore_epoch": 1 })
    );
}

#[tokio::test]
async fn checkpoint_put_with_a_stale_restore_epoch_is_409_and_stores_nothing() {
    let app = TestApp::new().await;
    let u = user(&app, 1).await;
    let one = sealed(&u, item(1), 1, "one");
    let res = put(&app, &u, item(1), &live_body(&one, None, 0, 1, None)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(bump(&app).await, 1);
    let before = read(&app, &u, "/api/sync/checkpoint").await;

    // The upload was built before the restore. It is refused before any `seq`
    // check: not `checkpoint_invalid` for a `seq` above the vault's, and not
    // `checkpoint_stale` for one below the stored one.
    for (seq, seen) in [(2u64, 0u64), (99, 0), (0, 0), (2, 5)] {
        let res = upload(&app, &u, &checkpoint_body(seq, 1, Some(seen))).await;
        assert_eq!(
            res.status,
            StatusCode::CONFLICT,
            "seq {seq}: {}",
            res.text()
        );
        assert_eq!(res.json(), stale_answer(1), "seq {seq} epoch {seen}");
        assert_eq!(res.header("cache-control"), "no-store");
    }
    assert_eq!(
        read(&app, &u, "/api/sync/checkpoint").await,
        before,
        "the stored checkpoint is as it was"
    );

    // The refusals did not use up the device's turn: the upload with the
    // current epoch goes straight through, with no wait for the pace.
    let res = upload(&app, &u, &checkpoint_body(2, 1, Some(1))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json(), json!({ "seq": 2 }));
    let after = read(&app, &u, "/api/sync/checkpoint").await;
    assert_eq!(after["seq"], 2);
    assert_ne!(after, before);
}
