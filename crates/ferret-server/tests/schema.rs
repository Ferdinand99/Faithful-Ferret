//! The migrations and the tables they make.

#[path = "../build_support/registry.rs"]
mod registry;
mod support;

use std::path::Path;

use ferret_server::db::{CORE_MIGRATIONS, MIGRATION_FILES};
use ferret_server::product;
use rusqlite::{Connection, params};
use support::accounts::{add_account, id16};
use support::upgrade::{
    BUILD_AT_L1, BUILD_AT_U3, CORE_AT_0_12, CORE_AT_0_13, NOW, PENDING_INVITE, USED_INVITE,
    database_at_0_12, database_at_0_13, empty_database, files_up_to, put_live,
};
use vole_kit::db::migrate::{
    CORE, INVITES, MigrationError, MigrationSet, SIGN_IN_CODES, all_migration_names,
    apply_migrations, apply_migrations_with,
};

/// A database with every migration applied, foreign keys on as in the pool.
fn migrated() -> Connection {
    product::install();
    let mut conn = Connection::open_in_memory().expect("open");
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .expect("pragma");
    apply_migrations(&mut conn).expect("migrations apply");
    conn
}

fn ferret_applied(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM schema_migrations WHERE name LIKE '0%' ORDER BY rowid")
        .expect("prepare");
    stmt.query_map([], |row| row.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

#[test]
fn migrations_apply_in_name_order_and_twice_without_change() {
    product::install();
    let names: Vec<&str> = MIGRATION_FILES.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            "0001_vault.sql",
            "0002_auth.sql",
            "0003_sessions.sql",
            "0004_handoff_links.sql",
            "0005_sync.sql",
            "0006_restore_seq.sql",
            "0007_reauth.sql",
            "0008_devices.sql",
            "0009_unlock.sql",
            "0010_accounts.sql",
            "0011_sharing.sql"
        ]
    );
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted);

    let mut conn = Connection::open_in_memory().expect("open");
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .expect("pragma");
    let first = apply_migrations(&mut conn).expect("first run");
    for name in &names {
        assert!(first.iter().any(|n| n == name), "{name} was not applied");
    }
    // Ours run in name order, after the kit's core set.
    let order = ferret_applied(&conn);
    assert_eq!(order, names);
    let kit_last = first
        .iter()
        .rposition(|n| n.starts_with("kit/"))
        .expect("the kit's core migrations ran");
    let ours_first = first
        .iter()
        .position(|n| n == "0001_vault.sql")
        .expect("our first migration ran");
    assert!(kit_last < ours_first);

    let snapshot = schema_of(&conn);
    assert_eq!(
        apply_migrations(&mut conn).expect("second run"),
        Vec::<String>::new()
    );
    assert_eq!(schema_of(&conn), snapshot);
    let mut all = all_migration_names();
    all.sort();
    let mut recorded: Vec<String> = conn
        .prepare("SELECT name FROM schema_migrations")
        .expect("prepare")
        .query_map([], |row| row.get::<_, String>(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    recorded.sort();
    assert_eq!(recorded, all);
}

fn schema_of(conn: &Connection) -> Vec<(String, String)> {
    conn.prepare("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
        .expect("prepare")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

#[test]
fn build_rs_registry_needs_no_code_change_for_a_new_file() {
    let dir = std::env::temp_dir().join(format!("ferret-registry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let write = |name: &str| std::fs::write(dir.join(name), "SELECT 1;").expect("write");

    write("0002_second.sql");
    write("0001_first.sql");
    let before = registry::render(&dir).expect("render");
    let position = |text: &str, name: &str| text.find(name).unwrap_or_else(|| panic!("{name}"));
    assert!(position(&before, "0001_first.sql") < position(&before, "0002_second.sql"));
    assert!(!before.contains("0003_third.sql"));

    // A new migration is one new file and nothing else.
    write("0003_third.sql");
    let after = registry::render(&dir).expect("render");
    assert!(position(&after, "0002_second.sql") < position(&after, "0003_third.sql"));
    assert!(after.contains("include_str!"));

    // Mistakes stop the build instead of leaving a migration out.
    write("0003_other.sql");
    let clash = registry::render(&dir).unwrap_err();
    assert!(clash.contains("same number"), "{clash}");
    std::fs::remove_file(dir.join("0003_other.sql")).expect("rm");
    write("notes.txt");
    let stray = registry::render(&dir).unwrap_err();
    assert!(stray.contains("notes.txt"), "{stray}");
    std::fs::remove_file(dir.join("notes.txt")).expect("rm");
    write("3_short.sql");
    assert!(registry::render(&dir).is_err());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(registry::render(Path::new("/definitely/not/here")).is_err());
}

const ID16: [u8; 16] = [7; 16];
const ID15: [u8; 15] = [7; 15];
const ID17: [u8; 17] = [7; 17];

fn insert_user(conn: &Connection) -> i64 {
    conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES ('a@example.com', 'x', 'admin')",
        [],
    )
    .expect("a user");
    conn.last_insert_rowid()
}

fn account_args(id: &[u8], vault: &[u8], pk: &[u8]) -> rusqlite::Result<usize> {
    let conn = migrated();
    let user = insert_user(&conn);
    insert_account(&conn, user, id, vault, &[1u8; 192], pk)
}

fn insert_account(
    conn: &Connection,
    user: i64,
    id: &[u8],
    vault: &[u8],
    record: &[u8],
    pk: &[u8],
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_accounts (account_id, user_id, vault_id, opaque_record, ksf_profile, sk_hint, pk_a, pk_r, created_at) \
         VALUES (?1, ?2, ?3, ?4, 1, 0, ?5, ?5, 0)",
        params![id, user, vault, record, pk],
    )
}

#[test]
fn schema_matches_section_7() {
    let conn = migrated();

    // Every table of ours is STRICT, and there are exactly the ones section 7
    // lists.
    let mut tables: Vec<(String, bool)> = conn
        .prepare("SELECT name, strict FROM pragma_table_list WHERE schema = 'main' AND name LIKE 'ferret\\_%' ESCAPE '\\' ORDER BY name")
        .expect("prepare")
        .query_map([], |row| Ok((row.get(0)?, row.get::<_, i64>(1)? == 1)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    tables.sort();
    let names: Vec<&str> = tables.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "ferret_access",
            "ferret_account_events",
            "ferret_accounts",
            "ferret_checkpoints",
            "ferret_contact_books",
            "ferret_devices",
            "ferret_handoffs",
            "ferret_idem",
            "ferret_items",
            "ferret_login_states",
            "ferret_meta",
            "ferret_refresh",
            "ferret_registrations",
            "ferret_restore_rows",
            "ferret_sessions",
            "ferret_shared_rows",
            "ferret_shares",
            "ferret_unlock_methods",
            "ferret_unlock_policy",
            "ferret_user_keys",
            "ferret_vaults",
        ]
    );
    for (name, strict) in &tables {
        assert!(strict, "{name} is not STRICT");
    }

    // Foreign keys are on for this connection, and a row that points nowhere
    // is refused.
    let on: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .expect("pragma");
    assert_eq!(on, 1);
    assert!(insert_account(&conn, 4242, &ID16, &[8; 16], &[1; 192], &[2; 32]).is_err());

    // Id columns refuse the wrong length.
    assert!(account_args(&ID16, &[8; 16], &[2; 32]).is_ok());
    assert!(
        account_args(&ID15, &[8; 16], &[2; 32]).is_err(),
        "account_id of 15 bytes"
    );
    assert!(
        account_args(&ID17, &[8; 16], &[2; 32]).is_err(),
        "account_id of 17 bytes"
    );
    assert!(
        account_args(&ID16, &[8; 15], &[2; 32]).is_err(),
        "vault_id of 15 bytes"
    );
    assert!(
        account_args(&ID16, &[8; 16], &[2; 31]).is_err(),
        "pk of 31 bytes"
    );
    let short_record = {
        let conn = migrated();
        let user = insert_user(&conn);
        insert_account(&conn, user, &ID16, &[8; 16], &[1u8; 191], &[2; 32])
    };
    assert!(short_record.is_err(), "record of 191 bytes");
}

/// A vault with an account, to put items in.
fn with_vault() -> Connection {
    let conn = migrated();
    let user = insert_user(&conn);
    insert_account(&conn, user, &ID16, &[8; 16], &[1u8; 192], &[2; 32]).expect("account");
    conn.execute(
        "INSERT INTO ferret_vaults (vault_id, account_id) VALUES (?1, ?2)",
        params![&[8u8; 16][..], &ID16[..]],
    )
    .expect("vault");
    conn
}

fn insert_item(
    conn: &Connection,
    item: &[u8],
    deleted: i64,
    blob: Option<&[u8]>,
    tag: Option<&[u8]>,
    tomb: Option<&[u8]>,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_items (vault_id, item_id, rev, seq, deleted, blob, tag, tomb, size, changed_at) \
         VALUES (?1, ?2, 1, 1, ?3, ?4, ?5, ?6, 0, 0)",
        params![&[8u8; 16][..], item, deleted, blob, tag, tomb],
    )
}

#[test]
fn ferret_items_keeps_blob_tag_and_tombstone_apart() {
    let conn = with_vault();
    let blob = [1u8; 40];
    let tag = [2u8; 32];
    let tomb = [3u8; 40];
    // A live row has a blob and a 32-byte tag and no tombstone.
    assert!(insert_item(&conn, &[1; 16], 0, Some(&blob), Some(&tag), None).is_ok());
    assert!(
        insert_item(&conn, &[2; 16], 0, Some(&blob), None, None).is_err(),
        "live row without a tag"
    );
    assert!(
        insert_item(&conn, &[3; 16], 0, Some(&blob), Some(&tag[..31]), None).is_err(),
        "tag of 31 bytes"
    );
    assert!(
        insert_item(&conn, &[4; 16], 0, None, Some(&tag), None).is_err(),
        "live row without a blob"
    );
    assert!(
        insert_item(&conn, &[5; 16], 0, Some(&blob), Some(&tag), Some(&tomb)).is_err(),
        "live row with a tombstone"
    );
    // A tombstone has a tomb and neither blob nor tag.
    assert!(insert_item(&conn, &[6; 16], 1, None, None, Some(&tomb)).is_ok());
    assert!(
        insert_item(&conn, &[7; 16], 1, None, None, None).is_err(),
        "tombstone without tomb"
    );
    assert!(
        insert_item(&conn, &[8; 16], 1, Some(&blob), None, Some(&tomb)).is_err(),
        "blob on a tombstone"
    );
    assert!(
        insert_item(&conn, &[9; 16], 1, None, Some(&tag), Some(&tomb)).is_err(),
        "tag on a tombstone"
    );
    // Ids are 16 bytes.
    assert!(insert_item(&conn, &[1; 15], 0, Some(&blob), Some(&tag), None).is_err());
}

#[test]
fn sessions_and_handoffs_keep_their_rules() {
    let conn = migrated();
    let user = insert_user(&conn);
    let session = |hash: &[u8], origin: &str, scope: &str| {
        conn.execute(
            "INSERT INTO ferret_sessions (sid_hash, user_id, issued_at, origin, device_id, scope, last_seen) \
             VALUES (?1, ?2, 0, ?3, ?4, ?5, 0)",
            params![hash, user, origin, &[1u8; 16][..], scope],
        )
    };
    assert!(session(&[1; 32], "vault", "full").is_ok());
    assert!(session(&[2; 32], "admin", "pending_2fa").is_ok());
    assert!(
        session(&[3; 31], "vault", "full").is_err(),
        "hash of 31 bytes"
    );
    assert!(
        session(&[4; 32], "elsewhere", "full").is_err(),
        "unknown origin"
    );
    assert!(session(&[5; 32], "vault", "root").is_err(), "unknown scope");
    // The same hash twice is the same row: no INSERT OR IGNORE hides it.
    assert!(session(&[1; 32], "vault", "full").is_err());

    // The parent link of a handed-over session is empty or 32 bytes.
    let linked = |hash: &[u8], parent: Option<&[u8]>| {
        conn.execute(
            "INSERT INTO ferret_sessions (sid_hash, user_id, issued_at, origin, device_id, scope, last_seen, parent_sid)              VALUES (?1, ?2, 0, 'admin', ?3, 'full', 0, ?4)",
            params![hash, user, &[1u8; 16][..], parent],
        )
    };
    assert!(linked(&[6; 32], Some(&[1; 32][..])).is_ok());
    assert!(linked(&[7; 32], None).is_ok());
    assert!(
        linked(&[8; 32], Some(&[1; 31][..])).is_err(),
        "parent of 31 bytes"
    );

    let handoff = |code: &[u8], sid: &[u8], purpose: &str, next: &str, challenge: &[u8]| {
        conn.execute(
            "INSERT INTO ferret_handoffs (code_hash, sid_hash, user_id, purpose, next, challenge, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 60)",
            params![code, sid, user, purpose, next, challenge],
        )
    };
    assert!(handoff(&[1; 32], &[1; 32], "login", "/settings", &[9; 32]).is_ok());
    assert!(
        handoff(&[2; 32], &[9; 32], "login", "/settings", &[9; 32]).is_err(),
        "no such session"
    );
    assert!(
        handoff(&[3; 32], &[1; 32], "other", "/settings", &[9; 32]).is_err(),
        "unknown purpose"
    );
    assert!(
        handoff(&[4; 32], &[1; 32], "login", "", &[9; 32]).is_err(),
        "empty next"
    );
    assert!(
        handoff(&[5; 32], &[1; 32], "login", &"x".repeat(513), &[9; 32]).is_err(),
        "next over 512"
    );
    assert!(
        handoff(&[6; 32], &[1; 32], "login", "/a", &[9; 31]).is_err(),
        "challenge of 31 bytes"
    );
    // A session that goes takes its codes with it.
    conn.execute(
        "DELETE FROM ferret_sessions WHERE sid_hash = ?1",
        params![&[1u8; 32][..]],
    )
    .expect("delete");
    let left: i64 = conn
        .query_row("SELECT COUNT(*) FROM ferret_handoffs", [], |r| r.get(0))
        .expect("count");
    assert_eq!(left, 0);
}

#[test]
fn the_other_tables_check_their_ids_too() {
    let conn = with_vault();
    let reg = |id: &[u8], email: &str| {
        conn.execute(
            "INSERT INTO ferret_registrations (registration_id, account_id, vault_id, email, expires_at) VALUES (?1, ?2, ?3, ?4, 0)",
            params![id, &[1u8; 16][..], &[2u8; 16][..], email],
        )
    };
    assert!(reg(&[1; 16], "a@example.com").is_ok());
    assert!(reg(&[2; 15], "b@example.com").is_err());
    assert!(
        reg(&[3; 16], "a@example.com").is_err(),
        "one registration per e-mail"
    );

    let idem = |device: &[u8], key: &[u8], hash: &[u8]| {
        conn.execute(
            "INSERT INTO ferret_idem (vault_id, device_id, idem, request_hash, rev, seq, created_at) VALUES (?1, ?2, ?3, ?4, 1, 1, 0)",
            params![&[8u8; 16][..], device, key, hash],
        )
    };
    assert!(idem(&[1; 16], &[1; 16], &[1; 32]).is_ok());
    assert!(idem(&[1; 15], &[2; 16], &[1; 32]).is_err());
    assert!(idem(&[1; 16], &[2; 15], &[1; 32]).is_err());
    assert!(idem(&[1; 16], &[3; 16], &[1; 31]).is_err());
    assert!(
        idem(&[1; 16], &[1; 16], &[1; 32]).is_err(),
        "the same idem twice"
    );

    let method = |id: &[u8], kind: i64, generation: i64| {
        conn.execute(
            "INSERT INTO ferret_unlock_methods (method_id, account_id, method_type, wrap, kek_generation, created_at) VALUES (?1, ?2, ?3, x'00', ?4, 0)",
            params![id, &ID16[..], kind, generation],
        )
    };
    assert!(method(&[1; 16], 1, 1).is_ok());
    assert!(method(&[2; 16], 4, 1).is_err(), "unknown method type");
    assert!(method(&[3; 16], 1, 0).is_err(), "generation 0");
    assert!(
        method(&[4; 16], 1, 4_294_967_296).is_err(),
        "generation over 2^32 - 1"
    );
    assert!(method(&[5; 15], 1, 1).is_err());

    // The vault row and the checkpoint have 16-byte ids as well.
    assert!(conn
        .execute(
            "INSERT INTO ferret_checkpoints (vault_id, seq, digest, mac, entries) VALUES (?1, 1, x'00', x'00', x'00')",
            params![&[8u8; 15][..]],
        )
        .is_err());
}

fn insert_named_user(conn: &Connection, name: &str, role: &str) -> i64 {
    conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?1, 'x', ?2)",
        params![name, role],
    )
    .expect("a user");
    conn.last_insert_rowid()
}

/// Gives `user` an account and a vault, and one row of everything that belongs
/// to them. `n` tells the ids of one user's rows from another's.
fn fill_vault(conn: &Connection, user: i64, n: u8) {
    let account = [n; 16];
    let vault = [n.wrapping_add(100); 16];
    insert_account(conn, user, &account, &vault, &[1u8; 192], &[2; 32]).expect("account");
    let run = |sql: &str, args: &[&dyn rusqlite::ToSql]| {
        conn.execute(sql, args)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    };
    run(
        "INSERT INTO ferret_vaults (vault_id, account_id) VALUES (?1, ?2)",
        params![&vault[..], &account[..]],
    );
    run(
        "INSERT INTO ferret_unlock_methods (method_id, account_id, method_type, wrap, kek_generation, created_at) VALUES (?1, ?2, 1, x'00', 1, 0)",
        params![&[n; 16][..], &account[..]],
    );
    let (blob, tag, tomb) = ([1u8; 40], [2u8; 32], [3u8; 40]);
    run(
        "INSERT INTO ferret_items (vault_id, item_id, rev, seq, deleted, blob, tag, size, changed_at) VALUES (?1, ?2, 1, 1, 0, ?3, ?4, 0, 0)",
        params![&vault[..], &[1u8; 16][..], &blob[..], &tag[..]],
    );
    run(
        "INSERT INTO ferret_items (vault_id, item_id, rev, seq, deleted, tomb, size, changed_at) VALUES (?1, ?2, 2, 2, 1, ?3, 0, 0)",
        params![&vault[..], &[2u8; 16][..], &tomb[..]],
    );
    run(
        "INSERT INTO ferret_checkpoints (vault_id, seq, digest, mac, entries) VALUES (?1, 2, x'00', x'00', x'00')",
        params![&vault[..]],
    );
    run(
        "INSERT INTO ferret_idem (vault_id, device_id, idem, request_hash, rev, seq, created_at) VALUES (?1, ?2, ?3, ?4, 1, 1, 0)",
        params![&vault[..], &[9u8; 16][..], &[9u8; 16][..], &[9u8; 32][..]],
    );
    run(
        "INSERT INTO ferret_sessions (sid_hash, user_id, issued_at, origin, device_id, scope, last_seen) VALUES (?1, ?2, 0, 'vault', ?3, 'full', 0)",
        params![&[n; 32][..], user, &[1u8; 16][..]],
    );
    run(
        "INSERT INTO ferret_handoffs (code_hash, sid_hash, user_id, purpose, next, challenge, expires_at) VALUES (?1, ?2, ?3, 'login', '/settings', ?4, 60)",
        params![&[n; 32][..], &[n; 32][..], user, &[5u8; 32][..]],
    );
}

fn count(conn: &Connection, table: &str, column: &str, value: &[u8]) -> i64 {
    conn.query_row(
        &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
        params![value],
        |r| r.get(0),
    )
    .expect("count")
}

fn count_user(conn: &Connection, table: &str, user: i64) -> i64 {
    conn.query_row(
        &format!("SELECT COUNT(*) FROM {table} WHERE user_id = ?1"),
        params![user],
        |r| r.get(0),
    )
    .expect("count")
}

#[test]
fn deleting_a_user_removes_the_vault_and_everything_in_it() {
    let mut conn = migrated();
    let admin = insert_named_user(&conn, "admin@example.com", "admin");
    let member = insert_named_user(&conn, "member@example.com", "editor");
    fill_vault(&conn, admin, 1);
    fill_vault(&conn, member, 2);
    let (account, vault) = ([2u8; 16], [102u8; 16]);
    let owned = [
        ("ferret_accounts", "account_id", &account[..]),
        ("ferret_unlock_methods", "account_id", &account[..]),
        ("ferret_vaults", "vault_id", &vault[..]),
        ("ferret_items", "vault_id", &vault[..]),
        ("ferret_checkpoints", "vault_id", &vault[..]),
        ("ferret_idem", "vault_id", &vault[..]),
    ];
    // Everything is there before.
    for (table, column, value) in owned {
        assert!(count(&conn, table, column, value) >= 1, "{table}");
    }
    assert_eq!(count(&conn, "ferret_items", "vault_id", &vault), 2);

    // The kit's way to delete a user (the Users page calls it).
    let result = vole_kit::db::users::delete_user(&mut conn, member).expect("delete");
    assert!(result.is_ok(), "the user could not be deleted");

    for (table, column, value) in owned {
        assert_eq!(count(&conn, table, column, value), 0, "{table} keeps rows");
    }
    for table in ["ferret_sessions", "ferret_handoffs"] {
        assert_eq!(count_user(&conn, table, member), 0, "{table} keeps rows");
    }
    // Nothing of the other user went.
    let (account, vault) = ([1u8; 16], [101u8; 16]);
    assert_eq!(count(&conn, "ferret_accounts", "account_id", &account), 1);
    assert_eq!(
        count(&conn, "ferret_unlock_methods", "account_id", &account),
        1
    );
    assert_eq!(count(&conn, "ferret_vaults", "vault_id", &vault), 1);
    assert_eq!(count(&conn, "ferret_items", "vault_id", &vault), 2);
    assert_eq!(count(&conn, "ferret_checkpoints", "vault_id", &vault), 1);
    assert_eq!(count(&conn, "ferret_idem", "vault_id", &vault), 1);
    assert_eq!(count_user(&conn, "ferret_sessions", admin), 1);
    assert_eq!(count_user(&conn, "ferret_handoffs", admin), 1);
}

#[test]
fn rows_of_a_vault_that_does_not_exist_are_refused() {
    let conn = migrated();
    let ghost = [77u8; 16];
    assert!(
        conn.execute(
            "INSERT INTO ferret_items (vault_id, item_id, rev, seq, deleted, tomb, size, changed_at) VALUES (?1, ?2, 1, 1, 1, x'00', 0, 0)",
            params![&ghost[..], &[1u8; 16][..]],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO ferret_checkpoints (vault_id, seq, digest, mac, entries) VALUES (?1, 1, x'00', x'00', x'00')",
            params![&ghost[..]],
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "INSERT INTO ferret_idem (vault_id, device_id, idem, request_hash, rev, seq, created_at) VALUES (?1, ?2, ?2, ?3, 1, 1, 0)",
            params![&ghost[..], &[1u8; 16][..], &[1u8; 32][..]],
        )
        .is_err()
    );
}

#[test]
fn an_account_has_one_user_and_one_vault_and_the_hint_is_a_flag() {
    let conn = migrated();
    let user = insert_user(&conn);
    let other = insert_named_user(&conn, "other@example.com", "viewer");
    insert_account(&conn, user, &[1; 16], &[11; 16], &[1u8; 192], &[2; 32]).expect("account");
    assert!(
        insert_account(&conn, user, &[2; 16], &[12; 16], &[1u8; 192], &[2; 32]).is_err(),
        "a second account for one user"
    );
    assert!(
        insert_account(&conn, other, &[3; 16], &[11; 16], &[1u8; 192], &[2; 32]).is_err(),
        "a second account for one vault id"
    );
    let hint = |value: i64, account: &[u8; 16], vault: &[u8; 16]| {
        conn.execute(
            "INSERT INTO ferret_accounts (account_id, user_id, vault_id, opaque_record, ksf_profile, sk_hint, pk_a, pk_r, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?6, 0)",
            params![&account[..], other, &vault[..], &[1u8; 192][..], value, &[2u8; 32][..]],
        )
    };
    assert!(hint(2, &[4; 16], &[14; 16]).is_err(), "sk_hint 2");
    assert!(hint(1, &[4; 16], &[14; 16]).is_ok());
}

// ---------------------------------------------------------------- the schema with re-authentication and sign-in codes

fn up_to_0006() -> Vec<(String, String)> {
    files_up_to("0006_restore_seq.sql")
}

fn up_to_0007() -> Vec<(String, String)> {
    files_up_to("0007_reauth.sql")
}

fn up_to_0008() -> Vec<(String, String)> {
    files_up_to("0008_devices.sql")
}

fn no_fixups(_: &mut Connection) -> Result<(), MigrationError> {
    Ok(())
}

/// What the previous release ran: the kit's core set as it was, and our
/// migrations up to 0006.
static BUILD_AT_0006: MigrationSet = MigrationSet {
    core: CORE,
    adopt_core: None,
    migrations: up_to_0006,
    fk_off_marker: "-- ff:foreign_keys=off",
    baseline: None,
    after: no_fixups,
};

/// A build with 0007 and without the kit's tables of sign-in codes.
static BUILD_AT_0007: MigrationSet = MigrationSet {
    core: CORE,
    adopt_core: None,
    migrations: up_to_0007,
    fk_off_marker: "-- ff:foreign_keys=off",
    baseline: None,
    after: no_fixups,
};

/// What the third milestone ran: the kit's core set with the sign-in codes, and
/// our migrations up to 0007. `tests/fixtures/schema/m3.sql` is its schema.
static BUILD_AT_M3: MigrationSet = MigrationSet {
    core: &CORE_AT_0_12,
    adopt_core: None,
    migrations: up_to_0007,
    fk_off_marker: "-- ff:foreign_keys=off",
    baseline: None,
    after: no_fixups,
};

/// What the release before the unlock rule ran: the kit's core set with the
/// sign-in codes, and our migrations up to 0008. `tests/fixtures/schema/m5a.sql`
/// is its schema.
static BUILD_AT_0008: MigrationSet = MigrationSet {
    core: &CORE_AT_0_12,
    adopt_core: None,
    migrations: up_to_0008,
    fk_off_marker: "-- ff:foreign_keys=off",
    baseline: None,
    after: no_fixups,
};

/// A database as the previous release left it: its migrations only, two
/// accounts with items, and sessions of every scope, one of them ended.
fn database_at_0006() -> Connection {
    let mut conn = empty_database();
    apply_migrations_with(&mut conn, &BUILD_AT_0006).expect("the old migrations");
    let a = add_account(&mut conn, 1, NOW);
    let b = add_account(&mut conn, 2, NOW);
    put_live(&mut conn, &a, 1, 0);
    put_live(&mut conn, &a, 2, 0);
    put_live(&mut conn, &a, 2, 1);
    put_live(&mut conn, &b, 1, 0);
    for (n, user, scope, revoked) in [
        (1u8, a.user_id, "full", None),
        (2, a.user_id, "account_reset", None),
        (3, b.user_id, "full", Some(NOW + 5)),
        (4, b.user_id, "pending_2fa", None),
    ] {
        conn.execute(
            "INSERT INTO ferret_sessions \
             (sid_hash, user_id, issued_at, origin, device_id, device_name, scope, last_seen, \
              revoked_at) \
             VALUES (?1, ?2, ?3, 'vault', ?4, 'a browser', ?5, ?6, ?7)",
            params![
                [n; 32].as_slice(),
                user,
                NOW,
                id16(0xd0, n).as_slice(),
                scope,
                NOW + 1,
                revoked
            ],
        )
        .expect("a session");
    }
    conn
}

/// Every row of the named tables, as text, in a fixed order.
fn dump_rows(conn: &Connection, tables: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for table in tables {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{table}\" ORDER BY 1, 2"))
            .expect("prepare");
        let columns = stmt.column_count();
        let rows: Vec<String> = stmt
            .query_map([], |row| {
                let mut cells = Vec::new();
                for i in 0..columns {
                    cells.push(format!("{:?}", row.get_ref(i)?));
                }
                Ok(cells.join("|"))
            })
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();
        out.push(format!("{table}: {}", rows.join("\n")));
    }
    out
}

/// The tables of a database, not the bookkeeping of the migrations.
fn tables(conn: &Connection) -> Vec<String> {
    conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
         AND name <> 'schema_migrations' ORDER BY name",
    )
    .expect("prepare")
    .query_map([], |row| row.get(0))
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

fn recorded(conn: &Connection) -> Vec<String> {
    conn.prepare("SELECT name FROM schema_migrations ORDER BY rowid")
        .expect("prepare")
        .query_map([], |row| row.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// The statements of a migration file, comments left out, spaces collapsed.
fn statements(file: &str) -> Vec<String> {
    let sql = MIGRATION_FILES
        .iter()
        .find(|(name, _)| *name == file)
        .map(|(_, sql)| *sql)
        .expect("the migration");
    sql.lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .split(';')
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

/// The rows of the tables that were there before, compared before and after
/// a migration. `ferret_sessions` is only compared by its row count: it has a
/// new column.
fn assert_rows_kept(before: &[String], after: &[String]) {
    assert_eq!(before.len(), after.len());
    for (was, now) in before.iter().zip(after) {
        if was.starts_with("ferret_sessions: ") {
            assert_eq!(was.lines().count(), now.lines().count());
        } else {
            assert_eq!(was, now);
        }
    }
}

#[test]
fn migration_0007_adds_reauth_at_and_keeps_every_m2_row() {
    let names: Vec<&str> = MIGRATION_FILES.iter().map(|(name, _)| *name).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert_eq!(at("0007_reauth.sql"), at("0006_restore_seq.sql") + 1);

    // Additive: one column, nullable, checked, nothing else.
    assert_eq!(
        statements("0007_reauth.sql"),
        ["ALTER TABLE ferret_sessions ADD COLUMN reauth_at INTEGER \
             CHECK(reauth_at IS NULL OR reauth_at >= 0)"]
    );

    let mut conn = database_at_0006();
    let has_reauth_at = |conn: &Connection| -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('ferret_sessions') WHERE name = 'reauth_at'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("columns")
            == 1
    };
    assert!(!has_reauth_at(&conn));
    let kept_tables = tables(&conn);
    let before = dump_rows(&conn, &kept_tables);
    let rows_of = |table: &str| -> usize {
        before
            .iter()
            .find(|t| t.starts_with(&format!("{table}: ")))
            .map_or(0, |t| t.lines().count())
    };
    assert_eq!(
        rows_of("ferret_sessions"),
        4,
        "the sessions are in the dump"
    );
    assert!(rows_of("ferret_items") >= 4, "the items are in the dump");

    let applied = apply_migrations(&mut conn).expect("0007 applies over data");
    assert!(
        applied.iter().any(|n| n == "0007_reauth.sql"),
        "{applied:?}"
    );

    // Every row of every table that was there is as it was, the sessions with
    // one more column that is empty.
    assert!(has_reauth_at(&conn));
    assert_rows_kept(&before, &dump_rows(&conn, &kept_tables));
    let (count, empty): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COUNT(*) FILTER (WHERE reauth_at IS NULL) FROM ferret_sessions",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("count");
    assert_eq!((count, empty), (4, 4), "no session has a re-authentication");
    let ended: Option<i64> = conn
        .query_row(
            "SELECT revoked_at FROM ferret_sessions WHERE sid_hash = ?1",
            [[3u8; 32].as_slice()],
            |row| row.get(0),
        )
        .expect("the ended session");
    assert_eq!(ended, Some(NOW + 5), "the ended session is still ended");

    // The column takes a time and refuses a negative one.
    conn.execute(
        "UPDATE ferret_sessions SET reauth_at = ?1 WHERE sid_hash = ?2",
        params![NOW, [1u8; 32].as_slice()],
    )
    .expect("a time");
    assert!(
        conn.execute(
            "UPDATE ferret_sessions SET reauth_at = -1 WHERE sid_hash = ?1",
            [[1u8; 32].as_slice()],
        )
        .is_err(),
        "a time is not negative"
    );
}

#[test]
fn kit_sign_in_codes_migration_runs_after_0006_and_0007_and_keeps_every_row() {
    product::install();
    // The kit's migration was part of the core set of the third milestone (and
    // of every release up to 0.12.x), and the last of it, after everything the
    // kit's own core set holds; this build keeps that list as its start.
    assert_eq!(
        CORE_AT_0_12.last().map(|(name, _)| *name),
        Some(SIGN_IN_CODES.0)
    );
    assert_eq!(
        &CORE_AT_0_12[..CORE.len()],
        CORE,
        "all of the kit's core set is there"
    );
    assert_eq!(
        &CORE_MIGRATIONS[..CORE_AT_0_12.len()],
        &CORE_AT_0_12[..],
        "this build starts with the list of 0.12.x"
    );
    let fresh = {
        let mut conn = empty_database();
        apply_migrations_with(&mut conn, &BUILD_AT_M3).expect("a fresh database");
        conn
    };
    let fresh_schema = dump_schema(&fresh);
    assert!(fresh_schema.contains("CREATE TABLE sign_in_codes"));
    assert!(fresh_schema.contains("CREATE TABLE user_emails"));

    // A database as the previous release left it gets the kit's tables and
    // 0007, and keeps every row.
    let mut direct = database_at_0006();
    let kept_tables = tables(&direct);
    let before = dump_rows(&direct, &kept_tables);
    let applied = apply_migrations_with(&mut direct, &BUILD_AT_M3).expect("the new migrations");
    assert!(applied.iter().any(|n| n == SIGN_IN_CODES.0), "{applied:?}");
    assert!(
        applied.iter().any(|n| n == "0007_reauth.sql"),
        "{applied:?}"
    );
    assert_eq!(applied.len(), 2, "{applied:?}");
    let order = recorded(&direct);
    let position = |name: &str| order.iter().position(|n| n == name).expect(name);
    assert!(position("0006_restore_seq.sql") < position(SIGN_IN_CODES.0));
    // The kit runs a pending core migration before a pending migration of ours;
    // neither touches a table of the other.
    assert!(position(SIGN_IN_CODES.0) < position("0007_reauth.sql"));
    assert_rows_kept(&before, &dump_rows(&direct, &kept_tables));
    assert_eq!(
        dump_schema(&direct),
        fresh_schema,
        "the same schema as a fresh database"
    );

    // A database that already has 0007 and then gets the codes (a build between
    // the two) ends up the same, with its rows.
    let mut stepped = database_at_0006();
    apply_migrations_with(&mut stepped, &BUILD_AT_0007).expect("0007 first");
    assert!(!tables(&stepped).iter().any(|t| t == "sign_in_codes"));
    let kept_tables = tables(&stepped);
    let before = dump_rows(&stepped, &kept_tables);
    let applied = apply_migrations_with(&mut stepped, &BUILD_AT_M3).expect("then the codes");
    assert_eq!(applied, [SIGN_IN_CODES.0], "only the codes were missing");
    let order = recorded(&stepped);
    let position = |name: &str| order.iter().position(|n| n == name).expect(name);
    assert!(position("0007_reauth.sql") < position(SIGN_IN_CODES.0));
    assert_eq!(before, dump_rows(&stepped, &kept_tables), "every row kept");
    assert_eq!(dump_schema(&stepped), fresh_schema);

    // The tables are usable: a code belongs to a user.
    let user: i64 = stepped
        .query_row("SELECT id FROM users ORDER BY id LIMIT 1", [], |r| r.get(0))
        .expect("a user");
    stepped
        .execute(
            "INSERT INTO sign_in_codes (user_id, code_hash, created_by, expires_at) \
             VALUES (?1, x'0102', ?1, datetime('now', '+24 hours'))",
            [user],
        )
        .expect("a code");
}

/// The comment at the top of the frozen schema.
const GOLDEN_HEADER: &str = "\
-- The schema of the database after every migration of this build: Faithful
-- Ferret's own and the ones that vole-kit runs, as SQLite stores them
-- (`sqlite_master`, in name order). A migration changes this file in the same
-- change; a test compares it with a database that the migrations made. To write
-- it again after a migration was added, run the schema tests with
-- FERRET_UPDATE_GOLDEN=1.
";

/// The tables, indexes, views and triggers of a database, in name order, as
/// SQLite stores them.
fn dump_schema(conn: &Connection) -> String {
    let rows: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT type, name, sql FROM sqlite_master \
             WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY name, type",
        )
        .expect("prepare")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    rows.iter()
        .map(|(kind, name, sql)| format!("-- {kind} {name}\n{};\n", sql.replace('\r', "")))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_m3_schema_still_matches_m3_sql() {
    let mut conn = empty_database();
    apply_migrations_with(&mut conn, &BUILD_AT_M3).expect("migrations apply");
    let actual = format!("{GOLDEN_HEADER}\n{}", dump_schema(&conn));
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema/m3.sql");
    if std::env::var("FERRET_UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("mkdir");
        std::fs::write(&path, &actual).expect("write the frozen schema");
        return;
    }
    let frozen = std::fs::read_to_string(&path)
        .expect("tests/fixtures/schema/m3.sql")
        .replace('\r', "");
    let first_difference = frozen
        .lines()
        .zip(actual.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| frozen.lines().count().min(actual.lines().count()))
        + 1;
    assert!(
        frozen == actual,
        "the schema is not the frozen one. A change of the schema needs a migration and a new \
         frozen file (FERRET_UPDATE_GOLDEN=1); the first difference is at line {first_difference}"
    );
    // Ferret's tables and the kit's are both in it, and the new column.
    for needle in [
        "CREATE TABLE ferret_sessions",
        "reauth_at INTEGER CHECK(reauth_at IS NULL OR reauth_at >= 0)",
        "CREATE TABLE ferret_vaults",
        "CREATE TABLE ferret_restore_rows",
        "CREATE TABLE \"users\"",
        "CREATE TABLE sign_in_codes",
        "CREATE TABLE user_emails",
        "CREATE TABLE passkeys",
    ] {
        assert!(frozen.contains(needle), "{needle}");
    }
}

#[test]
fn an_older_build_refuses_a_database_with_a_newer_migration() {
    // A database made by this build: 0007 and the kit's tables of codes are in
    // it.
    let mut conn = empty_database();
    apply_migrations(&mut conn).expect("migrations apply");
    let before = dump_schema(&conn);
    let recorded_before = recorded(&conn);

    // The previous release (up to 0006, without the codes) says no.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_0006).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
    // A release in between (with 0007, without the codes) says no too: the
    // kit's migration is unknown to it.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_0007).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
    assert_eq!(dump_schema(&conn), before, "nothing was changed");
    assert_eq!(recorded(&conn), recorded_before, "nothing was recorded");

    // This build goes on, and an old build goes on with a database that only
    // has what it knows (a control: the refusal is about the newer migration
    // and nothing else).
    assert!(
        apply_migrations(&mut conn)
            .expect("the same build")
            .is_empty()
    );
    let mut old = database_at_0006();
    assert!(
        apply_migrations_with(&mut old, &BUILD_AT_0006)
            .expect("the old build")
            .is_empty()
    );
}

// ---------------------------------------------------------------- devices and their tokens

/// The three tables of migration 0008.
const DEVICE_TABLES: [&str; 3] = ["ferret_access", "ferret_devices", "ferret_refresh"];

/// The five indexes of migration 0008.
const DEVICE_INDEXES: [&str; 5] = [
    "ferret_access_device",
    "ferret_devices_user",
    "ferret_refresh_device",
    "ferret_refresh_prev",
    "ferret_refresh_used",
];

/// Adds a device row; the arguments that the checks look at are given.
fn insert_device(
    conn: &Connection,
    device: &[u8],
    user: i64,
    jkt: &[u8],
    name: &str,
    platform: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_devices \
         (device_id, user_id, jkt, name, platform, session_version, created_at, last_seen) \
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)",
        params![device, user, jkt, name, platform, NOW],
    )
}

/// Adds a refresh row of `device`.
fn insert_refresh(
    conn: &Connection,
    hash: &[u8],
    device: &[u8],
    prev: Option<&[u8]>,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_refresh \
         (token_hash, device_id, prev_hash, issued_at, idle_expires_at, abs_expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?4, ?4)",
        params![hash, device, prev, NOW],
    )
}

/// Adds an access row of `device`.
fn insert_access(conn: &Connection, hash: &[u8], device: &[u8]) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_access (token_hash, device_id, expires_at) VALUES (?1, ?2, ?3)",
        params![hash, device, NOW],
    )
}

#[test]
fn migration_adds_three_strict_tables_with_length_checks() {
    let conn = migrated();
    let strict: Vec<(String, i64)> = conn
        .prepare(
            "SELECT name, strict FROM pragma_table_list \
             WHERE schema = 'main' AND name IN ('ferret_access', 'ferret_devices', 'ferret_refresh') \
             ORDER BY name",
        )
        .expect("prepare")
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(
        strict,
        DEVICE_TABLES.map(|t| (t.to_string(), 1)).to_vec(),
        "the three tables are there and STRICT"
    );
    let user = insert_user(&conn);
    let jkt = |n: u8| [n; 32];

    // A device: 16-byte id, 32-byte thumbprint, a known platform, a name of
    // 1 to 64 characters.
    assert!(
        insert_device(
            &conn,
            &[1; 16],
            user,
            &jkt(1),
            "Ferret for Firefox",
            "windows"
        )
        .is_ok()
    );
    assert!(
        insert_device(&conn, &[2; 15], user, &jkt(2), "a", "linux").is_err(),
        "a 15-byte id"
    );
    assert!(
        insert_device(&conn, &[3; 16], user, &[3; 31], "a", "linux").is_err(),
        "a 31-byte jkt"
    );
    assert!(
        insert_device(&conn, &[4; 16], user, &jkt(4), "a", "freebsd").is_err(),
        "an unknown platform"
    );
    assert!(
        insert_device(&conn, &[5; 16], user, &jkt(5), "a", "Windows").is_err(),
        "a platform is lower case"
    );
    assert!(
        insert_device(&conn, &[6; 16], user, &jkt(6), "", "linux").is_err(),
        "an empty name"
    );
    // Characters, not bytes: 64 four-byte characters (256 bytes) are a name,
    // 65 are not.
    let clef = "\u{1d11e}";
    assert_eq!(clef.len(), 4);
    assert!(insert_device(&conn, &[7; 16], user, &jkt(7), &clef.repeat(64), "macos").is_ok());
    assert!(
        insert_device(&conn, &[8; 16], user, &jkt(8), &clef.repeat(65), "macos").is_err(),
        "65 characters"
    );
    assert!(insert_device(&conn, &[9; 16], user, &jkt(9), &"a".repeat(64), "other").is_ok());
    assert!(
        insert_device(&conn, &[10; 16], user, &jkt(10), &"a".repeat(65), "other").is_err(),
        "65 characters"
    );
    // Every platform of the wire is one the table takes.
    for (n, platform) in (40u8..).zip(ferret_server::wire::PLATFORMS) {
        assert!(
            insert_device(&conn, &[n; 16], user, &jkt(n), "a", platform).is_ok(),
            "{platform}"
        );
    }
    // No NUL: SQLite's `length()` stops at the first one, so it would hide the
    // rest of a long name.
    assert!(
        insert_device(
            &conn,
            &[13; 16],
            user,
            &jkt(13),
            &format!("a {}", "b".repeat(1000)),
            "linux"
        )
        .is_err(),
        "a NUL before 1000 more characters"
    );
    assert!(
        insert_device(&conn, &[14; 16], user, &jkt(14), "a b", "linux").is_err(),
        "a NUL in a short name"
    );
    assert!(
        insert_device(&conn, &[15; 16], user, &jkt(15), " ", "linux").is_err(),
        "a NUL alone"
    );
    // A key names one device only, and a device belongs to a user.
    assert!(
        insert_device(&conn, &[11; 16], user, &jkt(1), "again", "linux").is_err(),
        "the same jkt twice"
    );
    assert!(
        insert_device(&conn, &[12; 16], 4242, &jkt(12), "a", "linux").is_err(),
        "no such user"
    );
    // Times are not negative.
    for column in ["revoked_at", "last_seen", "created_at"] {
        assert!(
            conn.execute(
                &format!("UPDATE ferret_devices SET {column} = -1 WHERE device_id = ?1"),
                [&[1u8; 16][..]],
            )
            .is_err(),
            "{column}"
        );
    }

    // Token rows: 32-byte hashes of a device that exists.
    assert!(insert_refresh(&conn, &[1; 32], &[1; 16], None).is_ok());
    assert!(
        insert_refresh(&conn, &[2; 31], &[1; 16], None).is_err(),
        "a 31-byte hash"
    );
    assert!(
        insert_refresh(&conn, &[3; 32], &[1; 16], Some(&[1; 31][..])).is_err(),
        "a 31-byte prev_hash"
    );
    assert!(
        insert_refresh(&conn, &[4; 32], &[99; 16], None).is_err(),
        "no such device"
    );
    assert!(
        insert_refresh(&conn, &[5; 32], &[1; 15], None).is_err(),
        "a 15-byte device id"
    );
    for column in ["used_at", "issued_at", "idle_expires_at", "abs_expires_at"] {
        assert!(
            conn.execute(
                &format!("UPDATE ferret_refresh SET {column} = -1 WHERE token_hash = ?1"),
                [&[1u8; 32][..]],
            )
            .is_err(),
            "{column}"
        );
    }
    assert!(insert_access(&conn, &[1; 32], &[1; 16]).is_ok());
    assert!(
        insert_access(&conn, &[2; 31], &[1; 16]).is_err(),
        "a 31-byte hash"
    );
    assert!(
        insert_access(&conn, &[3; 32], &[99; 16]).is_err(),
        "no such device"
    );
    assert!(
        insert_access(&conn, &[1; 32], &[1; 16]).is_err(),
        "the same hash twice"
    );
    assert!(
        conn.execute(
            "INSERT INTO ferret_access (token_hash, device_id, expires_at) VALUES (?1, ?2, -1)",
            params![&[4u8; 32][..], &[1u8; 16][..]],
        )
        .is_err(),
        "a negative expiry"
    );

    // The indexes are there.
    for index in DEVICE_INDEXES {
        let found: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [index],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(found, 1, "{index}");
    }
}

#[test]
fn a_token_has_at_most_one_successor() {
    let conn = migrated();
    let user = insert_user(&conn);
    insert_device(&conn, &[1; 16], user, &[1; 32], "a", "linux").expect("a device");
    assert!(insert_refresh(&conn, &[1; 32], &[1; 16], None).is_ok());
    // Many tokens start a chain (no predecessor), but a token has one
    // successor.
    assert!(insert_refresh(&conn, &[2; 32], &[1; 16], None).is_ok());
    assert!(insert_refresh(&conn, &[3; 32], &[1; 16], Some(&[1; 32][..])).is_ok());
    assert!(
        insert_refresh(&conn, &[4; 32], &[1; 16], Some(&[1; 32][..])).is_err(),
        "a second successor of the same token"
    );
    assert!(insert_refresh(&conn, &[5; 32], &[1; 16], Some(&[3; 32][..])).is_ok());
    // The index that holds it is unique and partial.
    let sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'ferret_refresh_prev'",
            [],
            |r| r.get(0),
        )
        .expect("the index");
    assert_eq!(
        sql,
        "CREATE UNIQUE INDEX ferret_refresh_prev ON ferret_refresh(prev_hash) WHERE prev_hash IS NOT NULL"
    );
}

/// A database as the third milestone left it: its migrations only, two
/// accounts with items, sessions of every scope (one with a fresh
/// re-authentication, one ended) and a sign-in code.
fn database_at_m3() -> Connection {
    let mut conn = database_at_0006();
    apply_migrations_with(&mut conn, &BUILD_AT_M3).expect("the migrations of the third milestone");
    conn.execute(
        "UPDATE ferret_sessions SET reauth_at = ?1 WHERE sid_hash = ?2",
        params![NOW + 2, [1u8; 32].as_slice()],
    )
    .expect("a fresh re-authentication");
    let user: i64 = conn
        .query_row("SELECT id FROM users ORDER BY id LIMIT 1", [], |r| r.get(0))
        .expect("a user");
    conn.execute(
        "INSERT INTO sign_in_codes (user_id, code_hash, created_by, expires_at) \
         VALUES (?1, x'0102', ?1, '2026-11-02 00:00:00')",
        [user],
    )
    .expect("a code");
    conn
}

#[test]
fn migration_0008_keeps_every_m3_row() {
    let names: Vec<&str> = MIGRATION_FILES.iter().map(|(name, _)| *name).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert_eq!(at("0008_devices.sql"), at("0007_reauth.sql") + 1);

    // Additive: three new tables and five new indexes, nothing else.
    let made = statements("0008_devices.sql");
    assert_eq!(made.len(), 8, "{made:?}");
    for table in DEVICE_TABLES {
        assert!(
            made.iter()
                .any(|s| s.starts_with(&format!("CREATE TABLE {table} ("))),
            "{table}"
        );
    }
    for index in DEVICE_INDEXES {
        assert!(
            made.iter().any(|s| {
                s.starts_with(&format!("CREATE INDEX {index} ON "))
                    || s.starts_with(&format!("CREATE UNIQUE INDEX {index} ON "))
            }),
            "{index}"
        );
    }

    let mut conn = database_at_m3();
    let kept_tables = tables(&conn);
    for table in DEVICE_TABLES {
        assert!(!kept_tables.iter().any(|t| t == table), "{table}");
    }
    let before = dump_rows(&conn, &kept_tables);
    let rows_of = |table: &str| -> usize {
        before
            .iter()
            .find(|t| t.starts_with(&format!("{table}: ")))
            .map_or(0, |t| t.lines().count())
    };
    assert_eq!(rows_of("ferret_sessions"), 4);
    assert!(rows_of("ferret_items") >= 4);
    assert_eq!(rows_of("sign_in_codes"), 1);
    let schema_before = dump_schema(&conn);

    let applied = apply_migrations_with(&mut conn, &BUILD_AT_0008).expect("0008 applies over data");
    assert_eq!(applied, ["0008_devices.sql"], "only 0008 was missing");

    // Every row of every table that was there is as it was, and so is the
    // schema of those tables; the new tables are empty.
    assert_eq!(before, dump_rows(&conn, &kept_tables), "every row kept");
    let schema_after = dump_schema(&conn);
    for entry in schema_before.split("\n\n") {
        assert!(schema_after.contains(entry), "changed: {entry}");
    }
    for table in DEVICE_TABLES {
        let rows: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count");
        assert_eq!(rows, 0, "{table}");
    }
    // The same schema as a fresh database of that build.
    let mut fresh = empty_database();
    apply_migrations_with(&mut fresh, &BUILD_AT_0008).expect("a fresh database");
    assert_eq!(schema_after, dump_schema(&fresh));
}

/// The entries of a frozen schema file, without its header: one per table,
/// index, view or trigger.
fn golden_entries(text: &str) -> Vec<String> {
    text.split("\n-- ")
        .skip(1)
        .filter(|entry| {
            entry.starts_with("table ")
                || entry.starts_with("index ")
                || entry.starts_with("view ")
                || entry.starts_with("trigger ")
        })
        .map(|entry| entry.trim_end().to_string())
        .collect()
}

#[test]
fn schema_after_m5a_matches_the_frozen_schema() {
    let mut conn = empty_database();
    apply_migrations_with(&mut conn, &BUILD_AT_0008).expect("migrations apply");
    let actual = format!("{GOLDEN_HEADER}\n{}", dump_schema(&conn));
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema");
    let path = dir.join("m5a.sql");
    if std::env::var("FERRET_UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&path, &actual).expect("write the frozen schema");
        return;
    }
    let frozen = std::fs::read_to_string(&path)
        .expect("tests/fixtures/schema/m5a.sql")
        .replace('\r', "");
    let first_difference = frozen
        .lines()
        .zip(actual.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| frozen.lines().count().min(actual.lines().count()))
        + 1;
    assert!(
        frozen == actual,
        "the schema is not the frozen one. A change of the schema needs a migration and a new \
         frozen file (FERRET_UPDATE_GOLDEN=1); the first difference is at line {first_difference}"
    );

    // Against the schema of the third milestone: every entry of it is still
    // there, the same, and only the three tables and five indexes are new.
    let m3 = std::fs::read_to_string(dir.join("m3.sql"))
        .expect("tests/fixtures/schema/m3.sql")
        .replace('\r', "");
    let old = golden_entries(&m3);
    let new = golden_entries(&frozen);
    assert!(old.len() > 20, "the entries of m3.sql were found");
    for entry in &old {
        assert!(new.contains(entry), "changed or gone: {entry}");
    }
    let mut added: Vec<String> = new
        .iter()
        .filter(|entry| !old.contains(entry))
        .map(|entry| entry.lines().next().unwrap_or_default().to_string())
        .collect();
    added.sort();
    let mut expected: Vec<String> = DEVICE_TABLES
        .iter()
        .map(|t| format!("table {t}"))
        .chain(DEVICE_INDEXES.iter().map(|i| format!("index {i}")))
        .collect();
    expected.sort();
    assert_eq!(added, expected);
    for needle in [
        "jkt BLOB NOT NULL UNIQUE CHECK(length(jkt) = 32)",
        "name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64 AND instr(name, char(0)) = 0)",
        "CREATE UNIQUE INDEX ferret_refresh_prev ON ferret_refresh(prev_hash) WHERE prev_hash IS NOT NULL",
        "CREATE INDEX ferret_refresh_used ON ferret_refresh(used_at) WHERE used_at IS NOT NULL",
    ] {
        assert!(frozen.contains(needle), "{needle}");
    }
    // SQLite keeps indexes of its own for the primary keys and for
    // `UNIQUE(jkt)`; they have no SQL and are not in the file.
    let auto = |table: &str| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
             AND tbl_name = ?1 AND name LIKE 'sqlite_autoindex_%'",
            [table],
            |r| r.get(0),
        )
        .expect("count")
    };
    assert_eq!(auto("ferret_devices"), 2, "the primary key and jkt");
    assert_eq!(auto("ferret_refresh"), 1, "the primary key");
    assert_eq!(auto("ferret_access"), 1, "the primary key");
}

#[test]
fn an_m3_build_refuses_a_database_with_0008() {
    // A database made by this build.
    let mut conn = empty_database();
    apply_migrations(&mut conn).expect("migrations apply");
    let before = dump_schema(&conn);
    let recorded_before = recorded(&conn);

    // A build of the third milestone does not know 0008 and says no.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_M3).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
    assert_eq!(dump_schema(&conn), before, "nothing was changed");
    assert_eq!(recorded(&conn), recorded_before, "nothing was recorded");

    // A control: the same build goes on with a database that has only what it
    // knows, and this build adds 0008 to it.
    let mut old = database_at_m3();
    assert!(
        apply_migrations_with(&mut old, &BUILD_AT_M3)
            .expect("the same build")
            .is_empty()
    );
    // The kit runs its pending core migration first.
    assert_eq!(
        apply_migrations(&mut old).expect("this build"),
        [
            INVITES.0,
            "0008_devices.sql",
            "0009_unlock.sql",
            "0010_accounts.sql",
            "0011_sharing.sql"
        ]
    );
}

#[test]
fn deleting_a_user_removes_its_devices_and_tokens() {
    let mut conn = migrated();
    let admin = insert_named_user(&conn, "admin@example.com", "admin");
    let member = insert_named_user(&conn, "member@example.com", "editor");
    for (user, n) in [(admin, 1u8), (member, 2u8)] {
        // Two devices each, a live one and a revoked one, both with tokens.
        for d in [n, n + 10] {
            insert_device(&conn, &[d; 16], user, &[d; 32], "a device", "linux").expect("device");
            insert_refresh(&conn, &[d; 32], &[d; 16], None).expect("refresh");
            insert_refresh(&conn, &[d + 100; 32], &[d; 16], Some(&[d; 32][..])).expect("next");
            insert_access(&conn, &[d; 32], &[d; 16]).expect("access");
        }
        conn.execute(
            "UPDATE ferret_devices SET revoked_at = ?1 WHERE device_id = ?2",
            params![NOW, [n + 10; 16].as_slice()],
        )
        .expect("revoke");
    }
    assert_eq!(count(&conn, "ferret_refresh", "device_id", &[2; 16]), 2);
    assert_eq!(count(&conn, "ferret_access", "device_id", &[12; 16]), 1);

    // The kit's way to delete a user (the Users page calls it).
    let result = vole_kit::db::users::delete_user(&mut conn, member).expect("delete");
    assert!(result.is_ok(), "the user could not be deleted");

    for device in [2u8, 12] {
        for table in ["ferret_devices", "ferret_refresh", "ferret_access"] {
            assert_eq!(
                count(&conn, table, "device_id", &[device; 16]),
                0,
                "{table} keeps rows of the user"
            );
        }
    }
    assert_eq!(count_user(&conn, "ferret_devices", member), 0);
    // Nothing of the other user went.
    for device in [1u8, 11] {
        assert_eq!(
            count(&conn, "ferret_devices", "device_id", &[device; 16]),
            1
        );
        assert_eq!(
            count(&conn, "ferret_refresh", "device_id", &[device; 16]),
            2
        );
        assert_eq!(count(&conn, "ferret_access", "device_id", &[device; 16]), 1);
    }
    assert_eq!(count_user(&conn, "ferret_devices", admin), 2);
}

// ---------------------------------------------------------------- the unlock rule

#[test]
fn the_migration_runs_from_0008_in_every_build() {
    // The schema is not behind a cargo feature: the file is in the list of
    // every build, and a database of the release before it gets exactly it.
    let names: Vec<&str> = MIGRATION_FILES.iter().map(|(name, _)| *name).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert_eq!(at("0009_unlock.sql"), at("0008_devices.sql") + 1);

    // Additive: one table and the one seeded row, nothing else.
    let made = statements("0009_unlock.sql");
    assert_eq!(made.len(), 2, "{made:?}");
    assert!(made[0].starts_with("CREATE TABLE ferret_unlock_policy ("));
    assert!(made[1].starts_with("INSERT INTO ferret_unlock_policy"));

    let mut conn = empty_database();
    apply_migrations_with(&mut conn, &BUILD_AT_0008).expect("the release before");
    let kept_tables = tables(&conn);
    assert!(
        !kept_tables.iter().any(|t| t == "ferret_unlock_policy"),
        "not there before"
    );
    let before = dump_rows(&conn, &kept_tables);
    let schema_before = dump_schema(&conn);

    let applied = apply_migrations_with(&mut conn, &BUILD_AT_U3).expect("0009 applies over data");
    assert_eq!(applied, ["0009_unlock.sql"], "only 0009 was missing");
    assert_eq!(before, dump_rows(&conn, &kept_tables), "every row kept");
    let schema_after = dump_schema(&conn);
    for entry in schema_before.split("\n\n") {
        assert!(schema_after.contains(entry), "changed: {entry}");
    }
    let mut fresh = empty_database();
    apply_migrations_with(&mut fresh, &BUILD_AT_U3).expect("a fresh database");
    assert_eq!(schema_after, dump_schema(&fresh));

    // The seeded row is the default rule.
    let row: (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT pin_allowed, pin_after_restart, pin_min_length, updated_at \
             FROM ferret_unlock_policy WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("the seeded row");
    assert_eq!(row, (1, 1, 6, 0));

    // The release before it refuses a database that has 0009.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_0008).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
}

#[test]
fn the_unlock_policy_table_is_one_strict_row_with_checked_values() {
    let conn = migrated();
    let strict: i64 = conn
        .query_row(
            "SELECT strict FROM pragma_table_list WHERE name = 'ferret_unlock_policy'",
            [],
            |r| r.get(0),
        )
        .expect("the table");
    assert_eq!(strict, 1, "STRICT");
    let write = |sql: &str| conn.execute(sql, []);
    // The one row is there, and no second row can be made.
    assert!(
        write("INSERT INTO ferret_unlock_policy VALUES (2, 1, 1, 6, 0)").is_err(),
        "a second row"
    );
    assert!(
        write("INSERT INTO ferret_unlock_policy VALUES (1, 1, 1, 6, 0)").is_err(),
        "the same row twice"
    );
    for (what, set) in [
        ("a length of 3", "pin_min_length = 3"),
        ("a length of 65", "pin_min_length = 65"),
        ("a length of 0", "pin_min_length = 0"),
        ("a flag of 2", "pin_allowed = 2"),
        ("a flag of -1", "pin_after_restart = -1"),
        ("a negative time", "updated_at = -1"),
        ("text for a length", "pin_min_length = 'six'"),
        ("no length", "pin_min_length = NULL"),
    ] {
        assert!(
            write(&format!("UPDATE ferret_unlock_policy SET {set}")).is_err(),
            "{what}"
        );
    }
    for length in [4, 64] {
        assert!(
            write(&format!(
                "UPDATE ferret_unlock_policy SET pin_min_length = {length}"
            ))
            .is_ok(),
            "{length}"
        );
    }
}

#[test]
fn the_0_12_schema_still_matches_u3_sql() {
    // What 0.12.x ran (0001 to 0009 and the kit's seven core migrations) still
    // makes the schema of `u3.sql`: the frozen set did not move.
    let mut conn = empty_database();
    apply_migrations_with(&mut conn, &BUILD_AT_U3).expect("migrations apply");
    let actual = format!("{GOLDEN_HEADER}\n{}", dump_schema(&conn));
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema");
    let path = dir.join("u3.sql");
    if std::env::var("FERRET_UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&path, &actual).expect("write the frozen schema");
        return;
    }
    let frozen = std::fs::read_to_string(&path)
        .expect("tests/fixtures/schema/u3.sql")
        .replace('\r', "");
    let first_difference = frozen
        .lines()
        .zip(actual.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| frozen.lines().count().min(actual.lines().count()))
        + 1;
    assert!(
        frozen == actual,
        "the schema is not the frozen one. A change of the schema needs a migration and a new \
         frozen file (FERRET_UPDATE_GOLDEN=1); the first difference is at line {first_difference}"
    );

    // Against the schema before it: every entry is still there, the same, and
    // the one table is new.
    let before = std::fs::read_to_string(dir.join("m5a.sql"))
        .expect("tests/fixtures/schema/m5a.sql")
        .replace('\r', "");
    let old = golden_entries(&before);
    let new = golden_entries(&frozen);
    assert!(old.len() > 20, "the entries of m5a.sql were found");
    for entry in &old {
        assert!(new.contains(entry), "changed or gone: {entry}");
    }
    let added: Vec<String> = new
        .iter()
        .filter(|entry| !old.contains(entry))
        .map(|entry| entry.lines().next().unwrap_or_default().to_string())
        .collect();
    assert_eq!(added, ["table ferret_unlock_policy"]);
    for needle in [
        "id INTEGER PRIMARY KEY CHECK(id = 1)",
        "pin_min_length INTEGER NOT NULL CHECK(pin_min_length BETWEEN 4 AND 64)",
    ] {
        assert!(frozen.contains(needle), "{needle}");
    }
}

// ---------------------------------------------------------------- several accounts

/// The tables the upgrade to several accounts adds: the account log and the
/// kit's invitations.
const L1_TABLES: [&str; 2] = ["ferret_account_events", "invites"];

/// Their indexes.
const L1_INDEXES: [&str; 2] = ["ferret_account_events_user", "idx_invites_open"];

/// The columns of `table`, in their order.
fn columns_of(conn: &Connection, table: &str) -> Vec<String> {
    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")
        .expect("prepare")
        .query_map([table], |row| row.get(0))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect()
}

/// The tables of a database with the columns they have now.
fn with_columns(conn: &Connection) -> Vec<(String, Vec<String>)> {
    tables(conn)
        .into_iter()
        .map(|table| {
            let columns = columns_of(conn, &table);
            (table, columns)
        })
        .collect()
}

/// Every row of the named tables, as text, in a fixed order: only the named
/// columns, so a table that gets a column is compared on the ones it had.
fn dump_columns(conn: &Connection, tables: &[(String, Vec<String>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (table, columns) in tables {
        let list = columns
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let mut stmt = conn
            .prepare(&format!("SELECT {list} FROM \"{table}\" ORDER BY 1, 2"))
            .expect("prepare");
        let rows: Vec<String> = stmt
            .query_map([], |row| {
                let mut cells = Vec::new();
                for i in 0..columns.len() {
                    cells.push(format!("{:?}", row.get_ref(i)?));
                }
                Ok(cells.join("|"))
            })
            .expect("query")
            .map(|r| r.expect("row"))
            .collect();
        out.push(format!("{table}: {}", rows.join("\n")));
    }
    out
}

fn rows_in(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM \"{table}\""), [], |r| {
        r.get(0)
    })
    .expect("count")
}

#[test]
fn migration_0010_keeps_every_0_12_row() {
    let names: Vec<&str> = MIGRATION_FILES.iter().map(|(name, _)| *name).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert_eq!(at("0010_accounts.sql"), at("0009_unlock.sql") + 1);

    // Additive: one column, one table and its index, nothing else.
    let made = statements("0010_accounts.sql");
    assert_eq!(made.len(), 3, "{made:?}");
    assert_eq!(
        made[0],
        "ALTER TABLE ferret_registrations ADD COLUMN invite_hash BLOB \
         CHECK(invite_hash IS NULL OR length(invite_hash) = 32)"
    );
    assert!(
        made[1].starts_with("CREATE TABLE ferret_account_events ("),
        "{}",
        made[1]
    );
    assert!(made[1].ends_with(") STRICT"), "{}", made[1]);
    assert_eq!(
        made[2],
        "CREATE INDEX ferret_account_events_user ON ferret_account_events(user_id, id)"
    );

    let (mut conn, a) = database_at_0_12();
    let kept = with_columns(&conn);
    for table in L1_TABLES {
        assert!(!kept.iter().any(|(t, _)| t == table), "{table} was there");
    }
    // The database holds what 0.12.x can hold, in every table the upgrade must
    // keep.
    for (table, rows) in [
        ("users", 1),
        ("ferret_accounts", 1),
        ("ferret_vaults", 1),
        ("ferret_items", 3),
        ("ferret_checkpoints", 1),
        ("ferret_unlock_methods", 3),
        ("ferret_devices", 1),
        ("ferret_refresh", 2),
        ("ferret_access", 1),
        ("ferret_unlock_policy", 1),
        ("sign_in_codes", 1),
        ("user_emails", 1),
        ("api_tokens", 1),
        ("api_token_scopes", 2),
        ("passkeys", 1),
        ("passkey_challenges", 1),
        ("push_devices", 1),
        ("push_events", 1),
        ("push_registrations", 1),
        ("settings", 3),
        ("ferret_sessions", 4),
        ("ferret_handoffs", 1),
        ("ferret_registrations", 1),
        ("ferret_login_states", 1),
    ] {
        assert_eq!(rows_in(&conn, table), rows, "{table}");
    }
    let before = dump_columns(&conn, &kept);
    let schema_before = dump_schema(&conn);

    // The upgrade of 0.13.x (the migrations of that release, so the step stays
    // the one it was when later migrations come).
    let applied =
        apply_migrations_with(&mut conn, &BUILD_AT_L1).expect("the upgrade applies over data");
    assert_eq!(applied, [INVITES.0, "0010_accounts.sql"], "only the two");

    // Every row of every table that was there is as it was, in every column it
    // had; the registration has the new column, empty, and the new tables are
    // empty.
    assert_eq!(before, dump_columns(&conn, &kept), "every 0.12.x row kept");
    let (rows, with_hash): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COUNT(invite_hash) FROM ferret_registrations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("count");
    assert_eq!(
        (rows, with_hash),
        (1, 0),
        "the registration has no invitation"
    );
    for table in L1_TABLES {
        assert_eq!(rows_in(&conn, table), 0, "{table}");
    }
    // The first account is the administrator it was, with its unlock rule.
    let role: String = conn
        .query_row("SELECT role FROM users WHERE id = ?1", [a.user_id], |r| {
            r.get(0)
        })
        .expect("the user");
    assert_eq!(role, "admin");
    let rule: (i64, i64, i64) = conn
        .query_row(
            "SELECT pin_allowed, pin_after_restart, pin_min_length FROM ferret_unlock_policy",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("the rule");
    assert_eq!(rule, (1, 0, 8));

    // The schema of every table, index and trigger that was there is the same,
    // but for the one table that got the column; the result is the schema of a
    // fresh database of 0.13.x, and nothing points nowhere.
    let schema_after = dump_schema(&conn);
    for entry in schema_before.split("\n\n") {
        if entry.starts_with("-- table ferret_registrations\n") {
            continue;
        }
        assert!(schema_after.contains(entry), "changed: {entry}");
    }
    let mut fresh = empty_database();
    apply_migrations_with(&mut fresh, &BUILD_AT_L1).expect("a fresh database");
    assert_eq!(schema_after, dump_schema(&fresh));
    let dangling: i64 = conn
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .expect("foreign keys");
    assert_eq!(dangling, 0);

    // The log of the first account takes its first event.
    conn.execute(
        "INSERT INTO ferret_account_events (user_id, at, kind, actor) \
         VALUES (?1, ?2, 'server_restored', 'server')",
        params![a.user_id, NOW + 100],
    )
    .expect("an event");
}

#[test]
fn kit_invites_runs_before_0010_on_a_0_12_database() {
    product::install();
    // The kit's invitations are the eighth core migration: the seven of 0.12.x
    // as they were, then the new one, last.
    assert_eq!(CORE_MIGRATIONS.len(), 8);
    assert_eq!(&CORE_MIGRATIONS[..7], &CORE_AT_0_12[..]);
    assert_eq!(
        CORE_MIGRATIONS.last().map(|(name, _)| *name),
        Some(INVITES.0)
    );
    assert_eq!(INVITES.0, "kit/0007_invites.sql");

    // A database of 0.12.x records the two after everything it had: first the
    // kit's, then ours.
    let (mut conn, _) = database_at_0_12();
    let before = recorded(&conn);
    assert!(!before.iter().any(|n| n == INVITES.0));
    apply_migrations_with(&mut conn, &BUILD_AT_L1).expect("the upgrade");
    let after = recorded(&conn);
    assert_eq!(
        &after[..before.len()],
        &before[..],
        "the old names stay first"
    );
    assert_eq!(
        &after[before.len()..],
        [INVITES.0, "0010_accounts.sql"],
        "kit/0007_invites.sql, then 0010_accounts.sql"
    );

    // A fresh database of 0.13.x runs the whole core set, invitations last,
    // before ours.
    let mut fresh = empty_database();
    apply_migrations_with(&mut fresh, &BUILD_AT_L1).expect("a fresh database");
    let order = recorded(&fresh);
    let position = |name: &str| order.iter().position(|n| n == name).expect(name);
    assert!(position(SIGN_IN_CODES.0) < position(INVITES.0));
    assert!(position(INVITES.0) < position("0001_vault.sql"));
    assert_eq!(order.last().map(String::as_str), Some("0010_accounts.sql"));

    // The kit's table is usable: an invitation of the administrator, with the
    // SHA-256 of its token.
    let user: i64 = conn
        .query_row("SELECT id FROM users ORDER BY id LIMIT 1", [], |r| r.get(0))
        .expect("a user");
    conn.execute(
        "INSERT INTO invites (token_hash, role, created_by, expires_at) \
         VALUES (?1, 'viewer', ?2, datetime('now', '+7 days'))",
        params![vole_kit::auth::invites::hash("x").as_slice(), user],
    )
    .expect("an invitation");
}

#[test]
fn the_0_13_schema_still_matches_l1_sql() {
    // What 0.13.x ran (0001 to 0010 and the kit's eight core migrations) still
    // makes the schema of `l1.sql`: the frozen set did not move.
    let mut conn = empty_database();
    apply_migrations_with(&mut conn, &BUILD_AT_L1).expect("migrations apply");
    let actual = format!("{GOLDEN_HEADER}\n{}", dump_schema(&conn));
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema");
    let path = dir.join("l1.sql");
    if std::env::var("FERRET_UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&path, &actual).expect("write the frozen schema");
        return;
    }
    let frozen = std::fs::read_to_string(&path)
        .expect("tests/fixtures/schema/l1.sql")
        .replace('\r', "");
    let first_difference = frozen
        .lines()
        .zip(actual.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| frozen.lines().count().min(actual.lines().count()))
        + 1;
    assert!(
        frozen == actual,
        "the schema is not the frozen one. A change of the schema needs a migration and a new \
         frozen file (FERRET_UPDATE_GOLDEN=1); the first difference is at line {first_difference}"
    );

    // Against the schema of 0.12.x: every entry is still there, the same, but
    // the one table that got a column; the two tables and their indexes are
    // new.
    let u3 = std::fs::read_to_string(dir.join("u3.sql"))
        .expect("tests/fixtures/schema/u3.sql")
        .replace('\r', "");
    let old = golden_entries(&u3);
    let new = golden_entries(&frozen);
    assert!(old.len() > 20, "the entries of u3.sql were found");
    let first_line = |entry: &String| entry.lines().next().unwrap_or_default().to_string();
    let changed: Vec<String> = old
        .iter()
        .filter(|entry| !new.contains(entry))
        .map(first_line)
        .collect();
    assert_eq!(changed, ["table ferret_registrations"]);
    let mut added: Vec<String> = new
        .iter()
        .filter(|entry| !old.contains(entry))
        .map(first_line)
        .filter(|line| line != "table ferret_registrations")
        .collect();
    added.sort();
    let mut expected: Vec<String> = L1_TABLES
        .iter()
        .map(|t| format!("table {t}"))
        .chain(L1_INDEXES.iter().map(|i| format!("index {i}")))
        .collect();
    expected.sort();
    assert_eq!(added, expected);
    for needle in [
        "invite_hash BLOB",
        "CHECK(invite_hash IS NULL OR length(invite_hash) = 32)",
        "CREATE TABLE ferret_account_events (",
        "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE",
        "kind TEXT NOT NULL CHECK(length(kind) BETWEEN 1 AND 64)",
        "actor TEXT NOT NULL CHECK(actor IN ('admin','server_command','server','account'))",
        "actor_name TEXT NOT NULL DEFAULT '' CHECK(length(actor_name) <= 254)",
        "CREATE INDEX ferret_account_events_user ON ferret_account_events(user_id, id)",
        "CREATE TABLE invites (",
        "token_hash BLOB NOT NULL UNIQUE",
        "created_by INTEGER REFERENCES users(id) ON DELETE SET NULL",
        "CREATE INDEX idx_invites_open ON invites (expires_at) WHERE used_at IS NULL AND revoked_at IS NULL",
    ] {
        assert!(frozen.contains(needle), "{needle}");
    }
}

#[test]
fn a_0_12_build_refuses_a_database_with_0010() {
    // A database made by this build.
    let mut conn = empty_database();
    apply_migrations(&mut conn).expect("migrations apply");
    let before = dump_schema(&conn);
    let recorded_before = recorded(&conn);

    // A build of 0.12.x knows neither the kit's invitations nor 0010, says no
    // and changes nothing.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_U3).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
    assert_eq!(dump_schema(&conn), before, "nothing was changed");
    assert_eq!(recorded(&conn), recorded_before, "nothing was recorded");

    // A control: the same build goes on with a database that has only what it
    // knows, and 0.13.x adds the two to it.
    let (mut old, _) = database_at_0_12();
    assert!(
        apply_migrations_with(&mut old, &BUILD_AT_U3)
            .expect("the same build")
            .is_empty()
    );
    assert_eq!(
        apply_migrations_with(&mut old, &BUILD_AT_L1).expect("0.13.x"),
        [INVITES.0, "0010_accounts.sql"]
    );
    // Once it has them, 0.12.x says no to that database as well.
    let refused = apply_migrations_with(&mut old, &BUILD_AT_U3).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
}

/// Adds an event to the log of `user`.
fn insert_event(
    conn: &Connection,
    user: i64,
    kind: &str,
    actor: &str,
    name: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_account_events (user_id, at, kind, actor, actor_name) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![user, NOW, kind, actor, name],
    )
}

#[test]
fn account_events_check_kind_actor_and_name() {
    let conn = migrated();
    let strict: i64 = conn
        .query_row(
            "SELECT strict FROM pragma_table_list WHERE name = 'ferret_account_events'",
            [],
            |r| r.get(0),
        )
        .expect("the table");
    assert_eq!(strict, 1, "STRICT");
    let user = insert_user(&conn);

    // Every kind of delivery 1, and each actor.
    for (kind, actor, name) in [
        ("account_created", "admin", "admin@example.com"),
        ("account_created", "admin", ""),
        ("sign_in_code_issued", "server_command", ""),
        ("sign_in_code_redeemed", "account", ""),
        ("account_disabled", "admin", "admin@example.com"),
        ("account_enabled", "admin", "admin@example.com"),
        ("signed_out_everywhere", "admin", "admin@example.com"),
        ("server_restored", "server", ""),
    ] {
        assert!(
            insert_event(&conn, user, kind, actor, name).is_ok(),
            "{kind} {actor}"
        );
    }
    // A kind has 1 to 64 characters: later deliveries add kinds of their own.
    assert!(
        insert_event(&conn, user, "", "server", "").is_err(),
        "an empty kind"
    );
    assert!(insert_event(&conn, user, &"k".repeat(64), "server", "").is_ok());
    assert!(
        insert_event(&conn, user, &"k".repeat(65), "server", "").is_err(),
        "a kind of 65 characters"
    );
    // The four actors and no other word.
    for actor in ["root", "Admin", "server-command", "user", ""] {
        assert!(
            insert_event(&conn, user, "account_created", actor, "").is_err(),
            "actor {actor:?}"
        );
    }
    // The name of an administrator: an e-mail of at most 254 characters.
    assert!(insert_event(&conn, user, "account_created", "admin", &"a".repeat(254)).is_ok());
    assert!(
        insert_event(&conn, user, "account_created", "admin", &"a".repeat(255)).is_err(),
        "a name of 255 characters"
    );
    // Characters, not bytes.
    let clef = "\u{1d11e}";
    assert!(insert_event(&conn, user, "account_created", "admin", &clef.repeat(254)).is_ok());
    // Left out, the name is empty.
    conn.execute(
        "INSERT INTO ferret_account_events (user_id, at, kind, actor) \
         VALUES (?1, ?2, 'server_restored', 'server')",
        params![user, NOW],
    )
    .expect("an event without a name");
    let name: String = conn
        .query_row(
            "SELECT actor_name FROM ferret_account_events ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("the event");
    assert_eq!(name, "");
    // An event belongs to a user, and its time is a number.
    assert!(
        insert_event(&conn, 4242, "account_created", "admin", "").is_err(),
        "no such user"
    );
    assert!(
        conn.execute(
            "INSERT INTO ferret_account_events (user_id, at, kind, actor) \
             VALUES (?1, 'now', 'server_restored', 'server')",
            params![user],
        )
        .is_err(),
        "a time as text"
    );
    // The index reads the log of one account, newest first, a page at a time.
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT id FROM ferret_account_events \
             WHERE user_id = ?1 AND id < 10 ORDER BY id DESC LIMIT 100",
        )
        .expect("prepare")
        .query_map([user], |r| r.get::<_, String>(3))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert!(
        plan.iter()
            .any(|step| step.contains("ferret_account_events_user")),
        "{plan:?}"
    );
}

#[test]
fn registration_invite_hash_is_32_bytes_or_null() {
    let conn = migrated();
    let reg = |n: u8, hash: Option<&[u8]>| {
        conn.execute(
            "INSERT INTO ferret_registrations \
             (registration_id, account_id, vault_id, email, expires_at, invite_hash) \
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                [n; 16].as_slice(),
                [n; 16].as_slice(),
                [n; 16].as_slice(),
                format!("r{n}@example.com"),
                hash
            ],
        )
    };
    assert!(
        reg(1, None).is_ok(),
        "no invitation (the first administrator)"
    );
    assert!(reg(2, Some(&[7; 32])).is_ok(), "the SHA-256 of a token");
    assert!(reg(3, Some(&[7; 31])).is_err(), "31 bytes");
    assert!(reg(4, Some(&[7; 33])).is_err(), "33 bytes");
    assert!(reg(5, Some(&[])).is_err(), "empty");
    assert!(
        conn.execute(
            "INSERT INTO ferret_registrations \
             (registration_id, account_id, vault_id, email, expires_at, invite_hash) \
             VALUES (?1, ?1, ?1, 'r6@example.com', 0, ?2)",
            params![[6u8; 16].as_slice(), "a".repeat(32)],
        )
        .is_err(),
        "text of 32 characters"
    );
}

#[test]
fn deleting_a_user_removes_its_events() {
    let mut conn = migrated();
    let admin = insert_named_user(&conn, "admin@example.com", "admin");
    let member = insert_named_user(&conn, "member@example.com", "viewer");
    for user in [admin, member] {
        for kind in ["account_created", "account_disabled", "account_enabled"] {
            insert_event(&conn, user, kind, "admin", "admin@example.com").expect("an event");
        }
    }
    // The invitation the member used, and one the member made (as only an
    // administrator would, but the table does not know roles).
    conn.execute(
        "INSERT INTO invites (token_hash, role, created_by, expires_at, used_at, used_by) \
         VALUES (?1, 'viewer', ?2, '2026-11-08 00:00:00', '2026-11-02 00:00:00', ?3)",
        params![[1u8; 32].as_slice(), admin, member],
    )
    .expect("a used invitation");
    conn.execute(
        "INSERT INTO invites (token_hash, role, created_by, expires_at) \
         VALUES (?1, 'viewer', ?2, '2026-11-08 00:00:00')",
        params![[2u8; 32].as_slice(), member],
    )
    .expect("a pending invitation");
    assert_eq!(count_user(&conn, "ferret_account_events", member), 3);

    // The kit's way to delete a user.
    let result = vole_kit::db::users::delete_user(&mut conn, member).expect("delete");
    assert!(result.is_ok(), "the user could not be deleted");

    // The log of the member went with the account; the administrator's stayed.
    assert_eq!(count_user(&conn, "ferret_account_events", member), 0);
    assert_eq!(count_user(&conn, "ferret_account_events", admin), 3);
    // The invitations stay, with the deleted account's part of them empty: who
    // made the second one is no one now (an empty `actor_name`).
    let rows: Vec<(Option<i64>, Option<i64>)> = conn
        .prepare("SELECT created_by, used_by FROM invites ORDER BY id")
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .expect("query")
        .map(|r| r.expect("row"))
        .collect();
    assert_eq!(rows, [(Some(admin), None), (None, None)]);
}

// ---------------------------------------------------------------- sharing

/// The tables the upgrade to sharing adds.
const L2_TABLES: [&str; 4] = [
    "ferret_contact_books",
    "ferret_shared_rows",
    "ferret_shares",
    "ferret_user_keys",
];

/// Their one index of their own (the others are SQLite's, for the keys).
const L2_INDEXES: [&str; 1] = ["ferret_shares_recipient"];

/// The id of the manifest: sixteen zero bytes.
const MANIFEST_ID: [u8; 16] = [0; 16];

/// The lengths of a valid row of user keys: `sign_public`, `seal_public`,
/// `self_sig` and `keys_wrap`.
const KEY_LENGTHS: (usize, usize, usize, usize) = (32, 32, 64, 104);

/// Writes the user keys of `account` at `generation`, with the lengths given.
fn insert_keys(
    conn: &Connection,
    account: &[u8],
    generation: i64,
    lengths: (usize, usize, usize, usize),
) -> rusqlite::Result<usize> {
    let (sign, seal, sig, wrap) = lengths;
    conn.execute(
        "INSERT INTO ferret_user_keys \
         (account_id, key_generation, sign_public, seal_public, self_sig, keys_wrap, vk_epoch, \
          created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7)",
        params![
            account,
            generation,
            vec![0x5a_u8; sign],
            vec![0x5b_u8; seal],
            vec![0x5c_u8; sig],
            vec![0x5d_u8; wrap],
            NOW
        ],
    )
}

/// Writes the contact book of `account` at `rev` with a blob of `len` bytes.
fn insert_book(conn: &Connection, account: &[u8], rev: i64, len: usize) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_contact_books (account_id, rev, blob, updated_at) \
         VALUES (?1, ?2, ?3, ?4)",
        params![account, rev, vec![0x6b_u8; len], NOW],
    )
}

/// Writes the signature of revision `rev` of `item` of `sharer`.
fn insert_signed_row(
    conn: &Connection,
    sharer: &[u8],
    item: &[u8],
    rev: i64,
    rekey_due: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "INSERT INTO ferret_shared_rows \
         (sharer_id, item_id, rev, key_generation, ik_commit, row_sig, rekey_due) \
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6)",
        params![
            sharer,
            item,
            rev,
            [0x7c_u8; 32].as_slice(),
            [0x7d_u8; 64].as_slice(),
            rekey_due
        ],
    )
}

/// One row of `ferret_shares`, valid as made; a test changes a field to see
/// it refused.
#[derive(Clone)]
struct ShareRow {
    share_id: Vec<u8>,
    sharer: Vec<u8>,
    item: Vec<u8>,
    recipient: Vec<u8>,
    key_generation: i64,
    ik_seal: Vec<u8>,
    grant_sig: Vec<u8>,
    paused_at: Option<i64>,
}

impl ShareRow {
    /// Share `n` of item `item` from `sharer` to `recipient`.
    fn new(n: u8, sharer: &[u8], item: u8, recipient: &[u8]) -> Self {
        Self {
            share_id: id16(0x5e, n).to_vec(),
            sharer: sharer.to_vec(),
            item: id16(0x10, item).to_vec(),
            recipient: recipient.to_vec(),
            key_generation: 1,
            ik_seal: vec![0x8a; 80],
            grant_sig: vec![0x8b; 64],
            paused_at: None,
        }
    }

    fn insert(&self, conn: &Connection) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO ferret_shares \
             (share_id, sharer_id, item_id, recipient_id, key_generation, ik_seal, grant_sig, \
              created_at, paused_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                self.share_id,
                self.sharer,
                self.item,
                self.recipient,
                self.key_generation,
                self.ik_seal,
                self.grant_sig,
                NOW,
                self.paused_at
            ],
        )
    }
}

#[test]
fn migration_0011_keeps_every_0_13_row() {
    let names: Vec<&str> = MIGRATION_FILES.iter().map(|(name, _)| *name).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect(name);
    assert_eq!(at("0011_sharing.sql"), at("0010_accounts.sql") + 1);
    assert_eq!(names.last(), Some(&"0011_sharing.sql"));
    // This build adds no core migration of the kit: a database of 0.13.x gets
    // our one file and nothing else.
    assert_eq!(&CORE_MIGRATIONS[..], &CORE_AT_0_13[..]);

    // Additive: four tables and one index, nothing else.
    let made = statements("0011_sharing.sql");
    assert_eq!(made.len(), 5, "{made:?}");
    for (statement, table) in made.iter().zip([
        "ferret_user_keys",
        "ferret_contact_books",
        "ferret_shared_rows",
        "ferret_shares",
    ]) {
        assert!(
            statement.starts_with(&format!("CREATE TABLE {table} (")),
            "{statement}"
        );
        assert!(
            statement.ends_with(") STRICT") || statement.ends_with(") STRICT, WITHOUT ROWID"),
            "{statement}"
        );
    }
    assert_eq!(
        made[4],
        "CREATE INDEX ferret_shares_recipient ON ferret_shares(recipient_id)"
    );

    let (mut conn, admin, member) = database_at_0_13();
    let kept = tables(&conn);
    for table in L2_TABLES {
        assert!(!kept.iter().any(|t| t == table), "{table} was there");
    }
    // The database holds what 0.13.x can hold: two accounts with their data,
    // and a row in every table but the frozen rows of a restore.
    for (table, rows) in [
        ("users", 2),
        ("ferret_accounts", 2),
        ("ferret_vaults", 2),
        ("ferret_items", 7),
        ("ferret_checkpoints", 2),
        ("ferret_unlock_methods", 6),
        ("ferret_devices", 2),
        ("ferret_refresh", 3),
        ("ferret_access", 2),
        ("ferret_unlock_policy", 1),
        ("ferret_sessions", 6),
        ("ferret_registrations", 2),
        ("ferret_account_events", 5),
        ("invites", 2),
        ("user_emails", 2),
        ("sign_in_codes", 1),
    ] {
        assert_eq!(rows_in(&conn, table), rows, "{table}");
    }
    for table in &kept {
        if table != "ferret_restore_rows" {
            assert!(rows_in(&conn, table) > 0, "{table} has no row");
        }
    }
    let before = dump_rows(&conn, &kept);
    let schema_before = dump_schema(&conn);
    let recorded_before = recorded(&conn);

    let applied = apply_migrations(&mut conn).expect("the upgrade applies over data");
    assert_eq!(applied, ["0011_sharing.sql"], "only 0011");
    let after = recorded(&conn);
    assert_eq!(&after[..recorded_before.len()], &recorded_before[..]);
    assert_eq!(&after[recorded_before.len()..], ["0011_sharing.sql"]);

    // Every row of every table that was there is as it was, in every column,
    // and the new tables are empty.
    assert_eq!(before, dump_rows(&conn, &kept), "every 0.13.x row kept");
    for table in L2_TABLES {
        assert_eq!(rows_in(&conn, table), 0, "{table}");
    }
    // The schema of every table and index that was there is the same; the
    // result is the schema of a fresh database of this build; nothing points
    // nowhere, and the file is whole.
    let schema_after = dump_schema(&conn);
    for entry in schema_before.split("\n\n") {
        assert!(schema_after.contains(entry), "changed: {entry}");
    }
    let mut fresh = empty_database();
    apply_migrations(&mut fresh).expect("a fresh database");
    assert_eq!(schema_after, dump_schema(&fresh));
    let dangling: i64 = conn
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .expect("foreign keys");
    assert_eq!(dangling, 0);
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("integrity");
    assert_eq!(integrity, "ok");

    // Both accounts are as they were: the administrator and the PIN rule, the
    // devices with their tokens, the pending invitation and the registration
    // started from it.
    let role: String = conn
        .query_row(
            "SELECT role FROM users WHERE id = ?1",
            [admin.user_id],
            |r| r.get(0),
        )
        .expect("the administrator");
    assert_eq!(role, "admin");
    let rule: (i64, i64, i64) = conn
        .query_row(
            "SELECT pin_allowed, pin_after_restart, pin_min_length FROM ferret_unlock_policy",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("the rule");
    assert_eq!(rule, (1, 0, 8));
    let live_devices: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM ferret_devices WHERE revoked_at IS NULL",
            [],
            |r| r.get(0),
        )
        .expect("devices");
    assert_eq!(live_devices, 2, "no device was signed out");
    let pending: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM invites WHERE token_hash = ?1 AND used_at IS NULL \
             AND revoked_at IS NULL",
            [PENDING_INVITE.as_slice()],
            |r| r.get(0),
        )
        .expect("the pending invitation");
    assert_eq!(pending, 1);
    let waiting: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM ferret_registrations WHERE invite_hash = ?1",
            [PENDING_INVITE.as_slice()],
            |r| r.get(0),
        )
        .expect("the registration");
    assert_eq!(waiting, 1);
    let used_by: Option<i64> = conn
        .query_row(
            "SELECT used_by FROM invites WHERE token_hash = ?1",
            [USED_INVITE.as_slice()],
            |r| r.get(0),
        )
        .expect("the used invitation");
    assert_eq!(used_by, Some(member.user_id));

    // The upgraded accounts take sharing at once: their keys, a book, a share
    // from the administrator to the second account, and its signature.
    let a = admin.account_id.as_bytes().as_slice();
    let m = member.account_id.as_bytes().as_slice();
    insert_keys(&conn, a, 1, KEY_LENGTHS).expect("the administrator's keys");
    insert_keys(&conn, m, 1, KEY_LENGTHS).expect("the second account's keys");
    insert_book(&conn, a, 1, 400).expect("a book");
    ShareRow::new(1, a, 1, m)
        .insert(&conn)
        .expect("a share of the administrator's item");
    insert_signed_row(&conn, a, &id16(0x10, 1), 1, 0).expect("its signature");
}

#[test]
fn schema_after_l2_matches_the_frozen_schema() {
    let mut conn = empty_database();
    apply_migrations(&mut conn).expect("migrations apply");
    let actual = format!("{GOLDEN_HEADER}\n{}", dump_schema(&conn));
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schema");
    let path = dir.join("l2.sql");
    if std::env::var("FERRET_UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(&path, &actual).expect("write the frozen schema");
        return;
    }
    let frozen = std::fs::read_to_string(&path)
        .expect("tests/fixtures/schema/l2.sql")
        .replace('\r', "");
    let first_difference = frozen
        .lines()
        .zip(actual.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| frozen.lines().count().min(actual.lines().count()))
        + 1;
    assert!(
        frozen == actual,
        "the schema is not the frozen one. A change of the schema needs a migration and a new \
         frozen file (FERRET_UPDATE_GOLDEN=1); the first difference is at line {first_difference}"
    );

    // Against the schema of 0.13.x: every entry is still there, the same, and
    // only the four tables and their index are new.
    let l1 = std::fs::read_to_string(dir.join("l1.sql"))
        .expect("tests/fixtures/schema/l1.sql")
        .replace('\r', "");
    let old = golden_entries(&l1);
    let new = golden_entries(&frozen);
    assert!(old.len() > 20, "the entries of l1.sql were found");
    for entry in &old {
        assert!(new.contains(entry), "changed or gone: {entry}");
    }
    let mut added: Vec<String> = new
        .iter()
        .filter(|entry| !old.contains(entry))
        .map(|entry| entry.lines().next().unwrap_or_default().to_string())
        .collect();
    added.sort();
    let mut expected: Vec<String> = L2_TABLES
        .iter()
        .map(|t| format!("table {t}"))
        .chain(L2_INDEXES.iter().map(|i| format!("index {i}")))
        .collect();
    expected.sort();
    assert_eq!(added, expected);
    for needle in [
        "key_generation INTEGER NOT NULL CHECK(key_generation BETWEEN 1 AND 4294967295)",
        "keys_wrap BLOB NOT NULL CHECK(length(keys_wrap) = 104)",
        "blob BLOB NOT NULL CHECK(length(blob) BETWEEN 1 AND 65536)",
        "ik_commit BLOB NOT NULL CHECK(length(ik_commit) = 32)",
        "rekey_due INTEGER NOT NULL DEFAULT 0 CHECK(rekey_due IN (0, 1))",
        "ik_seal BLOB NOT NULL CHECK(length(ik_seal) = 80)",
        "item_id <> x'00000000000000000000000000000000'",
        "CHECK(recipient_id <> sharer_id)",
        "UNIQUE (sharer_id, item_id, recipient_id)",
        "REFERENCES ferret_accounts ON DELETE CASCADE",
        "CREATE INDEX ferret_shares_recipient ON ferret_shares(recipient_id)",
    ] {
        assert!(frozen.contains(needle), "{needle}");
    }
    // Every new table is STRICT, and SQLite keeps indexes of its own for the
    // keys (the signed rows are their own key, WITHOUT ROWID).
    for table in L2_TABLES {
        let strict: i64 = conn
            .query_row(
                "SELECT strict FROM pragma_table_list WHERE name = ?1",
                [table],
                |r| r.get(0),
            )
            .expect("the table");
        assert_eq!(strict, 1, "{table} is STRICT");
    }
    let auto = |table: &str| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' \
             AND tbl_name = ?1 AND name LIKE 'sqlite_autoindex_%'",
            [table],
            |r| r.get(0),
        )
        .expect("count")
    };
    assert_eq!(auto("ferret_shares"), 2, "the primary key and the UNIQUE");
    assert_eq!(auto("ferret_user_keys"), 1, "the primary key");
    assert_eq!(auto("ferret_contact_books"), 1, "the primary key");
    assert_eq!(auto("ferret_shared_rows"), 0, "WITHOUT ROWID");

    // The reads of the sharing routes use an index: the inbox of a
    // recipient, the shares of one item, and the count of one sharer's.
    let plan = |sql: &str| -> String {
        conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("prepare")
            .query_map([], |r| r.get::<_, String>(3))
            .expect("query")
            .map(|r| r.expect("row"))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let one = "x'01010101010101010101010101010101'";
    for (sql, index) in [
        (
            format!("SELECT share_id FROM ferret_shares WHERE recipient_id = {one}"),
            "ferret_shares_recipient",
        ),
        (
            format!(
                "SELECT share_id FROM ferret_shares WHERE sharer_id = {one} AND item_id = {one}"
            ),
            "sqlite_autoindex_ferret_shares_2",
        ),
        (
            format!("SELECT COUNT(*) FROM ferret_shares WHERE sharer_id = {one}"),
            "sqlite_autoindex_ferret_shares_2",
        ),
    ] {
        let steps = plan(&sql);
        assert!(steps.contains(index), "{sql}: {steps}");
    }
}

#[test]
fn a_0_13_build_refuses_a_database_with_0011() {
    // A database made by this build.
    let mut conn = empty_database();
    apply_migrations(&mut conn).expect("migrations apply");
    let before = dump_schema(&conn);
    let recorded_before = recorded(&conn);

    // A build of 0.13.x does not know 0011, says no and changes nothing.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_L1).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
    assert_eq!(dump_schema(&conn), before, "nothing was changed");
    assert_eq!(recorded(&conn), recorded_before, "nothing was recorded");
    // Nor does 0.12.x.
    let refused = apply_migrations_with(&mut conn, &BUILD_AT_U3).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );

    // A control: the same build goes on with a database that has only what it
    // knows, and this build adds 0011 to it.
    let (mut old, _, _) = database_at_0_13();
    assert!(
        apply_migrations_with(&mut old, &BUILD_AT_L1)
            .expect("the same build")
            .is_empty()
    );
    let kept = tables(&old);
    let rows_before = dump_rows(&old, &kept);
    assert_eq!(
        apply_migrations(&mut old).expect("this build"),
        ["0011_sharing.sql"]
    );
    // Once it has it, 0.13.x says no to that database as well, even with the
    // sharing tables empty, and leaves the data as it is.
    let schema_before = dump_schema(&old);
    let refused = apply_migrations_with(&mut old, &BUILD_AT_L1).expect_err("a newer schema");
    assert!(
        matches!(refused, MigrationError::NewerSchema { .. }),
        "{refused}"
    );
    assert_eq!(dump_rows(&old, &kept), rows_before);
    assert_eq!(dump_schema(&old), schema_before);
}

#[test]
fn shares_refuse_self_sharing_the_manifest_id_and_a_duplicate() {
    let mut conn = migrated();
    let a = add_account(&mut conn, 1, NOW);
    let b = add_account(&mut conn, 2, NOW);
    let c = add_account(&mut conn, 3, NOW);
    let (a, b, c) = (
        a.account_id.as_bytes().to_vec(),
        b.account_id.as_bytes().to_vec(),
        c.account_id.as_bytes().to_vec(),
    );
    ShareRow::new(1, &a, 1, &b).insert(&conn).expect("a share");
    // The same item to another recipient, another item to the same one, and
    // the other way round: all fine.
    ShareRow::new(2, &a, 1, &c).insert(&conn).expect("to c");
    ShareRow::new(3, &a, 2, &b).insert(&conn).expect("item 2");
    ShareRow::new(4, &b, 1, &a).insert(&conn).expect("b to a");

    let refused = |row: &ShareRow, why: &str| {
        assert!(row.insert(&conn).is_err(), "{why}");
    };
    // Self-sharing.
    refused(&ShareRow::new(10, &a, 3, &a), "a share to the sharer");
    // The manifest, never an item that can be shared.
    let mut manifest = ShareRow::new(11, &a, 0, &b);
    manifest.item = MANIFEST_ID.to_vec();
    refused(&manifest, "the manifest's zero id");
    // A second share of the same item to the same recipient, under a new id.
    refused(&ShareRow::new(12, &a, 1, &b), "a duplicate share");
    // The same share id again.
    refused(&ShareRow::new(1, &a, 5, &c), "a share id that is taken");
    // Accounts that do not exist.
    refused(
        &ShareRow::new(13, &a, 6, &id16(0xa0, 99)),
        "an unknown recipient",
    );
    refused(
        &ShareRow::new(14, &id16(0xa0, 99), 6, &a),
        "an unknown sharer",
    );

    // Lengths and numbers.
    let with = |change: &dyn Fn(&mut ShareRow)| {
        let mut row = ShareRow::new(20, &a, 7, &c);
        change(&mut row);
        row
    };
    refused(
        &with(&|r| r.ik_seal = vec![0x8a; 79]),
        "ik_seal of 79 bytes",
    );
    refused(
        &with(&|r| r.ik_seal = vec![0x8a; 81]),
        "ik_seal of 81 bytes",
    );
    refused(&with(&|r| r.grant_sig = vec![0x8b; 63]), "grant_sig of 63");
    refused(&with(&|r| r.grant_sig = vec![0x8b; 65]), "grant_sig of 65");
    refused(&with(&|r| r.share_id = vec![1; 15]), "share_id of 15");
    refused(&with(&|r| r.item = vec![1; 17]), "item_id of 17");
    refused(&with(&|r| r.key_generation = 0), "key_generation 0");
    refused(
        &with(&|r| r.key_generation = 4_294_967_296),
        "key_generation 2^32",
    );
    refused(&with(&|r| r.paused_at = Some(-1)), "a negative pause");
    with(&|r| r.key_generation = 4_294_967_295)
        .insert(&conn)
        .expect("key_generation 2^32 - 1");
    let mut paused = ShareRow::new(21, &a, 8, &c);
    paused.paused_at = Some(NOW);
    paused.insert(&conn).expect("a paused share");
    assert!(
        conn.execute(
            "INSERT INTO ferret_shares \
             (share_id, sharer_id, item_id, recipient_id, key_generation, ik_seal, grant_sig, \
              created_at) \
             VALUES (?1, ?2, ?3, ?4, 'one', ?5, ?6, ?7)",
            params![
                id16(0x5e, 30).as_slice(),
                a,
                id16(0x10, 30).as_slice(),
                c,
                vec![0x8a_u8; 80],
                vec![0x8b_u8; 64],
                NOW
            ],
        )
        .is_err(),
        "a generation as text (STRICT)"
    );
    assert_eq!(rows_in(&conn, "ferret_shares"), 6);
}

#[test]
fn user_keys_books_and_signed_rows_check_their_values() {
    let mut conn = migrated();
    let a = add_account(&mut conn, 1, NOW);
    let b = add_account(&mut conn, 2, NOW);
    let a = a.account_id.as_bytes().to_vec();
    let b = b.account_id.as_bytes().to_vec();

    // User keys: one row per account, every length exact, a generation of 1
    // to 2^32 - 1.
    for (lengths, why) in [
        ((31, 32, 64, 104), "sign_public of 31"),
        ((32, 33, 64, 104), "seal_public of 33"),
        ((32, 32, 63, 104), "self_sig of 63"),
        ((32, 32, 64, 103), "keys_wrap of 103"),
        ((32, 32, 64, 105), "keys_wrap of 105"),
    ] {
        assert!(insert_keys(&conn, &a, 1, lengths).is_err(), "{why}");
    }
    assert!(
        insert_keys(&conn, &a, 0, KEY_LENGTHS).is_err(),
        "generation 0"
    );
    assert!(
        insert_keys(&conn, &a, 4_294_967_296, KEY_LENGTHS).is_err(),
        "generation 2^32"
    );
    assert!(
        insert_keys(&conn, &id16(0xa0, 99), 1, KEY_LENGTHS).is_err(),
        "no such account"
    );
    insert_keys(&conn, &a, 4_294_967_295, KEY_LENGTHS).expect("generation 2^32 - 1");
    assert!(
        insert_keys(&conn, &a, 1, KEY_LENGTHS).is_err(),
        "one row per account"
    );
    insert_keys(&conn, &b, 1, KEY_LENGTHS).expect("the other account's");
    assert!(
        conn.execute(
            "UPDATE ferret_user_keys SET vk_epoch = 0 WHERE account_id = ?1",
            [&b],
        )
        .is_err(),
        "vk_epoch 0"
    );

    // The contact book: a revision of at least 1, a blob of 1 to 65 536 bytes.
    assert!(insert_book(&conn, &a, 0, 100).is_err(), "rev 0");
    assert!(insert_book(&conn, &a, 1, 0).is_err(), "an empty blob");
    assert!(insert_book(&conn, &a, 1, 65_537).is_err(), "65 537 bytes");
    insert_book(&conn, &a, 1, 65_536).expect("65 536 bytes");
    assert!(
        insert_book(&conn, &a, 2, 10).is_err(),
        "one book per account"
    );
    assert!(
        insert_book(&conn, &id16(0xa0, 99), 1, 10).is_err(),
        "no such account"
    );

    // The signature of a shared row: one per sharer and item, never the
    // manifest, a revision of at least 1, `rekey_due` a flag.
    let item = id16(0x10, 1);
    assert!(
        insert_signed_row(&conn, &a, &MANIFEST_ID, 1, 0).is_err(),
        "the manifest"
    );
    assert!(insert_signed_row(&conn, &a, &item, 0, 0).is_err(), "rev 0");
    assert!(
        insert_signed_row(&conn, &a, &item, 1, 2).is_err(),
        "rekey_due 2"
    );
    assert!(
        insert_signed_row(&conn, &id16(0xa0, 99), &item, 1, 0).is_err(),
        "no such account"
    );
    insert_signed_row(&conn, &a, &item, 3, 1).expect("a signature");
    assert!(
        insert_signed_row(&conn, &a, &item, 4, 0).is_err(),
        "one per sharer and item"
    );
    conn.execute(
        "INSERT INTO ferret_shared_rows \
         (sharer_id, item_id, rev, key_generation, ik_commit, row_sig) \
         VALUES (?1, ?2, 1, 1, ?3, ?4)",
        params![
            b,
            item.as_slice(),
            [0x7c_u8; 32].as_slice(),
            [0x7d_u8; 64].as_slice()
        ],
    )
    .expect("the same item id in another vault, rekey_due left out");
    for (set, why) in [
        ("ik_commit = x'00'", "ik_commit of 1 byte"),
        ("row_sig = zeroblob(63)", "row_sig of 63 bytes"),
        ("key_generation = 0", "key_generation 0"),
    ] {
        assert!(
            conn.execute(
                &format!("UPDATE ferret_shared_rows SET {set} WHERE sharer_id = ?1"),
                [&a]
            )
            .is_err(),
            "{why}"
        );
    }
    let due: i64 = conn
        .query_row(
            "SELECT rekey_due FROM ferret_shared_rows WHERE sharer_id = ?1",
            [&b],
            |r| r.get(0),
        )
        .expect("the row");
    assert_eq!(due, 0, "rekey_due starts at 0");
}

#[test]
fn deleting_either_account_removes_its_shares_keys_and_book() {
    let mut conn = migrated();
    let a = add_account(&mut conn, 1, NOW);
    let b = add_account(&mut conn, 2, NOW);
    let c = add_account(&mut conn, 3, NOW);
    let (ai, bi, ci) = (
        a.account_id.as_bytes().to_vec(),
        b.account_id.as_bytes().to_vec(),
        c.account_id.as_bytes().to_vec(),
    );
    for account in [&ai, &bi, &ci] {
        insert_keys(&conn, account, 1, KEY_LENGTHS).expect("keys");
        insert_book(&conn, account, 1, 300).expect("a book");
    }
    // a shares item 1 with b and c; b shares item 2 with a and c; c shares
    // item 3 with a.
    for (n, sharer, item, recipient) in [
        (1_u8, &ai, 1_u8, &bi),
        (2, &ai, 1, &ci),
        (3, &bi, 2, &ai),
        (4, &bi, 2, &ci),
        (5, &ci, 3, &ai),
    ] {
        ShareRow::new(n, sharer, item, recipient)
            .insert(&conn)
            .expect("a share");
    }
    insert_signed_row(&conn, &ai, &id16(0x10, 1), 1, 0).expect("a's row");
    insert_signed_row(&conn, &bi, &id16(0x10, 2), 1, 0).expect("b's row");
    insert_signed_row(&conn, &ci, &id16(0x10, 3), 1, 0).expect("c's row");

    // b received a share and made two; it goes, by the kit's way to delete a
    // user.
    let result = vole_kit::db::users::delete_user(&mut conn, b.user_id).expect("delete");
    assert!(result.is_ok(), "b could not be deleted");
    for (table, column) in [
        ("ferret_user_keys", "account_id"),
        ("ferret_contact_books", "account_id"),
        ("ferret_shared_rows", "sharer_id"),
        ("ferret_shares", "sharer_id"),
        ("ferret_shares", "recipient_id"),
    ] {
        assert_eq!(count(&conn, table, column, &bi), 0, "{table} {column}");
    }
    // What a and c hold of their own stays: their keys, books and signatures,
    // and the shares between them.
    for account in [&ai, &ci] {
        assert_eq!(count(&conn, "ferret_user_keys", "account_id", account), 1);
        assert_eq!(
            count(&conn, "ferret_contact_books", "account_id", account),
            1
        );
        assert_eq!(count(&conn, "ferret_shared_rows", "sharer_id", account), 1);
    }
    assert_eq!(rows_in(&conn, "ferret_shares"), 2, "a to c and c to a");

    // Now a, the sharer of one of them and the recipient of the other: both go
    // with it.
    let result = vole_kit::db::users::delete_user(&mut conn, a.user_id).expect("delete");
    assert!(result.is_ok(), "a could not be deleted");
    assert_eq!(rows_in(&conn, "ferret_shares"), 0);
    assert_eq!(rows_in(&conn, "ferret_user_keys"), 1);
    assert_eq!(rows_in(&conn, "ferret_contact_books"), 1);
    assert_eq!(rows_in(&conn, "ferret_shared_rows"), 1);
    assert_eq!(count(&conn, "ferret_user_keys", "account_id", &ci), 1);
    let dangling: i64 = conn
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })
        .expect("foreign keys");
    assert_eq!(dangling, 0);
}
