//! The commands of `ferret` that are not "run the server".
//!
//! * `ferret restore-epoch bump --yes [--at-least <n>] [--data-dir <dir>]` raises
//!   the restore epoch of every vault in the database of the data directory, so
//!   that every client that remembers a lower one sees that the server was
//!   restored (Spec: Fase 1 § 8.6), and ends every session, pending sign-in
//!   code and pending invitation the restored data holds, signs out every
//!   device with tokens, pauses every share and writes `server_restored` to
//!   the log of every account (Spec: Fase 1 § 7.6 and § 11). It prints how
//!   many devices, invitations, shares and accounts that was.
//! * `ferret backup create|list [--data-dir <dir>]` and `ferret backup verify
//!   <set>`: make, list and check backup sets. They change nothing that exists,
//!   so they need no `--yes`. `backup create` needs the server to be stopped
//!   (it takes the lock of the data directory); the server makes its own sets
//!   while it runs.
//! * `ferret backup restore --from <set> --yes [--at-least <n>]` and `ferret
//!   backup restore --abort --yes`: put a set back, or undo a restore that did
//!   not finish.
//! * `ferret sign-in-code issue --email <e> --yes`: make a one-time sign-in code
//!   while the server runs, for an administrator who has forgotten the master
//!   password.
//!
//! The commands that change something have guards:
//!
//! * `restore-epoch bump`, `backup restore`, `backup restore --abort` and
//!   `sign-in-code issue` do nothing without `--yes`, which works without a
//!   terminal (`docker compose run --rm ferret restore-epoch bump --yes`);
//! * `restore-epoch bump` needs a database that all the migrations of this build
//!   have run on, and never makes one;
//! * `restore-epoch bump` and `backup create` refuse while a restore is in
//!   progress ([`restore::refuse_if_in_progress`]);
//! * `restore-epoch bump`, `backup restore` and `backup restore --abort` take
//!   the lock of the data directory (`data_lock`), which the server holds for as
//!   long as it runs, so they refuse while a server uses the same directory.
//!   `--data-dir` falls back to `FERRET_DATA_DIR`, so a command run inside the
//!   container of a live server would otherwise reach the live data;
//! * `restore-epoch bump` and `backup restore` raise the restore epoch with the
//!   same rule: `max(stored + 1, now, --at-least)` ([`reconcile::bump`]), and in
//!   the same transaction end every session, hand-over, pending sign-in state,
//!   pending registration, pending sign-in code and pending invitation, delete
//!   every device token and revoke every device that had tokens, raise every
//!   user's `session_version`, pause every share and write `server_restored`
//!   to the log of every account (`end_everything_after_restore`, run by
//!   `reconcile::bump_in`): whatever way the old data came back, nothing that
//!   was live in it is live after the bump, and no share is served again
//!   until its sharer re-keys the item. Both commands say how many devices
//!   they signed out, how many invitations they revoked, how many shares they
//!   paused and how many accounts got the event.
//!
//! No listener is started and no URL setting is read.
//!
//! [`parse`] looks only at the first word after the program name. A command
//! line that does not start with a command is the server's own and is left to
//! [`crate::config::Config`], so the server flags and their `FERRET_`
//! environment variables stay in one place.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::admin::codes;
use crate::backup::{BackupConfig, restore, set};
use crate::data_lock;
use crate::error::StartError;
use crate::product::DB_FILE;
use crate::vault::reconcile;
use crate::wire::MAX_JSON_INT;

/// A command that is not the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Raise the restore epoch of the database in `data_dir`, and end what was
    /// live in it (sessions, pending sign-in codes and the like).
    RestoreEpochBump {
        /// The data directory that holds the database.
        data_dir: PathBuf,
        /// Whether `--yes` was given: the command changes the database and
        /// does nothing without it.
        confirmed: bool,
        /// The lowest epoch the vaults may get (`--at-least`).
        at_least: Option<u64>,
    },
    /// Make a backup set now.
    BackupCreate {
        /// The data directory that holds the database.
        data_dir: PathBuf,
    },
    /// List the backup sets.
    BackupList {
        /// The data directory (the folder of the sets is under it unless
        /// `FERRET_BACKUP_DIR` says otherwise).
        data_dir: PathBuf,
    },
    /// Check a backup set.
    BackupVerify {
        /// The folder of the set.
        set: PathBuf,
    },
    /// Put a backup set back.
    BackupRestore {
        /// The data directory to restore into.
        data_dir: PathBuf,
        /// The folder of the set.
        from: PathBuf,
        /// Whether `--yes` was given.
        confirmed: bool,
        /// The lowest epoch the vaults may get (`--at-least`).
        at_least: Option<u64>,
    },
    /// Undo a restore that did not finish.
    BackupAbort {
        /// The data directory the restore was started in.
        data_dir: PathBuf,
        /// Whether `--yes` was given.
        confirmed: bool,
    },
    /// Make a one-time sign-in code for a user.
    SignInCodeIssue {
        /// The data directory that holds the database.
        data_dir: PathBuf,
        /// The user's email address.
        email: String,
        /// Whether `--yes` was given.
        confirmed: bool,
    },
}

/// The words that start a command.
const COMMANDS: &[&str] = &["restore-epoch", "backup", "sign-in-code"];

/// How long the command waits for a write lock inside the database.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(name = "ferret", about = "Faithful Ferret server commands")]
struct Cli {
    #[command(subcommand)]
    command: Top,
}

#[derive(Subcommand)]
enum Top {
    /// The restore epoch tells clients that the server was restored.
    RestoreEpoch {
        #[command(subcommand)]
        action: RestoreEpochAction,
    },
    /// Backup sets of the database and the secret files.
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// One-time sign-in codes.
    SignInCode {
        #[command(subcommand)]
        action: SignInCodeAction,
    },
}

#[derive(Subcommand)]
enum RestoreEpochAction {
    /// Raise the restore epoch of every vault. Stop the server first.
    Bump {
        /// Directory that holds the database.
        #[arg(long, env = "FERRET_DATA_DIR", default_value = "./data")]
        data_dir: PathBuf,
        /// Yes, change the database. Without it nothing is changed.
        #[arg(long)]
        yes: bool,
        /// The lowest epoch the vaults may get.
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=MAX_JSON_INT))]
        at_least: Option<u64>,
    },
}

#[derive(Subcommand)]
enum BackupAction {
    /// Make a backup set now.
    Create {
        /// Directory that holds the database.
        #[arg(long, env = "FERRET_DATA_DIR", default_value = "./data")]
        data_dir: PathBuf,
    },
    /// List the backup sets.
    List {
        /// Directory that holds the database.
        #[arg(long, env = "FERRET_DATA_DIR", default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Check a backup set against its manifest.
    Verify {
        /// The folder of the set.
        set: PathBuf,
    },
    /// Put a backup set back, or (with `--abort`) undo a restore that did not
    /// finish. Stop the server first.
    Restore {
        /// Directory to restore into.
        #[arg(long, env = "FERRET_DATA_DIR", default_value = "./data")]
        data_dir: PathBuf,
        /// The folder of the set to put back.
        #[arg(long, required_unless_present = "abort", conflicts_with = "abort")]
        from: Option<PathBuf>,
        /// Undo a restore that did not finish.
        #[arg(long, conflicts_with = "at_least")]
        abort: bool,
        /// Yes, change the data directory. Without it nothing is changed.
        #[arg(long)]
        yes: bool,
        /// The lowest epoch the vaults may get.
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=MAX_JSON_INT))]
        at_least: Option<u64>,
    },
}

#[derive(Subcommand)]
enum SignInCodeAction {
    /// Make a one-time sign-in code for a user, good for 24 hours and one use.
    Issue {
        /// Directory that holds the database.
        #[arg(long, env = "FERRET_DATA_DIR", default_value = "./data")]
        data_dir: PathBuf,
        /// The email address of the user.
        #[arg(long)]
        email: String,
        /// Yes, make the code. Without it nothing is made.
        #[arg(long)]
        yes: bool,
    },
}

/// Reads a command line (program name first).
///
/// `None` means that this is not a command and the server starts as usual. A
/// command that is spelled wrong, or has a flag it does not know, is
/// `Some(Err(..))`; so is `--help` of a command (clap's error prints the help
/// text).
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Result<Command, clap::Error>> {
    let args: Vec<OsString> = args.into_iter().collect();
    let first = args.get(1)?.to_str()?;
    if !COMMANDS.contains(&first) {
        return None;
    }
    Some(Cli::try_parse_from(&args).map(|cli| match cli.command {
        Top::RestoreEpoch {
            action:
                RestoreEpochAction::Bump {
                    data_dir,
                    yes,
                    at_least,
                },
        } => Command::RestoreEpochBump {
            data_dir,
            confirmed: yes,
            at_least,
        },
        Top::Backup { action } => match action {
            BackupAction::Create { data_dir } => Command::BackupCreate { data_dir },
            BackupAction::List { data_dir } => Command::BackupList { data_dir },
            BackupAction::Verify { set } => Command::BackupVerify { set },
            BackupAction::Restore {
                data_dir,
                from,
                abort,
                yes,
                at_least,
            } => match (abort, from) {
                (false, Some(from)) => Command::BackupRestore {
                    data_dir,
                    from,
                    confirmed: yes,
                    at_least,
                },
                // clap has made sure that `--abort` or `--from` is there, and
                // that they are not both.
                _ => Command::BackupAbort {
                    data_dir,
                    confirmed: yes,
                },
            },
        },
        Top::SignInCode {
            action:
                SignInCodeAction::Issue {
                    data_dir,
                    email,
                    yes,
                },
        } => Command::SignInCodeIssue {
            data_dir,
            email,
            confirmed: yes,
        },
    }))
}

/// Runs a command and returns the line to print.
pub fn run(cmd: Command) -> Result<String, StartError> {
    match cmd {
        Command::RestoreEpochBump {
            data_dir,
            confirmed,
            at_least,
        } => bump_restore_epoch(&data_dir, confirmed, at_least),
        Command::BackupCreate { data_dir } => backup_create(&data_dir),
        Command::BackupList { data_dir } => backup_list(&data_dir),
        Command::BackupVerify { set } => backup_verify(&set),
        Command::BackupRestore {
            data_dir,
            from,
            confirmed,
            at_least,
        } => {
            require_yes("backup restore changes the data directory", confirmed)?;
            let report = restore::restore(&data_dir, &from, at_least, now_unix()?)
                .map_err(|error| restore_failed(&data_dir, error))?;
            let mut said = format!(
                "restored {} vault{}: restore epoch is now {}, {} session{} ended, {} device{} signed \
                 out, {} invitation{} revoked, {} share{} paused, the restore is in the log of {} \
                 account{}, the files that were there are in {}",
                report.vaults,
                plural(report.vaults),
                report.restore_epoch,
                report.sessions_ended,
                plural(report.sessions_ended),
                report.devices_revoked,
                plural(report.devices_revoked),
                report.invites_revoked,
                plural(report.invites_revoked),
                report.shares_paused,
                plural(report.shares_paused),
                report.accounts_logged,
                plural(report.accounts_logged),
                report.moved_aside.display()
            );
            if report.seen_epoch_unknown {
                said.push_str(
                    "\nwarning: the restore epoch of the data that was there could not be read \
                     (no database, or a broken one). If clients may have seen a higher restore \
                     epoch than this one (after an --at-least, or a clock that ran ahead), run \
                     `ferret restore-epoch bump --yes --at-least <n>` above it before you start \
                     the server",
                );
            }
            Ok(said)
        }
        Command::BackupAbort {
            data_dir,
            confirmed,
        } => {
            require_yes(
                "backup restore --abort changes the data directory",
                confirmed,
            )?;
            restore::abort(&data_dir)?;
            Ok("the restore was undone: the old files are back".to_string())
        }
        Command::SignInCodeIssue {
            data_dir,
            email,
            confirmed,
        } => {
            require_yes("sign-in-code issue makes a code in the database", confirmed)?;
            let issued = codes::issue_sign_in_code(&data_dir, &email, now_unix()?)?;
            Ok(format!(
                "sign-in code for {email}: {}\ngood for one use until {} UTC; a newer code \
                 replaces it",
                issued.code(),
                issued.expires_at()
            ))
        }
    }
}

/// The error of a restore, with what it left: with the marker there the restore
/// is half done and the server does not start; without it the data directory
/// is as it was. An error that already names `--abort` says what to do, so the
/// hint to run the same command again is left out then.
fn restore_failed(data_dir: &Path, error: crate::backup::BackupError) -> StartError {
    let message = error.to_string();
    let left = if restore::refuse_if_in_progress(data_dir).is_err() {
        restore_left(&message)
    } else {
        "the data directory was not changed"
    };
    format!("{message}; {left}").into()
}

/// What to say about a restore that is not finished, after an error with this
/// text.
fn restore_left(message: &str) -> &'static str {
    if message.contains("--abort") {
        "the restore is not finished and the server will not start"
    } else {
        "the restore is not finished and the server will not start: run the same command again \
         to finish it, or `ferret backup restore --abort --yes` to put the old files back"
    }
}

fn plural(n: u64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// The guard of every command that changes something: nothing without `--yes`.
fn require_yes(what: &str, confirmed: bool) -> Result<(), StartError> {
    if confirmed {
        Ok(())
    } else {
        Err(format!("{what}: pass --yes to go on").into())
    }
}

/// The time now, in Unix seconds.
fn now_unix() -> Result<i64, StartError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or_else(|| "the system clock is not set".into())
}

/// Opens the database of `data_dir` for a command that reads or changes it: it
/// must be there and have every migration of this build, and none is made.
pub(crate) fn open_migrated(data_dir: &Path) -> Result<Connection, StartError> {
    let db_path = data_dir.join(DB_FILE);
    if !db_path.is_file() {
        return Err(format!(
            "there is no database ({DB_FILE}) in {}: check --data-dir or FERRET_DATA_DIR",
            data_dir.display()
        )
        .into());
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("can't open the database {}: {e}", db_path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    require_migrated(&conn)?;
    Ok(conn)
}

/// `ferret restore-epoch bump`: the guards in the order that leaves the data
/// untouched on every refusal.
fn bump_restore_epoch(
    data_dir: &Path,
    confirmed: bool,
    at_least: Option<u64>,
) -> Result<String, StartError> {
    require_yes(
        "restore-epoch bump changes the database in the data directory",
        confirmed,
    )?;
    restore::refuse_if_in_progress(data_dir)?;
    if !data_dir.join(DB_FILE).is_file() {
        return Err(format!(
            "there is no database ({DB_FILE}) in {}: check --data-dir or FERRET_DATA_DIR",
            data_dir.display()
        )
        .into());
    }
    bump_under_lock(data_dir, at_least)
}

/// The part of `restore-epoch bump` that runs under the lock of the data
/// directory. The marker is checked again once the lock is held: a restore that
/// took the lock and wrote the marker after the first check, and then died,
/// leaves a half-restored directory that must not be bumped.
fn bump_under_lock(data_dir: &Path, at_least: Option<u64>) -> Result<String, StartError> {
    // Held until the function returns. Taken before the database is opened, so
    // a live server is never touched.
    let _lock = data_lock::acquire_existing(data_dir)?;
    restore::refuse_if_in_progress(data_dir)?;

    let mut conn = open_migrated(data_dir)?;
    let now = now_unix()?;
    // The bump is what says "this server was restored", by hand (a copy of the
    // data directory put back), by a snapshot of the volume, or by going back
    // to the copy from before a migration. The data that came back holds the
    // sessions, sign-in codes and device tokens that were live when it was
    // copied, so the bump ends them (and signs the devices out) in its own
    // transaction, as `backup restore` does.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let bumped = reconcile::bump_in(&tx, at_least, now)?;
    tx.commit()?;
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let swept = bumped.swept;
    let (sessions, codes, invites, devices, paused, logged) = (
        count(swept.sessions),
        count(swept.sign_in_codes),
        count(swept.invites),
        count(swept.devices),
        count(swept.shares_paused),
        count(swept.logged),
    );
    Ok(format!(
        "restore epoch is now {} ({} vault{} raised); {} session{} ended, {} sign-in code{} \
         revoked, {} invitation{} revoked, {} device{} signed out, {} share{} paused; the restore \
         is in the log of {} account{}",
        bumped.restore_epoch,
        bumped.vaults,
        plural(bumped.vaults),
        sessions,
        plural(sessions),
        codes,
        plural(codes),
        invites,
        plural(invites),
        devices,
        plural(devices),
        paused,
        plural(paused),
        logged,
        plural(logged)
    ))
}

/// `ferret backup create`: refuses while a restore is in progress and while a
/// server uses the data directory (the same lock as `restore-epoch bump`), so a
/// set made by hand is made from a database that no one writes to. The marker is
/// checked again once the lock is held.
fn backup_create(data_dir: &Path) -> Result<String, StartError> {
    restore::refuse_if_in_progress(data_dir)?;
    // Before the lock: the lock file is made if it is missing, and a directory
    // with no database is left as it was.
    if !data_dir.join(DB_FILE).is_file() {
        return Err(format!(
            "there is no database ({DB_FILE}) in {}: check --data-dir or FERRET_DATA_DIR",
            data_dir.display()
        )
        .into());
    }
    let _lock = data_lock::acquire_existing(data_dir)?;
    restore::refuse_if_in_progress(data_dir)?;
    let cfg = BackupConfig::from_env(data_dir)?;
    let conn = open_migrated(data_dir)?;
    let info = set::create(data_dir, &conn, &cfg, now_unix()?)?;
    Ok(format!(
        "backup set {} made ({} bytes, {})",
        info.name,
        info.bytes,
        if info.verified {
            "checked"
        } else {
            "not checked"
        }
    ))
}

/// `ferret backup list`.
fn backup_list(data_dir: &Path) -> Result<String, StartError> {
    let cfg = BackupConfig::from_env(data_dir)?;
    let sets = set::list_verified(&cfg)?;
    if sets.is_empty() {
        return Ok(format!("no backup sets in {}", cfg.dir.display()));
    }
    Ok(sets
        .iter()
        .map(|info| {
            format!(
                "{}  {} bytes  {}",
                info.name,
                info.bytes,
                if info.verified { "ok" } else { "NOT CHECKED" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The migration names this build knows: the kit's core set and ours.
fn build_migrations() -> Vec<&'static str> {
    set::build_migrations()
}

/// `ferret backup verify`.
fn backup_verify(set_dir: &Path) -> Result<String, StartError> {
    let manifest = set::verify(set_dir, &build_migrations())?;
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    Ok(format!(
        "backup set is good: format {}, {} file{}, {} vault{}",
        manifest.format,
        manifest.files.len(),
        plural(count(manifest.files.len())),
        manifest.vaults.len(),
        plural(count(manifest.vaults.len()))
    ))
}

/// The database must have every migration of this build: a directory with
/// another kind of file, or a database the server has not started on, is
/// refused.
fn require_migrated(conn: &Connection) -> Result<(), StartError> {
    let applied: Vec<String> = conn
        .prepare("SELECT name FROM schema_migrations")
        .and_then(|mut stmt| stmt.query_map([], |row| row.get(0))?.collect())
        .map_err(|_| "the database is not a migrated Faithful Ferret database")?;
    let missing: Vec<&str> = build_migrations()
        .into_iter()
        .filter(|name| !applied.iter().any(|done| done == name))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the database is missing the migrations {}: start the server once to migrate it, \
         stop it, and run this again",
        missing.join(", ")
    )
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restore that wrote its marker between the first check and the lock is
    /// still caught: the part under the lock refuses on its own, before the
    /// database is opened.
    #[test]
    fn bump_under_lock_refuses_when_the_marker_appeared_after_the_first_check() {
        let dir = std::env::temp_dir().join(format!("ferret-cli-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        std::fs::write(dir.join(crate::backup::RESTORE_MARKER), "{}").expect("the marker");

        let err = bump_under_lock(&dir, None).expect_err("refused under the lock");
        assert!(
            err.to_string().contains(crate::backup::RESTORE_MARKER),
            "{err}"
        );
        assert!(!dir.join(DB_FILE).exists(), "no database was opened");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An error that already says to use `--abort` is not followed by a hint to
    /// run the same command again, which would contradict it.
    #[test]
    fn a_refusal_that_names_abort_gets_no_second_hint() {
        let plain = restore_left("backup: the files could not be moved");
        assert!(plain.contains("run the same command again"), "{plain}");
        assert!(plain.contains("--abort"), "{plain}");

        let named = restore_left(
            "refused: the restored files are not all in the data directory: undo the restore \
             with `ferret backup restore --abort --yes`",
        );
        assert!(!named.contains("same command"), "{named}");
        assert!(named.contains("not finished"), "{named}");
    }
}
