//! The state both listeners share, and the narrow handles that parts of it are
//! handed out as.
//!
//! One [`FerretState`] is built at start-up ([`build_state`]) and cloned into
//! both routers, so the two listeners share the pool, the clock, the login
//! states and the throttles. Code that needs only a part of it takes that part
//! through `FromRef`: the vault modules see a [`VaultDb`] and never the kit's
//! `Core` or its cookie key (the session extractors of `http::extract` are the
//! one place that holds the key).

use std::sync::{Arc, RwLock};

use axum::extract::FromRef;
use axum_extra::extract::cookie::Key;
use deadpool_sqlite::Pool;
use ferret_server_auth::{Clock, InMemoryChallengeStore, PreloginPolicy, Throttle};
use rusqlite::Connection;
use vole_kit::state::Core;

use crate::accounts::invites::InviteStarts;
use crate::admin::shown_once::ShownOnce;
use crate::auth::secrets::{Secrets, load_secrets};
use crate::auth::state_store::SqliteLoginStateStore;
use crate::auth::throttle::{ChallengeLimit, InviteCheckLimit, KitThrottle, LookupLimit};
use crate::auth::tokens::DeviceAuth;
use crate::auth::{dpop, handoff, login, refresh, state_store};
use crate::config::{Config, Origins};
use crate::error::{StartError, StoreError};
use crate::http::extract::SessionAuth;
use crate::http::proxy_guard::ProxyList;
use crate::product;
use crate::vault::events::EventStreams;
use crate::vault::notify::{CAPACITY, SyncEvents};
use crate::vault::rate::{RateConfig, SyncLimits, WriteGate};
use crate::vault::retention;

/// The proof checks of signed requests, the one way a vault route reaches the
/// OPAQUE library's `authorize_signed` and `authorize_replacement`. It is
/// built only in `auth::proofs`, from this state, through `FromRef`.
pub use crate::auth::proofs::Proofs;

/// The database, as the vault modules see it: a pool and one way to use it.
#[derive(Clone)]
pub struct VaultDb {
    pool: Pool,
}

impl VaultDb {
    /// Wraps the pool.
    pub fn new(pool: Pool) -> Self {
        Self { pool }
    }

    /// Runs `f` on a pooled connection on a blocking thread. Every failure to
    /// get or use the connection is a [`StoreError`].
    pub async fn with_conn<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StoreError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.pool.get().await?;
        conn.interact(f).await?
    }
}

/// The nonces of signed requests (Spec: Fase 1 § 4.6), kept in memory: at most
/// 20 000, and the oldest goes first when the store is full. A restart forgets
/// them, so a nonce that was issued before it is refused afterwards. One store
/// for the process, shared by every handle (`Clone` shares it). With them, the
/// limit on how many nonces a session may ask for.
#[derive(Clone)]
pub struct Challenges {
    store: Arc<InMemoryChallengeStore>,
    limit: Arc<ChallengeLimit>,
}

impl Challenges {
    /// An empty store with the library's limit of 20 000 nonces, and the limit
    /// of 30 nonces per session per minute.
    pub fn new() -> Self {
        Self {
            store: Arc::new(InMemoryChallengeStore::new()),
            limit: Arc::new(ChallengeLimit::new()),
        }
    }

    /// The store, as the OPAQUE library's functions take it.
    pub fn store(&self) -> &InMemoryChallengeStore {
        &self.store
    }

    /// The limit on the nonces of one session.
    pub fn limit(&self) -> &ChallengeLimit {
        &self.limit
    }
}

impl Default for Challenges {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Challenges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Challenges([redacted])")
    }
}

pub use crate::backup::status::BackupStatus;
pub use crate::vault::rate::ImportWindows;

/// Everything the two routers share.
#[derive(Clone)]
pub struct FerretState {
    /// The kit's state: pool, cookie key, throttles of the kit's own pages.
    pub core: Core,
    /// The database, for the vault modules.
    pub vault_db: VaultDb,
    /// The configured public origins of the two listeners.
    pub origins: Origins,
    /// The only source of time: a test moves it by hand.
    pub clock: Arc<dyn Clock>,
    /// The proxies whose forwarding headers are believed.
    pub proxies: Arc<ProxyList>,
    /// The OPAQUE set-up, the pre-login secret and the key that seals login
    /// states.
    pub secrets: Arc<Secrets>,
    /// The rate limits the OPAQUE library asks.
    pub throttle: Arc<dyn Throttle>,
    /// Where sealed login states wait between the two sign-in steps.
    pub login_states: Arc<SqliteLoginStateStore>,
    /// How the made-up answers for unknown names are spread; renewed in the
    /// background from the real accounts.
    pub prelogin: Arc<RwLock<PreloginPolicy>>,
    /// Wake-ups for the event streams: vault changes and revoked sessions.
    pub events: SyncEvents,
    /// The rate limits of the write routes.
    pub limits: Arc<SyncLimits>,
    /// The queue in front of the write transactions.
    pub write_gate: WriteGate,
    /// The open event streams, counted.
    pub streams: Arc<EventStreams>,
    /// The nonces of signed requests.
    pub challenges: Challenges,
    /// The open import windows.
    pub import_windows: ImportWindows,
    /// What the scheduled backup reports.
    pub backup: BackupStatus,
    /// The device tokens: the cache of used DPoP `jti` values, the
    /// successors of the grace period and the vault origin of `htu`.
    pub device_auth: DeviceAuth,
    /// The count of registration starts per invitation (Spec: Fase 1 § 4.2,
    /// the cap on `email_taken`).
    pub invite_starts: Arc<InviteStarts>,
    /// The limit per address of `POST /api/auth/invite/check`.
    pub invite_checks: Arc<InviteCheckLimit>,
    /// The invitation links that wait for the page that shows them once,
    /// after the redirect of the post that made them.
    pub shown_once: Arc<ShownOnce>,
    /// The limit per account of `POST /api/sharing/lookup` (Spec: Fase 1
    /// § 11, "Sharing").
    pub lookups: Arc<LookupLimit>,
}

impl FromRef<FerretState> for Core {
    fn from_ref(state: &FerretState) -> Core {
        state.core.clone()
    }
}

impl FromRef<FerretState> for Key {
    fn from_ref(state: &FerretState) -> Key {
        state.core.session_key.clone()
    }
}

impl FromRef<FerretState> for VaultDb {
    fn from_ref(state: &FerretState) -> VaultDb {
        state.vault_db.clone()
    }
}

impl FromRef<FerretState> for Origins {
    fn from_ref(state: &FerretState) -> Origins {
        state.origins.clone()
    }
}

impl FromRef<FerretState> for Arc<ProxyList> {
    fn from_ref(state: &FerretState) -> Arc<ProxyList> {
        state.proxies.clone()
    }
}

impl FromRef<FerretState> for Arc<dyn Clock> {
    fn from_ref(state: &FerretState) -> Arc<dyn Clock> {
        state.clock.clone()
    }
}

impl FromRef<FerretState> for SessionAuth {
    fn from_ref(state: &FerretState) -> SessionAuth {
        SessionAuth {
            key: state.core.session_key.clone(),
            db: state.vault_db.clone(),
            clock: state.clock.clone(),
            device: state.device_auth.clone(),
        }
    }
}

impl FromRef<FerretState> for SyncEvents {
    fn from_ref(state: &FerretState) -> SyncEvents {
        state.events.clone()
    }
}

impl FromRef<FerretState> for Arc<SyncLimits> {
    fn from_ref(state: &FerretState) -> Arc<SyncLimits> {
        state.limits.clone()
    }
}

impl FromRef<FerretState> for WriteGate {
    fn from_ref(state: &FerretState) -> WriteGate {
        state.write_gate.clone()
    }
}

impl FromRef<FerretState> for Arc<EventStreams> {
    fn from_ref(state: &FerretState) -> Arc<EventStreams> {
        state.streams.clone()
    }
}

impl FromRef<FerretState> for Challenges {
    fn from_ref(state: &FerretState) -> Challenges {
        state.challenges.clone()
    }
}

impl FromRef<FerretState> for ImportWindows {
    fn from_ref(state: &FerretState) -> ImportWindows {
        state.import_windows.clone()
    }
}

impl FromRef<FerretState> for BackupStatus {
    fn from_ref(state: &FerretState) -> BackupStatus {
        state.backup.clone()
    }
}

impl FromRef<FerretState> for DeviceAuth {
    fn from_ref(state: &FerretState) -> DeviceAuth {
        state.device_auth.clone()
    }
}

impl FromRef<FerretState> for Arc<LookupLimit> {
    fn from_ref(state: &FerretState) -> Arc<LookupLimit> {
        state.lookups.clone()
    }
}

/// Starts the background jobs: purging login states, renewing the pre-login
/// policy, purging hand-over codes, the retention of old rows and purging old
/// device tokens. Call it once, inside the runtime.
pub fn spawn_background(state: &FerretState) {
    state_store::spawn_purge(state.login_states.clone(), state.clock.clone());
    login::spawn_prelogin_refresh(
        state.vault_db.clone(),
        state.prelogin.clone(),
        state.clock.clone(),
    );
    handoff::spawn_purge(state.vault_db.clone(), state.clock.clone());
    retention::spawn(state.vault_db.clone(), state.clock.clone());
    refresh::spawn_purge(state.vault_db.clone(), state.clock.clone());
}

/// Builds the state from the kit's `Core` (whose database is migrated) and the
/// configuration: the origins and the proxy list are checked, the secrets are
/// loaded and checked against the database, the login state store is opened,
/// and the JOSE library must have its crypto backend (the DPoP check needs it).
///
/// Fails, and so refuses to serve, when any of that is wrong.
pub async fn build_state(
    core: Core,
    cfg: &Config,
    clock: Arc<dyn Clock>,
) -> Result<FerretState, StartError> {
    if !dpop::backend_ready() {
        return Err("the JOSE library has no crypto backend: the DPoP check cannot run".into());
    }
    let origins = Origins::parse(&cfg.vault_url, &cfg.admin_url)?;
    let proxies = Arc::new(ProxyList::parse(&cfg.trusted_proxies)?);
    let vault_db = VaultDb::new(core.db.clone());

    let data_dir = cfg.data_dir.clone();
    let conn = core.db.get().await?;
    let loaded = conn
        .interact(move |conn| load_secrets(&data_dir, conn))
        .await
        .map_err(|e| e.to_string())?;
    let secrets = Arc::new(loaded?);
    drop(conn);

    let login_states = Arc::new(SqliteLoginStateStore::open(
        &cfg.data_dir.join(product::DB_FILE),
    )?);
    let prelogin = vault_db
        .with_conn(|conn| Ok(login::load_prelogin_policy(conn)))
        .await?;
    let throttle: Arc<dyn Throttle> = Arc::new(KitThrottle::new(clock.clone()));
    let limits = Arc::new(SyncLimits::new(RateConfig::DEFAULT, clock.clone()));
    let device_auth = DeviceAuth::new(origins.vault());

    Ok(FerretState {
        core,
        vault_db,
        origins,
        clock,
        proxies,
        secrets,
        throttle,
        login_states,
        prelogin: Arc::new(RwLock::new(prelogin)),
        events: SyncEvents::new(CAPACITY),
        limits,
        write_gate: WriteGate::new(8, 64),
        streams: Arc::new(EventStreams::new(2, 40, 1024)),
        challenges: Challenges::new(),
        import_windows: ImportWindows::new(),
        backup: BackupStatus::persistent(&cfg.backup_config()?.dir),
        device_auth,
        invite_starts: Arc::new(InviteStarts::new(INVITE_START_KEYS)),
        invite_checks: Arc::new(InviteCheckLimit::new()),
        shown_once: Arc::new(ShownOnce::new()),
        lookups: Arc::new(LookupLimit::new()),
    })
}

/// The most invitations whose starts are counted at once. At most 50 are
/// pending at a time; this leaves room for those that were spent, revoked or
/// made again within the hour.
const INVITE_START_KEYS: usize = 1_024;
