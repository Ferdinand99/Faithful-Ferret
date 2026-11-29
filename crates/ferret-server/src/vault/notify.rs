//! Wake-ups for the event streams: "something changed in this vault",
//! "something shared with this vault's account has news", and
//! "this session was revoked" or "this device was revoked". Spec: Fase 1
//! § 8.2, § 7.6.
//!
//! A notification carries a vault id and a sequence number, never content, and
//! it is only a hint: a client that hears it fetches the rows itself and checks
//! them. A notification that nobody hears is dropped without a trace, and a
//! subscriber that falls more than the capacity behind loses the oldest ones
//! (it sees `Lagged` and fetches anyway), so a slow stream can never hold up a
//! write.

use tokio::sync::broadcast;

use crate::auth::session::Ended;
use crate::ids::{DeviceId, SidHash, VaultId};

/// How many notifications of each kind wait for a slow subscriber.
pub const CAPACITY: usize = 1024;

/// What a notification tells the streams of a vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hint {
    /// The vault's own sequence number moved: the stream says `sync`.
    Sync,
    /// Something shared with the vault's account has something new to read
    /// (a share was made or ended, or a new revision was signed): the stream
    /// says `shared`. The account's own feed did not change.
    Shared,
}

/// A vault whose sequence number moved, or that has something new shared
/// with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultChange {
    /// The vault that changed.
    pub vault: VaultId,
    /// Its sequence number after the change; 0 for [`Hint::Shared`], which
    /// names no change of the vault itself.
    pub seq: u64,
    /// Which event the streams send for it.
    pub hint: Hint,
}

/// What ended, so the streams that belong to it close at once: one session
/// (its id's hash), or a device that signed in for tokens (its id). A
/// device of the web vault is a session, so a cookie stream closes only for
/// `Session`.
///
/// Spec: Fase 1 § 7.6 (revocation closes all open streams of the device).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoked {
    /// The session with this hash ended.
    Session(SidHash),
    /// The token device with this id was revoked.
    Device(DeviceId),
}

/// The two channels the event streams listen to. Cheap to clone: every clone
/// sends on and subscribes to the same channels.
#[derive(Clone)]
pub struct SyncEvents {
    changes: broadcast::Sender<VaultChange>,
    revocations: broadcast::Sender<Revoked>,
}

impl SyncEvents {
    /// Channels that keep `capacity` notifications each for a slow subscriber
    /// (at least one).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            changes: broadcast::channel(capacity).0,
            revocations: broadcast::channel(capacity).0,
        }
    }

    /// Tells the streams that `vault` is now at `seq`. Never fails: with no
    /// stream open, nobody hears it.
    pub fn notify(&self, vault: VaultId, seq: u64) {
        let _ = self.changes.send(VaultChange {
            vault,
            seq,
            hint: Hint::Sync,
        });
    }

    /// Tells the streams of `recipient_vault` that something shared with its
    /// account has something new to read: a share was made, stopped or
    /// resealed, or the signature of a new revision was stored. It goes
    /// through the same channel, and so the same queue and limits, as
    /// [`SyncEvents::notify`], and it is a hint as well: the client reads its
    /// inbox. Call it after the commit. Never fails.
    ///
    /// Spec: Fase 1 § 8.9 ("The event `shared`").
    pub fn notify_shared(&self, recipient_vault: VaultId) {
        let _ = self.changes.send(VaultChange {
            vault: recipient_vault,
            seq: 0,
            hint: Hint::Shared,
        });
    }

    /// A receiver of the changes sent from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<VaultChange> {
        self.changes.subscribe()
    }

    /// Tells the streams that the session with this hash is over, so the
    /// stream of that session closes at once. Never fails.
    pub fn session_revoked(&self, sid: SidHash) {
        let _ = self.revocations.send(Revoked::Session(sid));
    }

    /// Tells the streams that the token device `device` was revoked, so its
    /// streams close at once. Never fails.
    pub fn device_revoked(&self, device: DeviceId) {
        let _ = self.revocations.send(Revoked::Device(device));
    }

    /// Tells the streams about everything a bulk end of credentials ended
    /// (`session::end_all_credentials` and the routes of the list of devices):
    /// `session_revoked` for each session and `device_revoked` for each
    /// device, so every stream of each closes at once. Call it after the
    /// commit, never before: a stream that wakes up must find its row ended.
    ///
    /// Spec: Fase 1 § 7.6 (revocation closes all open streams of the device).
    pub fn announce_ended(&self, ended: &Ended) {
        for sid in &ended.sessions {
            self.session_revoked(*sid);
        }
        for device in &ended.devices {
            self.device_revoked(*device);
        }
    }

    /// A receiver of the revocations sent from now on.
    pub fn subscribe_revocations(&self) -> broadcast::Receiver<Revoked> {
        self.revocations.subscribe()
    }
}
