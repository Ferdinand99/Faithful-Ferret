//! The user keys of an account: two random seeds, sealed under VK.
//!
//! Spec: Fase 1 § 4.5 ("A key pair per user"), § 3 and § 3.1 (HPKE's
//! `DeriveKeyPair`, the TLV tags `key_generation`, `s_public`, `x_public`).
//!
//! ```text
//! (sk_s, pk_s) = Ed25519(seed_s)                    # signs
//! (sk_x, pk_x) = DHKEM(X25519, HKDF-SHA256).DeriveKeyPair(seed_x)   # wraps
//! keys_wrap = AEAD(VK, nonce, pt = seed_s ‖ seed_x,
//!             aad = TLV[ label="ferret/v1/user-keys/wrap", suite, account_id,
//!                        vault_id, vk_epoch, key_generation ])  # 104 bytes
//! self_sig  = Ed25519.Sign(sk_s, TLV[ label="ferret/v1/user-keys", suite,
//!                        account_id, key_generation, x_public = pk_x ])
//! ```
//!
//! The seeds are random, not derived from VK, so a rekey (a new VK) keeps
//! them. They live only in [`UserKeys`], are wiped on drop and never print.
//! The private keys are made from them when they are needed and dropped
//! (wiped) right after.
//!
//! The own-key pin (§ 4.5, "Opening them") is checked by
//! [`own_keys_action`], and [`open_user_keys`] checks it again before it
//! opens anything: a lower generation, other keys at the pinned one, or none
//! at all inside the restore epoch of the pin are refused
//! (`user_keys_older`); after a newer accepted restore epoch the device
//! rotates forward instead of using what the server shows.

use crate::error::{Error, MalformedKind};
use crate::ids::AccountId;
use crate::keys::UnlockedVault;
use crate::prim::aead::{aead_open, aead_seal};
use crate::prim::ed25519::{Ed25519Key, ed25519_from_seed, ed25519_sign, ed25519_verify};
use crate::prim::hpke::hpke_open_base;
use crate::rng::SecureRng;
use crate::tlv::{SUITE, Tlv, tag};
use hpke::kem::X25519HkdfSha256;
use hpke::{Kem, Serializable};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Length of `keys_wrap`: nonce (24) ‖ `seed_s ‖ seed_x` (64) ‖ tag (16).
pub const KEYS_WRAP_LEN: usize = 104;
/// Length of one seed.
pub const SEED_LEN: usize = 32;
/// Length of `seed_s ‖ seed_x`.
const SEEDS_LEN: usize = 64;

/// `[seed_s, seed_x]`: contiguous, so the pair is the plaintext of
/// `keys_wrap` as it stands.
type Seeds = [[u8; SEED_LEN]; 2];
/// The first `key_generation` of an account.
pub const FIRST_KEY_GENERATION: u64 = 1;
/// The largest valid `key_generation`: 2^32 - 1 (Fase 1 § 4.5).
pub const MAX_KEY_GENERATION: u64 = 4_294_967_295;

/// Label of the self-signature. Spec: Fase 1 § 4.5.
const LABEL_SELF_SIG: &str = "ferret/v1/user-keys";
/// Label of the AAD of `keys_wrap`. Spec: Fase 1 § 4.5.
const LABEL_WRAP: &str = "ferret/v1/user-keys/wrap";

/// Refuses a `key_generation` outside 1 ..= 2^32 - 1.
pub(crate) fn check_generation(key_generation: u64) -> Result<(), Error> {
    if (FIRST_KEY_GENERATION..=MAX_KEY_GENERATION).contains(&key_generation) {
        Ok(())
    } else {
        Err(Error::Malformed(MalformedKind::UserKeys))
    }
}

/// The private part of the user keys: the seeds. No `Clone`, no
/// comparison, `Debug` prints `[redacted]`, and both seeds are wiped when the
/// value is dropped.
///
/// The seeds live in one heap buffer that is allocated zeroed and filled in
/// place (by the RNG, or by copying the opened plaintext), so moving a
/// `UserKeys` moves only the pointer and leaves no seed bytes behind on the
/// stack.
pub struct UserKeys {
    seeds: Box<Zeroizing<Seeds>>,
}

// The `Zeroizing` inside the box wipes both seeds when the box is dropped.
impl ZeroizeOnDrop for UserKeys {}

impl core::fmt::Debug for UserKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UserKeys([redacted])")
    }
}

/// An account, a generation and the two public keys of that generation, as
/// a contact book or a sharing record pins them (no self-signature).
/// Public, not secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PinnedKeys {
    /// The account the keys belong to.
    pub account_id: AccountId,
    /// The generation of the keys.
    pub key_generation: u64,
    /// `pk_s`, the Ed25519 key.
    pub sign_public: [u8; 32],
    /// `pk_x`, the X25519 key.
    pub seal_public: [u8; 32],
}

impl PinnedKeys {
    /// Whether both public keys are the same (account and generation are not
    /// compared).
    pub fn same_keys(&self, other: &PinnedKeys) -> bool {
        self.sign_public == other.sign_public && self.seal_public == other.seal_public
    }

    /// Whether `shown` is older than this pin, or other keys at its
    /// generation: what a pin refuses as an attack (Fase 1 § 4.5).
    pub(crate) fn refuses(&self, shown: &PinnedKeys) -> bool {
        shown.key_generation < self.key_generation
            || (shown.key_generation == self.key_generation && !self.same_keys(shown))
    }
}

/// The public part of the user keys, as the server stores and shows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserKeysPublic {
    /// The account.
    pub account_id: AccountId,
    /// 1 for the first keys, higher after each rotation; at most 2^32 - 1.
    pub key_generation: u64,
    /// `pk_s`.
    pub sign_public: [u8; 32],
    /// `pk_x`.
    pub seal_public: [u8; 32],
    /// The self-signature with `sk_s`.
    pub self_sig: [u8; 64],
}

impl UserKeysPublic {
    /// The account, generation and keys, without the signature.
    pub fn pinned(&self) -> PinnedKeys {
        PinnedKeys {
            account_id: self.account_id,
            key_generation: self.key_generation,
            sign_public: self.sign_public,
            seal_public: self.seal_public,
        }
    }
}

/// What the client uploads with `user-keys.put` and what
/// `GET /api/sharing/keys/self` gives back: the public part, the epoch of
/// the vault key that sealed the seeds, and the sealed seeds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SealedUserKeys {
    /// The public part.
    pub public: UserKeysPublic,
    /// The `vk_epoch` of `keys_wrap`.
    pub vk_epoch: u64,
    /// `keys_wrap`.
    pub keys_wrap: [u8; KEYS_WRAP_LEN],
}

/// `TLV[label="ferret/v1/user-keys", suite, account_id, key_generation,
/// x_public]`, the message of the self-signature.
fn self_sig_message(
    account_id: &AccountId,
    key_generation: u64,
    seal_public: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    Tlv::new()
        .label(LABEL_SELF_SIG)
        .u8(tag::SUITE, SUITE)
        .bytes(tag::ACCOUNT_ID, account_id.as_bytes())?
        .u64(tag::KEY_GENERATION, key_generation)
        .bytes(tag::X_PUBLIC, seal_public)?
        .finish()
}

/// The AAD of `keys_wrap`.
fn wrap_aad(vault: &UnlockedVault, key_generation: u64) -> Result<Vec<u8>, Error> {
    let ctx = vault.context();
    Tlv::new()
        .label(LABEL_WRAP)
        .u8(tag::SUITE, SUITE)
        .bytes(tag::ACCOUNT_ID, ctx.account_id.as_bytes())?
        .bytes(tag::VAULT_ID, ctx.vault_id.as_bytes())?
        .u64(tag::VK_EPOCH, ctx.vk_epoch)
        .u64(tag::KEY_GENERATION, key_generation)
        .finish()
}

impl UserKeys {
    /// Keys whose seeds are still zero, to be filled in place.
    fn zeroed() -> Self {
        Self {
            seeds: Box::new(Zeroizing::new([[0u8; SEED_LEN]; 2])),
        }
    }

    fn seed_s(&self) -> &[u8; SEED_LEN] {
        let [s, _] = &**self.seeds;
        s
    }

    fn seed_x(&self) -> &[u8; SEED_LEN] {
        let [_, x] = &**self.seeds;
        x
    }

    /// `sk_s`, the Ed25519 signing key made from `seed_s`.
    fn sign_key(&self) -> Ed25519Key {
        ed25519_from_seed(self.seed_s())
    }

    /// `pk_s`.
    pub fn sign_public(&self) -> [u8; 32] {
        self.sign_key().public_key()
    }

    /// `pk_x`: the public key of HPKE's `DeriveKeyPair(seed_x)` for
    /// DHKEM(X25519, HKDF-SHA256) (RFC 9180 § 7.1.3). The private key is
    /// dropped (and wiped) at once.
    pub fn seal_public(&self) -> [u8; 32] {
        let (_sk, pk) = X25519HkdfSha256::derive_keypair(self.seed_x());
        pk.to_bytes().into()
    }

    /// The public part for this account and generation, with a fresh
    /// self-signature. A generation outside 1 ..= 2^32 - 1 is
    /// `malformed_user_keys`.
    pub fn public(
        &self,
        account_id: AccountId,
        key_generation: u64,
    ) -> Result<UserKeysPublic, Error> {
        check_generation(key_generation)?;
        let seal_public = self.seal_public();
        let msg = self_sig_message(&account_id, key_generation, &seal_public)?;
        let key = self.sign_key();
        Ok(UserKeysPublic {
            account_id,
            key_generation,
            sign_public: key.public_key(),
            seal_public,
            self_sig: ed25519_sign(&key, &msg)?,
        })
    }

    /// Signs `msg` with `sk_s`: the grants and the shared rows of the
    /// person who shares (Fase 1 § 4.4).
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<[u8; 64], Error> {
        ed25519_sign(&self.sign_key(), msg)
    }

    /// Opens an HPKE seal to `pk_x` with `sk_x` (Fase 1 § 4.4); every
    /// failure is `Decrypt`. The private key is made from `seed_x` for this
    /// call and wiped when it is dropped.
    pub(crate) fn open_seal(
        &self,
        sealed: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        hpke_open_base(self.seed_x(), sealed, info, aad)
    }

    /// User keys from fixed seeds, for tests and vectors only (behind
    /// `test-support`, never in a release).
    #[cfg(feature = "test-support")]
    pub fn from_test_seeds(seed_s: [u8; SEED_LEN], seed_x: [u8; SEED_LEN]) -> Self {
        let mut keys = Self::zeroed();
        let [s, x] = &mut **keys.seeds;
        *s = seed_s;
        *x = seed_x;
        keys
    }

    /// `seed_s ‖ seed_x`, for the tests that look for the seeds in what
    /// leaves the binding (behind `test-support`, never in a release).
    #[cfg(feature = "test-support")]
    pub fn test_seeds(&self) -> [u8; SEEDS_LEN] {
        let mut out = [0u8; SEEDS_LEN];
        out.copy_from_slice(self.seeds.as_flattened());
        out
    }

    /// `sk_x` as HPKE serializes it (clamped), for the RFC 9180 known-answer
    /// test only (behind `test-support`, never in a release).
    #[cfg(feature = "test-support")]
    pub fn test_seal_secret(&self) -> [u8; 32] {
        let (sk, _pk) = X25519HkdfSha256::derive_keypair(self.seed_x());
        sk.to_bytes().into()
    }
}

/// Makes the user keys of the unlocked vault's account at `key_generation`:
/// two fresh seeds (`seed_s`, then `seed_x`, 32 bytes each), sealed under VK
/// (the nonce is the third draw), and the public part with its
/// self-signature.
///
/// `key_generation` is 1 for the first keys and above the stored one and
/// above the device's pin for a rotation (the caller chooses, see
/// [`own_keys_action`]). 0 is `malformed_user_keys` and a generation above
/// 2^32 - 1 is `generation_exhausted`, both before anything is drawn.
///
/// Spec: Fase 1 § 4.5.
pub fn new_user_keys<R: SecureRng>(
    rng: &mut R,
    vault: &UnlockedVault,
    key_generation: u64,
) -> Result<(UserKeys, SealedUserKeys), Error> {
    if key_generation > MAX_KEY_GENERATION {
        return Err(Error::GenerationExhausted);
    }
    check_generation(key_generation)?;
    let mut keys = UserKeys::zeroed();
    {
        let [s, x] = &mut **keys.seeds;
        rng.fill(s);
        rng.fill(x);
    }
    let aad = wrap_aad(vault, key_generation)?;
    let wrap = aead_seal(
        rng,
        vault.vault_key().expose(),
        &aad,
        keys.seeds.as_flattened(),
    )?;
    let keys_wrap: [u8; KEYS_WRAP_LEN] =
        wrap.as_slice().try_into().map_err(|_| Error::Unsupported)?;
    let public = keys.public(vault.context().account_id, key_generation)?;
    let sealed = SealedUserKeys {
        public,
        vk_epoch: vault.context().vk_epoch,
        keys_wrap,
    };
    Ok((keys, sealed))
}

/// Checks the public part on its own, as the server does before it stores
/// it and as a client does before it trusts another account's keys: the
/// generation is 1 ..= 2^32 - 1 (else `malformed_user_keys`) and the
/// self-signature verifies under `sign_public` with the strict rules of
/// Ed25519 (else `decrypt`).
///
/// Spec: Fase 1 § 4.5 and § 4.6 (`user-keys.put`).
pub fn verify_user_keys_public(public: &UserKeysPublic) -> Result<(), Error> {
    check_generation(public.key_generation)?;
    let msg = self_sig_message(
        &public.account_id,
        public.key_generation,
        &public.seal_public,
    )?;
    ed25519_verify(&public.sign_public, &msg, &public.self_sig)
}

/// Opens the account's own keys, fail closed.
///
/// * A generation outside 1 ..= 2^32 - 1 is `malformed_user_keys`.
/// * The device's pin is checked first ([`own_keys_action`] with the keys
///   shown): only keys it says to open are opened. A lower generation than
///   the pin, or other keys at the pinned generation, is `user_keys_older`,
///   also after a newer accepted restore epoch, where the device rotates
///   forward instead and never uses the keys the server shows. `pin` is
///   `None` only on a device that has no pin yet.
/// * Then `keys_wrap` must open under VK with the AAD of this vault, its
///   epoch and the stored generation; both public keys made from the seeds
///   must equal the stored ones; and the self-signature must verify.
///   Anything else is `decrypt`, so a server cannot change a user's own keys
///   or her own sharing code unnoticed.
///
/// Spec: Fase 1 § 4.5 ("Opening them").
pub fn open_user_keys(
    vault: &UnlockedVault,
    sealed: &SealedUserKeys,
    pin: Option<&OwnKeysPin>,
    restore_epoch: u64,
) -> Result<UserKeys, Error> {
    let public = &sealed.public;
    check_generation(public.key_generation)?;
    if own_keys_action(pin, Some(public), restore_epoch)? != OwnKeysAction::Open {
        return Err(Error::UserKeysOlder);
    }
    let ctx = vault.context();
    if public.account_id != ctx.account_id || sealed.vk_epoch != ctx.vk_epoch {
        return Err(Error::Decrypt);
    }
    let aad = wrap_aad(vault, public.key_generation)?;
    let pt = aead_open(vault.vault_key().expose(), &aad, &sealed.keys_wrap)?;
    if pt.len() != SEEDS_LEN {
        return Err(Error::Decrypt);
    }
    let mut keys = UserKeys::zeroed();
    keys.seeds.as_flattened_mut().copy_from_slice(&pt);
    if keys.sign_public() != public.sign_public || keys.seal_public() != public.seal_public {
        return Err(Error::Decrypt);
    }
    verify_user_keys_public(public)?;
    Ok(keys)
}

/// The device's pin of its own keys: the highest generation it has seen
/// taken by the server or checked, with its keys, and the restore epoch the
/// device had accepted when it set the pin (Fase 1 § 4.5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwnKeysPin {
    /// The pinned generation and keys.
    pub keys: PinnedKeys,
    /// The accepted restore epoch when the pin was set.
    pub restore_epoch: u64,
}

/// What the client does with the keys the server shows for its own account
/// (`GET /api/sharing/keys/self`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OwnKeysAction {
    /// No keys and no pin: make the first keys at this generation.
    Create {
        /// The generation to make them at.
        key_generation: u64,
    },
    /// Open the keys the server shows ([`open_user_keys`]) and pin them.
    Open,
    /// After a newer accepted restore epoch the server shows older keys,
    /// other keys at the pinned generation, or none: never use them; make
    /// fresh keys at this generation and upload them.
    RotateForward {
        /// The pinned generation + 1, or the shown generation + 1 when that
        /// is higher.
        key_generation: u64,
    },
}

/// Decides what to do with the own keys the server shows (`None` for
/// `404`), given the device's pin and the restore epoch the device has
/// accepted now.
///
/// * No pin: `404` makes the first keys, otherwise the keys are opened.
/// * The shown keys are the pinned ones, or of a higher generation (another
///   device rotated): open them.
/// * The shown keys are of a lower generation, other keys at the pinned
///   generation, or missing: inside the pin's restore epoch (or an older
///   one) that is an attack or a denial, `user_keys_older`; after a newer
///   accepted restore epoch, rotate forward above the pin
///   (`generation_exhausted` when the pin is at 2^32 - 1).
///
/// Spec: Fase 1 § 4.5 ("Opening them", "When they are made").
pub fn own_keys_action(
    pin: Option<&OwnKeysPin>,
    shown: Option<&UserKeysPublic>,
    restore_epoch: u64,
) -> Result<OwnKeysAction, Error> {
    let Some(pin) = pin else {
        return Ok(match shown {
            None => OwnKeysAction::Create {
                key_generation: FIRST_KEY_GENERATION,
            },
            Some(_) => OwnKeysAction::Open,
        });
    };
    let stale = match shown {
        None => true,
        Some(s) => pin.keys.refuses(&s.pinned()),
    };
    if !stale {
        return Ok(OwnKeysAction::Open);
    }
    if restore_epoch <= pin.restore_epoch {
        return Err(Error::UserKeysOlder);
    }
    let shown_generation = shown.map_or(0, |s| s.key_generation);
    let key_generation = pin
        .keys
        .key_generation
        .max(shown_generation)
        .checked_add(1)
        .filter(|g| *g <= MAX_KEY_GENERATION)
        .ok_or(Error::GenerationExhausted)?;
    Ok(OwnKeysAction::RotateForward { key_generation })
}
