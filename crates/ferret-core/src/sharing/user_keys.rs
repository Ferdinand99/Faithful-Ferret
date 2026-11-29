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
//! [`own_keys_action`]: a lower generation, other keys at the pinned one, or
//! none at all inside the restore epoch of the pin are refused
//! (`user_keys_older`); after a newer accepted restore epoch the device
//! rotates forward instead of using what the server shows.

use crate::error::{Error, MalformedKind};
use crate::ids::AccountId;
use crate::keys::UnlockedVault;
use crate::prim::aead::{aead_open, aead_seal};
use crate::prim::ed25519::{Ed25519Key, ed25519_from_seed, ed25519_sign, ed25519_verify};
use crate::rng::SecureRng;
use crate::tlv::{SUITE, Tlv, tag};
use hpke::kem::X25519HkdfSha256;
use hpke::{Kem, Serializable};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of `keys_wrap`: nonce (24) ‖ `seed_s ‖ seed_x` (64) ‖ tag (16).
pub const KEYS_WRAP_LEN: usize = 104;
/// Length of one seed.
pub const SEED_LEN: usize = 32;
/// Length of `seed_s ‖ seed_x`.
const SEEDS_LEN: usize = 64;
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
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UserKeys {
    seed_s: Zeroizing<[u8; SEED_LEN]>,
    seed_x: Zeroizing<[u8; SEED_LEN]>,
}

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
    fn from_seeds(seed_s: Zeroizing<[u8; SEED_LEN]>, seed_x: Zeroizing<[u8; SEED_LEN]>) -> Self {
        Self { seed_s, seed_x }
    }

    /// `sk_s`, the Ed25519 signing key made from `seed_s`.
    fn sign_key(&self) -> Ed25519Key {
        ed25519_from_seed(&self.seed_s)
    }

    /// `pk_s`.
    pub fn sign_public(&self) -> [u8; 32] {
        self.sign_key().public_key()
    }

    /// `pk_x`: the public key of HPKE's `DeriveKeyPair(seed_x)` for
    /// DHKEM(X25519, HKDF-SHA256) (RFC 9180 § 7.1.3). The private key is
    /// dropped (and wiped) at once.
    pub fn seal_public(&self) -> [u8; 32] {
        let (_sk, pk) = X25519HkdfSha256::derive_keypair(self.seed_x.as_slice());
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

    /// User keys from fixed seeds, for tests and vectors only (behind
    /// `test-support`, never in a release).
    #[cfg(feature = "test-support")]
    pub fn from_test_seeds(seed_s: [u8; SEED_LEN], seed_x: [u8; SEED_LEN]) -> Self {
        Self::from_seeds(Zeroizing::new(seed_s), Zeroizing::new(seed_x))
    }

    /// `sk_x` as HPKE serializes it (clamped), for the RFC 9180 known-answer
    /// test only (behind `test-support`, never in a release).
    #[cfg(feature = "test-support")]
    pub fn test_seal_secret(&self) -> [u8; 32] {
        let (sk, _pk) = X25519HkdfSha256::derive_keypair(self.seed_x.as_slice());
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
    let mut seed_s = Zeroizing::new([0u8; SEED_LEN]);
    rng.fill(seed_s.as_mut_slice());
    let mut seed_x = Zeroizing::new([0u8; SEED_LEN]);
    rng.fill(seed_x.as_mut_slice());
    let mut pt = Zeroizing::new([0u8; SEEDS_LEN]);
    let (head, tail) = pt.split_at_mut(SEED_LEN);
    head.copy_from_slice(seed_s.as_slice());
    tail.copy_from_slice(seed_x.as_slice());
    let keys = UserKeys::from_seeds(seed_s, seed_x);
    let aad = wrap_aad(vault, key_generation)?;
    let wrap = aead_seal(rng, vault.vault_key().expose(), &aad, pt.as_slice())?;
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

/// Opens the account's own keys, fail closed: `keys_wrap` must open under VK
/// with the AAD of this vault, its epoch and the stored generation; both
/// public keys made from the seeds must equal the stored ones; and the
/// self-signature must verify. Anything else is `decrypt`, so a server
/// cannot change a user's own keys or her own sharing code unnoticed.
///
/// This does not check the device's pin; see [`own_keys_action`].
///
/// Spec: Fase 1 § 4.5 ("Opening them").
pub fn open_user_keys(vault: &UnlockedVault, sealed: &SealedUserKeys) -> Result<UserKeys, Error> {
    let public = &sealed.public;
    check_generation(public.key_generation)?;
    let ctx = vault.context();
    if public.account_id != ctx.account_id || sealed.vk_epoch != ctx.vk_epoch {
        return Err(Error::Decrypt);
    }
    let aad = wrap_aad(vault, public.key_generation)?;
    let pt = aead_open(vault.vault_key().expose(), &aad, &sealed.keys_wrap)?;
    let (s, x) = pt.split_first_chunk::<SEED_LEN>().ok_or(Error::Decrypt)?;
    let x: &[u8; SEED_LEN] = x.try_into().map_err(|_| Error::Decrypt)?;
    let keys = UserKeys::from_seeds(Zeroizing::new(*s), Zeroizing::new(*x));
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
