//! HPKE (RFC 9180) in base mode with the one suite of delivery 2:
//! `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`
//! (KEM `0x0020`, KDF `0x0001`, AEAD `0x0003`).
//!
//! A thin wrapper over the `hpke` crate's single-shot `Seal` and `Open`
//! (RFC 9180 § 6.1): one message per context, a fresh ephemeral key for
//! every seal. Nothing here is cryptography of its own. The result is
//! stored as `enc (32) ‖ ct ‖ tag (16)` (Fase 1 § 3.1).
//!
//! The ephemeral key comes from the caller's [`SecureRng`] through
//! [`Rng10`]: `hpke` draws the 32 bytes of `ikmE` in one call and runs
//! `DeriveKeyPair` on them (RFC 9180 § 7.1.3), so a recorded draw replays the
//! RFC's own test vectors exactly.
//!
//! Spec: Fase 1 § 3 and § 3.1 (`HPKE.SealBase`).

use crate::error::Error;
use crate::rng::SecureRng;
use core::convert::Infallible;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

/// Length of `enc`, the encapsulated X25519 public key.
pub(crate) const ENC_LEN: usize = 32;
/// Length of the ChaCha20Poly1305 tag.
pub(crate) const TAG_LEN: usize = 16;

/// `SecureRng` as the `rand_core 0.10` generator that `hpke` wants.
///
/// Every request is forwarded as one `fill` call of the same length, so the
/// draws the library makes can be recorded and replayed exactly. No other
/// source of randomness reaches `hpke` (its `getrandom` feature is off).
pub(crate) struct Rng10<'a, R: SecureRng>(pub(crate) &'a mut R);

impl<R: SecureRng> TryRng for Rng10<'_, R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.0.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl<R: SecureRng> TryCryptoRng for Rng10<'_, R> {}

/// `HPKE.SealBase(pkR, info, aad, pt)`: `enc ‖ ct ‖ tag`. The ephemeral key
/// is the one draw (32 bytes). A public key that gives the all-zero shared
/// secret (a point of small order) is `Decrypt`.
pub(crate) fn hpke_seal_base<R: SecureRng>(
    rng: &mut R,
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, Error> {
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(pk_r).map_err(|_| Error::Decrypt)?;
    let (enc, ct) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pk,
            info,
            pt,
            aad,
            &mut Rng10(rng),
        )
        .map_err(|_| Error::Decrypt)?;
    let mut out = Vec::with_capacity(ENC_LEN.saturating_add(ct.len()));
    out.extend_from_slice(&enc.to_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `HPKE.OpenBase(enc, skR, info, aad, ct)` with the private key made from
/// `seed_x` by `DeriveKeyPair` (RFC 9180 § 7.1.3); the private key is wiped
/// when it is dropped. Every failure is `Decrypt`.
pub(crate) fn hpke_open_base(
    seed_x: &[u8; 32],
    sealed: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (enc, ct) = sealed.split_at_checked(ENC_LEN).ok_or(Error::Decrypt)?;
    if ct.len() < TAG_LEN {
        return Err(Error::Decrypt);
    }
    let enc =
        <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).map_err(|_| Error::Decrypt)?;
    let (sk, _pk) = X25519HkdfSha256::derive_keypair(seed_x);
    let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        ct,
        aad,
    )
    .map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(pt))
}
