//! The fingerprint of a user's keys and the sharing code people compare.
//!
//! Spec: Fase 1 § 4.5 ("Fingerprint and sharing code"):
//!
//! ```text
//! fp   = SHA-256(TLV[ label="ferret/v1/user-key-fp", suite, account_id,
//!                     s_public = pk_s, x_public = pk_x ])
//! code = six groups of five digits, separated by spaces: group i (i = 0 to 5)
//!        = u40be(fp[5i .. 5i+5]) mod 100 000, with leading zeros
//! ```
//!
//! The generation is not part of the fingerprint: the code names the keys,
//! and a new generation has new keys. Each group is reduced from 40 bits, so
//! the bias of the modulus is below 2^-23; the code has about 99.7 bits.
//!
//! The TLV here has fixed lengths only, so it is written without the
//! fallible builder; the tests compare it with TLV bytes written out by hand
//! with literal tag numbers.

use crate::sharing::user_keys::UserKeysPublic;
use crate::tlv::{SUITE, tag};
use sha2::{Digest, Sha256};

/// Label of the fingerprint. Spec: Fase 1 § 4.5.
const LABEL_FP: &[u8; 21] = b"ferret/v1/user-key-fp";
/// Groups in a sharing code.
pub const CODE_GROUPS: usize = 6;
/// Digits in one group.
pub const CODE_GROUP_DIGITS: usize = 5;
/// Bytes of the fingerprint that make one group (a `u40be`).
const GROUP_BYTES: usize = 5;
/// `10^5`: one group's range.
const GROUP_MODULUS: u64 = 100_000;

/// `tag ‖ len (u16be) ‖ value` for a value whose length is known when the
/// code is compiled (at most 65 535 bytes, checked by the compiler).
fn fixed_field<const N: usize>(out: &mut Vec<u8>, field_tag: u8, value: &[u8; N]) {
    let len: u16 = const {
        assert!(N <= u16::MAX as usize);
        N as u16
    };
    out.push(field_tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

/// `fp` of the account and the two keys.
fn fingerprint_of(
    account_id: &[u8; 16],
    sign_public: &[u8; 32],
    seal_public: &[u8; 32],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(128);
    fixed_field(&mut msg, tag::LABEL, LABEL_FP);
    fixed_field(&mut msg, tag::SUITE, &[SUITE]);
    fixed_field(&mut msg, tag::ACCOUNT_ID, account_id);
    fixed_field(&mut msg, tag::S_PUBLIC, sign_public);
    fixed_field(&mut msg, tag::X_PUBLIC, seal_public);
    Sha256::digest(&msg).into()
}

/// The six groups of a fingerprint, each with five digits and leading
/// zeros, joined by single spaces.
fn code_of(fp: &[u8; 32]) -> String {
    let mut out = String::with_capacity(36);
    let (chunks, _) = fp.as_chunks::<GROUP_BYTES>();
    for (i, chunk) in chunks.iter().take(CODE_GROUPS).enumerate() {
        let v = chunk.iter().fold(0u64, |acc, b| {
            acc.wrapping_mul(256).wrapping_add(u64::from(*b))
        });
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{:05}", v.wrapping_rem(GROUP_MODULUS)));
    }
    out
}

/// The fingerprint `fp` of a user's public keys.
///
/// Spec: Fase 1 § 4.5.
pub fn user_key_fingerprint(public: &UserKeysPublic) -> [u8; 32] {
    fingerprint_of(
        public.account_id.as_bytes(),
        &public.sign_public,
        &public.seal_public,
    )
}

/// The sharing code of a user's public keys: `"12345 67890 …"`, six groups
/// of five digits. The caller shows it, and the person compares all 30
/// digits with what the other person sees on their own screen.
///
/// Spec: Fase 1 § 4.5.
pub fn sharing_code(public: &UserKeysPublic) -> String {
    code_of(&user_key_fingerprint(public))
}
