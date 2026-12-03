//! Sharing, delivery 2: the user keys (`seed_s`, `seed_x`, `keys_wrap`, the
//! self-signature), the fingerprint and the sharing code, the contact book
//! with its floors, the device's sharing record and its pins, plus
//! `vectors/internal/sharing_keys.json` and the RFC 9180 `DeriveKeyPair`
//! vector in `vectors/external/rfc9180-hpke.json`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{account, ctx, he, hex, hexn, label, t, u64s, vault, vectors_dir, vk};
use ferret_core::cbor::{self, Value as Cbor};
use ferret_core::sharing::{
    BookFloor, ContactBook, ContactState, FLOORS_PER_CONTACT, KEYS_WRAP_LEN, MAX_CONTACTS,
    MAX_EMAIL_BYTES, MAX_FLOORS, MAX_KEY_GENERATION, MAX_OWN_SHARES, MAX_SHARES_PER_ITEM,
    OwnKeysAction, OwnKeysPin, OwnShare, PinnedKeys, SealedUserKeys, ShareGrant, SharingRecord,
    UserKeys, UserKeysPublic, new_user_keys, open_contacts, open_sharing_record, open_user_keys,
    own_keys_action, seal_contacts, seal_sharing_record, sharing_code, user_key_fingerprint,
    verify_user_keys_public,
};
use ferret_core::testing::keys::derived_keys;
use ferret_core::testing::vector::{self, Case, Outcome};
use ferret_core::testing::{ReplayRng, TestRng};
use ferret_core::{
    AccountId, Error, InputError, ItemId, MalformedKind, ShareId, UnlockedVault, VaultContext,
    VaultId, VaultKey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn unlocked(c: VaultContext, key: u8) -> UnlockedVault {
    UnlockedVault::from_vault_key(c, vk(key)).unwrap()
}

fn my_vault() -> UnlockedVault {
    unlocked(ctx(), 7)
}

fn rng(seed: &str) -> TestRng {
    TestRng::new(seed.as_bytes())
}

/// Keys for another account, at a generation, from a seed text.
fn other_keys(acct: u8, generation: u64, seed: &str) -> UserKeysPublic {
    let c = VaultContext {
        account_id: account(acct),
        vault_id: vault(acct),
        vk_epoch: 1,
    };
    let v = UnlockedVault::from_vault_key(c, vk(acct)).unwrap();
    new_user_keys(&mut rng(seed), &v, generation)
        .unwrap()
        .1
        .public
}

fn email(n: usize) -> String {
    format!("person{n}@example.test")
}

/// An e-mail of exactly `MAX_EMAIL_BYTES` bytes, different for each `n`.
fn long_email(n: usize) -> String {
    let tail = format!("{n:03}@example.test");
    let mut s = "a".repeat(MAX_EMAIL_BYTES - tail.len());
    s.push_str(&tail);
    assert_eq!(s.len(), MAX_EMAIL_BYTES);
    s
}

fn item(n: u32) -> ItemId {
    let mut b = [0x99u8; 16];
    b[12..].copy_from_slice(&n.to_be_bytes());
    ItemId::from_bytes(b)
}

fn sharer(n: u32) -> AccountId {
    let mut b = [0x55u8; 16];
    b[12..].copy_from_slice(&n.to_be_bytes());
    AccountId::from_bytes(b)
}

// ------------------------------------------------------------- user keys

#[test]
fn user_keys_open_after_a_round_trip_and_give_the_same_public_keys() {
    let v = my_vault();
    let (keys, sealed) = new_user_keys(&mut rng("round trip"), &v, 1).unwrap();
    assert_eq!(sealed.keys_wrap.len(), KEYS_WRAP_LEN);
    assert_eq!(KEYS_WRAP_LEN, 24 + 64 + 16);
    assert_eq!(sealed.vk_epoch, 1);
    assert_eq!(sealed.public.account_id, ctx().account_id);
    assert_eq!(sealed.public.key_generation, 1);
    verify_user_keys_public(&sealed.public).unwrap();

    let opened = open_user_keys(&v, &sealed, None, 0).unwrap();
    assert_eq!(opened.public(ctx().account_id, 1).unwrap(), sealed.public);
    assert_eq!(keys.public(ctx().account_id, 1).unwrap(), sealed.public);
    assert_eq!(opened.sign_public(), sealed.public.sign_public);
    assert_eq!(opened.seal_public(), sealed.public.seal_public);
    assert_ne!(sealed.public.sign_public, sealed.public.seal_public);

    // The same vault opens it again after a new unlock (same VK and epoch).
    let again = unlocked(ctx(), 7);
    assert_eq!(
        open_user_keys(&again, &sealed, None, 0)
            .unwrap()
            .seal_public(),
        sealed.public.seal_public
    );

    // Fresh seeds every time.
    let (_, other) = new_user_keys(&mut rng("another draw"), &v, 1).unwrap();
    assert_ne!(other.public.sign_public, sealed.public.sign_public);
    assert_ne!(other.public.seal_public, sealed.public.seal_public);
}

#[test]
fn user_keys_draw_two_seeds_then_the_nonce() {
    let v = my_vault();
    let mut draws = ReplayRng::new(vec![vec![1; 32], vec![2; 32], vec![3; 24]]);
    let (keys, sealed) = new_user_keys(&mut draws, &v, 5).unwrap();
    draws.finish().unwrap();
    assert_eq!(&sealed.keys_wrap[..24], &[3; 24]);
    assert_eq!(
        keys.sign_public(),
        ferret_core::testing::prim::ed25519_public_key(&[1; 32])
    );
    assert_eq!(
        keys.seal_public(),
        UserKeys::from_test_seeds([9; 32], [2; 32]).seal_public()
    );
    assert_eq!(sealed.public.key_generation, 5);
}

#[test]
fn the_self_signature_and_the_wrap_aad_are_the_specified_tlv() {
    let v = my_vault();
    let mut draws = ReplayRng::new(vec![vec![0x41; 32], vec![0x42; 32], vec![0x43; 24]]);
    let (_, sealed) = new_user_keys(&mut draws, &v, 3).unwrap();
    let p = &sealed.public;

    // self_sig = Ed25519.Sign(sk_s, TLV[label, suite, account_id,
    // key_generation, x_public]), written out with literal tag numbers.
    let mut msg = label("ferret/v1/user-keys");
    msg.extend(t(0x03, &[1]));
    msg.extend(t(0x10, ctx().account_id.as_bytes()));
    msg.extend(t(0x24, &3u64.to_be_bytes()));
    msg.extend(t(0x3b, &p.seal_public));
    ferret_core::testing::prim::ed25519_verify(&p.sign_public, &msg, &p.self_sig).unwrap();
    let want = ferret_core::testing::prim::ed25519_sign(&[0x41; 32], &msg).unwrap();
    assert_eq!(p.self_sig, want);

    // keys_wrap = AEAD(VK, nonce, seed_s ‖ seed_x, aad = TLV[label, suite,
    // account_id, vault_id, vk_epoch, key_generation]).
    let mut aad = label("ferret/v1/user-keys/wrap");
    aad.extend(t(0x03, &[1]));
    aad.extend(t(0x10, ctx().account_id.as_bytes()));
    aad.extend(t(0x11, ctx().vault_id.as_bytes()));
    aad.extend(t(0x20, &1u64.to_be_bytes()));
    aad.extend(t(0x24, &3u64.to_be_bytes()));
    let pt = ferret_core::testing::prim::aead_open(&[7; 32], &aad, &sealed.keys_wrap).unwrap();
    let mut seeds = vec![0x41; 32];
    seeds.extend([0x42; 32]);
    assert_eq!(pt, seeds);
}

#[test]
fn user_keys_fail_closed_under_another_vault_account_epoch_or_generation() {
    let v = my_vault();
    let (_, sealed) = new_user_keys(&mut rng("aad"), &v, 2).unwrap();

    // Another vault key (same ids and epoch).
    assert_eq!(
        open_user_keys(&unlocked(ctx(), 8), &sealed, None, 0).err(),
        Some(Error::Decrypt)
    );
    // Another account.
    let c = VaultContext {
        account_id: account(0x12),
        ..ctx()
    };
    assert_eq!(
        open_user_keys(&unlocked(c, 7), &sealed, None, 0).err(),
        Some(Error::Decrypt)
    );
    // Another vault.
    let c = VaultContext {
        vault_id: vault(0x23),
        ..ctx()
    };
    assert_eq!(
        open_user_keys(&unlocked(c, 7), &sealed, None, 0).err(),
        Some(Error::Decrypt)
    );
    // Another epoch of the same vault key.
    let c = VaultContext {
        vk_epoch: 2,
        ..ctx()
    };
    assert_eq!(
        open_user_keys(&unlocked(c, 7), &sealed, None, 0).err(),
        Some(Error::Decrypt)
    );
    // The stored epoch says another epoch than the vault's.
    let mut s = sealed.clone();
    s.vk_epoch = 2;
    assert_eq!(open_user_keys(&v, &s, None, 0).err(), Some(Error::Decrypt));
    // Another generation (the AAD and the self-signature both bind it).
    let mut s = sealed.clone();
    s.public.key_generation = 3;
    assert_eq!(open_user_keys(&v, &s, None, 0).err(), Some(Error::Decrypt));
    // A changed byte of the wrap.
    for at in [0, 30, KEYS_WRAP_LEN - 1] {
        let mut s = sealed.clone();
        s.keys_wrap[at] ^= 1;
        assert_eq!(
            open_user_keys(&v, &s, None, 0).err(),
            Some(Error::Decrypt),
            "{at}"
        );
    }
    // The original still opens.
    open_user_keys(&v, &sealed, None, 0).unwrap();
}

#[test]
fn a_changed_self_signature_or_public_key_is_refused() {
    let v = my_vault();
    let (_, sealed) = new_user_keys(&mut rng("sig"), &v, 1).unwrap();
    let other = other_keys(0x31, 1, "someone else");

    let mut changed: Vec<(&str, SealedUserKeys)> = Vec::new();
    let mut s = sealed.clone();
    s.public.self_sig[10] ^= 0x80;
    changed.push(("self_sig", s));
    let mut s = sealed.clone();
    s.public.sign_public = other.sign_public;
    changed.push(("sign_public", s));
    let mut s = sealed.clone();
    s.public.seal_public = other.seal_public;
    changed.push(("seal_public", s));
    let mut s = sealed.clone();
    s.public.account_id = account(0x31);
    changed.push(("account_id", s));
    // Both keys of someone else with that person's valid self-signature: the
    // signature verifies, but the keys are not the ones the seeds give.
    let mut s = sealed.clone();
    s.public.sign_public = other.sign_public;
    s.public.seal_public = other.seal_public;
    s.public.self_sig = other.self_sig;
    changed.push(("all keys of another account", s));

    for (what, s) in &changed {
        assert_eq!(
            open_user_keys(&v, s, None, 0).err(),
            Some(Error::Decrypt),
            "{what}"
        );
    }
    for (what, s) in changed.iter().take(4) {
        assert_eq!(
            verify_user_keys_public(&s.public).err(),
            Some(Error::Decrypt),
            "{what}"
        );
    }

    // A generation outside 1 ..= 2^32 - 1 is malformed before anything else.
    for g in [0, MAX_KEY_GENERATION + 1, u64::MAX] {
        let mut p = sealed.public.clone();
        p.key_generation = g;
        assert_eq!(
            verify_user_keys_public(&p).err(),
            Some(Error::Malformed(MalformedKind::UserKeys)),
            "{g}"
        );
    }
    verify_user_keys_public(&sealed.public).unwrap();
}

#[test]
fn new_user_keys_takes_a_generation_from_1_to_2_pow_32_minus_1() {
    let v = my_vault();
    assert_eq!(
        new_user_keys(&mut ReplayRng::new(vec![]), &v, 0).err(),
        Some(Error::Malformed(MalformedKind::UserKeys))
    );
    assert_eq!(
        new_user_keys(&mut ReplayRng::new(vec![]), &v, MAX_KEY_GENERATION + 1).err(),
        Some(Error::GenerationExhausted)
    );
    let (keys, sealed) = new_user_keys(&mut rng("max"), &v, MAX_KEY_GENERATION).unwrap();
    assert_eq!(sealed.public.key_generation, MAX_KEY_GENERATION);
    assert_eq!(
        open_user_keys(&v, &sealed, None, 0).unwrap().seal_public(),
        keys.seal_public()
    );
    assert_eq!(
        keys.public(ctx().account_id, 0).err(),
        Some(Error::Malformed(MalformedKind::UserKeys))
    );
}

#[test]
fn a_rotation_is_a_higher_generation_with_new_seeds() {
    let v = my_vault();
    let (_, first) = new_user_keys(&mut rng("gen 1"), &v, 1).unwrap();
    let (_, second) = new_user_keys(&mut rng("gen 2"), &v, 2).unwrap();
    open_user_keys(&v, &second, None, 0).unwrap();
    assert_ne!(first.public.seal_public, second.public.seal_public);
    // The contact who confirmed generation 1 sees a change.
    let mut book = ContactBook::empty();
    book.confirm("me@example.test", first.public.clone(), 10)
        .unwrap();
    assert_eq!(
        book.state_of(&second.public, None).unwrap(),
        ContactState::Changed
    );
    assert_eq!(
        book.state_of(&first.public, None).unwrap(),
        ContactState::Verified
    );
}

#[test]
fn user_keys_have_no_debug_of_their_seeds() {
    let keys = UserKeys::from_test_seeds([0xc4; 32], [0xd5; 32]);
    let shown = format!("{keys:?}");
    assert!(shown.contains("redacted"), "{shown}");
    for canary in ["c4", "d5", "196", "213"] {
        assert!(!shown.contains(canary), "{shown}");
    }
    assert!(!shown.contains(&he(&keys.seal_public())));
    let alt = format!("{keys:#?}");
    assert!(!alt.contains("c4") && !alt.contains("d5"), "{alt}");
}

#[test]
fn seal_public_is_hpke_derive_key_pair_of_seed_x() {
    // RFC 9180 Appendix A.2.1: DeriveKeyPair(ikmR) = (skRm, pkRm) and
    // DeriveKeyPair(ikmE) = (skEm, pkEm) for DHKEM(X25519, HKDF-SHA256).
    let text = std::fs::read_to_string(vectors_dir().join("external/rfc9180-hpke.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let s = &file["setup"];
    assert_eq!(s["mode"], 0);
    assert_eq!(s["kem_id"], 0x20);
    assert_eq!(s["kdf_id"], 1);
    assert_eq!(s["aead_id"], 3);
    for (ikm, sk, pk) in [("ikmR", "skRm", "pkRm"), ("ikmE", "skEm", "pkEm")] {
        let keys = UserKeys::from_test_seeds([0x11; 32], hexn(&s[ikm]));
        assert_eq!(he(&keys.seal_public()), s[pk].as_str().unwrap(), "{pk}");
        // The appendix prints the scalar as the KDF made it; RFC 9180
        // § 7.1.2 has SerializePrivateKey clamp it for X25519 (RFC 7748
        // § 5), which is the form the crate keeps.
        let mut want: [u8; 32] = hexn(&s[sk]);
        want[0] &= 248;
        want[31] &= 127;
        want[31] |= 64;
        assert_eq!(keys.test_seal_secret(), want, "{sk}");
    }
    // The signing key does not depend on seed_x, and seal_public does not
    // depend on seed_s.
    let a = UserKeys::from_test_seeds([1; 32], hexn(&s["ikmR"]));
    let b = UserKeys::from_test_seeds([2; 32], hexn(&s["ikmR"]));
    assert_eq!(a.seal_public(), b.seal_public());
    assert_ne!(a.sign_public(), b.sign_public());
}

// --------------------------------------------------------- own-key pins

fn pin(keys: &UserKeysPublic, restore_epoch: u64) -> OwnKeysPin {
    OwnKeysPin {
        keys: keys.pinned(),
        restore_epoch,
    }
}

#[test]
fn own_keys_without_a_pin_are_made_on_404_and_opened_otherwise() {
    let (_, sealed) = new_user_keys(&mut rng("own"), &my_vault(), 4).unwrap();
    assert_eq!(
        own_keys_action(None, None, 7).unwrap(),
        OwnKeysAction::Create { key_generation: 1 }
    );
    assert_eq!(
        own_keys_action(None, Some(&sealed.public), 7).unwrap(),
        OwnKeysAction::Open
    );
}

#[test]
fn older_or_other_own_keys_inside_the_pins_epoch_are_refused() {
    let v = my_vault();
    let (_, g3) = new_user_keys(&mut rng("g3"), &v, 3).unwrap();
    let (_, g2) = new_user_keys(&mut rng("g2"), &v, 2).unwrap();
    let (_, other3) = new_user_keys(&mut rng("other g3"), &v, 3).unwrap();
    let (_, g4) = new_user_keys(&mut rng("g4"), &v, 4).unwrap();
    let p = pin(&g3.public, 10);
    for epoch in [10, 9] {
        // A lower generation, other keys at the pinned one, and no keys at
        // all (404) are an attack or a denial: never a reason to rotate.
        for shown in [Some(&g2.public), Some(&other3.public), None] {
            assert_eq!(
                own_keys_action(Some(&p), shown, epoch).err(),
                Some(Error::UserKeysOlder),
                "epoch {epoch}"
            );
        }
        assert_eq!(
            own_keys_action(Some(&p), Some(&g3.public), epoch).unwrap(),
            OwnKeysAction::Open
        );
        // A higher generation is another device's rotation.
        assert_eq!(
            own_keys_action(Some(&p), Some(&g4.public), epoch).unwrap(),
            OwnKeysAction::Open
        );
    }
}

#[test]
fn after_a_newer_restore_epoch_the_device_rotates_forward_above_its_pin() {
    let v = my_vault();
    let (_, g3) = new_user_keys(&mut rng("g3"), &v, 3).unwrap();
    let (_, g2) = new_user_keys(&mut rng("g2"), &v, 2).unwrap();
    let (_, other3) = new_user_keys(&mut rng("other g3"), &v, 3).unwrap();
    let (_, g5) = new_user_keys(&mut rng("g5"), &v, 5).unwrap();
    let p = pin(&g3.public, 10);
    for shown in [Some(&g2.public), Some(&other3.public), None] {
        assert_eq!(
            own_keys_action(Some(&p), shown, 11).unwrap(),
            OwnKeysAction::RotateForward { key_generation: 4 }
        );
    }
    assert_eq!(
        own_keys_action(Some(&p), Some(&g3.public), 11).unwrap(),
        OwnKeysAction::Open
    );
    assert_eq!(
        own_keys_action(Some(&p), Some(&g5.public), 11).unwrap(),
        OwnKeysAction::Open
    );
    // A pin at the last generation has no generation to rotate to.
    let mut last = pin(&g3.public, 10);
    last.keys.key_generation = MAX_KEY_GENERATION;
    assert_eq!(
        own_keys_action(Some(&last), None, 11).err(),
        Some(Error::GenerationExhausted)
    );
}

#[test]
fn the_record_never_lowers_the_own_key_pin() {
    let v = my_vault();
    let (_, g1) = new_user_keys(&mut rng("g1"), &v, 1).unwrap();
    let (_, g2) = new_user_keys(&mut rng("g2"), &v, 2).unwrap();
    let (_, other2) = new_user_keys(&mut rng("other g2"), &v, 2).unwrap();
    let mut r = SharingRecord::empty();
    assert_eq!(
        r.own_keys_action(None, 5).unwrap(),
        OwnKeysAction::Create { key_generation: 1 }
    );
    r.pin_own_keys(&g2.public, 5).unwrap();
    assert_eq!(
        r.pin_own_keys(&g1.public, 5).err(),
        Some(Error::UserKeysOlder)
    );
    assert_eq!(
        r.pin_own_keys(&other2.public, 5).err(),
        Some(Error::UserKeysOlder)
    );
    assert_eq!(r.own_keys().unwrap().keys, g2.public.pinned());
    assert_eq!(r.own_keys_action(None, 5).err(), Some(Error::UserKeysOlder));
    assert_eq!(
        r.own_keys_action(None, 6).unwrap(),
        OwnKeysAction::RotateForward { key_generation: 3 }
    );
    // After an accepted restore the forward rotation is pinned, with the new
    // epoch.
    let (_, g3) = new_user_keys(&mut rng("g3"), &v, 3).unwrap();
    r.pin_own_keys(&g3.public, 6).unwrap();
    assert_eq!(r.own_keys().unwrap().restore_epoch, 6);
    assert_eq!(
        r.own_keys_action(Some(&g2.public), 6).err(),
        Some(Error::UserKeysOlder)
    );
    // Not even a newer restore epoch lowers the pin, or swaps its keys.
    let (_, other3) = new_user_keys(&mut rng("other g3"), &v, 3).unwrap();
    for older in [&g1.public, &g2.public, &other3.public] {
        assert_eq!(r.pin_own_keys(older, 9).err(), Some(Error::UserKeysOlder));
    }
    assert_eq!(r.own_keys().unwrap().keys, g3.public.pinned());
    assert_eq!(r.own_keys().unwrap().restore_epoch, 6);
    // The same keys move the pin to the newer epoch.
    r.pin_own_keys(&g3.public, 9).unwrap();
    assert_eq!(r.own_keys().unwrap().restore_epoch, 9);
}

#[test]
fn opening_the_own_keys_checks_the_pin_first() {
    let v = my_vault();
    let (_, g1) = new_user_keys(&mut rng("g1"), &v, 1).unwrap();
    let (_, g2) = new_user_keys(&mut rng("g2"), &v, 2).unwrap();
    let (_, other2) = new_user_keys(&mut rng("other g2"), &v, 2).unwrap();
    let p = pin(&g2.public, 5);
    // Lower keys, and other keys at the pinned generation, are never opened:
    // not inside the pin's epoch (an attack) and not after a newer one (the
    // device rotates forward instead).
    for epoch in [4, 5, 6] {
        for s in [&g1, &other2] {
            assert_eq!(
                open_user_keys(&v, s, Some(&p), epoch).err(),
                Some(Error::UserKeysOlder),
                "epoch {epoch}"
            );
        }
        open_user_keys(&v, &g2, Some(&p), epoch).unwrap();
    }
    // A higher generation opens; no pin opens anything that is sound.
    let (_, g3) = new_user_keys(&mut rng("g3"), &v, 3).unwrap();
    open_user_keys(&v, &g3, Some(&p), 5).unwrap();
    open_user_keys(&v, &g1, None, 5).unwrap();
    // The record's form uses its own pin.
    let mut r = SharingRecord::empty();
    r.pin_own_keys(&g2.public, 5).unwrap();
    assert_eq!(
        r.open_own_keys(&v, &g1, 6).err(),
        Some(Error::UserKeysOlder)
    );
    assert_eq!(
        r.open_own_keys(&v, &g2, 6).unwrap().seal_public(),
        g2.public.seal_public
    );
    // The generation range is still checked before the pin.
    let mut bad = g1.clone();
    bad.public.key_generation = 0;
    assert_eq!(
        open_user_keys(&v, &bad, Some(&p), 5).err(),
        Some(Error::Malformed(MalformedKind::UserKeys))
    );
}

// ---------------------------------------------------- fingerprint, code

#[test]
fn the_fingerprint_is_sha256_of_the_specified_tlv() {
    let p = other_keys(0x31, 7, "fp");
    let mut msg = label("ferret/v1/user-key-fp");
    msg.extend(t(0x03, &[1]));
    msg.extend(t(0x10, p.account_id.as_bytes()));
    msg.extend(t(0x3a, &p.sign_public));
    msg.extend(t(0x3b, &p.seal_public));
    let want: [u8; 32] = Sha256::digest(&msg).into();
    assert_eq!(user_key_fingerprint(&p), want);
    // The generation is not part of it: the code names the keys.
    let mut q = p.clone();
    q.key_generation = 8;
    assert_eq!(user_key_fingerprint(&q), want);
}

#[test]
fn the_sharing_code_is_six_groups_of_five_digits() {
    for n in 0..50u8 {
        let p = other_keys(0x40 + n, 1, &format!("code {n}"));
        let code = sharing_code(&p);
        let groups: Vec<&str> = code.split(' ').collect();
        assert_eq!(groups.len(), 6, "{code}");
        assert_eq!(code.len(), 35);
        let fp = user_key_fingerprint(&p);
        for (i, g) in groups.iter().enumerate() {
            assert_eq!(g.len(), 5, "{code}");
            assert!(g.bytes().all(|b| b.is_ascii_digit()), "{code}");
            let mut v = 0u64;
            for b in &fp[5 * i..5 * i + 5] {
                v = (v << 8) | u64::from(*b);
            }
            assert_eq!(g.parse::<u64>().unwrap(), v % 100_000, "{code} group {i}");
        }
    }
    // The vectors pin codes with leading zeros.
    let file = sharing_vectors();
    let codes: Vec<&Case> = file
        .cases
        .iter()
        .filter(|c| c.op == "sharing.code")
        .collect();
    assert!(codes.len() >= 4);
    assert!(codes.iter().any(|c| {
        c.expect.as_ref().unwrap()["code"]
            .as_str()
            .unwrap()
            .split(' ')
            .any(|g| g.starts_with('0'))
    }));
}

#[test]
fn a_swapped_key_changes_the_sharing_code() {
    let p = other_keys(0x31, 1, "swap");
    let q = other_keys(0x32, 1, "swap other");
    let base = sharing_code(&p);
    let mut s = p.clone();
    s.sign_public = q.sign_public;
    assert_ne!(sharing_code(&s), base);
    let mut s = p.clone();
    s.seal_public = q.seal_public;
    assert_ne!(sharing_code(&s), base);
    let mut s = p.clone();
    std::mem::swap(&mut s.sign_public, &mut s.seal_public);
    assert_ne!(sharing_code(&s), base);
    let mut s = p.clone();
    s.account_id = q.account_id;
    assert_ne!(sharing_code(&s), base);
    // The vectors have a pair that differs in one key only.
    let file = sharing_vectors();
    let swap: Vec<&Case> = file
        .cases
        .iter()
        .filter(|c| c.id.starts_with("sharing_keys/code/swap"))
        .collect();
    assert_eq!(swap.len(), 2);
    assert_ne!(swap[0].expect, swap[1].expect);
}

// ---------------------------------------------------------- contact book

#[test]
fn state_of_says_verified_changed_or_unknown() {
    let mut book = ContactBook::empty();
    let anna1 = other_keys(0x31, 1, "anna 1");
    book.confirm("anna@example.test", anna1.clone(), 1_000)
        .unwrap();
    let c = book.get(&anna1.account_id).unwrap();
    assert_eq!(c.email, "anna@example.test");
    assert_eq!(c.verified_at, 1_000);
    assert_eq!(c.keys, anna1.pinned());

    assert_eq!(book.state_of(&anna1, None).unwrap(), ContactState::Verified);
    // A new generation (a rotation).
    let anna2 = other_keys(0x31, 2, "anna 2");
    assert_eq!(book.state_of(&anna2, None).unwrap(), ContactState::Changed);
    // New keys at the same generation.
    let anna1b = other_keys(0x31, 1, "anna 1 again");
    assert_eq!(book.state_of(&anna1b, None).unwrap(), ContactState::Changed);
    // An account that is not in the book.
    let bert = other_keys(0x32, 1, "bert");
    assert_eq!(book.state_of(&bert, None).unwrap(), ContactState::Unknown);
    // Keys whose self-signature does not verify are never judged.
    let mut bad = anna1.clone();
    bad.self_sig[0] ^= 1;
    assert_eq!(book.state_of(&bad, None).err(), Some(Error::Decrypt));

    // Confirming a changed contact replaces its entry.
    book.confirm("anna@example.test", anna2.clone(), 2_000)
        .unwrap();
    assert_eq!(book.contacts().len(), 1);
    assert_eq!(book.state_of(&anna2, None).unwrap(), ContactState::Verified);
    assert!(book.remove(&anna2.account_id));
    assert!(!book.remove(&anna2.account_id));
    assert_eq!(book.state_of(&anna2, None).unwrap(), ContactState::Unknown);
}

#[test]
fn a_lower_contact_generation_is_an_attack_whatever_the_book_says() {
    let anna1 = other_keys(0x31, 1, "anna 1");
    let anna2 = other_keys(0x31, 2, "anna 2");
    let anna2b = other_keys(0x31, 2, "anna 2 other");
    let mut book = ContactBook::empty();
    book.confirm("anna@example.test", anna2.clone(), 5).unwrap();
    // Lower than the book's pin.
    assert_eq!(
        book.state_of(&anna1, None).err(),
        Some(Error::ContactKeyOlder)
    );

    // A restored book that holds generation 1 as confirmed, on a device whose
    // record saw generation 2.
    let mut old_book = ContactBook::empty();
    old_book
        .confirm("anna@example.test", anna1.clone(), 5)
        .unwrap();
    let pin = anna2.pinned();
    assert_eq!(
        old_book.state_of(&anna1, Some(&pin)).err(),
        Some(Error::ContactKeyOlder)
    );
    // Other keys at the pinned generation.
    assert_eq!(
        old_book.state_of(&anna2b, Some(&pin)).err(),
        Some(Error::ContactKeyOlder)
    );
    // Also when the book does not hold her at all.
    assert_eq!(
        ContactBook::empty().state_of(&anna1, Some(&pin)).err(),
        Some(Error::ContactKeyOlder)
    );
    // The pinned keys themselves, and a higher generation, are judged by the
    // book.
    assert_eq!(
        old_book.state_of(&anna2, Some(&pin)).unwrap(),
        ContactState::Changed
    );
    assert_eq!(
        book.state_of(&anna2, Some(&pin)).unwrap(),
        ContactState::Verified
    );
}

#[test]
fn a_new_comparison_replaces_the_pin_also_downward() {
    let anna1 = other_keys(0x31, 1, "anna 1");
    let anna2 = other_keys(0x31, 2, "anna 2");
    let mut book = ContactBook::empty();
    book.confirm("anna@example.test", anna2.clone(), 5).unwrap();
    let mut record = SharingRecord::empty();
    record.confirm_contact(anna2.pinned());
    assert_eq!(
        book.state_of(&anna1, record.contact_pin(&anna1.account_id))
            .err(),
        Some(Error::ContactKeyOlder)
    );
    // After a legitimate restore her account is back at generation 1. The book
    // never takes a lower generation over the one it holds (a stale comparison
    // must not lower it): the user removes the contact, and a new comparison
    // of all 30 digits confirms the keys she has now.
    assert_eq!(
        book.confirm("anna@example.test", anna1.clone(), 9).err(),
        Some(Error::ContactKeyOlder)
    );
    assert!(book.remove(&anna1.account_id));
    // Removing the contact also drops this device's pin of her: only then is
    // a comparison of the older keys offered at all.
    record.forget_contact(&anna1.account_id);
    assert_eq!(
        book.state_of(&anna1, record.contact_pin(&anna1.account_id))
            .unwrap(),
        ContactState::Unknown
    );
    book.confirm("anna@example.test", anna1.clone(), 9).unwrap();
    record.confirm_contact(anna1.pinned());
    assert_eq!(
        book.state_of(&anna1, record.contact_pin(&anna1.account_id))
            .unwrap(),
        ContactState::Verified
    );
    assert!(record.confirmed_here(&anna1.pinned()));
    assert!(!record.confirmed_here(&anna2.pinned()));
    assert!(!record.confirmed_here(&other_keys(0x99, 1, "nobody").pinned()));
}

#[test]
fn the_record_raises_a_contact_pin_it_sees_and_refuses_an_older_one() {
    let anna1 = other_keys(0x31, 1, "anna 1");
    let anna2 = other_keys(0x31, 2, "anna 2");
    let anna2b = other_keys(0x31, 2, "anna 2 other");
    let mut r = SharingRecord::empty();
    r.note_contact(&anna1.pinned()).unwrap();
    r.note_contact(&anna2.pinned()).unwrap();
    assert_eq!(r.contact_pin(&anna1.account_id), Some(&anna2.pinned()));
    assert_eq!(
        r.note_contact(&anna1.pinned()).err(),
        Some(Error::ContactKeyOlder)
    );
    assert_eq!(
        r.note_contact(&anna2b.pinned()).err(),
        Some(Error::ContactKeyOlder)
    );
    r.note_contact(&anna2.pinned()).unwrap();
    assert!(!r.confirmed_here(&anna1.pinned()));
    assert!(!r.confirmed_here(&anna2.pinned()));
    assert_eq!(r.contact_pins().len(), 1);
}

#[test]
fn confirmed_here_compares_the_keys_not_only_the_account() {
    // Anna is confirmed here at generation 1. She rotates, and the web vault
    // (not this device) confirms generation 2: the book and the pin hold
    // generation 2, so the book says Verified, but this device never
    // compared those keys.
    let anna1 = other_keys(0x31, 1, "anna 1");
    let anna2 = other_keys(0x31, 2, "anna 2");
    let mut record = SharingRecord::empty();
    record.confirm_contact(anna1.pinned());
    let mut book = ContactBook::empty();
    book.confirm("anna@example.test", anna2.clone(), 5).unwrap();
    record
        .note_contact(&book.get(&anna2.account_id).unwrap().keys)
        .unwrap();
    assert_eq!(
        book.state_of(&anna2, record.contact_pin(&anna2.account_id))
            .unwrap(),
        ContactState::Verified
    );
    assert!(
        !record.confirmed_here(&anna2.pinned()),
        "compare again here"
    );
    assert!(record.confirmed_here(&anna1.pinned()));
    // Each field counts: the generation, and either key.
    let mut k = anna1.pinned();
    k.key_generation = 7;
    assert!(!record.confirmed_here(&k));
    let mut k = anna1.pinned();
    k.sign_public = anna2.sign_public;
    assert!(!record.confirmed_here(&k));
    let mut k = anna1.pinned();
    k.seal_public = anna2.seal_public;
    assert!(!record.confirmed_here(&k));
    // Comparing here again makes it count.
    record.confirm_contact(anna2.pinned());
    assert!(record.confirmed_here(&anna2.pinned()));
    assert!(!record.confirmed_here(&anna1.pinned()));
}

#[test]
fn a_pin_of_another_account_is_refused_not_ignored() {
    let anna = other_keys(0x31, 1, "anna");
    let bert = other_keys(0x32, 9, "bert");
    let mut book = ContactBook::empty();
    book.confirm("anna@example.test", anna.clone(), 5).unwrap();
    assert_eq!(
        book.state_of(&anna, Some(&bert.pinned())).err(),
        Some(Error::InvalidInput(InputError::OtherAccount))
    );
    assert_eq!(
        book.state_of(&anna, Some(&anna.pinned())).unwrap(),
        ContactState::Verified
    );
}

#[test]
fn confirm_checks_the_e_mail_and_the_keys() {
    let mut book = ContactBook::empty();
    let anna = other_keys(0x31, 1, "anna");
    assert_eq!(
        book.confirm("", anna.clone(), 1).err(),
        Some(Error::InvalidInput(InputError::TooShort))
    );
    let too_long = "a".repeat(MAX_EMAIL_BYTES + 1);
    assert_eq!(
        book.confirm(&too_long, anna.clone(), 1).err(),
        Some(Error::InvalidInput(InputError::TooLong))
    );
    let mut bad = anna.clone();
    bad.self_sig[3] ^= 4;
    assert_eq!(book.confirm("a@b", bad, 1).err(), Some(Error::Decrypt));
    assert!(book.contacts().is_empty());
    book.confirm(&long_email(1), anna, 1).unwrap();
}

#[test]
fn the_101st_contact_is_contacts_full() {
    let mut book = ContactBook::empty();
    for n in 0..MAX_CONTACTS {
        let id = sharer(u32::try_from(n).unwrap());
        book.confirm(&email(n), keys_for(id, &format!("c{n}"), 1), 1)
            .unwrap();
    }
    assert_eq!(book.contacts().len(), MAX_CONTACTS);
    let extra = keys_for(sharer(1_000), "one more", 1);
    assert_eq!(
        book.confirm("x@example.test", extra, 1).err(),
        Some(Error::ContactsFull)
    );
    assert_eq!(book.contacts().len(), MAX_CONTACTS);
    // Replacing one of the hundred is still allowed.
    let again = keys_for(sharer(5), "c5 rotated", 2);
    book.confirm(&email(5), again.clone(), 2).unwrap();
    assert_eq!(book.contacts().len(), MAX_CONTACTS);
    assert_eq!(book.state_of(&again, None).unwrap(), ContactState::Verified);
}

/// Keys of a fresh account with this id.
fn keys_for(id: AccountId, seed: &str, generation: u64) -> UserKeysPublic {
    let c = VaultContext {
        account_id: id,
        vault_id: VaultId::from_bytes([0x77; 16]),
        vk_epoch: 1,
    };
    let v = UnlockedVault::from_vault_key(c, VaultKey::from_test_bytes([0x66; 32])).unwrap();
    new_user_keys(&mut rng(seed), &v, generation)
        .unwrap()
        .1
        .public
}

/// 100 contacts in their largest form: the longest e-mails, the largest
/// generation and time stamp.
fn full_book() -> ContactBook {
    let mut book = ContactBook::empty();
    for n in 0..MAX_CONTACTS {
        let id = sharer(u32::try_from(n).unwrap());
        let p = keys_for(id, &format!("full {n}"), MAX_KEY_GENERATION);
        book.confirm(&long_email(n), p, u64::MAX).unwrap();
    }
    book
}

/// Fills a book with floors, one per sharer (the largest form per floor),
/// until the next one does not fit. Returns how many fit.
fn fill_floors(book: &mut ContactBook, start: u32) -> u32 {
    let mut n = 0u32;
    loop {
        match book.set_floor(sharer(start + n), item(start + n), u64::MAX, 3) {
            Ok(true) => n += 1,
            Err(Error::ContactsFull) => return n,
            other => panic!("{other:?}"),
        }
        assert!(n <= 1_000);
    }
}

#[test]
fn contacts_fit_the_padded_body_limit_at_100() {
    let v = my_vault();
    let mut book = full_book();
    // About 450 to 500 floors, one per sharer, fit next to 100 contacts with
    // the longest e-mails (Appendix B).
    let n = fill_floors(&mut book, 10_000);
    assert!((400..=600).contains(&n), "{n} floors fit");
    assert_eq!(book.floor_count(), usize::try_from(n).unwrap());
    // The CBOR fits the padded body exactly as the rule says.
    let len = book.to_cbor().unwrap().len();
    assert!(len < 61_440, "{len}");
    // A full book still seals and opens, and fits what the server stores.
    let blob = seal_contacts(&mut rng("full"), &v, &book, 1).unwrap();
    assert_eq!(blob.len(), 24 + 61_440 + 16);
    assert!(blob.len() <= 65_536);
    assert_eq!(open_contacts(&v, 1, &blob).unwrap(), book);
    // With 99 contacts and the room filled with floors, the 100th contact
    // does not fit: contacts_full, and nothing changed.
    assert!(book.remove(&sharer(0)));
    assert!(fill_floors(&mut book, 50_000) > 0);
    let before = book.clone();
    assert_eq!(
        book.confirm(&long_email(0), keys_for(sharer(0), "back", 1), 1)
            .err(),
        Some(Error::ContactsFull)
    );
    assert_eq!(book, before);
    assert_eq!(book.contacts().len(), MAX_CONTACTS - 1);
    // Grouped floors take less room: 1 000 floors of one sharer fit next to
    // 100 contacts with short e-mails.
    let mut grouped = ContactBook::empty();
    for n in 0..MAX_CONTACTS {
        let id = sharer(u32::try_from(n).unwrap());
        grouped
            .confirm(&email(n), keys_for(id, &format!("g{n}"), 1), 1)
            .unwrap();
    }
    for n in 0..u32::try_from(MAX_FLOORS).unwrap() {
        assert!(grouped.set_floor(sharer(1), item(n), 1, 3).unwrap());
    }
    assert_eq!(grouped.floor_count(), MAX_FLOORS);
    // The 1 001st is refused by count.
    assert_eq!(
        grouped.set_floor(sharer(1), item(5_000), 1, 3).err(),
        Some(Error::ContactsFull)
    );
    seal_contacts(&mut rng("grouped"), &v, &grouped, 2).unwrap();
}

#[test]
fn ended_floors_go_first_oldest_first_and_active_ones_stay() {
    let mut book = full_book();
    fill_floors(&mut book, 10_000);
    // Every share is still active: nothing can be dropped.
    assert_eq!(
        book.set_floor_making_room(sharer(30_000), item(1), 1, 3, |_, _| true)
            .err(),
        Some(Error::ContactsFull)
    );
    // The shares of floors 0 to 9 have ended: the oldest of them go first.
    let ended = |s: &AccountId| (0..10).any(|k| *s == sharer(10_000 + k));
    assert!(
        book.set_floor_making_room(sharer(30_000), item(1), 1, 3, |s, _| !ended(s))
            .unwrap()
    );
    assert_eq!(book.floor(&sharer(30_000), &item(1), 3), Some(1));
    assert_eq!(
        book.floor(&sharer(10_000), &item(10_000), 3),
        None,
        "the oldest ended floor went first"
    );
    assert_eq!(
        book.floor(&sharer(10_009), &item(10_009), 3),
        Some(u64::MAX),
        "a newer ended floor stayed"
    );
    assert_eq!(
        book.floor(&sharer(10_010), &item(10_010), 3),
        Some(u64::MAX),
        "an active floor stays"
    );
    // A contact is never dropped, and confirming one makes room the same way.
    assert_eq!(book.contacts().len(), MAX_CONTACTS);
    assert!(book.remove(&sharer(7)));
    let wide = keys_for(sharer(7), "wide", MAX_KEY_GENERATION);
    book.confirm_making_room(&long_email(7), wide.clone(), u64::MAX, |s, _| !ended(s))
        .unwrap();
    assert_eq!(book.state_of(&wide, None).unwrap(), ContactState::Verified);
}

#[test]
fn floors_only_rise_and_belong_to_a_restore_epoch() {
    let mut book = ContactBook::empty();
    assert_eq!(book.floors_epoch(), 0);
    assert!(book.set_floor(sharer(1), item(1), 5, 3).unwrap());
    assert_eq!(book.floors_epoch(), 3);
    assert_eq!(book.floor(&sharer(1), &item(1), 3), Some(5));
    // Never lowered.
    assert!(book.set_floor(sharer(1), item(1), 4, 3).unwrap());
    assert_eq!(book.floor(&sharer(1), &item(1), 3), Some(5));
    assert!(book.set_floor(sharer(1), item(1), 9, 3).unwrap());
    assert_eq!(book.floor(&sharer(1), &item(1), 3), Some(9));
    assert!(book.set_floor(sharer(1), item(2), 1, 3).unwrap());
    assert!(book.set_floor(sharer(2), item(1), 1, 3).unwrap());
    assert_eq!(book.floor_count(), 3);
    // A device that has not accepted the book's epoch writes no floors and
    // still sees them hold.
    assert!(!book.set_floor(sharer(1), item(3), 1, 2).unwrap());
    assert_eq!(book.floor(&sharer(1), &item(1), 2), Some(9));
    // After a newer accepted epoch the older floors no longer hold an item
    // back, and the first floor of the new epoch starts the list again.
    assert_eq!(book.floor(&sharer(1), &item(1), 4), None);
    assert!(book.set_floor(sharer(1), item(1), 2, 4).unwrap());
    assert_eq!(book.floors_epoch(), 4);
    assert_eq!(book.floor(&sharer(1), &item(1), 4), Some(2));
    assert_eq!(book.floor_count(), 1);
}

#[test]
fn a_merge_takes_the_floors_of_the_higher_epoch_as_a_whole() {
    let mut old = ContactBook::empty();
    old.set_floor(sharer(1), item(1), 50, 3).unwrap();
    old.set_floor(sharer(1), item(2), 60, 3).unwrap();
    let mut new = ContactBook::empty();
    new.set_floor(sharer(1), item(1), 2, 4).unwrap();

    // The newer epoch wins as a whole, never per item by maximum.
    let mut merged = new.clone();
    merged.merge_floors(&old);
    assert_eq!(merged.floors_epoch(), 4);
    assert_eq!(merged.floor(&sharer(1), &item(1), 4), Some(2));
    assert_eq!(merged.floor(&sharer(1), &item(2), 4), None);
    let mut merged = old.clone();
    merged.merge_floors(&new);
    assert_eq!(merged.floors_epoch(), 4);
    assert_eq!(merged.floor(&sharer(1), &item(1), 4), Some(2));
    assert_eq!(merged.floor_count(), 1);

    // Inside one epoch the higher floor of each item wins.
    let mut a = ContactBook::empty();
    a.set_floor(sharer(1), item(1), 10, 3).unwrap();
    a.set_floor(sharer(2), item(1), 1, 3).unwrap();
    let mut b = ContactBook::empty();
    b.set_floor(sharer(1), item(1), 20, 3).unwrap();
    b.set_floor(sharer(1), item(2), 5, 3).unwrap();
    a.merge_floors(&b);
    assert_eq!(a.floor(&sharer(1), &item(1), 3), Some(20));
    assert_eq!(a.floor(&sharer(1), &item(2), 3), Some(5));
    assert_eq!(a.floor(&sharer(2), &item(1), 3), Some(1));
    assert_eq!(a.floor_count(), 3);
}

/// A book in CBOR with unknown keys at every level that keeps them.
fn book_with_unknown_keys() -> Vec<u8> {
    let anna = other_keys(0x31, 3, "anna");
    let contact = Cbor::Map(vec![
        ("zz".into(), Cbor::text("before the known keys")),
        ("a".into(), Cbor::Bytes(anna.account_id.as_bytes().to_vec())),
        ("e".into(), Cbor::text("anna@example.test")),
        ("s".into(), Cbor::Bytes(anna.sign_public.to_vec())),
        ("x".into(), Cbor::Bytes(anna.seal_public.to_vec())),
        ("g".into(), Cbor::uint(3)),
        ("v".into(), Cbor::uint(1_700_000_000_000)),
        ("nick".into(), Cbor::text("A")),
    ]);
    let mut f = item(1).as_bytes().to_vec();
    f.extend(41u64.to_be_bytes());
    let floors = Cbor::Map(vec![
        ("a".into(), Cbor::Bytes(sharer(1).as_bytes().to_vec())),
        ("f".into(), Cbor::Array(vec![Cbor::Bytes(f)])),
        ("note".into(), Cbor::Bool(true)),
    ]);
    cbor::encode(&Cbor::Map(vec![
        ("schema".into(), Cbor::uint(1)),
        ("contacts".into(), Cbor::Array(vec![contact])),
        ("floors_epoch".into(), Cbor::uint(6)),
        ("floors".into(), Cbor::Array(vec![floors])),
        ("later".into(), Cbor::Array(vec![Cbor::uint(1)])),
    ]))
    .unwrap()
}

#[test]
fn contacts_round_trip_keep_unknown_keys_and_refuse_a_lower_or_other_rev() {
    let v = my_vault();
    let book = ContactBook::from_cbor(&book_with_unknown_keys()).unwrap();
    assert_eq!(book.contacts().len(), 1);
    assert_eq!(book.contacts()[0].extra.len(), 2);
    assert_eq!(book.floor(&sharer(1), &item(1), 6), Some(41));
    // Written back: the known keys first in schema order, then the unknown
    // keys in the order they were read.
    let written = cbor::decode(&book.to_cbor().unwrap()).unwrap();
    let keys = |v: &Cbor| -> Vec<String> {
        match v {
            Cbor::Map(m) => m.iter().map(|(k, _)| k.clone()).collect(),
            _ => panic!(),
        }
    };
    assert_eq!(
        keys(&written),
        ["schema", "contacts", "floors_epoch", "floors", "later"]
    );
    let Some(Cbor::Array(cs)) = written.get("contacts") else {
        panic!()
    };
    assert_eq!(keys(&cs[0]), ["a", "e", "s", "x", "g", "v", "zz", "nick"]);
    let Some(Cbor::Array(fs)) = written.get("floors") else {
        panic!()
    };
    assert_eq!(keys(&fs[0]), ["a", "f", "note"]);

    let blob = seal_contacts(&mut rng("book"), &v, &book, 12).unwrap();
    assert_eq!(blob.len(), 24 + 256 + 16 + 256);
    let opened = open_contacts(&v, 12, &blob).unwrap();
    assert_eq!(opened, book);
    assert_eq!(opened.to_cbor().unwrap(), book.to_cbor().unwrap());
    // `rev` is in the AAD: a lower or another revision does not open.
    for rev in [11, 13, 0, u64::MAX] {
        assert_eq!(
            open_contacts(&v, rev, &blob).err(),
            Some(Error::Decrypt),
            "{rev}"
        );
    }
    // Neither does another account, vault, epoch or vault key.
    for c in [
        VaultContext {
            account_id: account(0x12),
            ..ctx()
        },
        VaultContext {
            vault_id: vault(0x23),
            ..ctx()
        },
        VaultContext {
            vk_epoch: 2,
            ..ctx()
        },
    ] {
        assert_eq!(
            open_contacts(&unlocked(c, 7), 12, &blob).err(),
            Some(Error::Decrypt)
        );
    }
    assert_eq!(
        open_contacts(&unlocked(ctx(), 8), 12, &blob).err(),
        Some(Error::Decrypt)
    );
    // Nor the sharing record's key: K_contacts and K_record differ.
    assert_eq!(open_sharing_record(&v, &blob).err(), Some(Error::Decrypt));
    // More than the server stores is too large before any decryption.
    assert_eq!(
        open_contacts(&v, 12, &vec![0; 65_537]).err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn the_contacts_aad_is_the_specified_tlv() {
    let v = my_vault();
    let book = ContactBook::empty();
    let blob = seal_contacts(&mut ReplayRng::new(vec![vec![5; 24]]), &v, &book, 9).unwrap();
    let mut aad = label("ferret/v1/contacts");
    aad.extend(t(0x03, &[1]));
    aad.extend(t(0x10, ctx().account_id.as_bytes()));
    aad.extend(t(0x11, ctx().vault_id.as_bytes()));
    aad.extend(t(0x20, &1u64.to_be_bytes()));
    aad.extend(t(0x22, &9u64.to_be_bytes()));
    let k = derived_keys(&ctx(), &vk(7)).unwrap();
    let padded = ferret_core::testing::prim::aead_open(&k.k_contacts, &aad, &blob).unwrap();
    assert_eq!(padded.len(), 256);
    let len = ferret_core::item::pad::unpad(&padded).unwrap();
    assert_eq!(&padded[..len], book.to_cbor().unwrap().as_slice());
    let empty = cbor::decode(&book.to_cbor().unwrap()).unwrap();
    assert_eq!(empty.get("schema"), Some(&Cbor::uint(1)));
    assert_eq!(empty.get("contacts"), Some(&Cbor::Array(vec![])));
    assert_eq!(empty.get("floors_epoch"), Some(&Cbor::uint(0)));
    assert_eq!(empty.get("floors"), Some(&Cbor::Array(vec![])));
}

fn own_share(share: u32, item_n: u32, recipient: u32, generation: u64) -> OwnShare {
    let mut id = [0x77u8; 16];
    id[12..].copy_from_slice(&share.to_be_bytes());
    OwnShare {
        share_id: ShareId::from_bytes(id),
        item_id: item(item_n),
        recipient: sharer(recipient),
        key_generation: generation,
        ik_commit: [0x0c; 32],
        prev_commit: [0x0b; 32],
    }
}

#[test]
fn the_books_own_shares_round_trip_and_only_the_users_own_vouch() {
    let v = my_vault();
    // A book with no own share writes no `shares` key (books before them
    // read the same).
    let empty = ContactBook::empty();
    assert!(empty.own_shares().is_empty());
    assert!(
        cbor::decode(&empty.to_cbor().unwrap())
            .unwrap()
            .get("shares")
            .is_none()
    );
    let mut book = ContactBook::from_cbor(&book_with_unknown_keys()).unwrap();
    let a = own_share(1, 1, 1, 2);
    let b = own_share(2, 1, 2, 1);
    book.add_share(a).unwrap();
    book.add_share(b).unwrap();
    assert_eq!(book.own_shares(), [a, b]);
    // Written after the floors, before the unknown keys; 120 bytes each.
    let written = cbor::decode(&book.to_cbor().unwrap()).unwrap();
    let Cbor::Map(m) = &written else { panic!() };
    let keys: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "schema",
            "contacts",
            "floors_epoch",
            "floors",
            "shares",
            "later"
        ]
    );
    let Some(Cbor::Array(list)) = written.get("shares") else {
        panic!()
    };
    let mut first = Vec::new();
    first.extend_from_slice(a.share_id.as_bytes());
    first.extend_from_slice(a.item_id.as_bytes());
    first.extend_from_slice(a.recipient.as_bytes());
    first.extend_from_slice(&2u64.to_be_bytes());
    first.extend_from_slice(&[0x0c; 32]);
    first.extend_from_slice(&[0x0b; 32]);
    assert_eq!(list[0], Cbor::Bytes(first));
    let blob = seal_contacts(&mut rng("shares"), &v, &book, 3).unwrap();
    assert_eq!(open_contacts(&v, 3, &blob).unwrap(), book);
    // Only the same share, item and recipient, at the entry's generation or
    // a newer one, for the item key given (its newest or the one before),
    // vouches; `None` (the user's "Continue sharing") skips the item key.
    let e = book.own_share(&a.share_id).unwrap();
    let key = Some(&[0x0c; 32]);
    assert!(e.vouches(&a.share_id, &a.item_id, &a.recipient, 2, key));
    assert!(e.vouches(&a.share_id, &a.item_id, &a.recipient, 3, key));
    assert!(!e.vouches(&a.share_id, &a.item_id, &a.recipient, 1, key));
    assert!(!e.vouches(&a.share_id, &item(2), &a.recipient, 2, key));
    assert!(!e.vouches(&a.share_id, &a.item_id, &sharer(9), 2, key));
    assert!(!e.vouches(&b.share_id, &a.item_id, &a.recipient, 2, key));
    assert!(
        !e.vouches(&a.share_id, &a.item_id, &a.recipient, 2, Some(&[0x0d; 32])),
        "a grant for another item key"
    );
    assert!(
        e.vouches(&a.share_id, &a.item_id, &a.recipient, 2, Some(&[0x0b; 32])),
        "the key before"
    );
    assert!(e.vouches(&a.share_id, &a.item_id, &a.recipient, 2, None));
    // A new share to the same recipient of the same item replaces the entry.
    let again = own_share(3, 1, 1, 2);
    book.add_share(again).unwrap();
    assert_eq!(book.own_shares(), [b, again]);
    // After a re-key of item 1 from the server's row under F to the item key
    // K: exactly the shares named go; a resealed one moves to K with F before
    // it, and up to the generation it was sealed for (never down); every other
    // entry stays exactly as it is (a paused share, one the server's list left
    // out, a stale entry from an older book), and so do another item's.
    let other = own_share(4, 2, 1, 1);
    let paused = own_share(5, 1, 3, 1);
    book.add_share(other).unwrap();
    book.add_share(paused).unwrap();
    let grant = |s: &OwnShare, generation: u64| ShareGrant {
        share_id: s.share_id,
        sharer: account(1),
        sharer_vault: vault(1),
        item_id: s.item_id,
        recipient: s.recipient,
        key_generation: generation,
        ik_seal: [0; 80],
        grant_sig: [0; 64],
    };
    let f = [0x0c; 32];
    let k = [0x0e; 32];
    let unchanged = book.clone();
    assert!(
        !book.after_rekey(&item(1), &f, &k, &[], &[], false),
        "nothing resealed, nothing named"
    );
    assert_eq!(book, unchanged);
    assert!(book.after_rekey(
        &item(1),
        &f,
        &k,
        &[grant(&again, 5)],
        b.share_id.as_bytes(),
        false
    ));
    let resealed = OwnShare {
        key_generation: 5,
        ik_commit: k,
        prev_commit: f,
        ..again
    };
    assert_eq!(book.own_shares(), [resealed, other, paused]);
    // A resurrection names the item: every share of it goes, another item's stay.
    assert!(book.after_rekey(&item(1), &k, &k, &[], item(1).as_bytes(), false));
    assert_eq!(book.own_shares(), [other]);
    assert!(!book.after_rekey(&item(1), &k, &k, &[], item(1).as_bytes(), false));
    // A prune keeps the shares named by share or by item: the others ended
    // with a deleted item.
    book.add_share(again).unwrap();
    assert!(
        !book.keep_shares(&[item(2).as_bytes().as_slice(), again.share_id.as_bytes()].concat())
    );
    assert!(book.keep_shares(item(2).as_bytes()));
    assert_eq!(book.own_shares(), [other]);
}

#[test]
fn the_book_holds_at_most_ten_shares_of_an_item_and_a_thousand_in_all() {
    let mut book = ContactBook::empty();
    for n in 0..MAX_SHARES_PER_ITEM {
        let n = u32::try_from(n).unwrap();
        book.add_share(own_share(n, 1, n, 1)).unwrap();
    }
    let before = book.clone();
    assert_eq!(
        book.add_share(own_share(99, 1, 99, 1)),
        Err(Error::ContactsFull)
    );
    assert_eq!(book, before);
    // A generation outside 1 to 2^32 - 1 is refused.
    assert_eq!(
        book.add_share(own_share(98, 2, 98, 0)).err(),
        Some(Error::Malformed(MalformedKind::UserKeys))
    );
    // In all: 1 000, or what still fits the padded body.
    let mut book = ContactBook::empty();
    let mut n = 0u32;
    let refused = loop {
        match book.add_share(own_share(n, n / 10, n % 10, 1)) {
            Ok(()) => n += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(refused, Error::ContactsFull);
    assert!(book.own_shares().len() <= MAX_OWN_SHARES);
    let v = my_vault();
    seal_contacts(&mut rng("full"), &v, &book, 1).unwrap();
}

#[test]
fn a_book_with_malformed_own_shares_is_refused() {
    let entry = |s: &OwnShare| {
        let mut b = Vec::new();
        b.extend_from_slice(s.share_id.as_bytes());
        b.extend_from_slice(s.item_id.as_bytes());
        b.extend_from_slice(s.recipient.as_bytes());
        b.extend_from_slice(&s.key_generation.to_be_bytes());
        b.extend_from_slice(&s.ik_commit);
        b.extend_from_slice(&s.prev_commit);
        Cbor::Bytes(b)
    };
    let book = |shares: Cbor| {
        cbor::encode(&Cbor::Map(vec![
            ("schema".into(), Cbor::uint(1)),
            ("contacts".into(), Cbor::Array(vec![])),
            ("floors_epoch".into(), Cbor::uint(0)),
            ("floors".into(), Cbor::Array(vec![])),
            ("shares".into(), shares),
        ]))
        .unwrap()
    };
    let a = own_share(1, 1, 1, 1);
    let Cbor::Bytes(ref short) = entry(&a) else {
        panic!()
    };
    let many: Vec<Cbor> = (0..1_001).map(|n| entry(&own_share(n, n, n, 1))).collect();
    for (name, shares) in [
        ("not an array", Cbor::uint(1)),
        ("not bytes", Cbor::Array(vec![Cbor::uint(1)])),
        (
            "55 bytes",
            Cbor::Array(vec![Cbor::Bytes(short[..55].to_vec())]),
        ),
        (
            "57 bytes",
            Cbor::Array(vec![Cbor::Bytes(short[..57].to_vec())]),
        ),
        (
            "88 bytes (the earlier form)",
            Cbor::Array(vec![Cbor::Bytes(short[..88].to_vec())]),
        ),
        (
            "121 bytes",
            Cbor::Array(vec![Cbor::Bytes([short.as_slice(), &[0]].concat())]),
        ),
        ("1 001 shares", Cbor::Array(many)),
    ] {
        assert_eq!(
            ContactBook::from_cbor(&book(shares)).err(),
            Some(Error::Malformed(MalformedKind::ContactBook)),
            "{name}"
        );
    }
    assert_eq!(
        ContactBook::from_cbor(&book(Cbor::Array(vec![entry(&a)])))
            .unwrap()
            .own_shares(),
        [a]
    );
}

#[test]
fn a_malformed_book_is_refused() {
    let anna = other_keys(0x31, 1, "anna");
    let entry = |acct: &[u8], email: &str, g: u64| {
        Cbor::Map(vec![
            ("a".into(), Cbor::Bytes(acct.to_vec())),
            ("e".into(), Cbor::text(email)),
            ("s".into(), Cbor::Bytes(anna.sign_public.to_vec())),
            ("x".into(), Cbor::Bytes(anna.seal_public.to_vec())),
            ("g".into(), Cbor::uint(g)),
            ("v".into(), Cbor::uint(1)),
        ])
    };
    let book = |contacts: Vec<Cbor>, floors: Vec<Cbor>| {
        cbor::encode(&Cbor::Map(vec![
            ("schema".into(), Cbor::uint(1)),
            ("contacts".into(), Cbor::Array(contacts)),
            ("floors_epoch".into(), Cbor::uint(0)),
            ("floors".into(), Cbor::Array(floors)),
        ]))
        .unwrap()
    };
    let a = anna.account_id.as_bytes();
    let bad = Error::Malformed(MalformedKind::ContactBook);
    // Two entries for one account, a short account id, an empty or too long
    // e-mail, a generation of 0.
    for bytes in [
        book(vec![entry(a, "a@b", 1), entry(a, "c@d", 1)], vec![]),
        book(vec![entry(&a[..15], "a@b", 1)], vec![]),
        book(vec![entry(a, "", 1)], vec![]),
        book(vec![entry(a, &"x".repeat(255), 1)], vec![]),
        book(vec![entry(a, "a@b", 0)], vec![]),
        book(vec![entry(a, "a@b", MAX_KEY_GENERATION + 1)], vec![]),
        // A floor entry that is not 24 bytes, and one sharer listed twice.
        book(
            vec![],
            vec![Cbor::Map(vec![
                ("a".into(), Cbor::Bytes(a.to_vec())),
                ("f".into(), Cbor::Array(vec![Cbor::Bytes(vec![0; 23])])),
            ])],
        ),
        book(
            vec![],
            vec![
                Cbor::Map(vec![
                    ("a".into(), Cbor::Bytes(a.to_vec())),
                    ("f".into(), Cbor::Array(vec![])),
                ]),
                Cbor::Map(vec![
                    ("a".into(), Cbor::Bytes(a.to_vec())),
                    ("f".into(), Cbor::Array(vec![])),
                ]),
            ],
        ),
    ] {
        assert_eq!(ContactBook::from_cbor(&bytes).err(), Some(bad));
    }
    // 101 contacts.
    let many: Vec<Cbor> = (0..=MAX_CONTACTS)
        .map(|n| entry(sharer(u32::try_from(n).unwrap()).as_bytes(), "a@b", 1))
        .collect();
    assert_eq!(ContactBook::from_cbor(&book(many, vec![])).err(), Some(bad));
    // More than 1 000 floors.
    let floors: Vec<Cbor> = (0..=u32::try_from(MAX_FLOORS).unwrap())
        .map(|n| {
            let mut f = item(n).as_bytes().to_vec();
            f.extend(1u64.to_be_bytes());
            Cbor::Map(vec![
                ("a".into(), Cbor::Bytes(sharer(n).as_bytes().to_vec())),
                ("f".into(), Cbor::Array(vec![Cbor::Bytes(f)])),
            ])
        })
        .collect();
    assert_eq!(
        ContactBook::from_cbor(&book(vec![], floors)).err(),
        Some(bad)
    );
    // Another schema is not read.
    let other = cbor::encode(&Cbor::Map(vec![("schema".into(), Cbor::uint(2))])).unwrap();
    assert_eq!(
        ContactBook::from_cbor(&other).err(),
        Some(Error::Unsupported)
    );
}

// ------------------------------------------------------ sharing record

#[test]
fn the_sharing_record_round_trips_under_k_record_only() {
    let v = my_vault();
    let mut r = SharingRecord::empty();
    let (_, own) = new_user_keys(&mut rng("own"), &v, 2).unwrap();
    r.pin_own_keys(&own.public, 4).unwrap();
    r.note_book(17, 4);
    r.confirm_contact(other_keys(0x31, 1, "anna").pinned());
    r.note_contact(&other_keys(0x32, 3, "bert").pinned())
        .unwrap();
    r.note_item(item(1), 5, [0xab; 32], 4);
    r.note_item(item(1), 4, [0xcd; 32], 4);
    assert_eq!(r.item(&item(1)), Some((5, [0xab; 32])));
    r.note_item(item(1), 6, [0xcd; 32], 4);
    assert_eq!(r.item(&item(1)), Some((6, [0xcd; 32])));
    // An unknown top-level key, as a later version writes it.
    let mut m = cbor::decode(&r.to_cbor().unwrap())
        .unwrap()
        .into_map()
        .unwrap();
    m.push(("later".into(), Cbor::uint(3)));
    let r = SharingRecord::from_cbor(&cbor::encode(&Cbor::Map(m)).unwrap()).unwrap();
    assert_eq!(
        r.book_floor(),
        Some(BookFloor {
            rev: 17,
            restore_epoch: 4
        })
    );
    assert_eq!(r.items().len(), 1);

    let blob = seal_sharing_record(&mut rng("record"), &v, &r).unwrap();
    let opened = open_sharing_record(&v, &blob).unwrap();
    assert_eq!(opened, r);
    assert_eq!(opened.to_cbor().unwrap(), r.to_cbor().unwrap());

    // The AAD binds account, vault and epoch; K_record is not K_contacts.
    for c in [
        VaultContext {
            account_id: account(0x12),
            ..ctx()
        },
        VaultContext {
            vault_id: vault(0x23),
            ..ctx()
        },
        VaultContext {
            vk_epoch: 2,
            ..ctx()
        },
    ] {
        assert_eq!(
            open_sharing_record(&unlocked(c, 7), &blob).err(),
            Some(Error::Decrypt)
        );
    }
    assert_eq!(open_contacts(&v, 0, &blob).err(), Some(Error::Decrypt));
    let mut aad = label("ferret/v1/sharing-record");
    aad.extend(t(0x03, &[1]));
    aad.extend(t(0x10, ctx().account_id.as_bytes()));
    aad.extend(t(0x11, ctx().vault_id.as_bytes()));
    aad.extend(t(0x20, &1u64.to_be_bytes()));
    let k = derived_keys(&ctx(), &vk(7)).unwrap();
    ferret_core::testing::prim::aead_open(&k.k_record, &aad, &blob).unwrap();
    assert_ne!(k.k_record, k.k_contacts);
}

#[test]
fn the_record_holds_the_floor_of_the_book() {
    let mut r = SharingRecord::empty();
    r.check_book(1, 3).unwrap();
    r.note_book(5, 3);
    r.check_book(5, 3).unwrap();
    r.check_book(6, 3).unwrap();
    assert_eq!(r.check_book(4, 3).err(), Some(Error::ContactsOlder));
    // An older accepted epoch than the floor's does not lower it either.
    assert_eq!(r.check_book(4, 2).err(), Some(Error::ContactsOlder));
    // After a newer accepted restore the floor starts again.
    r.check_book(1, 4).unwrap();
    r.note_book(2, 4);
    assert_eq!(
        r.book_floor(),
        Some(BookFloor {
            rev: 2,
            restore_epoch: 4
        })
    );
    // Never lowered by a note.
    r.note_book(1, 4);
    assert_eq!(
        r.book_floor(),
        Some(BookFloor {
            rev: 2,
            restore_epoch: 4
        })
    );
}

#[test]
fn an_item_goes_lower_only_through_the_restore_replace() {
    let mut r = SharingRecord::empty();
    r.note_item(item(1), 9, [1; 32], 2);
    r.note_item(item(1), 3, [2; 32], 2);
    assert_eq!(r.item(&item(1)), Some((9, [1; 32])));
    // Not inside the epoch the entry was written in, nor an older one.
    for epoch in [0, 1, 2] {
        assert_eq!(
            r.replace_item_after_restore(item(1), 3, [2; 32], epoch),
            Err(Error::InvalidState),
            "epoch {epoch}"
        );
        assert_eq!(r.item(&item(1)), Some((9, [1; 32])));
    }
    // Once after a newer accepted restore epoch...
    r.replace_item_after_restore(item(1), 3, [2; 32], 3)
        .unwrap();
    assert_eq!(r.item(&item(1)), Some((3, [2; 32])));
    assert_eq!(r.items()[0].restore_epoch, 3);
    // ...and not again in that epoch.
    assert_eq!(
        r.replace_item_after_restore(item(1), 1, [4; 32], 3),
        Err(Error::InvalidState)
    );
    assert_eq!(r.item(&item(1)), Some((3, [2; 32])));
    // A note keeps the newer epoch when it raises the entry, and leaves the
    // epoch alone when it does not.
    r.note_item(item(1), 2, [5; 32], 4);
    assert_eq!(r.items()[0].restore_epoch, 3);
    r.note_item(item(1), 7, [5; 32], 4);
    assert_eq!(r.items()[0].restore_epoch, 4);
    r.replace_item_after_restore(item(2), 1, [3; 32], 0)
        .unwrap();
    assert_eq!(r.items().len(), 2);
    // The epoch survives a round trip.
    let back = SharingRecord::from_cbor(&r.to_cbor().unwrap()).unwrap();
    assert_eq!(back.items(), r.items());
}

#[test]
fn the_record_keeps_a_recipients_floor_per_restore_epoch() {
    let mut r = SharingRecord::empty();
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 3), None);
    r.note_recipient_floor(sharer(1), item(1), 5, 3);
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 3), Some(5));
    // Within an epoch it only rises.
    r.note_recipient_floor(sharer(1), item(1), 4, 3);
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 3), Some(5));
    r.note_recipient_floor(sharer(1), item(1), 7, 3);
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 3), Some(7));
    r.note_recipient_floor(sharer(2), item(1), 2, 3);
    // A caller whose epoch is behind still meets the floor; a newer accepted
    // epoch does not.
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 2), Some(7));
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 4), None);
    // An older epoch's note never replaces a newer one.
    r.note_recipient_floor(sharer(1), item(1), 9, 2);
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 3), Some(7));
    // Through the CBOR, and a record without floors writes no key for them.
    let back = SharingRecord::from_cbor(&r.to_cbor().unwrap()).unwrap();
    assert_eq!(back.recipient_floors(), r.recipient_floors());
    let none = cbor::decode(&SharingRecord::empty().to_cbor().unwrap())
        .unwrap()
        .into_map()
        .unwrap();
    assert!(none.iter().all(|(k, _)| k != "floors"));
    // The first note of a newer epoch replaces the floor, and every floor of
    // an older epoch goes.
    r.note_recipient_floor(sharer(1), item(1), 2, 4);
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 4), Some(2));
    assert_eq!(r.recipient_floors().len(), 1);
}

#[test]
fn a_contact_keeps_at_most_its_budget_of_floors_and_none_is_let_go_for_room() {
    let mut r = SharingRecord::empty();
    for n in 0..3 {
        assert!(r.has_room_for(&sharer(1), &item(n), 3));
        r.note_recipient_floor(sharer(1), item(n), 1, 0);
    }
    assert_eq!(r.recipient_floor_count(&sharer(1)), 3);
    // At the budget a new item has no room, and nothing goes to make some.
    assert!(!r.has_room_for(&sharer(1), &item(9), 3));
    assert_eq!(r.recipient_floor_count(&sharer(1)), 3);
    // A floor the record holds can always rise, and another contact is not touched.
    assert!(r.has_room_for(&sharer(1), &item(1), 3));
    assert!(r.has_room_for(&sharer(2), &item(9), 3));
    // Forgetting the contact frees nothing; only the removal to make room does.
    r.forget_contact(&sharer(1));
    assert!(!r.has_room_for(&sharer(1), &item(9), 3));
    r.free_contact_floors(&sharer(1));
    assert!(r.has_room_for(&sharer(1), &item(9), 3));
    assert_eq!(FLOORS_PER_CONTACT, 300);
}

#[test]
fn only_removing_a_contact_to_make_room_frees_its_floors() {
    let mut r = SharingRecord::empty();
    r.note_recipient_floor(sharer(1), item(1), 5, 0);
    r.note_recipient_floor(sharer(2), item(1), 5, 0);
    // Forgetting a contact (a removal, here or on another device as a newer book shows it) drops the pin only: the
    // floors stay, so a server that steers a removal cannot make an older row open after a new comparison.
    r.forget_contact(&sharer(1));
    assert_eq!(r.recipient_floor(&sharer(1), &item(1), 0), Some(5));
    // The user's removal to make room frees them.
    r.free_contact_floors(&sharer(1));
    assert_eq!(r.recipient_floor_count(&sharer(1)), 0);
    assert_eq!(r.recipient_floor(&sharer(2), &item(1), 0), Some(5));
    // The book: an ordinary removal keeps the person's floors; a removal to make room takes them.
    let mut book = ContactBook::empty();
    book.confirm("a@example.test", keys_for(sharer(1), "a", 1), 1)
        .unwrap();
    book.confirm("b@example.test", keys_for(sharer(2), "b", 1), 1)
        .unwrap();
    book.set_floor(sharer(1), item(1), 5, 0).unwrap();
    book.set_floor(sharer(2), item(1), 5, 0).unwrap();
    let mut freeing = book.clone();
    assert!(book.remove(&sharer(1)));
    assert_eq!(book.floor(&sharer(1), &item(1), 0), Some(5));
    assert!(freeing.remove_freeing_room(&sharer(1)));
    assert_eq!(freeing.floor(&sharer(1), &item(1), 0), None);
    assert_eq!(freeing.floor(&sharer(2), &item(1), 0), Some(5));
}

#[test]
fn a_malformed_floor_of_the_record_is_refused() {
    let bad = Error::Malformed(MalformedKind::SharingRecord);
    let mut r = SharingRecord::empty();
    r.note_recipient_floor(sharer(1), item(1), 5, 3);
    let map = || {
        cbor::decode(&r.to_cbor().unwrap())
            .unwrap()
            .into_map()
            .unwrap()
    };
    record_from(map()).unwrap();
    // An entry of another length, a duplicate, and a list that is not one.
    let mut m = map();
    let Some(Cbor::Bytes(entry)) = list_mut(&mut m, "floors").first_mut() else {
        panic!()
    };
    entry.push(0);
    assert_eq!(record_from(m).err(), Some(bad));
    let mut m = map();
    let first = list_mut(&mut m, "floors")[0].clone();
    list_mut(&mut m, "floors").push(first);
    assert_eq!(record_from(m).err(), Some(bad));
    let mut m = map();
    list_mut(&mut m, "floors").push(Cbor::uint(1));
    assert_eq!(record_from(m).err(), Some(bad));
    let mut m: Vec<(String, Cbor)> = map().into_iter().filter(|(k, _)| k != "floors").collect();
    m.push(("floors".into(), Cbor::uint(1)));
    assert_eq!(record_from(m).err(), Some(bad));
}

/// The CBOR of a record with every field, as a map to edit.
fn full_record_map() -> Vec<(String, Cbor)> {
    let mut r = SharingRecord::empty();
    let (_, own) = new_user_keys(&mut rng("own"), &my_vault(), 2).unwrap();
    r.pin_own_keys(&own.public, 4).unwrap();
    r.note_book(3, 4);
    r.note_item(item(1), 5, [0xab; 32], 4);
    r.confirm_contact(other_keys(0x31, 1, "anna").pinned());
    cbor::decode(&r.to_cbor().unwrap())
        .unwrap()
        .into_map()
        .unwrap()
}

fn record_from(m: Vec<(String, Cbor)>) -> Result<SharingRecord, Error> {
    SharingRecord::from_cbor(&cbor::encode(&Cbor::Map(m)).unwrap())
}

fn list_mut<'a>(m: &'a mut [(String, Cbor)], key: &str) -> &'a mut Vec<Cbor> {
    match m.iter_mut().find(|(k, _)| k == key) {
        Some((_, Cbor::Array(list))) => list,
        _ => panic!("no list {key}"),
    }
}

fn map_mut<'a>(m: &'a mut [(String, Cbor)], key: &str) -> &'a mut Vec<(String, Cbor)> {
    match m.iter_mut().find(|(k, _)| k == key) {
        Some((_, Cbor::Map(inner))) => inner,
        _ => panic!("no map {key}"),
    }
}

#[test]
fn a_malformed_record_is_refused() {
    let bad = Error::Malformed(MalformedKind::SharingRecord);
    record_from(full_record_map()).unwrap();
    // An unknown key inside each closed map.
    for key in ["book", "own"] {
        let mut m = full_record_map();
        map_mut(&mut m, key).push(("z".into(), Cbor::uint(1)));
        assert_eq!(record_from(m).err(), Some(bad), "{key}");
    }
    for key in ["pins", "here"] {
        let mut m = full_record_map();
        let Some(Cbor::Map(entry)) = list_mut(&mut m, key).first_mut() else {
            panic!()
        };
        entry.push(("z".into(), Cbor::uint(1)));
        assert_eq!(record_from(m).err(), Some(bad), "{key}");
    }
    // A pin carries its restore epoch as a u64; a "confirmed here" entry has
    // none.
    let mut m = full_record_map();
    let Some(Cbor::Map(pin)) = list_mut(&mut m, "pins").first_mut() else {
        panic!()
    };
    let epoch = pin.iter_mut().find(|(k, _)| k == "e").unwrap();
    assert!(epoch.1 == Cbor::uint(4));
    epoch.1 = Cbor::Bytes(vec![4]);
    assert_eq!(record_from(m).err(), Some(bad));
    let mut m = full_record_map();
    let Some(Cbor::Map(entry)) = list_mut(&mut m, "here").first_mut() else {
        panic!()
    };
    entry.push(("e".into(), Cbor::uint(4)));
    assert_eq!(record_from(m).err(), Some(bad));
    // A missing key inside a closed map, and a missing list.
    let mut m = full_record_map();
    map_mut(&mut m, "own").retain(|(k, _)| k != "e");
    assert_eq!(record_from(m).err(), Some(bad));
    for key in ["items", "pins", "here"] {
        let mut m = full_record_map();
        m.retain(|(k, _)| k != key);
        assert_eq!(record_from(m).err(), Some(bad), "{key}");
    }
    // An item or an account listed twice.
    for key in ["items", "pins", "here"] {
        let mut m = full_record_map();
        let list = list_mut(&mut m, key);
        let first = list.first().cloned().unwrap();
        list.push(first);
        assert_eq!(record_from(m).err(), Some(bad), "{key}");
    }
    // Wrong lengths and ranges.
    for len in [0, 56, 63, 65] {
        let mut m = full_record_map();
        *list_mut(&mut m, "items") = vec![Cbor::Bytes(vec![1; len])];
        assert_eq!(record_from(m).err(), Some(bad), "{len}");
    }
    let mut m = full_record_map();
    map_mut(&mut m, "own")
        .iter_mut()
        .find(|(k, _)| k == "g")
        .unwrap()
        .1 = Cbor::uint(0);
    assert_eq!(record_from(m).err(), Some(bad));
    let mut m = full_record_map();
    map_mut(&mut m, "own")
        .iter_mut()
        .find(|(k, _)| k == "s")
        .unwrap()
        .1 = Cbor::Bytes(vec![0; 31]);
    assert_eq!(record_from(m).err(), Some(bad));
    // Another schema, and bytes that are not CBOR of this shape.
    let mut m = full_record_map();
    m.iter_mut().find(|(k, _)| k == "schema").unwrap().1 = Cbor::uint(2);
    assert_eq!(record_from(m).err(), Some(Error::Unsupported));
    let bytes = cbor::encode(&Cbor::Map(full_record_map())).unwrap();
    assert_eq!(
        SharingRecord::from_cbor(&bytes[..bytes.len() - 1]).err(),
        Some(Error::Malformed(MalformedKind::Cbor))
    );
    // A key twice in the map: 0xa2 "schema" 1 "schema" 1.
    let mut twice = vec![0xa2];
    for _ in 0..2 {
        twice.push(0x66);
        twice.extend(b"schema");
        twice.push(0x01);
    }
    assert_eq!(
        SharingRecord::from_cbor(&twice).err(),
        Some(Error::Malformed(MalformedKind::CborDuplicateKey))
    );
    assert_eq!(
        SharingRecord::from_cbor(&cbor::encode(&Cbor::Array(vec![])).unwrap()).err(),
        Some(bad)
    );
    // Longer than a sealed padded body, before any decryption.
    assert_eq!(
        open_sharing_record(&my_vault(), &vec![0; 24 + 61_440 + 16 + 1]).err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn one_item_twice_under_a_sharer_is_refused() {
    let mut f = item(1).as_bytes().to_vec();
    f.extend(1u64.to_be_bytes());
    let bytes = cbor::encode(&Cbor::Map(vec![
        ("schema".into(), Cbor::uint(1)),
        ("contacts".into(), Cbor::Array(vec![])),
        ("floors_epoch".into(), Cbor::uint(0)),
        (
            "floors".into(),
            Cbor::Array(vec![Cbor::Map(vec![
                ("a".into(), Cbor::Bytes(sharer(1).as_bytes().to_vec())),
                (
                    "f".into(),
                    Cbor::Array(vec![Cbor::Bytes(f.clone()), Cbor::Bytes(f)]),
                ),
            ])]),
        ),
    ]))
    .unwrap();
    assert_eq!(
        ContactBook::from_cbor(&bytes).err(),
        Some(Error::Malformed(MalformedKind::ContactBook))
    );
}

#[test]
fn a_merge_keeps_the_other_copys_unknown_keys_of_a_sharer() {
    // The server's book (the base after a 409) and the device's copy both
    // hold sharer 1; only the device's copy has an unknown key for her.
    let mut server = ContactBook::empty();
    server.set_floor(sharer(1), item(1), 4, 3).unwrap();
    let mut mine = ContactBook::empty();
    mine.set_floor(sharer(1), item(2), 7, 3).unwrap();
    let mut m = cbor::decode(&mine.to_cbor().unwrap())
        .unwrap()
        .into_map()
        .unwrap();
    let Some(Cbor::Map(group)) = list_mut(&mut m, "floors").first_mut() else {
        panic!()
    };
    group.push(("note".into(), Cbor::text("kept")));
    let mine = ContactBook::from_cbor(&cbor::encode(&Cbor::Map(m)).unwrap()).unwrap();
    let mut merged = server.clone();
    merged.merge_floors(&mine);
    assert_eq!(merged.floor(&sharer(1), &item(1), 3), Some(4));
    assert_eq!(merged.floor(&sharer(1), &item(2), 3), Some(7));
    assert_eq!(merged.floors()[0].extra.len(), 1);
    assert_eq!(merged.floors()[0].extra[0].0, "note");
    // The base's order comes first.
    assert_eq!(merged.floors()[0].items[0].0, item(1));
}

// --------------------------------------------------------------- ids, keys

#[test]
fn share_ids_are_16_raw_bytes() {
    let id = ShareId::from_bytes([3; 16]);
    assert_eq!(ShareId::LEN, 16);
    assert_eq!(id.as_bytes(), &[3; 16]);
    assert_ne!(id, ShareId::from_bytes([4; 16]));
}

#[test]
fn k_contacts_and_k_record_are_vk_derive_of_their_names() {
    let k = derived_keys(&ctx(), &vk(7)).unwrap();
    let mut salt = label("ferret/v1/vk-derive");
    salt.extend(t(0x10, ctx().account_id.as_bytes()));
    salt.extend(t(0x11, ctx().vault_id.as_bytes()));
    salt.extend(t(0x20, &1u64.to_be_bytes()));
    let mut want = [0u8; 32];
    ferret_core::testing::prim::hkdf_sha256(&salt, &[7; 32], b"ferret/v1/contacts", &mut want)
        .unwrap();
    assert_eq!(k.k_contacts, want);
    ferret_core::testing::prim::hkdf_sha256(
        &salt,
        &[7; 32],
        b"ferret/v1/sharing-record",
        &mut want,
    )
    .unwrap();
    assert_eq!(k.k_record, want);
    let all: BTreeSet<[u8; 32]> = [
        k.k_head,
        k.k_del,
        k.k_meta,
        k.seed_a,
        k.k_contacts,
        k.k_record,
    ]
    .into();
    assert_eq!(all.len(), 6);
}

// ---------------------------------------------------------------- vectors

fn sharing_vectors() -> vector::VectorFile {
    vector::load(&vectors_dir().join("internal/sharing_keys.json")).unwrap()
}

fn ctx_of(i: &Value) -> VaultContext {
    VaultContext {
        account_id: AccountId::from_bytes(hexn(&i["account_id"])),
        vault_id: VaultId::from_bytes(hexn(&i["vault_id"])),
        vk_epoch: u64s(&i["vk_epoch"]),
    }
}

fn vault_of(i: &Value) -> UnlockedVault {
    UnlockedVault::from_vault_key(ctx_of(i), VaultKey::from_test_bytes(hexn(&i["vk"]))).unwrap()
}

fn public_of(p: &Value) -> UserKeysPublic {
    UserKeysPublic {
        account_id: AccountId::from_bytes(hexn(&p["account_id"])),
        key_generation: u64s(&p["key_generation"]),
        sign_public: hexn(&p["sign_public"]),
        seal_public: hexn(&p["seal_public"]),
        self_sig: hexn(&p["self_sig"]),
    }
}

fn run_sharing_case(case: &Case, rng: &mut ReplayRng) -> Result<Outcome, Error> {
    let i = &case.input;
    let output = match case.op.as_str() {
        "sharing.vk_derive" => {
            let k = derived_keys(&ctx_of(i), &VaultKey::from_test_bytes(hexn(&i["vk"])))?;
            json!({ "k_contacts": he(&k.k_contacts), "k_record": he(&k.k_record) })
        }
        "sharing.user_keys.seal" => {
            let (_, s) = new_user_keys(rng, &vault_of(i), u64s(&i["key_generation"]))?;
            json!({
                "sign_public": he(&s.public.sign_public),
                "seal_public": he(&s.public.seal_public),
                "self_sig": he(&s.public.self_sig),
                "keys_wrap": he(&s.keys_wrap),
            })
        }
        "sharing.user_keys.open" => {
            let sealed = SealedUserKeys {
                public: public_of(&i["public"]),
                vk_epoch: u64s(&i["sealed_vk_epoch"]),
                keys_wrap: hexn(&i["keys_wrap"]),
            };
            let pin = i.get("pin").map(|p| OwnKeysPin {
                keys: PinnedKeys {
                    account_id: AccountId::from_bytes(hexn(&p["account_id"])),
                    key_generation: u64s(&p["key_generation"]),
                    sign_public: hexn(&p["sign_public"]),
                    seal_public: hexn(&p["seal_public"]),
                },
                restore_epoch: u64s(&p["restore_epoch"]),
            });
            let restore_epoch = i.get("restore_epoch").map_or(0, u64s);
            let keys = open_user_keys(&vault_of(i), &sealed, pin.as_ref(), restore_epoch)?;
            json!({ "sign_public": he(&keys.sign_public()), "seal_public": he(&keys.seal_public()) })
        }
        "sharing.user_keys.verify" => {
            verify_user_keys_public(&public_of(&i["public"]))?;
            json!({})
        }
        "sharing.code" => {
            let p = UserKeysPublic {
                account_id: AccountId::from_bytes(hexn(&i["account_id"])),
                key_generation: 1,
                sign_public: hexn(&i["sign_public"]),
                seal_public: hexn(&i["seal_public"]),
                self_sig: [0; 64],
            };
            json!({ "fingerprint": he(&user_key_fingerprint(&p)), "code": sharing_code(&p) })
        }
        "sharing.contacts.seal" => {
            let book = ContactBook::from_cbor(&hex(&i["book"]))?;
            json!({ "blob": he(&seal_contacts(rng, &vault_of(i), &book, u64s(&i["rev"]))?) })
        }
        "sharing.contacts.open" => {
            let book = open_contacts(&vault_of(i), u64s(&i["rev"]), &hex(&i["blob"]))?;
            json!({ "book": he(&book.to_cbor()?) })
        }
        "sharing.record.seal" => {
            let record = SharingRecord::from_cbor(&hex(&i["record"]))?;
            json!({ "blob": he(&seal_sharing_record(rng, &vault_of(i), &record)?) })
        }
        "sharing.record.open" => {
            let record = open_sharing_record(&vault_of(i), &hex(&i["blob"]))?;
            json!({ "record": he(&record.to_cbor()?) })
        }
        other => panic!("unexpected op {other}"),
    };
    Ok(Outcome {
        output,
        intermediate: None,
    })
}

#[test]
fn the_internal_vectors_reproduce() {
    let file = sharing_vectors();
    assert_eq!(file.group, "sharing_keys");
    let ops: BTreeSet<&str> = file.cases.iter().map(|c| c.op.as_str()).collect();
    for op in [
        "sharing.vk_derive",
        "sharing.user_keys.seal",
        "sharing.user_keys.open",
        "sharing.user_keys.verify",
        "sharing.code",
        "sharing.contacts.seal",
        "sharing.contacts.open",
        "sharing.record.seal",
        "sharing.record.open",
    ] {
        assert!(ops.contains(op), "no cases for {op}");
    }
    assert!(
        file.cases
            .iter()
            .any(|c| c.status == vector::Status::Invalid)
    );
    let report = vector::run_all(&file, run_sharing_case);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.passed, file.cases.len());
}

#[test]
fn confirm_never_lowers_a_contacts_generation() {
    let anna1 = other_keys(0x31, 1, "anna 1");
    let anna2 = other_keys(0x31, 2, "anna 2");
    let anna2b = other_keys(0x31, 2, "anna 2 other");
    let mut book = ContactBook::empty();
    book.confirm("anna@example.test", anna2.clone(), 5).unwrap();
    // A lower generation is refused and the book stays as it was.
    assert_eq!(
        book.confirm("anna@example.test", anna1.clone(), 6).err(),
        Some(Error::ContactKeyOlder)
    );
    assert_eq!(book.state_of(&anna2, None).unwrap(), ContactState::Verified);
    // The same path with room making.
    assert_eq!(
        book.confirm_making_room("anna@example.test", anna1, 6, |_, _| false)
            .err(),
        Some(Error::ContactKeyOlder)
    );
    // The same generation with other keys, and a higher one, are a new comparison's to decide.
    book.confirm("anna@example.test", anna2b.clone(), 7)
        .unwrap();
    assert_eq!(
        book.state_of(&anna2b, None).unwrap(),
        ContactState::Verified
    );
    let anna3 = other_keys(0x31, 3, "anna 3");
    book.confirm("anna@example.test", anna3.clone(), 8).unwrap();
    assert_eq!(book.state_of(&anna3, None).unwrap(), ContactState::Verified);
}

#[test]
fn forgetting_a_contact_drops_only_its_pin_and_confirmation() {
    let anna2 = other_keys(0x31, 2, "anna 2");
    let bert = other_keys(0x32, 1, "bert");
    let mut r = SharingRecord::empty();
    r.confirm_contact(anna2.pinned());
    r.confirm_contact(bert.pinned());
    r.forget_contact(&anna2.account_id);
    assert_eq!(r.contact_pin(&anna2.account_id), None);
    assert!(!r.confirmed_here(&anna2.pinned()));
    // Another contact's pin and confirmation stay.
    assert_eq!(r.contact_pin(&bert.account_id), Some(&bert.pinned()));
    assert!(r.confirmed_here(&bert.pinned()));
    // Forgetting one that is not there changes nothing.
    r.forget_contact(&anna2.account_id);
    assert_eq!(r.contact_pins().len(), 1);
}

// ------------------------------------------- a removal reaches every device

/// The book of `my_vault()`'s account, sealed for `rev` (what a device of
/// that account uploads and the server then shows to its other devices).
fn sealed_book(book: &ContactBook, rev: u64) -> Vec<u8> {
    seal_contacts(&mut rng(&format!("book {rev}")), &my_vault(), book, rev).unwrap()
}

#[test]
fn a_newer_book_without_a_contact_forgets_her_pin_on_another_device() {
    let v = my_vault();
    let carl1 = other_keys(0x33, 1, "carl 1");
    let carl2 = other_keys(0x33, 2, "carl 2");
    let bert = other_keys(0x32, 1, "bert");
    // Book 1 holds Carl at generation 2 and Bert. Device B opens it, and
    // also compared Carl's code itself: it pins him and holds him as
    // confirmed here.
    let mut book = ContactBook::empty();
    book.confirm("carl@example.test", carl2.clone(), 5).unwrap();
    book.confirm("bert@example.test", bert.clone(), 5).unwrap();
    let mut b = SharingRecord::empty();
    assert_eq!(b.open_book(&v, 1, 0, &sealed_book(&book, 1)).unwrap(), book);
    b.confirm_contact(carl2.pinned());
    assert_eq!(b.contact_pin(&carl1.account_id), Some(&carl2.pinned()));
    assert_eq!(
        book.state_of(&carl1, b.contact_pin(&carl1.account_id))
            .err(),
        Some(Error::ContactKeyOlder)
    );
    // A legitimate restore took Carl back to generation 1, and device A
    // removed him: book 2. Device B opens it: its pin of Carl and its
    // "confirmed here" of him go; Bert's pin stays.
    assert!(book.remove(&carl1.account_id));
    let opened = b.open_book(&v, 2, 0, &sealed_book(&book, 2)).unwrap();
    assert_eq!(opened, book);
    assert_eq!(b.contact_pin(&carl1.account_id), None);
    assert!(!b.confirmed_here(&carl2.pinned()));
    assert_eq!(b.contact_pin(&bert.account_id), Some(&bert.pinned()));
    assert_eq!(
        b.book_floor(),
        Some(BookFloor {
            rev: 2,
            restore_epoch: 0
        })
    );
    // Device B can now compare Carl's generation 1 and confirm it (book 3),
    // and the book opens with Carl confirmed, not refused.
    assert_eq!(
        opened
            .state_of(&carl1, b.contact_pin(&carl1.account_id))
            .unwrap(),
        ContactState::Unknown
    );
    let mut next = opened.clone();
    next.confirm("carl@example.test", carl1.clone(), 9).unwrap();
    b.note_book(3, 0);
    b.confirm_contact(carl1.pinned());
    b.open_book(&v, 3, 0, &sealed_book(&next, 3)).unwrap();
    assert_eq!(b.contact_pin(&carl1.account_id), Some(&carl1.pinned()));
    assert_eq!(
        next.state_of(&carl1, b.contact_pin(&carl1.account_id))
            .unwrap(),
        ContactState::Verified
    );
    assert!(b.confirmed_here(&carl1.pinned()));
}

#[test]
fn an_older_replayed_or_same_revision_book_forgets_nothing() {
    let v = my_vault();
    let carl2 = other_keys(0x33, 2, "carl 2");
    let without = ContactBook::empty();
    let mut with = ContactBook::empty();
    with.confirm("carl@example.test", carl2.clone(), 5).unwrap();
    // Book 1 is from before Carl, book 2 holds him. Device B opened book 2.
    let mut b = SharingRecord::empty();
    b.open_book(&v, 2, 0, &sealed_book(&with, 2)).unwrap();
    b.confirm_contact(carl2.pinned());
    let before = b.clone();
    // The server replays book 1 in the same restore epoch: refused, and the
    // record stays as it was.
    assert_eq!(
        b.open_book(&v, 1, 0, &sealed_book(&without, 1)).err(),
        Some(Error::ContactsOlder)
    );
    assert_eq!(b, before);
    // Book 1 shown as a newer revision does not open.
    assert_eq!(
        b.open_book(&v, 3, 0, &sealed_book(&without, 1)).err(),
        Some(Error::Decrypt)
    );
    assert_eq!(b, before);
    // Another book at the floor's own revision is not newer: it forgets
    // nothing.
    b.open_book(&v, 2, 0, &sealed_book(&without, 2)).unwrap();
    assert_eq!(b, before);
}

#[test]
fn a_contact_still_in_the_book_keeps_her_pin() {
    let v = my_vault();
    let carl1 = other_keys(0x33, 1, "carl 1");
    let carl2 = other_keys(0x33, 2, "carl 2");
    let dora = other_keys(0x34, 1, "dora");
    let mut book = ContactBook::empty();
    book.confirm("carl@example.test", carl2.clone(), 5).unwrap();
    let mut b = SharingRecord::empty();
    b.open_book(&v, 1, 0, &sealed_book(&book, 1)).unwrap();
    b.confirm_contact(carl2.pinned());
    // Another device adds Dora: Carl's pin and confirmation stay.
    book.confirm("dora@example.test", dora.clone(), 6).unwrap();
    b.open_book(&v, 2, 0, &sealed_book(&book, 2)).unwrap();
    assert_eq!(b.contact_pin(&carl2.account_id), Some(&carl2.pinned()));
    assert!(b.confirmed_here(&carl2.pinned()));
    assert_eq!(b.contact_pin(&dora.account_id), Some(&dora.pinned()));
    // A newer book that holds Carl at older keys keeps the pin too: that
    // contact stays refused (only a book without him lets the pin go).
    let mut older = ContactBook::empty();
    older
        .confirm("carl@example.test", carl1.clone(), 7)
        .unwrap();
    b.open_book(&v, 3, 0, &sealed_book(&older, 3)).unwrap();
    assert_eq!(b.contact_pin(&carl2.account_id), Some(&carl2.pinned()));
    assert!(b.confirmed_here(&carl2.pinned()));
    assert_eq!(
        older
            .state_of(&carl1, b.contact_pin(&carl1.account_id))
            .err(),
        Some(Error::ContactKeyOlder)
    );
    // Dora is not in that book: her pin goes.
    assert_eq!(b.contact_pin(&dora.account_id), None);
}

#[test]
fn a_restore_cannot_walk_a_pin_down_through_older_books() {
    let v = my_vault();
    let carl1 = other_keys(0x33, 1, "carl 1");
    let carl2 = other_keys(0x33, 2, "carl 2");
    let dora = other_keys(0x34, 1, "dora");
    // The history of the book: 1 empty, 2 Dora, 3 Dora and Carl at
    // generation 1, 4 Dora and Carl at generation 2.
    let b1 = ContactBook::empty();
    let mut b2 = b1.clone();
    b2.confirm("dora@example.test", dora.clone(), 5).unwrap();
    let mut b3 = b2.clone();
    b3.confirm("carl@example.test", carl1.clone(), 6).unwrap();
    let mut b4 = b2.clone();
    b4.confirm("carl@example.test", carl2.clone(), 7).unwrap();
    let mut b = SharingRecord::empty();
    b.open_book(&v, 4, 0, &sealed_book(&b4, 4)).unwrap();
    assert_eq!(b.contact_pin(&carl2.account_id), Some(&carl2.pinned()));
    // The device accepts a restore (epoch 1): the floor of the book starts
    // again, and the server walks it through the old books. Books without
    // Carl do not drop a pin set before the restore, so book 3 cannot bring
    // back his generation 1.
    b.open_book(&v, 1, 1, &sealed_book(&b1, 1)).unwrap();
    b.open_book(&v, 2, 1, &sealed_book(&b2, 2)).unwrap();
    assert_eq!(b.contact_pin(&carl2.account_id), Some(&carl2.pinned()));
    b.open_book(&v, 3, 1, &sealed_book(&b3, 3)).unwrap();
    assert_eq!(b.contact_pin(&carl2.account_id), Some(&carl2.pinned()));
    assert_eq!(
        b3.state_of(&carl1, b.contact_pin(&carl1.account_id)).err(),
        Some(Error::ContactKeyOlder)
    );
    // Once a book of the new epoch shows Carl at the pinned keys again, a
    // later removal in that epoch reaches this device as before.
    b.open_book(&v, 4, 1, &sealed_book(&b4, 4)).unwrap();
    b.open_book(&v, 5, 1, &sealed_book(&b2, 5)).unwrap();
    assert_eq!(b.contact_pin(&carl2.account_id), None);
    // The record keeps the epoch of each pin across a seal.
    let mut r = SharingRecord::empty();
    r.open_book(&v, 1, 3, &sealed_book(&b4, 1)).unwrap();
    let blob = seal_sharing_record(&mut rng("record"), &v, &r).unwrap();
    let back = open_sharing_record(&v, &blob).unwrap();
    assert_eq!(back, r);
    let mut again = back.clone();
    again.open_book(&v, 2, 3, &sealed_book(&b2, 2)).unwrap();
    assert_eq!(again.contact_pin(&carl2.account_id), None);
}
