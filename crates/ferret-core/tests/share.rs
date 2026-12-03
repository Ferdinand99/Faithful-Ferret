//! Sharing, delivery 2: an item key sealed to a confirmed recipient with
//! HPKE (`ik_seal`, `grant_sig`), the row signature with `ik_commit`, opening
//! a shared item, the re-key of a stop, the RFC 9180 known answer and
//! `vectors/internal/sharing_share.json`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{account, he, hex, hexn, label, t, u64s, vault, vectors_dir, vk};
use ferret_core::sharing::{
    ContactBook, IK_SEAL_LEN, ItemRow, OpenedShare, OwnShare, RemainingShare, ShareGrant,
    ShareRekey, SharedFloor, SharedRow, SharerKeys, SharingRecord, SignedRow, UserKeys,
    UserKeysPublic, decrypt_shared_item, ik_commit, open_share, rekey_shared_item,
    reseal_with_new_ik, seal_share, sign_shared_row, verify_grant, verify_shared_row,
};
use ferret_core::testing::item::{intermediate, row_ik_commit, seal_plaintext};
use ferret_core::testing::keys::derived_keys;
use ferret_core::testing::prim::{
    ed25519_public_key, ed25519_sign, hkdf_sha256, hpke_open_base, hpke_seal_base,
};
use ferret_core::testing::sharing::{item_key_bytes, open_with_share_key};
use ferret_core::testing::vector::{self, Case, Outcome};
use ferret_core::testing::{ReplayRng, TestRng};
use ferret_core::{
    AccountId, Error, InputError, ItemBody, ItemId, ItemType, SealedItem, ShareId, UnlockedVault,
    VaultContext, VaultId, VaultKey, decrypt_item, encrypt_item, encrypt_manifest,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

// ------------------------------------------------------------------ setup

/// A change of one field of a grant, with the field's name.
type GrantChange = (&'static str, fn(&mut ShareGrant));

const SHARER_SEEDS: ([u8; 32], [u8; 32]) = ([0x51; 32], [0x52; 32]);
const RECIPIENT_SEEDS: ([u8; 32], [u8; 32]) = ([0x61; 32], [0x62; 32]);

fn rng(seed: &str) -> TestRng {
    TestRng::new(seed.as_bytes())
}

fn item_id(b: u8) -> ItemId {
    ItemId::from_bytes([b; 16])
}

fn share_id(b: u8) -> ShareId {
    ShareId::from_bytes([b; 16])
}

/// The book with each `(share, recipient)` recorded as an own share of the
/// test item, at the recipient's generation, with a grant for the item key
/// of the world's item (its `ik_commit`).
fn owning(book: &ContactBook, shares: &[(u8, &UserKeysPublic)]) -> ContactBook {
    owning_at(book, shares, world_commit())
}

/// [`owning`] with grants for the item key `commit`.
fn owning_at(
    book: &ContactBook,
    shares: &[(u8, &UserKeysPublic)],
    commit: [u8; 32],
) -> ContactBook {
    let mut book = book.clone();
    for (id, recipient) in shares {
        book.add_share(OwnShare {
            share_id: share_id(*id),
            item_id: item_id(0x71),
            recipient: recipient.account_id,
            key_generation: recipient.key_generation,
            ik_commit: commit,
            prev_commit: commit,
        })
        .unwrap();
    }
    book
}

/// The `ik_commit` of the world's item (rev 5).
fn world_commit() -> [u8; 32] {
    let w = world();
    commit_of(&w, &w.item)
}

/// The `ik_commit` of a sealed row of the test item.
fn commit_of(w: &World, item: &SealedItem) -> [u8; 32] {
    let ik = intermediate(
        &w.sharer,
        item_id(0x71),
        item.rev,
        &item.envelope,
        &item.tag,
    )
    .unwrap()
    .ik;
    ik_commit_by_hand(&ik)
}

fn sharer_ctx() -> VaultContext {
    VaultContext {
        account_id: account(0x11),
        vault_id: vault(0x22),
        vk_epoch: 1,
    }
}

fn recipient_ctx() -> VaultContext {
    VaultContext {
        account_id: account(0x33),
        vault_id: vault(0x44),
        vk_epoch: 3,
    }
}

fn keys_of(seeds: ([u8; 32], [u8; 32])) -> UserKeys {
    UserKeys::from_test_seeds(seeds.0, seeds.1)
}

/// Two accounts that have confirmed each other, and one item of the sharer.
struct World {
    sharer: UnlockedVault,
    sharer_keys: UserKeys,
    sharer_public: UserKeysPublic,
    sharer_book: ContactBook,
    recipient_keys: UserKeys,
    recipient_public: UserKeysPublic,
    recipient_book: ContactBook,
    body: ItemBody,
    item: SealedItem,
}

fn body(name: &str) -> ItemBody {
    let mut body = ItemBody::new(ItemType::Login, name, 1_700_000_000_000);
    body.notes = Some("notes are shared too".into());
    body
}

fn world() -> World {
    let sharer = UnlockedVault::from_vault_key(sharer_ctx(), vk(0x5a)).unwrap();
    let sharer_keys = keys_of(SHARER_SEEDS);
    let recipient_keys = keys_of(RECIPIENT_SEEDS);
    let sharer_public = sharer_keys.public(sharer_ctx().account_id, 1).unwrap();
    let recipient_public = recipient_keys
        .public(recipient_ctx().account_id, 2)
        .unwrap();
    let mut sharer_book = ContactBook::empty();
    sharer_book
        .confirm("recipient@example.test", recipient_public.clone(), 1)
        .unwrap();
    let mut recipient_book = ContactBook::empty();
    recipient_book
        .confirm("sharer@example.test", sharer_public.clone(), 2)
        .unwrap();
    let body = body("Example");
    let item = encrypt_item(&mut rng("item"), &sharer, item_id(0x71), 5, &body, None).unwrap();
    World {
        sharer,
        sharer_keys,
        sharer_public,
        sharer_book,
        recipient_keys,
        recipient_public,
        recipient_book,
        body,
        item,
    }
}

fn none() -> SharingRecord {
    SharingRecord::empty()
}

impl World {
    fn grant(&self, id: ShareId) -> ShareGrant {
        seal_share(
            &mut rng("grant"),
            &self.sharer,
            &self.sharer_keys,
            &self.sharer_book,
            &none(),
            &own_row(&self.item),
            &self.recipient_public,
            id,
        )
        .unwrap()
    }

    fn signed(&self, item: &SealedItem) -> SignedRow {
        sign_shared_row(&self.sharer, &self.me(), &own_row(item)).unwrap()
    }

    fn me(&self) -> SharerKeys<'_> {
        SharerKeys {
            keys: &self.sharer_keys,
            public: &self.sharer_public,
        }
    }

    fn open(&self, grant: &ShareGrant) -> Result<OpenedShare, Error> {
        open_share(
            &self.recipient_keys,
            &recipient_ctx().account_id,
            &self.recipient_book,
            &none(),
            grant,
            &self.sharer_public,
        )
    }
}

/// The sharer's row of the test item.
fn own_row(item: &SealedItem) -> ItemRow<'_> {
    ItemRow {
        item_id: item_id(0x71),
        rev: item.rev,
        envelope: &item.envelope,
        tag: &item.tag,
    }
}

/// The recipient's floor for a share: what her (empty) book holds in
/// restore epoch 0, raised to `rev` as a floor the device holds.
fn floor_of(share: &OpenedShare, rev: Option<u64>) -> SharedFloor {
    let floor = SharedFloor::of(share, &ContactBook::empty(), 0);
    match rev {
        Some(r) => floor.with_device_floor(r),
        None => floor,
    }
}

fn row<'a>(item: &'a SealedItem, signed: &'a SignedRow) -> SharedRow<'a> {
    SharedRow {
        rev: item.rev,
        envelope: &item.envelope,
        tag: &item.tag,
        ik_commit: &signed.ik_commit,
        row_sig: Some(&signed.row_sig),
    }
}

/// `TLV[label, suite, account_id, vault_id, item_id, recipient_id,
/// share_id, key_generation]`, by hand with literal tags (Fase 1 § 4.4).
fn grant_fields_by_hand(lab: &str, g: &ShareGrant) -> Vec<u8> {
    [
        label(lab),
        t(0x03, &[1]),
        t(0x10, g.sharer.as_bytes()),
        t(0x11, g.sharer_vault.as_bytes()),
        t(0x12, g.item_id.as_bytes()),
        t(0x15, g.recipient.as_bytes()),
        t(0x16, g.share_id.as_bytes()),
        t(0x24, &g.key_generation.to_be_bytes()),
    ]
    .concat()
}

fn info_by_hand() -> Vec<u8> {
    [label("ferret/v1/share/info"), t(0x03, &[1])].concat()
}

fn grant_message_by_hand(g: &ShareGrant) -> Vec<u8> {
    let mut m = grant_fields_by_hand("ferret/v1/share-grant", g);
    m.extend(t(0x35, &Sha256::digest(g.ik_seal)));
    m
}

/// Re-signs a grant with the sharer's `sk_s`, after a test changed it.
fn resign(g: &mut ShareGrant) {
    g.grant_sig = ed25519_sign(&SHARER_SEEDS.0, &grant_message_by_hand(g)).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn row_message_by_hand(
    sharer: &AccountId,
    vault_id: &VaultId,
    item: &ItemId,
    rev: u64,
    generation: u64,
    envelope: &[u8],
    tag: &[u8; 32],
    commit: &[u8; 32],
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(envelope);
    h.update(tag);
    h.update(commit);
    [
        label("ferret/v1/shared-row"),
        t(0x03, &[1]),
        t(0x10, sharer.as_bytes()),
        t(0x11, vault_id.as_bytes()),
        t(0x12, item.as_bytes()),
        t(0x22, &rev.to_be_bytes()),
        t(0x24, &generation.to_be_bytes()),
        t(0x35, &h.finalize()),
    ]
    .concat()
}

fn ik_commit_by_hand(ik: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_sha256(&[0u8; 32], ik, b"ferret/v1/ik-commit", &mut out).unwrap();
    out
}

// ----------------------------------------------------------- RFC 9180

#[test]
fn hpke_matches_rfc9180_a2_base_mode() {
    // RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    // ChaCha20Poly1305, base mode. The core's seal is single-shot (one
    // message per context, § 3.1), which is the appendix's encryption with
    // sequence number 0. The ephemeral key is the one draw: ikmE.
    let text = std::fs::read_to_string(vectors_dir().join("external/rfc9180-hpke.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let s = &file["setup"];
    assert_eq!(
        (&s["mode"], &s["kem_id"], &s["kdf_id"], &s["aead_id"]),
        (&json!(0), &json!(0x20), &json!(1), &json!(3))
    );
    let e0 = &file["encryptions"][0];
    assert_eq!(e0["sequence_number"], 0);
    let info = hex(&s["info"]);
    let aad = hex(&e0["aad"]);
    let pt = hex(&e0["pt"]);
    let pk_r: [u8; 32] = hexn(&s["pkRm"]);

    let mut draws = ReplayRng::new(vec![hex(&s["ikmE"])]);
    let sealed = hpke_seal_base(&mut draws, &pk_r, &info, &aad, &pt).unwrap();
    draws.finish().unwrap();
    // `enc` is pkEm, then the ciphertext and tag of sequence 0.
    assert_eq!(he(&sealed[..32]), s["enc"].as_str().unwrap());
    assert_eq!(he(&sealed[..32]), s["pkEm"].as_str().unwrap());
    assert_eq!(he(&sealed[32..]), e0["ct"].as_str().unwrap());

    // Open: the recipient's key is DeriveKeyPair(ikmR).
    let seed_r: [u8; 32] = hexn(&s["ikmR"]);
    assert_eq!(hpke_open_base(&seed_r, &sealed, &info, &aad).unwrap(), pt);
    // The appendix's own ciphertext opens too.
    let mut theirs = hex(&s["enc"]);
    theirs.extend(hex(&e0["ct"]));
    assert_eq!(hpke_open_base(&seed_r, &theirs, &info, &aad).unwrap(), pt);
    // Another info, aad, key or any flipped byte does not.
    assert_eq!(
        hpke_open_base(&seed_r, &sealed, b"other", &aad),
        Err(Error::Decrypt)
    );
    assert_eq!(
        hpke_open_base(&seed_r, &sealed, &info, b"Count-1"),
        Err(Error::Decrypt)
    );
    assert_eq!(
        hpke_open_base(&[0x01; 32], &sealed, &info, &aad),
        Err(Error::Decrypt)
    );
    for i in [0, 31, 32, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert_eq!(
            hpke_open_base(&seed_r, &bad, &info, &aad),
            Err(Error::Decrypt),
            "byte {i}"
        );
    }
    assert_eq!(
        hpke_open_base(&seed_r, &sealed[..47], &info, &aad),
        Err(Error::Decrypt)
    );
    // A recipient key of small order (here 0) gives the all-zero shared
    // secret, which RFC 9180 § 7.1.4 refuses.
    assert_eq!(
        hpke_seal_base(&mut rng("zero"), &[0; 32], &info, &aad, &pt),
        Err(Error::Decrypt)
    );
}

// ----------------------------------------------------------- the happy path

#[test]
fn a_shared_item_opens_for_the_recipient_with_the_same_view_as_for_the_sharer() {
    let w = world();
    let grant = w.grant(share_id(0x81));
    assert_eq!(grant.ik_seal.len(), IK_SEAL_LEN);
    assert_eq!(IK_SEAL_LEN, 32 + 32 + 16);
    assert_eq!(grant.sharer, sharer_ctx().account_id);
    assert_eq!(grant.sharer_vault, sharer_ctx().vault_id);
    assert_eq!(grant.recipient, recipient_ctx().account_id);
    assert_eq!(grant.key_generation, 2);
    verify_grant(&grant, &w.sharer_public.sign_public).unwrap();

    let signed = w.signed(&w.item);
    assert_eq!(signed.rev, 5);
    verify_shared_row(
        &w.sharer_public.pinned(),
        &sharer_ctx().vault_id,
        item_id(0x71),
        &row(&w.item, &signed),
    )
    .unwrap();

    let share = w.open(&grant).unwrap();
    assert_eq!(share.item_id(), item_id(0x71));
    assert_eq!(share.share_id(), share_id(0x81));
    assert_eq!(share.sharer_vault(), sharer_ctx().vault_id);
    assert_eq!(share.sharer(), &w.sharer_public.pinned());
    let theirs =
        decrypt_shared_item(&share, &row(&w.item, &signed), &floor_of(&share, None)).unwrap();
    let mine = decrypt_item(&w.sharer, item_id(0x71), 5, &w.item.envelope, &w.item.tag).unwrap();
    assert_eq!(theirs, mine);
    assert_eq!(theirs.body, w.body);
    assert!(!theirs.read_only);
    assert_eq!(theirs.body.view(), mine.body.view());
    // At the floor it opens; the floor is the highest revision opened.
    decrypt_shared_item(&share, &row(&w.item, &signed), &floor_of(&share, Some(5))).unwrap();

    // An edit keeps IK: the next row opens with the same share.
    let edited_body = body("Example, edited");
    let edited = encrypt_item(
        &mut rng("edit"),
        &w.sharer,
        item_id(0x71),
        6,
        &edited_body,
        Some(&w.item.envelope),
    )
    .unwrap();
    let signed6 = w.signed(&edited);
    assert_eq!(signed6.ik_commit, signed.ik_commit);
    let opened =
        decrypt_shared_item(&share, &row(&edited, &signed6), &floor_of(&share, Some(5))).unwrap();
    assert_eq!(opened.body, edited_body);
}

#[test]
fn the_tlvs_ik_commit_and_draws_are_those_of_the_design() {
    let w = world();
    // seal_share draws exactly one value: the 32 bytes of the ephemeral key.
    let mut draws = ReplayRng::new(vec![vec![0x9e; 32]]);
    let grant = seal_share(
        &mut draws,
        &w.sharer,
        &w.sharer_keys,
        &w.sharer_book,
        &none(),
        &own_row(&w.item),
        &w.recipient_public,
        share_id(0x81),
    )
    .unwrap();
    draws.finish().unwrap();
    // The seal opens under the AAD and info written out by hand.
    let aad = grant_fields_by_hand("ferret/v1/share", &grant);
    let ik = hpke_open_base(&RECIPIENT_SEEDS.1, &grant.ik_seal, &info_by_hand(), &aad).unwrap();
    let inter = intermediate(&w.sharer, item_id(0x71), 5, &w.item.envelope, &w.item.tag).unwrap();
    assert_eq!(ik, inter.ik);
    // The grant signature verifies over the message written out by hand,
    // with a verifier that is not the grant code.
    ferret_core::testing::prim::ed25519_verify(
        &ed25519_public_key(&SHARER_SEEDS.0),
        &grant_message_by_hand(&grant),
        &grant.grant_sig,
    )
    .unwrap();
    // The same seal with the same ephemeral key, by the primitive.
    let again = hpke_seal_base(
        &mut ReplayRng::new(vec![vec![0x9e; 32]]),
        &w.recipient_public.seal_public,
        &info_by_hand(),
        &aad,
        &inter.ik,
    )
    .unwrap();
    assert_eq!(again, grant.ik_seal.to_vec());

    // ik_commit = HKDF-SHA256(salt = none (32 zero bytes), IK, "ferret/v1/ik-commit").
    let signed = w.signed(&w.item);
    assert_eq!(signed.ik_commit, ik_commit_by_hand(&inter.ik));
    let share = w.open(&grant).unwrap();
    assert_eq!(ik_commit(share.item_key()).unwrap(), signed.ik_commit);
    assert_eq!(item_key_bytes(&share), inter.ik);
    // row_sig over the TLV written out by hand.
    let msg = row_message_by_hand(
        &sharer_ctx().account_id,
        &sharer_ctx().vault_id,
        &item_id(0x71),
        5,
        1,
        &w.item.envelope,
        &w.item.tag,
        &signed.ik_commit,
    );
    ferret_core::testing::prim::ed25519_verify(
        &ed25519_public_key(&SHARER_SEEDS.0),
        &msg,
        &signed.row_sig,
    )
    .unwrap();
    // sign_shared_row draws nothing and is deterministic (Ed25519).
    assert_eq!(w.signed(&w.item), signed);
}

// ------------------------------------------------------ what is bound

#[test]
fn every_aad_field_is_bound() {
    let w = world();
    let grant = w.grant(share_id(0x81));
    let aad = grant_fields_by_hand("ferret/v1/share", &grant);
    let info = info_by_hand();
    hpke_open_base(&RECIPIENT_SEEDS.1, &grant.ik_seal, &info, &aad).unwrap();

    // Each field of the AAD on its own, and the info: the seal does not open.
    let changes: [GrantChange; 6] = [
        ("sharer", |g| g.sharer = account(0x12)),
        ("vault", |g| g.sharer_vault = vault(0x23)),
        ("item", |g| g.item_id = item_id(0x72)),
        ("recipient", |g| g.recipient = account(0x34)),
        ("share_id", |g| g.share_id = share_id(0x82)),
        ("key_generation", |g| g.key_generation = 3),
    ];
    for (name, change) in changes {
        let mut g = grant.clone();
        change(&mut g);
        let other = grant_fields_by_hand("ferret/v1/share", &g);
        assert_eq!(
            hpke_open_base(&RECIPIENT_SEEDS.1, &grant.ik_seal, &info, &other),
            Err(Error::Decrypt),
            "{name}"
        );
        // Through open_share too, with the grant signed again over the
        // changed field (so only the seal's AAD can refuse it). A changed
        // sharer is another account than the keys given; a changed
        // recipient is not this account.
        resign(&mut g);
        verify_grant(&g, &w.sharer_public.sign_public).unwrap();
        let want = match name {
            "sharer" => Error::InvalidInput(InputError::OtherAccount),
            _ => Error::Decrypt,
        };
        assert_eq!(w.open(&g).err(), Some(want), "{name}");
    }
    // Another label or suite in the AAD.
    for other in [
        [
            label("ferret/v1/share-other"),
            aad[3 + "ferret/v1/share".len()..].to_vec(),
        ]
        .concat(),
        aad.iter()
            .enumerate()
            .map(|(i, b)| if i == 3 + 15 + 3 { 2 } else { *b })
            .collect(),
    ] {
        assert_eq!(
            hpke_open_base(&RECIPIENT_SEEDS.1, &grant.ik_seal, &info, &other),
            Err(Error::Decrypt)
        );
    }
    // A seal made under another info, signed as a valid grant: refused.
    let mut g = grant.clone();
    let inter = intermediate(&w.sharer, item_id(0x71), 5, &w.item.envelope, &w.item.tag).unwrap();
    let wrong_info = hpke_seal_base(
        &mut rng("info"),
        &w.recipient_public.seal_public,
        &[label("ferret/v1/share/other"), t(0x03, &[1])].concat(),
        &aad,
        &inter.ik,
    )
    .unwrap();
    g.ik_seal = wrong_info.try_into().unwrap();
    resign(&mut g);
    assert_eq!(w.open(&g).err(), Some(Error::Decrypt));
    // The untouched grant still opens.
    w.open(&grant).unwrap();
}

#[test]
fn a_grant_signed_by_another_key_is_refused() {
    let w = world();
    let mut grant = w.grant(share_id(0x81));
    let other = [0x5f; 32];
    grant.grant_sig = ed25519_sign(&other, &grant_message_by_hand(&grant)).unwrap();
    assert_eq!(
        verify_grant(&grant, &w.sharer_public.sign_public),
        Err(Error::Decrypt)
    );
    verify_grant(&grant, &ed25519_public_key(&other)).unwrap();
    assert_eq!(w.open(&grant).err(), Some(Error::Decrypt));
    // The sharer's own sk_x does not sign grants either: only sk_s.
    let mut grant = w.grant(share_id(0x81));
    grant.grant_sig = ed25519_sign(&SHARER_SEEDS.1, &grant_message_by_hand(&grant)).unwrap();
    assert_eq!(w.open(&grant).err(), Some(Error::Decrypt));
    // A flipped bit of the signature.
    let mut grant = w.grant(share_id(0x81));
    grant.grant_sig[10] ^= 4;
    assert_eq!(
        verify_grant(&grant, &w.sharer_public.sign_public),
        Err(Error::Decrypt)
    );
}

#[test]
fn a_grant_whose_seal_was_swapped_is_refused() {
    let w = world();
    let grant = w.grant(share_id(0x81));
    // Another valid seal of the same IK to the same recipient, under the same
    // AAD: `hash` binds the seal, so the signature no longer holds.
    let other = seal_share(
        &mut rng("another ephemeral key"),
        &w.sharer,
        &w.sharer_keys,
        &w.sharer_book,
        &none(),
        &own_row(&w.item),
        &w.recipient_public,
        share_id(0x81),
    )
    .unwrap();
    assert_ne!(other.ik_seal, grant.ik_seal);
    let mut swapped = grant.clone();
    swapped.ik_seal = other.ik_seal;
    assert_eq!(
        verify_grant(&swapped, &w.sharer_public.sign_public),
        Err(Error::Decrypt)
    );
    assert_eq!(w.open(&swapped).err(), Some(Error::Decrypt));
    // One flipped byte of the seal, too.
    let mut flipped = grant.clone();
    flipped.ik_seal[40] ^= 1;
    assert_eq!(w.open(&flipped).err(), Some(Error::Decrypt));
}

// -------------------------------------------------- confirmed contacts only

#[test]
fn an_unverified_or_changed_contact_gets_no_seal_and_opens_no_share() {
    let w = world();
    // Nothing is drawn before the refusal.
    let seal = |book: &ContactBook, record: &SharingRecord, recipient: &UserKeysPublic| {
        seal_share(
            &mut ReplayRng::new(vec![]),
            &w.sharer,
            &w.sharer_keys,
            book,
            record,
            &own_row(&w.item),
            recipient,
            share_id(0x81),
        )
        .err()
    };
    // contact_unverified: not in the book.
    assert_eq!(
        seal(&ContactBook::empty(), &none(), &w.recipient_public),
        Some(Error::ContactUnverified)
    );
    // contact_key_changed: other keys, or a higher generation.
    let rotated = keys_of(([0x63; 32], [0x64; 32]))
        .public(recipient_ctx().account_id, 3)
        .unwrap();
    assert_eq!(
        seal(&w.sharer_book, &none(), &rotated),
        Some(Error::ContactKeyChanged)
    );
    let same_keys_higher = w
        .recipient_keys
        .public(recipient_ctx().account_id, 3)
        .unwrap();
    assert_eq!(
        seal(&w.sharer_book, &none(), &same_keys_higher),
        Some(Error::ContactKeyChanged)
    );
    // A lower generation than the device's pin is an attack.
    let mut record = SharingRecord::empty();
    record.note_contact(&rotated.pinned()).unwrap();
    assert_eq!(
        seal(&w.sharer_book, &record, &w.recipient_public),
        Some(Error::ContactKeyOlder)
    );
    // A forged self-signature.
    let mut forged = w.recipient_public.clone();
    forged.self_sig[0] ^= 1;
    assert_eq!(seal(&w.sharer_book, &none(), &forged), Some(Error::Decrypt));

    // The recipient's side.
    let grant = w.grant(share_id(0x81));
    let open = |book: &ContactBook, record: &SharingRecord, sharer: &UserKeysPublic| {
        open_share(
            &w.recipient_keys,
            &recipient_ctx().account_id,
            book,
            record,
            &grant,
            sharer,
        )
        .err()
    };
    // share_unverified: the sharer is not in her book.
    assert_eq!(
        open(&ContactBook::empty(), &none(), &w.sharer_public),
        Some(Error::ShareUnverified)
    );
    // share_key_changed: the server shows other keys for the sharer.
    let sharer_rotated = keys_of(([0x53; 32], [0x54; 32]))
        .public(sharer_ctx().account_id, 2)
        .unwrap();
    assert_eq!(
        open(&w.recipient_book, &none(), &sharer_rotated),
        Some(Error::ShareKeyChanged)
    );
    // Her book is older than the device's pin of the sharer.
    let mut pinned = SharingRecord::empty();
    pinned.note_contact(&sharer_rotated.pinned()).unwrap();
    assert_eq!(
        open(&w.recipient_book, &pinned, &w.sharer_public),
        Some(Error::ContactKeyOlder)
    );
    // Keys of another account than the grant's sharer.
    assert_eq!(
        open(&w.recipient_book, &none(), &w.recipient_public),
        Some(Error::InvalidInput(InputError::OtherAccount))
    );
    // Once confirmed, it opens.
    w.open(&grant).unwrap();
    // A grant addressed to someone else does not open for her.
    let third = keys_of(([0x65; 32], [0x66; 32]))
        .public(account(0x35), 1)
        .unwrap();
    let mut book = w.sharer_book.clone();
    book.confirm("third@example.test", third.clone(), 3)
        .unwrap();
    let to_third = seal_share(
        &mut rng("third"),
        &w.sharer,
        &w.sharer_keys,
        &book,
        &none(),
        &own_row(&w.item),
        &third,
        share_id(0x83),
    )
    .unwrap();
    assert_eq!(w.open(&to_third).err(), Some(Error::Decrypt));
}

// ------------------------------------------------------- only IK crosses

#[test]
fn the_recipient_never_holds_vk_or_another_items_key() {
    let w = world();
    let other_body = body("Another item");
    let other = encrypt_item(
        &mut rng("other"),
        &w.sharer,
        item_id(0x72),
        2,
        &other_body,
        None,
    )
    .unwrap();
    let grant = w.grant(share_id(0x81));
    let share = w.open(&grant).unwrap();

    // The key opens its own item, and no other.
    open_with_share_key(
        &share,
        &sharer_ctx().vault_id,
        item_id(0x71),
        5,
        &w.item.envelope,
    )
    .unwrap();
    assert_eq!(
        open_with_share_key(
            &share,
            &sharer_ctx().vault_id,
            item_id(0x72),
            2,
            &other.envelope
        ),
        Err(Error::Decrypt)
    );
    // Not even under the shared item's id.
    assert_eq!(
        open_with_share_key(
            &share,
            &sharer_ctx().vault_id,
            item_id(0x71),
            2,
            &other.envelope
        ),
        Err(Error::Decrypt)
    );
    let a = intermediate(&w.sharer, item_id(0x71), 5, &w.item.envelope, &w.item.tag).unwrap();
    let b = intermediate(&w.sharer, item_id(0x72), 2, &other.envelope, &other.tag).unwrap();
    assert_eq!(item_key_bytes(&share), a.ik);
    assert_ne!(item_key_bytes(&share), b.ik);

    // Nothing in the grant is VK, a key derived from it, a seed, an
    // `ik_wrap` or an item key in the clear.
    let mut bytes = Vec::new();
    bytes.extend(grant.share_id.as_bytes());
    bytes.extend(grant.sharer.as_bytes());
    bytes.extend(grant.sharer_vault.as_bytes());
    bytes.extend(grant.item_id.as_bytes());
    bytes.extend(grant.recipient.as_bytes());
    bytes.extend(grant.key_generation.to_be_bytes());
    bytes.extend(grant.ik_seal);
    bytes.extend(grant.grant_sig);
    let k = derived_keys(&sharer_ctx(), &vk(0x5a)).unwrap();
    let ik_wrap = &w.item.envelope[3..3 + 72];
    let secrets: Vec<(&str, Vec<u8>)> = vec![
        ("vk", vec![0x5a; 32]),
        ("k_head", k.k_head.to_vec()),
        ("k_del", k.k_del.to_vec()),
        ("k_meta", k.k_meta.to_vec()),
        ("seed_a", k.seed_a.to_vec()),
        ("k_contacts", k.k_contacts.to_vec()),
        ("k_record", k.k_record.to_vec()),
        ("seed_s", SHARER_SEEDS.0.to_vec()),
        ("seed_x", SHARER_SEEDS.1.to_vec()),
        ("ik", a.ik.to_vec()),
        ("other ik", b.ik.to_vec()),
        ("ik_wrap", ik_wrap.to_vec()),
    ];
    for (name, secret) in &secrets {
        for window in secret.windows(8) {
            assert!(
                !bytes.windows(8).any(|w| w == window),
                "the grant holds bytes of {name}"
            );
        }
    }
    // The opened share prints no key.
    let debug = format!("{share:?}");
    assert!(!debug.contains(&he(&a.ik)));
    assert!(!debug.to_lowercase().contains("ik"));
}

// --------------------------------------------------------- the new IK

#[test]
fn a_new_item_key_keeps_the_body_and_breaks_the_old_seal() {
    let w = world();
    let grant = w.grant(share_id(0x81));
    let old_share = w.open(&grant).unwrap();
    let old = intermediate(&w.sharer, item_id(0x71), 5, &w.item.envelope, &w.item.tag).unwrap();

    // Draws: IK (32), the nonce of its wrap (24), the nonce of the body (24).
    let mut draws = ReplayRng::new(vec![vec![0xd1; 32], vec![0xd2; 24], vec![0xd3; 24]]);
    let new = reseal_with_new_ik(&mut draws, &w.sharer, &own_row(&w.item)).unwrap();
    draws.finish().unwrap();
    assert_eq!(new.rev, 6);
    let opened = decrypt_item(&w.sharer, item_id(0x71), 6, &new.envelope, &new.tag).unwrap();
    assert_eq!(opened.body, w.body);
    let fresh = intermediate(&w.sharer, item_id(0x71), 6, &new.envelope, &new.tag).unwrap();
    assert_eq!(fresh.ik, [0xd1; 32]);
    assert_ne!(fresh.ik, old.ik);
    assert_eq!(fresh.padded, old.padded, "the padded plaintext is the same");

    // The old seal and its key do not open the new row: by its signature
    // (`ik_commit` is another) and by the key alone.
    let signed = w.signed(&new);
    assert_ne!(signed.ik_commit, ik_commit(old_share.item_key()).unwrap());
    assert_eq!(
        decrypt_shared_item(
            &old_share,
            &row(&new, &signed),
            &floor_of(&old_share, Some(5))
        )
        .err(),
        Some(Error::SharedRowInvalid)
    );
    assert_eq!(
        open_with_share_key(
            &old_share,
            &sharer_ctx().vault_id,
            item_id(0x71),
            6,
            &new.envelope
        ),
        Err(Error::Decrypt)
    );
    // A row that is not authentic is never resealed: nothing is drawn.
    let mut bad_tag = w.item.tag;
    bad_tag[0] ^= 1;
    assert_eq!(
        reseal_with_new_ik(
            &mut ReplayRng::new(vec![]),
            &w.sharer,
            &ItemRow {
                tag: &bad_tag,
                ..own_row(&w.item)
            },
        ),
        Err(Error::Decrypt)
    );
}

fn future_item(w: &World) -> SealedItem {
    use ferret_core::cbor::{Value as Cbor, encode};
    let v = Cbor::Map(vec![
        ("schema".into(), Cbor::uint(2)),
        ("type".into(), Cbor::text("login")),
        ("name".into(), Cbor::text("From the future")),
        ("fields".into(), Cbor::Array(vec![])),
        ("urls".into(), Cbor::Array(vec![])),
        ("created".into(), Cbor::uint(1)),
        ("modified".into(), Cbor::uint(2)),
        ("favorite".into(), Cbor::Bool(false)),
        ("shiny".into(), Cbor::text("new")),
    ]);
    seal_plaintext(
        &mut rng("future"),
        &w.sharer,
        item_id(0x71),
        5,
        &encode(&v).unwrap(),
        None,
    )
    .unwrap()
}

#[test]
fn an_item_of_a_newer_schema_can_still_be_stopped() {
    let w = world();
    let item = future_item(&w);
    let read = decrypt_item(&w.sharer, item_id(0x71), 5, &item.envelope, &item.tag).unwrap();
    assert!(read.read_only);
    // It can never be edited ...
    assert_eq!(
        encrypt_item(&mut rng("x"), &w.sharer, item_id(0x71), 6, &read.body, None).err(),
        Some(Error::ReadOnlySchema)
    );
    // ... but it can be shared, stopped and re-keyed.
    let grant = seal_share(
        &mut rng("future grant"),
        &w.sharer,
        &w.sharer_keys,
        &w.sharer_book,
        &none(),
        &own_row(&item),
        &w.recipient_public,
        share_id(0x81),
    )
    .unwrap();
    let share = w.open(&grant).unwrap();
    let signed = w.signed(&item);
    assert!(
        decrypt_shared_item(&share, &row(&item, &signed), &floor_of(&share, None))
            .unwrap()
            .read_only
    );
    let rekeyed = rekey_shared_item(
        &mut rng("stop future"),
        &w.sharer,
        &w.me(),
        &owning_at(
            &w.sharer_book,
            &[(0x81, &w.recipient_public)],
            commit_of(&w, &item),
        ),
        &none(),
        &own_row(&item),
        &[RemainingShare {
            share_id: share_id(0x81),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    let after = decrypt_item(
        &w.sharer,
        item_id(0x71),
        6,
        &rekeyed.item.envelope,
        &rekeyed.item.tag,
    )
    .unwrap();
    assert!(after.read_only);
    assert_eq!(after.body, read.body);
    let resealed = w.open(&rekeyed.reseal[0]).unwrap();
    let opened = decrypt_shared_item(
        &resealed,
        &row(&rekeyed.item, &rekeyed.row),
        &floor_of(&resealed, Some(5)),
    )
    .unwrap();
    assert!(opened.read_only);
    assert_eq!(opened.body, read.body);
}

// --------------------------------------------------------- stop and re-key

#[test]
fn a_stop_rekeys_reseals_the_confirmed_and_ends_the_others() {
    let w = world();
    // Three remaining shares: one confirmed, one whose key changed, one who
    // is no longer in the book.
    let changed_keys = keys_of(([0x67; 32], [0x68; 32]));
    let changed_old = changed_keys.public(account(0x36), 1).unwrap();
    let changed_now = keys_of(([0x69; 32], [0x6a; 32]))
        .public(account(0x36), 2)
        .unwrap();
    let gone = keys_of(([0x6c; 32], [0x6d; 32]))
        .public(account(0x37), 1)
        .unwrap();
    let mut book = owning(
        &w.sharer_book,
        &[
            (0x91, &changed_old),
            (0x92, &w.recipient_public),
            (0x93, &gone),
        ],
    );
    book.confirm("changed@example.test", changed_old.clone(), 4)
        .unwrap();
    let remaining = [
        RemainingShare {
            share_id: share_id(0x91),
            recipient: &changed_now,
        },
        RemainingShare {
            share_id: share_id(0x92),
            recipient: &w.recipient_public,
        },
        RemainingShare {
            share_id: share_id(0x93),
            recipient: &gone,
        },
    ];
    // Draws: IK, wrap nonce, body nonce, then one ephemeral key for the one
    // share that is resealed.
    let mut draws = ReplayRng::new(vec![
        vec![0xe1; 32],
        vec![0xe2; 24],
        vec![0xe3; 24],
        vec![0xe4; 32],
    ]);
    let r = rekey_shared_item(
        &mut draws,
        &w.sharer,
        &w.me(),
        &book,
        &none(),
        &own_row(&w.item),
        &remaining,
        None,
    )
    .unwrap();
    draws.finish().unwrap();
    assert_eq!(r.ended, vec![share_id(0x91), share_id(0x93)]);
    assert_eq!(r.reseal.len(), 1);
    let g = &r.reseal[0];
    assert_eq!(g.share_id, share_id(0x92));
    assert_eq!(g.key_generation, 2);
    verify_grant(g, &w.sharer_public.sign_public).unwrap();
    // The row is rev + 1 under the new IK, signed, and the grant opens it.
    assert_eq!(r.item.rev, 6);
    assert_eq!(r.row.rev, 6);
    assert_eq!(r.row, w.signed(&r.item));
    assert_eq!(r.row.ik_commit, ik_commit_by_hand(&[0xe1; 32]));
    let share = w.open(g).unwrap();
    let opened =
        decrypt_shared_item(&share, &row(&r.item, &r.row), &floor_of(&share, Some(5))).unwrap();
    assert_eq!(opened.body, w.body);
    // The old grant opens nothing new.
    let old = w.open(&w.grant(share_id(0x92))).unwrap();
    assert_eq!(
        decrypt_shared_item(&old, &row(&r.item, &r.row), &floor_of(&old, Some(5))).err(),
        Some(Error::SharedRowInvalid)
    );

    // An empty stop list with nobody left is a plain re-key.
    let alone = rekey_shared_item(
        &mut rng("re-key"),
        &w.sharer,
        &w.me(),
        &book,
        &none(),
        &own_row(&w.item),
        &[],
        None,
    )
    .unwrap();
    assert!(alone.reseal.is_empty() && alone.ended.is_empty());
    assert_eq!(alone.item.rev, 6);
    // A row that does not verify is never re-keyed; a generation of 0 is
    // refused before anything is drawn.
    let mut bad_tag = w.item.tag;
    bad_tag[3] ^= 1;
    let mut generation_zero = w.sharer_public.clone();
    generation_zero.key_generation = 0;
    for (generation, tag, want) in [
        (&w.sharer_public, bad_tag, Error::Decrypt),
        (
            &generation_zero,
            w.item.tag,
            Error::Malformed(ferret_core::MalformedKind::UserKeys),
        ),
    ] {
        assert_eq!(
            rekey_shared_item(
                &mut ReplayRng::new(vec![]),
                &w.sharer,
                &SharerKeys {
                    keys: &w.sharer_keys,
                    public: generation,
                },
                &book,
                &none(),
                &ItemRow {
                    tag: &tag,
                    ..own_row(&w.item)
                },
                &remaining,
                None,
            )
            .err(),
            Some(want)
        );
    }
}

#[test]
fn a_stop_ends_a_recipient_the_pins_refuse_or_whose_keys_are_forged() {
    let w = world();
    // A recipient whose keys the device's pin refuses (it pinned a higher
    // generation), and one whose shown keys carry a forged self-signature:
    // both are in the book, neither is resealed, and the stop goes on.
    let pinned_higher = keys_of(([0x6e; 32], [0x6f; 32]))
        .public(recipient_ctx().account_id, 3)
        .unwrap();
    let mut record = SharingRecord::empty();
    record.note_contact(&pinned_higher.pinned()).unwrap();
    let forged_keys = keys_of(([0x70; 32], [0x71; 32]))
        .public(account(0x38), 1)
        .unwrap();
    let mut forged = forged_keys.clone();
    forged.self_sig[7] ^= 1;
    let third = keys_of(([0x72; 32], [0x73; 32]))
        .public(account(0x39), 1)
        .unwrap();
    let mut book = owning(
        &w.sharer_book,
        &[
            (0x94, &w.recipient_public),
            (0x95, &forged_keys),
            (0x96, &third),
        ],
    );
    book.confirm("forged@example.test", forged_keys, 5).unwrap();
    book.confirm("third@example.test", third.clone(), 6)
        .unwrap();
    let remaining = [
        RemainingShare {
            share_id: share_id(0x94),
            recipient: &w.recipient_public,
        },
        RemainingShare {
            share_id: share_id(0x95),
            recipient: &forged,
        },
        RemainingShare {
            share_id: share_id(0x96),
            recipient: &third,
        },
    ];
    let r = rekey_shared_item(
        &mut rng("pins"),
        &w.sharer,
        &w.me(),
        &book,
        &record,
        &own_row(&w.item),
        &remaining,
        None,
    )
    .unwrap();
    assert_eq!(r.ended, vec![share_id(0x94), share_id(0x95)]);
    assert_eq!(r.reseal.len(), 1);
    assert_eq!(r.reseal[0].share_id, share_id(0x96));
    assert_eq!(r.reseal[0].recipient, account(0x39));
}

#[test]
fn a_stop_refuses_a_share_or_a_recipient_listed_twice() {
    let w = world();
    let third = keys_of(([0x72; 32], [0x73; 32]))
        .public(account(0x39), 1)
        .unwrap();
    let mut book = w.sharer_book.clone();
    book.confirm("third@example.test", third.clone(), 6)
        .unwrap();
    fn one(id: u8, recipient: &UserKeysPublic) -> RemainingShare<'_> {
        RemainingShare {
            share_id: share_id(id),
            recipient,
        }
    }
    for (name, remaining) in [
        (
            "the same share twice",
            vec![one(0x97, &w.recipient_public), one(0x97, &third)],
        ),
        (
            "the same recipient under two shares",
            vec![
                one(0x97, &w.recipient_public),
                one(0x98, &third),
                one(0x99, &w.recipient_public),
            ],
        ),
    ] {
        // Refused before anything is drawn.
        assert_eq!(
            rekey_shared_item(
                &mut ReplayRng::new(vec![]),
                &w.sharer,
                &w.me(),
                &book,
                &none(),
                &own_row(&w.item),
                &remaining,
                None,
            )
            .err(),
            Some(Error::Malformed(ferret_core::MalformedKind::Entries)),
            "{name}"
        );
    }
}

#[test]
fn a_rekey_seals_only_to_the_users_own_shares() {
    let w = world();
    // Carol is a confirmed contact, but the user never shared the item with
    // Carol: the server lists a share to Carol anyway.
    let carol = keys_of(([0x74; 32], [0x75; 32]))
        .public(account(0x3a), 1)
        .unwrap();
    let mut book = owning(&w.sharer_book, &[(0xa1, &w.recipient_public)]);
    book.confirm("carol@example.test", carol.clone(), 7)
        .unwrap();
    // Entries that do not vouch for what the server lists: another item,
    // another recipient, a newer generation than the server shows.
    for (id, item, recipient, generation) in [
        (0xa3, item_id(0x72), carol.account_id, 1),
        (0xa4, item_id(0x71), account(0x3b), 1),
        (0xa5, item_id(0x71), carol.account_id, 2),
    ] {
        let mut b = book.clone();
        b.add_share(OwnShare {
            share_id: share_id(id),
            item_id: item,
            recipient,
            key_generation: generation,
            ik_commit: world_commit(),
            prev_commit: world_commit(),
        })
        .unwrap();
        let r = rekey_shared_item(
            &mut rng("entry"),
            &w.sharer,
            &w.me(),
            &b,
            &none(),
            &own_row(&w.item),
            &[RemainingShare {
                share_id: share_id(id),
                recipient: &carol,
            }],
            None,
        )
        .unwrap();
        assert!(r.reseal.is_empty(), "{id:#x}");
        assert_eq!(r.unknown, vec![share_id(id)], "{id:#x}");
        assert!(r.ended.is_empty(), "{id:#x}");
    }
    // Draws: IK, wrap nonce, body nonce, and one ephemeral key: only the
    // user's own share is sealed to.
    let mut draws = ReplayRng::new(vec![
        vec![0xe1; 32],
        vec![0xe2; 24],
        vec![0xe3; 24],
        vec![0xe4; 32],
    ]);
    let r = rekey_shared_item(
        &mut draws,
        &w.sharer,
        &w.me(),
        &book,
        &none(),
        &own_row(&w.item),
        &[
            RemainingShare {
                share_id: share_id(0xa2),
                recipient: &carol,
            },
            RemainingShare {
                share_id: share_id(0xa1),
                recipient: &w.recipient_public,
            },
        ],
        None,
    )
    .unwrap();
    draws.finish().unwrap();
    assert_eq!(r.unknown, vec![share_id(0xa2)]);
    assert!(r.ended.is_empty());
    assert_eq!(r.reseal.len(), 1);
    assert_eq!(r.reseal[0].share_id, share_id(0xa1));
    assert_eq!(r.reseal[0].recipient, w.recipient_public.account_id);
    // A book with no own share seals to nobody.
    let r = rekey_shared_item(
        &mut rng("none"),
        &w.sharer,
        &w.me(),
        &w.sharer_book,
        &none(),
        &own_row(&w.item),
        &[RemainingShare {
            share_id: share_id(0xa1),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    assert!(r.reseal.is_empty());
    assert_eq!(r.unknown, vec![share_id(0xa1)]);
}

#[test]
fn a_stop_takes_the_stopped_share_out_and_no_book_seals_to_it_again() {
    let (w, carol, before, stopped, after) = carol_stopped();
    // The book after the stop: Bob's entry is at the new key, with the old one
    // (the server's until it takes the stop) before it; Carol's is gone.
    let bob = after.own_share(&share_id(0xc1)).unwrap();
    assert_eq!(bob.ik_commit, stopped.row.ik_commit);
    assert_eq!(bob.prev_commit, stopped.from_commit);
    assert!(after.own_share(&share_id(0xc2)).is_none());
    let both = [
        RemainingShare {
            share_id: share_id(0xc1),
            recipient: &w.recipient_public,
        },
        RemainingShare {
            share_id: share_id(0xc2),
            recipient: &carol,
        },
    ];
    // A device whose book never learned of the stop re-keys the row after it
    // (the server lists Carol's share again): no entry of that book is for
    // the row's key, so nothing is sealed to her (nor, from that old book, to
    // Bob: a book that old seals nothing).
    let lagging = rekey_shared_item(
        &mut rng("lagging"),
        &w.sharer,
        &w.me(),
        &before,
        &none(),
        &own_row(&stopped.item),
        &both,
        None,
    )
    .unwrap();
    assert!(lagging.reseal.is_empty());
    assert_eq!(lagging.unknown, vec![share_id(0xc1), share_id(0xc2)]);
    // With the book after the stop, Bob is sealed to, Carol never.
    let current = rekey_shared_item(
        &mut rng("current"),
        &w.sharer,
        &w.me(),
        &after,
        &none(),
        &own_row(&stopped.item),
        &both,
        None,
    )
    .unwrap();
    assert_eq!(
        current
            .reseal
            .iter()
            .map(|g| g.share_id)
            .collect::<Vec<_>>(),
        [share_id(0xc1)]
    );
    assert_eq!(current.unknown, vec![share_id(0xc2)]);
    // "Continue sharing" of a share whose grant is for an older key: the user's
    // explicit choice seals to it.
    let resumed = rekey_shared_item(
        &mut rng("resumed"),
        &w.sharer,
        &w.me(),
        &before,
        &none(),
        &own_row(&stopped.item),
        &both[1..],
        Some(&share_id(0xc2)),
    )
    .unwrap();
    assert_eq!(
        resumed
            .reseal
            .iter()
            .map(|g| g.share_id)
            .collect::<Vec<_>>(),
        [share_id(0xc2)]
    );
}

#[test]
fn a_keep_mine_moves_no_entry_so_its_shares_end_at_the_next_re_key() {
    let (w, _, _, _, after) = carol_stopped();
    // "Keep mine" of the version from before the stop: the seam re-keys it on
    // this device alone and leaves the book as it is (it holds no key of the
    // server's row to tell a current entry from a stale one).
    let kept = rekey_shared_item(
        &mut rng("keep mine"),
        &w.sharer,
        &w.me(),
        &after,
        &none(),
        &own_row(&w.item),
        &[],
        None,
    )
    .unwrap();
    // The upkeep re-keys the kept version: Bob's entry is for the stop's key,
    // not the kept version's, so his share ends as unknown (never sealed to
    // from a key the book did not name).
    let up = rekey_shared_item(
        &mut rng("upkeep"),
        &w.sharer,
        &w.me(),
        &after,
        &none(),
        &own_row(&kept.item),
        &[RemainingShare {
            share_id: share_id(0xc1),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    assert!(up.reseal.is_empty());
    assert_eq!(up.unknown, vec![share_id(0xc1)]);
}

#[test]
fn a_rekey_refuses_more_than_ten_remaining_shares() {
    let w = world();
    let people: Vec<UserKeysPublic> = (0..11u8)
        .map(|n| {
            keys_of(([0x80 + n; 32], [0x90 + n; 32]))
                .public(account(0x40 + n), 1)
                .unwrap()
        })
        .collect();
    let remaining: Vec<RemainingShare<'_>> = people
        .iter()
        .enumerate()
        .map(|(n, p)| RemainingShare {
            share_id: share_id(0xb0 + u8::try_from(n).unwrap()),
            recipient: p,
        })
        .collect();
    assert_eq!(
        rekey_shared_item(
            &mut ReplayRng::new(vec![]),
            &w.sharer,
            &w.me(),
            &w.sharer_book,
            &none(),
            &own_row(&w.item),
            &remaining,
            None,
        )
        .err(),
        Some(Error::Malformed(ferret_core::MalformedKind::Entries))
    );
}

#[test]
fn seal_share_seals_only_the_key_of_a_row_that_verifies() {
    let w = world();
    let mut bad_tag = w.item.tag;
    bad_tag[1] ^= 1;
    let mut bad_body = w.item.envelope.clone();
    let last = bad_body.len() - 1;
    bad_body[last] ^= 1;
    // Another envelope of the same item from the same epoch (an older
    // version under another key): its tag is not the one of this revision.
    let older = encrypt_item(
        &mut rng("older"),
        &w.sharer,
        item_id(0x71),
        4,
        &w.body,
        None,
    )
    .unwrap();
    for (name, row) in [
        (
            "tag",
            ItemRow {
                tag: &bad_tag,
                ..own_row(&w.item)
            },
        ),
        (
            "body",
            ItemRow {
                envelope: &bad_body,
                ..own_row(&w.item)
            },
        ),
        (
            "rev",
            ItemRow {
                rev: 6,
                ..own_row(&w.item)
            },
        ),
        (
            "an older envelope with this revision's tag",
            ItemRow {
                envelope: &older.envelope,
                ..own_row(&w.item)
            },
        ),
    ] {
        assert_eq!(
            seal_share(
                &mut ReplayRng::new(vec![]),
                &w.sharer,
                &w.sharer_keys,
                &w.sharer_book,
                &none(),
                &row,
                &w.recipient_public,
                share_id(0x81),
            )
            .err(),
            Some(Error::Decrypt),
            "{name}"
        );
    }
}

#[test]
fn the_floor_is_the_books_in_the_accepted_restore_epoch() {
    let w = world();
    let share = w.open(&w.grant(share_id(0x81))).unwrap();
    let signed = w.signed(&w.item);
    let r = row(&w.item, &signed);
    // Her book holds floor 6 for this sharer and item, set in restore epoch 2.
    let mut book = w.recipient_book.clone();
    assert!(
        book.set_floor(sharer_ctx().account_id, item_id(0x71), 6, 2)
            .unwrap()
    );
    let in_epoch = SharedFloor::of(&share, &book, 2);
    assert_eq!(in_epoch.rev(), Some(6));
    assert_eq!(
        decrypt_shared_item(&share, &r, &in_epoch).err(),
        Some(Error::SharedRevLower)
    );
    // After her client accepts a newer restore epoch the old floors no
    // longer hold the item back.
    let newer = SharedFloor::of(&share, &book, 3);
    assert_eq!(newer.rev(), None);
    decrypt_shared_item(&share, &r, &newer).unwrap();
    // A floor the device holds only raises the book's.
    assert_eq!(in_epoch.with_device_floor(3).rev(), Some(6));
    assert_eq!(in_epoch.with_device_floor(7).rev(), Some(7));
    assert_eq!(newer.with_device_floor(5).rev(), Some(5));
    decrypt_shared_item(&share, &r, &newer.with_device_floor(5)).unwrap();
    // Another item of the same sharer has no floor of its own here.
    assert!(
        book.set_floor(sharer_ctx().account_id, item_id(0x72), 9, 2)
            .unwrap()
    );
    assert_eq!(SharedFloor::of(&share, &book, 2).rev(), Some(6));
    // A floor made for another share cannot stand in for this one's.
    let other_item =
        encrypt_item(&mut rng("o"), &w.sharer, item_id(0x72), 1, &w.body, None).unwrap();
    let other_grant = seal_share(
        &mut rng("og"),
        &w.sharer,
        &w.sharer_keys,
        &w.sharer_book,
        &none(),
        &ItemRow {
            item_id: item_id(0x72),
            ..own_row(&other_item)
        },
        &w.recipient_public,
        share_id(0x82),
    )
    .unwrap();
    let other_share = w.open(&other_grant).unwrap();
    assert_eq!(
        decrypt_shared_item(&share, &r, &SharedFloor::of(&other_share, &book, 3)).err(),
        Some(Error::InvalidInput(InputError::OtherAccount))
    );
}

// ----------------------------------------------------- the shared row

#[test]
fn a_shared_row_must_be_signed_by_the_sharer_and_under_the_grants_key() {
    let w = world();
    let share = w.open(&w.grant(share_id(0x81))).unwrap();
    let signed = w.signed(&w.item);
    let pinned = w.sharer_public.pinned();
    let good = row(&w.item, &signed);
    decrypt_shared_item(&share, &good, &floor_of(&share, None)).unwrap();

    // No signature.
    let unsigned = SharedRow {
        row_sig: None,
        ..good
    };
    assert_eq!(
        decrypt_shared_item(&share, &unsigned, &floor_of(&share, None)).err(),
        Some(Error::SharedRowUnsigned)
    );
    assert_eq!(
        verify_shared_row(&pinned, &sharer_ctx().vault_id, item_id(0x71), &unsigned),
        Err(Error::SharedRowUnsigned)
    );
    // Each signed part on its own.
    let mut flipped_sig = signed.row_sig;
    flipped_sig[5] ^= 1;
    let mut other_tag = w.item.tag;
    other_tag[0] ^= 1;
    let mut other_blob = w.item.envelope.clone();
    let last = other_blob.len() - 1;
    other_blob[last] ^= 1;
    let mut other_commit = signed.ik_commit;
    other_commit[0] ^= 1;
    let bad_rows = [
        (
            "signature",
            SharedRow {
                row_sig: Some(&flipped_sig),
                ..good
            },
        ),
        (
            "tag",
            SharedRow {
                tag: &other_tag,
                ..good
            },
        ),
        (
            "blob",
            SharedRow {
                envelope: &other_blob,
                ..good
            },
        ),
        (
            "ik_commit",
            SharedRow {
                ik_commit: &other_commit,
                ..good
            },
        ),
        ("rev", SharedRow { rev: 6, ..good }),
    ];
    for (name, bad) in &bad_rows {
        assert_eq!(
            decrypt_shared_item(&share, bad, &floor_of(&share, None)).err(),
            Some(Error::SharedRowInvalid),
            "{name}"
        );
        assert_eq!(
            verify_shared_row(&pinned, &sharer_ctx().vault_id, item_id(0x71), bad),
            Err(Error::SharedRowInvalid),
            "{name}"
        );
    }
    // Another vault, item, sharer, generation or key in the check.
    let mut other_gen = pinned;
    other_gen.key_generation = 2;
    let mut other_key = pinned;
    other_key.sign_public = w.recipient_public.sign_public;
    let mut other_sharer = pinned;
    other_sharer.account_id = account(0x12);
    for (name, p, v, i) in [
        ("vault", pinned, vault(0x23), item_id(0x71)),
        ("item", pinned, sharer_ctx().vault_id, item_id(0x72)),
        (
            "generation",
            other_gen,
            sharer_ctx().vault_id,
            item_id(0x71),
        ),
        ("key", other_key, sharer_ctx().vault_id, item_id(0x71)),
        ("sharer", other_sharer, sharer_ctx().vault_id, item_id(0x71)),
    ] {
        assert_eq!(
            verify_shared_row(&p, &v, i, &good),
            Err(Error::SharedRowInvalid),
            "{name}"
        );
    }
    // A row signed by the recipient (who holds IK) is refused: she cannot
    // write the item for anyone, even with the server's help.
    let forged = ed25519_sign(
        &RECIPIENT_SEEDS.0,
        &row_message_by_hand(
            &sharer_ctx().account_id,
            &sharer_ctx().vault_id,
            &item_id(0x71),
            5,
            1,
            &w.item.envelope,
            &w.item.tag,
            &signed.ik_commit,
        ),
    )
    .unwrap();
    assert_eq!(
        decrypt_shared_item(
            &share,
            &SharedRow {
                row_sig: Some(&forged),
                ..good
            },
            &floor_of(&share, None)
        )
        .err(),
        Some(Error::SharedRowInvalid)
    );

    // The sharer signs only a row that verifies.
    for (name, envelope, tag) in [
        ("tag", w.item.envelope.clone(), other_tag),
        ("blob", other_blob.clone(), w.item.tag),
    ] {
        assert_eq!(
            sign_shared_row(
                &w.sharer,
                &w.me(),
                &ItemRow {
                    item_id: item_id(0x71),
                    rev: 5,
                    envelope: &envelope,
                    tag: &tag,
                }
            ),
            Err(Error::Decrypt),
            "{name}"
        );
    }
    assert_eq!(
        sign_shared_row(
            &w.sharer,
            &w.me(),
            &ItemRow {
                rev: 4,
                ..own_row(&w.item)
            }
        ),
        Err(Error::Decrypt)
    );
    // The generation is the one of the keys' own public part; keys that are
    // not the vault account's, or do not make that public part, sign nothing.
    let mut generation_zero = w.sharer_public.clone();
    generation_zero.key_generation = 0;
    let mut other_account = w.sharer_public.clone();
    other_account.account_id = account(0x12);
    let others = w.recipient_public.clone();
    for (name, public, want) in [
        (
            "generation 0",
            &generation_zero,
            Error::Malformed(ferret_core::MalformedKind::UserKeys),
        ),
        (
            "another account",
            &other_account,
            Error::InvalidInput(InputError::OtherAccount),
        ),
        (
            "other keys",
            &UserKeysPublic {
                account_id: sharer_ctx().account_id,
                ..others
            },
            Error::Decrypt,
        ),
    ] {
        let sharer = SharerKeys {
            keys: &w.sharer_keys,
            public,
        };
        assert_eq!(
            sign_shared_row(&w.sharer, &sharer, &own_row(&w.item)),
            Err(want),
            "{name}"
        );
        assert_eq!(
            rekey_shared_item(
                &mut ReplayRng::new(vec![]),
                &w.sharer,
                &sharer,
                &w.sharer_book,
                &none(),
                &own_row(&w.item),
                &[],
                None,
            )
            .err(),
            Some(want),
            "{name}"
        );
    }
}

#[test]
fn decrypt_shared_item_refuses_the_manifest_kind_and_a_lower_body_rev() {
    let w = world();
    let share = w.open(&w.grant(share_id(0x81))).unwrap();
    let signed = w.signed(&w.item);

    // Below the floor: shared_rev_lower, after the signature and before the
    // body. At the floor and above it opens.
    assert_eq!(
        decrypt_shared_item(&share, &row(&w.item, &signed), &floor_of(&share, Some(6))).err(),
        Some(Error::SharedRevLower)
    );
    decrypt_shared_item(&share, &row(&w.item, &signed), &floor_of(&share, Some(5))).unwrap();
    decrypt_shared_item(&share, &row(&w.item, &signed), &floor_of(&share, Some(1))).unwrap();

    // A rev other than the body's AAD, even with a valid signature over it.
    let sign_as = |envelope: &[u8], tag: &[u8; 32], rev: u64, commit: &[u8; 32]| {
        ed25519_sign(
            &SHARER_SEEDS.0,
            &row_message_by_hand(
                &sharer_ctx().account_id,
                &sharer_ctx().vault_id,
                &item_id(0x71),
                rev,
                1,
                envelope,
                tag,
                commit,
            ),
        )
        .unwrap()
    };
    for rev in [4u64, 6] {
        let sig = sign_as(&w.item.envelope, &w.item.tag, rev, &signed.ik_commit);
        let r = SharedRow {
            rev,
            row_sig: Some(&sig),
            ..row(&w.item, &signed)
        };
        assert_eq!(
            decrypt_shared_item(&share, &r, &floor_of(&share, None)).err(),
            Some(Error::Decrypt),
            "rev {rev}"
        );
    }

    // The manifest, signed as if it were the row: never a shared item.
    let manifest = encrypt_manifest(
        &mut rng("manifest"),
        &w.sharer,
        5,
        &ferret_core::Manifest::new(1, vec![]),
    )
    .unwrap();
    let sig = sign_as(&manifest.envelope, &manifest.tag, 5, &signed.ik_commit);
    let r = SharedRow {
        rev: 5,
        envelope: &manifest.envelope,
        tag: &manifest.tag,
        ik_commit: &signed.ik_commit,
        row_sig: Some(&sig),
    };
    assert_eq!(
        decrypt_shared_item(&share, &r, &floor_of(&share, None)).err(),
        Some(Error::Decrypt)
    );
    // The item's own envelope with its kind byte set to the manifest's.
    let mut kind2 = w.item.envelope.clone();
    kind2[2] = 2;
    let sig = sign_as(&kind2, &w.item.tag, 5, &signed.ik_commit);
    let r = SharedRow {
        envelope: &kind2,
        row_sig: Some(&sig),
        ..row(&w.item, &signed)
    };
    assert_eq!(
        decrypt_shared_item(&share, &r, &floor_of(&share, None)).err(),
        Some(Error::Decrypt)
    );
}

// ---------------------------------------------------------------- vectors

fn share_vectors() -> vector::VectorFile {
    vector::load(&vectors_dir().join("internal/sharing_share.json")).unwrap()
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

fn keys_in(i: &Value) -> UserKeys {
    UserKeys::from_test_seeds(hexn(&i["seed_s"]), hexn(&i["seed_x"]))
}

/// A book with the confirmed keys of the input (`null`: an empty book).
fn book_of(v: &Value) -> ContactBook {
    let mut book = ContactBook::empty();
    if !v.is_null() {
        book.confirm("contact@example.test", public_of(v), 1)
            .unwrap();
    }
    book
}

fn grant_of(g: &Value) -> ShareGrant {
    ShareGrant {
        share_id: ShareId::from_bytes(hexn(&g["share_id"])),
        sharer: AccountId::from_bytes(hexn(&g["sharer"])),
        sharer_vault: VaultId::from_bytes(hexn(&g["sharer_vault"])),
        item_id: ItemId::from_bytes(hexn(&g["item_id"])),
        recipient: AccountId::from_bytes(hexn(&g["recipient"])),
        key_generation: u64s(&g["key_generation"]),
        ik_seal: hexn(&g["ik_seal"]),
        grant_sig: hexn(&g["grant_sig"]),
    }
}

fn grant_json(g: &ShareGrant) -> Value {
    json!({
        "share_id": he(g.share_id.as_bytes()),
        "sharer": he(g.sharer.as_bytes()),
        "sharer_vault": he(g.sharer_vault.as_bytes()),
        "item_id": he(g.item_id.as_bytes()),
        "recipient": he(g.recipient.as_bytes()),
        "key_generation": g.key_generation.to_string(),
        "ik_seal": he(&g.ik_seal),
        "grant_sig": he(&g.grant_sig),
    })
}

struct RowIn {
    rev: u64,
    envelope: Vec<u8>,
    tag: [u8; 32],
    ik_commit: [u8; 32],
    row_sig: Option<[u8; 64]>,
}

fn row_of(r: &Value) -> RowIn {
    RowIn {
        rev: u64s(&r["rev"]),
        envelope: hex(&r["envelope"]),
        tag: hexn(&r["tag"]),
        ik_commit: hexn(&r["ik_commit"]),
        row_sig: r.get("row_sig").filter(|v| !v.is_null()).map(hexn),
    }
}

impl RowIn {
    fn view(&self) -> SharedRow<'_> {
        SharedRow {
            rev: self.rev,
            envelope: &self.envelope,
            tag: &self.tag,
            ik_commit: &self.ik_commit,
            row_sig: self.row_sig.as_ref(),
        }
    }
}

fn pinned_of(p: &Value) -> ferret_core::sharing::PinnedKeys {
    ferret_core::sharing::PinnedKeys {
        account_id: AccountId::from_bytes(hexn(&p["account_id"])),
        key_generation: u64s(&p["key_generation"]),
        sign_public: hexn(&p["sign_public"]),
        seal_public: hexn(&p["seal_public"]),
    }
}

fn record_of(i: &Value) -> SharingRecord {
    let mut record = SharingRecord::empty();
    if let Some(pin) = i.get("pin").filter(|p| !p.is_null()) {
        record.note_contact(&pinned_of(pin)).unwrap();
    }
    record
}

fn opened_of(i: &Value) -> Result<OpenedShare, Error> {
    open_share(
        &keys_in(i),
        &AccountId::from_bytes(hexn(&i["me"])),
        &book_of(&i["confirmed"]),
        &record_of(i),
        &grant_of(&i["grant"]),
        &public_of(&i["sharer"]),
    )
}

/// The sharer's row of a vector input: `item_id`, `rev`, `envelope`, `tag`.
struct OwnRowIn {
    item_id: ItemId,
    rev: u64,
    envelope: Vec<u8>,
    tag: [u8; 32],
}

impl OwnRowIn {
    fn view(&self) -> ItemRow<'_> {
        ItemRow {
            item_id: self.item_id,
            rev: self.rev,
            envelope: &self.envelope,
            tag: &self.tag,
        }
    }
}

fn own_row_of(i: &Value) -> OwnRowIn {
    OwnRowIn {
        item_id: ItemId::from_bytes(hexn(&i["item_id"])),
        rev: u64s(&i["rev"]),
        envelope: hex(&i["envelope"]),
        tag: hexn(&i["tag"]),
    }
}

fn run_share_case(case: &Case, rng: &mut ReplayRng) -> Result<Outcome, Error> {
    let i = &case.input;
    let output = match case.op.as_str() {
        "sharing.share.seal" => {
            let g = seal_share(
                rng,
                &vault_of(i),
                &keys_in(i),
                &book_of(&i["confirmed"]),
                &record_of(i),
                &own_row_of(i).view(),
                &public_of(&i["recipient"]),
                ShareId::from_bytes(hexn(&i["share_id"])),
            )?;
            json!({ "grant": grant_json(&g) })
        }
        "sharing.share.verify_grant" => {
            verify_grant(&grant_of(&i["grant"]), &hexn(&i["sharer_sign_public"]))?;
            json!({})
        }
        "sharing.share.open" => {
            let s = opened_of(i)?;
            json!({ "ik_commit": he(&ik_commit(s.item_key())?) })
        }
        "sharing.row.sign" => {
            let keys = keys_in(i);
            let own = public_of(&i["own"]);
            let s = sign_shared_row(
                &vault_of(i),
                &SharerKeys {
                    keys: &keys,
                    public: &own,
                },
                &own_row_of(i).view(),
            )?;
            json!({ "ik_commit": he(&s.ik_commit), "row_sig": he(&s.row_sig) })
        }
        "sharing.row.verify" => {
            let r = row_of(&i["row"]);
            verify_shared_row(
                &pinned_of(&i["sharer"]),
                &VaultId::from_bytes(hexn(&i["sharer_vault"])),
                ItemId::from_bytes(hexn(&i["item_id"])),
                &r.view(),
            )?;
            json!({})
        }
        "sharing.item.open" => {
            let s = opened_of(i)?;
            let r = row_of(&i["row"]);
            // The floor of the vectors is one the device holds, in epoch 0.
            let mut floor = SharedFloor::of(&s, &ContactBook::empty(), 0);
            if let Some(f) = i.get("floor").filter(|f| !f.is_null()) {
                floor = floor.with_device_floor(u64s(f));
            }
            let d = decrypt_shared_item(&s, &r.view(), &floor)?;
            json!({ "body": he(&d.body.to_cbor()?), "read_only": d.read_only })
        }
        "sharing.rekey" => {
            let remaining_keys: Vec<UserKeysPublic> = i["remaining"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| public_of(&r["recipient"]))
                .collect();
            let remaining: Vec<RemainingShare<'_>> = i["remaining"]
                .as_array()
                .unwrap()
                .iter()
                .zip(&remaining_keys)
                .map(|(r, k)| RemainingShare {
                    share_id: ShareId::from_bytes(hexn(&r["share_id"])),
                    recipient: k,
                })
                .collect();
            let mut book = ContactBook::empty();
            for (n, c) in i["confirmed"].as_array().unwrap().iter().enumerate() {
                book.confirm(&format!("c{n}@example.test"), public_of(c), 1)
                    .unwrap();
            }
            // The remaining shares are the user's own: the book holds them,
            // with grants for the row's key (a case the core refuses anyway
            // may not fit the book).
            let row = own_row_of(i);
            let v = row.view();
            let commit =
                row_ik_commit(&vault_of(i), v.item_id, v.rev, v.envelope, v.tag).unwrap_or([0; 32]);
            for r in &remaining {
                let _ = book.add_share(OwnShare {
                    share_id: r.share_id,
                    item_id: ItemId::from_bytes(hexn(&i["item_id"])),
                    recipient: r.recipient.account_id,
                    key_generation: r.recipient.key_generation,
                    ik_commit: commit,
                    prev_commit: commit,
                });
            }
            let keys = keys_in(i);
            let own = public_of(&i["own"]);
            let r = rekey_shared_item(
                rng,
                &vault_of(i),
                &SharerKeys {
                    keys: &keys,
                    public: &own,
                },
                &book,
                &SharingRecord::empty(),
                &v,
                &remaining,
                None,
            )?;
            json!({
                "item": { "rev": r.item.rev.to_string(), "envelope": he(&r.item.envelope), "tag": he(&r.item.tag) },
                "ik_commit": he(&r.row.ik_commit),
                "row_sig": he(&r.row.row_sig),
                "reseal": r.reseal.iter().map(grant_json).collect::<Vec<_>>(),
                "ended": r.ended.iter().map(|s| he(s.as_bytes())).collect::<Vec<_>>(),
            })
        }
        other => panic!("unexpected op {other}"),
    };
    Ok(Outcome {
        output,
        intermediate: None,
    })
}

#[test]
fn the_share_vectors_reproduce() {
    let file = share_vectors();
    assert_eq!(file.group, "sharing_share");
    let ops: BTreeSet<&str> = file.cases.iter().map(|c| c.op.as_str()).collect();
    for op in [
        "sharing.share.seal",
        "sharing.share.verify_grant",
        "sharing.share.open",
        "sharing.row.sign",
        "sharing.row.verify",
        "sharing.item.open",
        "sharing.rekey",
    ] {
        assert!(ops.contains(op), "no cases for {op}");
        assert!(
            file.cases
                .iter()
                .any(|c| c.op == op && c.status == vector::Status::Invalid),
            "no invalid case for {op}"
        );
    }
    let report = vector::run_all(&file, run_share_case);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.passed, file.cases.len());
}

/// Alice shares the test item with Bob (0xc1) and Carol (0xc2) and stops
/// Carol's share: the book from before the stop, the stop, and the book after
/// it.
fn carol_stopped() -> (World, UserKeysPublic, ContactBook, ShareRekey, ContactBook) {
    let w = world();
    let carol = keys_of(([0x74; 32], [0x75; 32]))
        .public(account(0x3a), 1)
        .unwrap();
    let mut before = owning(
        &w.sharer_book,
        &[(0xc1, &w.recipient_public), (0xc2, &carol)],
    );
    before
        .confirm("carol@example.test", carol.clone(), 7)
        .unwrap();
    let stopped = rekey_shared_item(
        &mut rng("stop carol"),
        &w.sharer,
        &w.me(),
        &before,
        &none(),
        &own_row(&w.item),
        &[RemainingShare {
            share_id: share_id(0xc1),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    let mut after = before.clone();
    after.after_rekey(
        &item_id(0x71),
        &stopped.from_commit,
        &stopped.row.ik_commit,
        &stopped.reseal,
        share_id(0xc2).as_bytes(),
        false,
    );
    (w, carol, before, stopped, after)
}

#[test]
fn a_lagging_device_seals_nothing_to_a_stopped_share_whatever_key_the_server_names() {
    let (w, carol, before, stopped, _) = carol_stopped();
    // A device that never opened the stop's book holds the row after the stop;
    // the server lists Carol's share again (and may name the key from before
    // the stop as the item's signed key: the re-key never takes a key from the
    // server, only the row's own).
    let r = rekey_shared_item(
        &mut rng("replay"),
        &w.sharer,
        &w.me(),
        &before,
        &none(),
        &own_row(&stopped.item),
        &[
            RemainingShare {
                share_id: share_id(0xc1),
                recipient: &w.recipient_public,
            },
            RemainingShare {
                share_id: share_id(0xc2),
                recipient: &carol,
            },
        ],
        None,
    )
    .unwrap();
    assert!(
        r.reseal.iter().all(|g| g.share_id != share_id(0xc2)),
        "nothing is sealed to the stopped share"
    );
    assert!(r.unknown.contains(&share_id(0xc2)));
}

#[test]
fn a_re_key_the_server_never_took_leaves_the_shares_sealed_to_again_at_the_next() {
    let (w, _, _, _, after) = carol_stopped();
    // The stop's request failed (an edit at the same time, a network error):
    // the server still holds the row from before it, which the device opens
    // again. Bob's entry has that key as the one before: his share is the
    // user's own and is sealed to again, twice over if that request fails too.
    let r = rekey_shared_item(
        &mut rng("retry"),
        &w.sharer,
        &w.me(),
        &after,
        &none(),
        &own_row(&w.item),
        &[RemainingShare {
            share_id: share_id(0xc1),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    assert_eq!(
        r.reseal.iter().map(|g| g.share_id).collect::<Vec<_>>(),
        [share_id(0xc1)]
    );
    assert!(r.unknown.is_empty());
    let mut again = after.clone();
    again.after_rekey(
        &item_id(0x71),
        &r.from_commit,
        &r.row.ik_commit,
        &r.reseal,
        &[],
        false,
    );
    let twice = rekey_shared_item(
        &mut rng("retry twice"),
        &w.sharer,
        &w.me(),
        &again,
        &none(),
        &own_row(&w.item),
        &[RemainingShare {
            share_id: share_id(0xc1),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    assert_eq!(twice.reseal.len(), 1);
}

#[test]
fn a_stale_entry_of_a_stopped_share_never_moves_to_a_later_key() {
    let (w, carol, before, stopped, _) = carol_stopped();
    // A device with the book from before the stop (Bob and Carol at the old
    // key) holds the row after it. The server lists only Bob: Bob's entry is
    // for the old key, so he is unknown and goes; Carol, unlisted, must stay
    // at the old key.
    let bob = [RemainingShare {
        share_id: share_id(0xc1),
        recipient: &w.recipient_public,
    }];
    let r = rekey_shared_item(
        &mut rng("stale"),
        &w.sharer,
        &w.me(),
        &before,
        &none(),
        &own_row(&stopped.item),
        &bob,
        None,
    )
    .unwrap();
    let mut book = before.clone();
    let mut drop = Vec::new();
    for s in r.ended.iter().chain(&r.unknown) {
        drop.extend_from_slice(s.as_bytes());
    }
    book.after_rekey(
        &item_id(0x71),
        &r.from_commit,
        &r.row.ik_commit,
        &r.reseal,
        &drop,
        false,
    );
    assert_eq!(
        book.own_share(&share_id(0xc2)),
        before.own_share(&share_id(0xc2)),
        "the stale entry is left as it was"
    );
    // The server takes that re-key and then lists Carol: nothing is sealed to her.
    let again = rekey_shared_item(
        &mut rng("stale again"),
        &w.sharer,
        &w.me(),
        &book,
        &none(),
        &own_row(&r.item),
        &[RemainingShare {
            share_id: share_id(0xc2),
            recipient: &carol,
        }],
        None,
    )
    .unwrap();
    assert!(again.reseal.is_empty());
    assert_eq!(again.unknown, vec![share_id(0xc2)]);
}

#[test]
fn a_paused_share_listed_as_active_later_is_not_sealed_to_without_continue_sharing() {
    let w = world();
    let book = owning(&w.sharer_book, &[(0xc1, &w.recipient_public)]);
    // The share is paused (after a restore): a re-key leaves it out, and its
    // entry stays where it was.
    let r = rekey_shared_item(
        &mut rng("paused"),
        &w.sharer,
        &w.me(),
        &book,
        &none(),
        &own_row(&w.item),
        &[],
        None,
    )
    .unwrap();
    let mut after = book.clone();
    after.after_rekey(
        &item_id(0x71),
        &r.from_commit,
        &r.row.ik_commit,
        &[],
        &[],
        false,
    );
    assert_eq!(
        after.own_share(&share_id(0xc1)),
        book.own_share(&share_id(0xc1))
    );
    // A server that lists it as active again gets nothing sealed to it.
    let listed = rekey_shared_item(
        &mut rng("listed"),
        &w.sharer,
        &w.me(),
        &after,
        &none(),
        &own_row(&r.item),
        &[RemainingShare {
            share_id: share_id(0xc1),
            recipient: &w.recipient_public,
        }],
        None,
    )
    .unwrap();
    assert!(listed.reseal.is_empty());
}
