//! `internal/sharing_share.json`: the shares of delivery 2.
//!
//! An item key sealed to a confirmed recipient (`ik_seal`, `grant_sig`), the
//! grant check, opening a share, the row signature with `ik_commit`, opening
//! a shared item, and the re-key of a stop.
//!
//! The TLVs (the HPKE `info` and `aad`, the grant and the row messages) and
//! `ik_commit` are worked out here from the design with literal tag numbers,
//! apart from the core; the core's grants and row signatures are checked
//! against them while the file is made, and the seals are opened under the
//! hand-made AAD. The sealed bytes come from the core with recorded draws
//! (regression pins); `tools/xcheck` seals and opens them on its own, with
//! its own HPKE. What ties the HPKE to the standard is the RFC 9180 test
//! (`crates/ferret-core/tests/share.rs`).
//!
//! Every case runs in the Rust runner, in the WebAssembly build and in
//! `tools/xcheck`.

use crate::groups::{generator, invalid_case, pattern, valid_case};
use crate::{Error, render};
use ferret_core::cbor::{Value as Cbor, encode};
use ferret_core::sharing::{
    ContactBook, ItemRow, OwnShare, PinnedKeys, RemainingShare, ShareGrant, SharedFloor, SharedRow,
    SharerKeys, SharingRecord, SignedRow, UserKeys, UserKeysPublic, decrypt_shared_item, ik_commit,
    open_share, rekey_shared_item, seal_share, sign_shared_row, verify_grant, verify_shared_row,
};
use ferret_core::testing::item::{intermediate, seal_plaintext};
use ferret_core::testing::prim::{ed25519_sign, ed25519_verify, hkdf_sha256, hpke_open_base};
use ferret_core::testing::vector::{Case, FORMAT, VectorFile};
use ferret_core::testing::{ReplayRng, hex_encode};
use ferret_core::{
    AccountId, ItemBody, ItemId, ItemType, SealedItem, ShareId, UnlockedVault, VaultContext,
    VaultId, VaultKey, encrypt_item, encrypt_manifest,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// A refused row check: name, title, the sharer's pinned keys, the vault,
/// the item and the row.
type RowRefusal<'a> = (&'a str, &'a str, PinnedKeys, [u8; 16], ItemId, Value);
/// A refused open of a shared item: name, title, grant, row and floor.
type ItemRefusal<'a> = (&'a str, &'a str, &'a ShareGrant, Value, Option<u64>);
/// A re-key: id, title, the row, the remaining shares and the draws.
type RekeyCase<'a> = (
    &'a str,
    &'a str,
    &'a SealedItem,
    Vec<(ShareId, &'a UserKeysPublic)>,
    Vec<Vec<u8>>,
);
/// A refused re-key: id, title, the row's tag, the sharer's own public
/// part and the remaining shares.
type RekeyRefusal<'a> = (
    &'a str,
    &'a str,
    [u8; 32],
    &'a UserKeysPublic,
    &'a [(ShareId, &'a UserKeysPublic)],
);
/// A change of one field of a grant, with the field's name.
type GrantChange = (&'static str, fn(&mut ShareGrant));
/// The body (CBOR) and `read_only` of an opened shared item, or the code.
type Opened = Result<(Vec<u8>, bool), &'static str>;

fn h(b: &[u8]) -> Value {
    Value::from(hex_encode(b))
}

fn arr<const N: usize>(v: Vec<u8>) -> Result<[u8; N], Error> {
    v.try_into().map_err(|_| "wrong length".into())
}

/// `tag ‖ len(u16be) ‖ value`, with literal tag numbers.
fn t(tag: u8, value: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![tag];
    out.extend_from_slice(&u16::try_from(value.len())?.to_be_bytes());
    out.extend_from_slice(value);
    Ok(out)
}

fn with_draws(mut case: Case, draws: &[Vec<u8>]) -> Case {
    case.rng = draws.iter().map(|d| hex_encode(d)).collect();
    case
}

/// An account: its vault, its key and the seeds of its user keys.
#[derive(Clone, Copy)]
struct Party {
    account: [u8; 16],
    vault: [u8; 16],
    epoch: u64,
    vk: [u8; 32],
    seed_s: [u8; 32],
    seed_x: [u8; 32],
    generation: u64,
}

impl Party {
    fn new(start: u8, epoch: u64, generation: u64) -> Result<Self, Error> {
        Ok(Self {
            account: arr(pattern(start, 16))?,
            vault: arr(pattern(start.wrapping_add(0x10), 16))?,
            epoch,
            vk: arr(pattern(start.wrapping_add(0x20), 32))?,
            seed_s: arr(pattern(start.wrapping_add(0x40), 32))?,
            seed_x: arr(pattern(start.wrapping_add(0x60), 32))?,
            generation,
        })
    }

    fn account_id(&self) -> AccountId {
        AccountId::from_bytes(self.account)
    }

    fn vault_id(&self) -> VaultId {
        VaultId::from_bytes(self.vault)
    }

    fn unlocked(&self) -> Result<UnlockedVault, Error> {
        Ok(UnlockedVault::from_vault_key(
            VaultContext {
                account_id: self.account_id(),
                vault_id: self.vault_id(),
                vk_epoch: self.epoch,
            },
            VaultKey::from_test_bytes(self.vk),
        )?)
    }

    fn keys(&self) -> UserKeys {
        UserKeys::from_test_seeds(self.seed_s, self.seed_x)
    }

    fn public(&self) -> Result<UserKeysPublic, Error> {
        Ok(self.keys().public(self.account_id(), self.generation)?)
    }

    /// The vault fields and the seeds of the user keys.
    fn input(&self) -> Value {
        json!({
            "account_id": h(&self.account),
            "vault_id": h(&self.vault),
            "vk_epoch": self.epoch.to_string(),
            "vk": h(&self.vk),
            "seed_s": h(&self.seed_s),
            "seed_x": h(&self.seed_x),
        })
    }
}

fn public_json(p: &UserKeysPublic) -> Value {
    json!({
        "account_id": h(p.account_id.as_bytes()),
        "key_generation": p.key_generation.to_string(),
        "sign_public": h(&p.sign_public),
        "seal_public": h(&p.seal_public),
        "self_sig": h(&p.self_sig),
    })
}

fn pinned_json(p: &PinnedKeys) -> Value {
    json!({
        "account_id": h(p.account_id.as_bytes()),
        "key_generation": p.key_generation.to_string(),
        "sign_public": h(&p.sign_public),
        "seal_public": h(&p.seal_public),
    })
}

fn grant_json(g: &ShareGrant) -> Value {
    json!({
        "share_id": h(g.share_id.as_bytes()),
        "sharer": h(g.sharer.as_bytes()),
        "sharer_vault": h(g.sharer_vault.as_bytes()),
        "item_id": h(g.item_id.as_bytes()),
        "recipient": h(g.recipient.as_bytes()),
        "key_generation": g.key_generation.to_string(),
        "ik_seal": h(&g.ik_seal),
        "grant_sig": h(&g.grant_sig),
    })
}

fn row_json(item: &SealedItem, rev: u64, commit: &[u8; 32], sig: Option<&[u8; 64]>) -> Value {
    json!({
        "rev": rev.to_string(),
        "envelope": h(&item.envelope),
        "tag": h(&item.tag),
        "ik_commit": h(commit),
        "row_sig": sig.map_or(Value::Null, |s| h(s)),
    })
}

/// `TLV[label, suite, account_id, vault_id, item_id, recipient_id,
/// share_id, key_generation]` of Fase 1 § 4.4, by hand.
fn grant_fields(lab: &[u8], g: &ShareGrant) -> Result<Vec<u8>, Error> {
    Ok([
        t(0x01, lab)?,
        t(0x03, &[1])?,
        t(0x10, g.sharer.as_bytes())?,
        t(0x11, g.sharer_vault.as_bytes())?,
        t(0x12, g.item_id.as_bytes())?,
        t(0x15, g.recipient.as_bytes())?,
        t(0x16, g.share_id.as_bytes())?,
        t(0x24, &g.key_generation.to_be_bytes())?,
    ]
    .concat())
}

fn share_info() -> Result<Vec<u8>, Error> {
    Ok([t(0x01, b"ferret/v1/share/info")?, t(0x03, &[1])?].concat())
}

fn grant_message(g: &ShareGrant) -> Result<Vec<u8>, Error> {
    let mut m = grant_fields(b"ferret/v1/share-grant", g)?;
    m.extend(t(0x35, &Sha256::digest(g.ik_seal))?);
    Ok(m)
}

#[allow(clippy::too_many_arguments)]
fn row_message(
    sharer: &Party,
    item: &ItemId,
    rev: u64,
    generation: u64,
    envelope: &[u8],
    tag: &[u8; 32],
    commit: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let mut hash = Sha256::new();
    hash.update(envelope);
    hash.update(tag);
    hash.update(commit);
    Ok([
        t(0x01, b"ferret/v1/shared-row")?,
        t(0x03, &[1])?,
        t(0x10, &sharer.account)?,
        t(0x11, &sharer.vault)?,
        t(0x12, item.as_bytes())?,
        t(0x22, &rev.to_be_bytes())?,
        t(0x24, &generation.to_be_bytes())?,
        t(0x35, &hash.finalize())?,
    ]
    .concat())
}

/// `HKDF-SHA256(salt = none, IK, "ferret/v1/ik-commit")`; no salt is 32
/// zero bytes (RFC 5869).
fn commit_by_hand(ik: &[u8; 32]) -> Result<[u8; 32], Error> {
    let mut out = [0u8; 32];
    hkdf_sha256(&[0u8; 32], ik, b"ferret/v1/ik-commit", &mut out)?;
    Ok(out)
}

/// Checks a grant of the core against the design: the signature over the
/// hand-made message, and the seal opening to `ik` under the hand-made AAD.
fn check_grant(
    g: &ShareGrant,
    sharer: &Party,
    recipient: &Party,
    ik: &[u8; 32],
) -> Result<(), Error> {
    let pk_s = sharer.public()?.sign_public;
    ed25519_verify(&pk_s, &grant_message(g)?, &g.grant_sig)?;
    let aad = grant_fields(b"ferret/v1/share", g)?;
    let pt = hpke_open_base(&recipient.seed_x, &g.ik_seal, &share_info()?, &aad)?;
    if pt != ik.to_vec() {
        return Err("the seal does not hold the item key".into());
    }
    Ok(())
}

fn check_row(
    sharer: &Party,
    item: &ItemId,
    sealed: &SealedItem,
    signed: &SignedRow,
    ik: &[u8; 32],
) -> Result<(), Error> {
    if signed.ik_commit != commit_by_hand(ik)? {
        return Err("ik_commit differs from the design".into());
    }
    let msg = row_message(
        sharer,
        item,
        sealed.rev,
        sharer.generation,
        &sealed.envelope,
        &sealed.tag,
        &signed.ik_commit,
    )?;
    ed25519_verify(&sharer.public()?.sign_public, &msg, &signed.row_sig)?;
    Ok(())
}

fn body() -> ItemBody {
    let mut body = ItemBody::new(ItemType::Login, "Example", 1_700_000_000_000);
    body.notes = Some("shared with the recipient".into());
    body
}

fn future_plain() -> Result<Vec<u8>, Error> {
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
    Ok(encode(&v)?)
}

fn book_with(keys: &[&UserKeysPublic]) -> Result<ContactBook, Error> {
    let mut book = ContactBook::empty();
    for (n, k) in keys.iter().enumerate() {
        book.confirm(&format!("c{n}@example.test"), (*k).clone(), 1)?;
    }
    Ok(book)
}

/// `book` with the remaining shares recorded as the user's own shares of
/// `item` (the runners do the same: the remaining shares of a re-key case
/// are the user's own). A case the core refuses anyway may not fit.
fn owning(mut book: ContactBook, item: ItemId, remaining: &[RemainingShare<'_>]) -> ContactBook {
    for r in remaining {
        let _ = book.add_share(OwnShare {
            share_id: r.share_id,
            item_id: item,
            recipient: r.recipient.account_id,
            key_generation: r.recipient.key_generation,
            ik_commit: OWN_COMMIT,
        });
    }
    book
}

/// The item key the book entries of [`owning`] say the grants are for
/// (passed to the re-key as the signed row's key).
const OWN_COMMIT: [u8; 32] = [0xc0; 32];

/// What every case of the file starts from.
struct Fixture {
    sharer: Party,
    recipient: Party,
    item_id: ItemId,
    item: SealedItem,
    ik: [u8; 32],
    future: SealedItem,
    future_ik: [u8; 32],
    share_id: ShareId,
}

fn fixture() -> Result<Fixture, Error> {
    let sharer = Party::new(0x10, 1, 1)?;
    let recipient = Party::new(0x90, 2, 2)?;
    let item_id = ItemId::from_bytes(arr(pattern(0xc0, 16))?);
    let v = sharer.unlocked()?;
    let item = encrypt_item(
        &mut ReplayRng::new(vec![
            pattern(0xd0, 32),
            pattern(0xd8, 24),
            pattern(0xe0, 24),
        ]),
        &v,
        item_id,
        3,
        &body(),
        None,
    )?;
    let ik = intermediate(&v, item_id, 3, &item.envelope, &item.tag)?.ik;
    let future = seal_plaintext(
        &mut ReplayRng::new(vec![
            pattern(0xa0, 32),
            pattern(0xa8, 24),
            pattern(0xb0, 24),
        ]),
        &v,
        item_id,
        4,
        &future_plain()?,
        None,
    )?;
    let future_ik = intermediate(&v, item_id, 4, &future.envelope, &future.tag)?.ik;
    Ok(Fixture {
        sharer,
        recipient,
        item_id,
        item,
        ik,
        future,
        future_ik,
        share_id: ShareId::from_bytes(arr(pattern(0xf0, 16))?),
    })
}

/// The sharer's row of the fixture's item.
fn row_of<'a>(f: &Fixture, sealed: &'a SealedItem) -> ItemRow<'a> {
    ItemRow {
        item_id: f.item_id,
        rev: sealed.rev,
        envelope: &sealed.envelope,
        tag: &sealed.tag,
    }
}

/// The input of `sharing.share.seal`.
fn seal_input(
    f: &Fixture,
    sealed: &SealedItem,
    confirmed: Option<&UserKeysPublic>,
    pin: Option<&PinnedKeys>,
    recipient: &UserKeysPublic,
) -> Value {
    let mut i = f.sharer.input();
    i["confirmed"] = confirmed.map_or(Value::Null, public_json);
    if let Some(p) = pin {
        i["pin"] = pinned_json(p);
    }
    i["item_id"] = h(f.item_id.as_bytes());
    i["rev"] = json!(sealed.rev.to_string());
    i["envelope"] = h(&sealed.envelope);
    i["tag"] = h(&sealed.tag);
    i["recipient"] = public_json(recipient);
    i["share_id"] = h(f.share_id.as_bytes());
    i
}

/// The input of `sharing.share.open` (and of `sharing.item.open`).
fn open_input(
    f: &Fixture,
    confirmed: Option<&UserKeysPublic>,
    pin: Option<&PinnedKeys>,
    grant: &ShareGrant,
    sharer: &UserKeysPublic,
) -> Value {
    let r = &f.recipient;
    let mut i = json!({
        "seed_s": h(&r.seed_s),
        "seed_x": h(&r.seed_x),
        "me": h(&r.account),
    });
    i["confirmed"] = confirmed.map_or(Value::Null, public_json);
    if let Some(p) = pin {
        i["pin"] = pinned_json(p);
    }
    i["grant"] = grant_json(grant);
    i["sharer"] = public_json(sharer);
    i
}

fn record_with(pin: Option<&PinnedKeys>) -> Result<SharingRecord, Error> {
    let mut record = SharingRecord::empty();
    if let Some(p) = pin {
        record.note_contact(p)?;
    }
    Ok(record)
}

/// Re-signs a changed grant with the sharer's `sk_s`, over the hand-made
/// message, so only the seal's AAD can refuse it.
fn resigned(g: &ShareGrant, sharer: &Party) -> Result<ShareGrant, Error> {
    let mut g = g.clone();
    g.grant_sig = ed25519_sign(&sharer.seed_s, &grant_message(&g)?)?;
    Ok(g)
}

pub(crate) fn sharing_share() -> Result<Vec<u8>, Error> {
    let f = fixture()?;
    let mut cases = Vec::new();
    let sv = f.sharer.unlocked()?;
    let sk = f.sharer.keys();
    let sharer_pub = f.sharer.public()?;
    let recipient_pub = f.recipient.public()?;
    let rk = f.recipient.keys();
    let me = f.recipient.account_id();

    // ------------------------------------------------ sharing.share.seal
    let mut grants = Vec::new();
    for (id, title, sealed, ik, draw) in [
        (
            "sharing_share/seal/valid/001",
            "IK of a schema 1 item to a confirmed recipient at generation 2",
            &f.item,
            f.ik,
            pattern(0x01, 32),
        ),
        (
            "sharing_share/seal/valid/002",
            "IK of an item of a newer schema (it is never read)",
            &f.future,
            f.future_ik,
            pattern(0x21, 32),
        ),
    ] {
        let book = book_with(&[&recipient_pub])?;
        let g = seal_share(
            &mut ReplayRng::new(vec![draw.clone()]),
            &sv,
            &sk,
            &book,
            &SharingRecord::empty(),
            &row_of(&f, sealed),
            &recipient_pub,
            f.share_id,
        )?;
        check_grant(&g, &f.sharer, &f.recipient, &ik)?;
        let mut case = valid_case(
            id,
            title,
            "sharing.share.seal",
            vec![],
            seal_input(&f, sealed, Some(&recipient_pub), None, &recipient_pub),
            json!({ "grant": grant_json(&g) }),
        );
        case.intermediate = Some(json!({
            "info": h(&share_info()?),
            "aad": h(&grant_fields(b"ferret/v1/share", &g)?),
            "grant_message": h(&grant_message(&g)?),
        }));
        cases.push(with_draws(case, &[draw]));
        grants.push(g);
    }
    let grant = grants[0].clone();
    let future_grant = grants[1].clone();

    // Recipients that get no seal: nothing is drawn.
    let rotated = Party {
        seed_s: arr(pattern(0x71, 32))?,
        seed_x: arr(pattern(0x72, 32))?,
        generation: 3,
        ..f.recipient
    }
    .public()?;
    let older_than_pin = rotated.pinned();
    let other_vault = Party::new(0x50, 1, 1)?;
    let foreign = encrypt_item(
        &mut ReplayRng::new(vec![
            pattern(0x33, 32),
            pattern(0x34, 24),
            pattern(0x35, 24),
        ]),
        &other_vault.unlocked()?,
        f.item_id,
        3,
        &body(),
        None,
    )?;
    let mut forged = recipient_pub.clone();
    forged.self_sig[0] ^= 1;
    let mut bad_tag_item = f.item.clone();
    bad_tag_item.tag[0] ^= 1;
    for (id, title, sealed, confirmed, pin, shown) in [
        (
            "sharing_share/seal/invalid/unverified",
            "the recipient is not in the book",
            &f.item,
            None,
            None,
            &recipient_pub,
        ),
        (
            "sharing_share/seal/invalid/key_changed",
            "the server shows other keys at a higher generation",
            &f.item,
            Some(&recipient_pub),
            None,
            &rotated,
        ),
        (
            "sharing_share/seal/invalid/older_than_pin",
            "the device pinned a higher generation of the recipient",
            &f.item,
            Some(&recipient_pub),
            Some(&older_than_pin),
            &recipient_pub,
        ),
        (
            "sharing_share/seal/invalid/self_sig",
            "a forged self-signature",
            &f.item,
            Some(&recipient_pub),
            None,
            &forged,
        ),
        (
            "sharing_share/seal/invalid/other_vault",
            "a row of another vault (its tag does not verify)",
            &foreign,
            Some(&recipient_pub),
            None,
            &recipient_pub,
        ),
        (
            "sharing_share/seal/invalid/tag",
            "the key of a row whose tag does not verify is never sealed",
            &bad_tag_item,
            Some(&recipient_pub),
            None,
            &recipient_pub,
        ),
    ] {
        let book = match confirmed {
            Some(c) => book_with(&[c])?,
            None => ContactBook::empty(),
        };
        let code = match seal_share(
            &mut ReplayRng::new(vec![]),
            &sv,
            &sk,
            &book,
            &record_with(pin)?,
            &row_of(&f, sealed),
            shown,
            f.share_id,
        ) {
            Ok(_) => return Err(format!("{id} sealed").into()),
            Err(e) => e.code(),
        };
        cases.push(invalid_case(
            id,
            title,
            "sharing.share.seal",
            vec![],
            seal_input(&f, sealed, confirmed, pin, shown),
            code,
        ));
    }

    // ----------------------------------------- sharing.share.verify_grant
    let verify_input = |g: &ShareGrant, pk: &[u8; 32]| json!({ "grant": grant_json(g), "sharer_sign_public": h(pk) });
    verify_grant(&grant, &sharer_pub.sign_public)?;
    cases.push(valid_case(
        "sharing_share/verify_grant/valid/001",
        "the grant verifies under the sharer's pk_s",
        "sharing.share.verify_grant",
        vec![],
        verify_input(&grant, &sharer_pub.sign_public),
        json!({}),
    ));
    let changes: [GrantChange; 7] = [
        ("sharer", |g| g.sharer = AccountId::from_bytes([0x01; 16])),
        ("vault", |g| {
            g.sharer_vault = VaultId::from_bytes([0x02; 16])
        }),
        ("item", |g| g.item_id = ItemId::from_bytes([0x03; 16])),
        ("recipient", |g| {
            g.recipient = AccountId::from_bytes([0x04; 16])
        }),
        ("share_id", |g| g.share_id = ShareId::from_bytes([0x05; 16])),
        ("key_generation", |g| g.key_generation = 3),
        ("seal", |g| g.ik_seal[40] ^= 1),
    ];
    for (name, change) in changes {
        let mut g = grant.clone();
        change(&mut g);
        if verify_grant(&g, &sharer_pub.sign_public).is_ok() {
            return Err(format!("a changed {name} verified").into());
        }
        cases.push(invalid_case(
            &format!("sharing_share/verify_grant/invalid/{name}"),
            &format!("another {name} under the same signature"),
            "sharing.share.verify_grant",
            vec![],
            verify_input(&g, &sharer_pub.sign_public),
            "decrypt",
        ));
    }
    let mut swapped = grant.clone();
    swapped.ik_seal = future_grant.ik_seal;
    cases.push(invalid_case(
        "sharing_share/verify_grant/invalid/swapped_seal",
        "a valid seal of another grant under this signature",
        "sharing.share.verify_grant",
        vec![],
        verify_input(&swapped, &sharer_pub.sign_public),
        "decrypt",
    ));
    cases.push(invalid_case(
        "sharing_share/verify_grant/invalid/other_key",
        "the recipient's pk_s does not verify the sharer's grant",
        "sharing.share.verify_grant",
        vec![],
        verify_input(&grant, &recipient_pub.sign_public),
        "decrypt",
    ));

    // ------------------------------------------------ sharing.share.open
    let commit = commit_by_hand(&f.ik)?;
    let opened = open_share(
        &rk,
        &me,
        &book_with(&[&sharer_pub])?,
        &SharingRecord::empty(),
        &grant,
        &sharer_pub,
    )?;
    if ik_commit(opened.item_key())? != commit {
        return Err("the opened share holds another IK".into());
    }
    cases.push(valid_case(
        "sharing_share/open/valid/001",
        "the recipient opens the grant: ik_commit of the item's IK",
        "sharing.share.open",
        vec![],
        open_input(&f, Some(&sharer_pub), None, &grant, &sharer_pub),
        json!({ "ik_commit": h(&commit) }),
    ));
    let sharer_rotated = Party {
        seed_s: arr(pattern(0x73, 32))?,
        seed_x: arr(pattern(0x74, 32))?,
        generation: 2,
        ..f.sharer
    }
    .public()?;
    let sharer_pin = sharer_rotated.pinned();
    let third = Party::new(0x60, 1, 1)?;
    let to_third = seal_share(
        &mut ReplayRng::new(vec![pattern(0x41, 32)]),
        &sv,
        &sk,
        &book_with(&[&third.public()?])?,
        &SharingRecord::empty(),
        &row_of(&f, &f.item),
        &third.public()?,
        f.share_id,
    )?;
    let wrong_info = {
        // A seal under another info, signed as a valid grant.
        let aad = grant_fields(b"ferret/v1/share", &grant)?;
        let sealed = ferret_core::testing::prim::hpke_seal_base(
            &mut ReplayRng::new(vec![pattern(0x42, 32)]),
            &recipient_pub.seal_public,
            &[t(0x01, b"ferret/v1/share/other")?, t(0x03, &[1])?].concat(),
            &aad,
            &f.ik,
        )?;
        let mut g = grant.clone();
        g.ik_seal = arr(sealed)?;
        resigned(&g, &f.sharer)?
    };
    let mut open_refusals: Vec<(String, String, Value)> = vec![
        (
            "unverified".into(),
            "the sharer is not in the recipient's book".into(),
            open_input(&f, None, None, &grant, &sharer_pub),
        ),
        (
            "key_changed".into(),
            "the server shows other keys for the sharer".into(),
            open_input(&f, Some(&sharer_pub), None, &grant, &sharer_rotated),
        ),
        (
            "older_than_pin".into(),
            "the device pinned a higher generation of the sharer".into(),
            open_input(
                &f,
                Some(&sharer_pub),
                Some(&sharer_pin),
                &grant,
                &sharer_pub,
            ),
        ),
        (
            "other_account".into(),
            "keys of another account than the grant's sharer".into(),
            open_input(&f, Some(&sharer_pub), None, &grant, &recipient_pub),
        ),
        (
            "not_me".into(),
            "a grant addressed to another recipient".into(),
            open_input(&f, Some(&sharer_pub), None, &to_third, &sharer_pub),
        ),
        (
            "info".into(),
            "a seal under another info, with a valid signature".into(),
            open_input(&f, Some(&sharer_pub), None, &wrong_info, &sharer_pub),
        ),
        (
            "signature".into(),
            "a grant signed with another key".into(),
            {
                let mut g = grant.clone();
                g.grant_sig = ed25519_sign(&f.recipient.seed_s, &grant_message(&g)?)?;
                open_input(&f, Some(&sharer_pub), None, &g, &sharer_pub)
            },
        ),
    ];
    // Each AAD field on its own, with the grant signed again over it.
    for (name, change) in [
        (
            "vault",
            (|g: &mut ShareGrant| g.sharer_vault = VaultId::from_bytes([0x02; 16]))
                as fn(&mut ShareGrant),
        ),
        ("item", |g| g.item_id = ItemId::from_bytes([0x03; 16])),
        ("share_id", |g| g.share_id = ShareId::from_bytes([0x05; 16])),
        ("key_generation", |g| g.key_generation = 3),
    ] {
        let mut g = grant.clone();
        change(&mut g);
        let g = resigned(&g, &f.sharer)?;
        open_refusals.push((
            format!("aad_{name}"),
            format!("another {name} in the AAD, the grant signed again"),
            open_input(&f, Some(&sharer_pub), None, &g, &sharer_pub),
        ));
    }
    for (name, title, input) in open_refusals {
        let grant_in = grant_of_json(&input["grant"])?;
        let confirmed: Option<UserKeysPublic> = if input["confirmed"].is_null() {
            None
        } else {
            Some(public_of_json(&input["confirmed"])?)
        };
        let pin = match input.get("pin") {
            Some(p) => Some(pinned_of_json(p)?),
            None => None,
        };
        let book = match &confirmed {
            Some(c) => book_with(&[c])?,
            None => ContactBook::empty(),
        };
        let code = match open_share(
            &rk,
            &me,
            &book,
            &record_with(pin.as_ref())?,
            &grant_in,
            &public_of_json(&input["sharer"])?,
        ) {
            Ok(_) => return Err(format!("open {name} opened").into()),
            Err(e) => e.code(),
        };
        cases.push(invalid_case(
            &format!("sharing_share/open/invalid/{name}"),
            &title,
            "sharing.share.open",
            vec![],
            input,
            code,
        ));
    }

    // -------------------------------------------------- sharing.row.sign
    let own_keys = SharerKeys {
        keys: &sk,
        public: &sharer_pub,
    };
    let sign_input = |sealed: &SealedItem, rev: u64, tag: &[u8; 32], own: &UserKeysPublic| {
        let mut i = f.sharer.input();
        i["own"] = public_json(own);
        i["item_id"] = h(f.item_id.as_bytes());
        i["rev"] = json!(rev.to_string());
        i["envelope"] = h(&sealed.envelope);
        i["tag"] = h(tag);
        i
    };
    let mut signed_rows = Vec::new();
    for (id, title, sealed, ik) in [
        (
            "sharing_share/row_sign/valid/001",
            "a schema 1 row",
            &f.item,
            f.ik,
        ),
        (
            "sharing_share/row_sign/valid/002",
            "a row of a newer schema",
            &f.future,
            f.future_ik,
        ),
    ] {
        let s = sign_shared_row(&sv, &own_keys, &row_of(&f, sealed))?;
        check_row(&f.sharer, &f.item_id, sealed, &s, &ik)?;
        let mut case = valid_case(
            id,
            title,
            "sharing.row.sign",
            vec![],
            sign_input(sealed, sealed.rev, &sealed.tag, &sharer_pub),
            json!({ "ik_commit": h(&s.ik_commit), "row_sig": h(&s.row_sig) }),
        );
        case.intermediate = Some(json!({
            "message": h(&row_message(&f.sharer, &f.item_id, sealed.rev, 1, &sealed.envelope, &sealed.tag, &s.ik_commit)?),
        }));
        cases.push(case);
        signed_rows.push(s);
    }
    let signed = signed_rows[0];
    let future_signed = signed_rows[1];
    let mut bad_tag = f.item.tag;
    bad_tag[0] ^= 1;
    // The sharer's own public part with one thing changed.
    let mut generation_zero = sharer_pub.clone();
    generation_zero.key_generation = 0;
    let mut other_account = sharer_pub.clone();
    other_account.account_id = AccountId::from_bytes([0x01; 16]);
    let other_keys = UserKeysPublic {
        account_id: sharer_pub.account_id,
        ..recipient_pub.clone()
    };
    for (id, title, rev, tag, own) in [
        (
            "sharing_share/row_sign/invalid/tag",
            "a tag that does not verify",
            3u64,
            bad_tag,
            &sharer_pub,
        ),
        (
            "sharing_share/row_sign/invalid/rev",
            "another revision than the AAD's",
            4,
            f.item.tag,
            &sharer_pub,
        ),
        (
            "sharing_share/row_sign/invalid/generation",
            "own keys at generation 0",
            3,
            f.item.tag,
            &generation_zero,
        ),
        (
            "sharing_share/row_sign/invalid/other_account",
            "own keys of another account than the vault's",
            3,
            f.item.tag,
            &other_account,
        ),
        (
            "sharing_share/row_sign/invalid/other_keys",
            "a public part the seeds do not make",
            3,
            f.item.tag,
            &other_keys,
        ),
    ] {
        let row = ItemRow {
            item_id: f.item_id,
            rev,
            envelope: &f.item.envelope,
            tag: &tag,
        };
        let who = SharerKeys {
            keys: &sk,
            public: own,
        };
        let code = match sign_shared_row(&sv, &who, &row) {
            Ok(_) => return Err(format!("{id} signed").into()),
            Err(e) => e.code(),
        };
        cases.push(invalid_case(
            id,
            title,
            "sharing.row.sign",
            vec![],
            sign_input(&f.item, rev, &tag, own),
            code,
        ));
    }

    // ------------------------------------------------ sharing.row.verify
    let pinned = sharer_pub.pinned();
    let row_verify_input = |p: &PinnedKeys, vault: &[u8; 16], item: &ItemId, row: Value| json!({ "sharer": pinned_json(p), "sharer_vault": h(vault), "item_id": h(item.as_bytes()), "row": row });
    let good_row = row_json(&f.item, 3, &signed.ik_commit, Some(&signed.row_sig));
    cases.push(valid_case(
        "sharing_share/row_verify/valid/001",
        "the sharer's signature over blob, tag and ik_commit",
        "sharing.row.verify",
        vec![],
        row_verify_input(&pinned, &f.sharer.vault, &f.item_id, good_row.clone()),
        json!({}),
    ));
    let mut flipped_sig = signed.row_sig;
    flipped_sig[3] ^= 1;
    let mut other_commit = signed.ik_commit;
    other_commit[0] ^= 1;
    let mut other_blob = f.item.clone();
    let last = other_blob.envelope.len() - 1;
    other_blob.envelope[last] ^= 1;
    let mut other_tag = f.item.clone();
    other_tag.tag[0] ^= 1;
    let mut other_gen = pinned;
    other_gen.key_generation = 2;
    let mut other_key = pinned;
    other_key.sign_public = recipient_pub.sign_public;
    let other_item = ItemId::from_bytes([0x03; 16]);
    let row_refusals: Vec<RowRefusal<'_>> = vec![
        (
            "unsigned",
            "no signature",
            pinned,
            f.sharer.vault,
            f.item_id,
            row_json(&f.item, 3, &signed.ik_commit, None),
        ),
        (
            "signature",
            "a flipped bit of the signature",
            pinned,
            f.sharer.vault,
            f.item_id,
            row_json(&f.item, 3, &signed.ik_commit, Some(&flipped_sig)),
        ),
        (
            "ik_commit",
            "another ik_commit",
            pinned,
            f.sharer.vault,
            f.item_id,
            row_json(&f.item, 3, &other_commit, Some(&signed.row_sig)),
        ),
        (
            "blob",
            "one changed byte of the blob",
            pinned,
            f.sharer.vault,
            f.item_id,
            row_json(&other_blob, 3, &signed.ik_commit, Some(&signed.row_sig)),
        ),
        (
            "tag",
            "another tag",
            pinned,
            f.sharer.vault,
            f.item_id,
            row_json(&other_tag, 3, &signed.ik_commit, Some(&signed.row_sig)),
        ),
        (
            "rev",
            "another revision",
            pinned,
            f.sharer.vault,
            f.item_id,
            row_json(&f.item, 4, &signed.ik_commit, Some(&signed.row_sig)),
        ),
        (
            "generation",
            "another generation of the sharer",
            other_gen,
            f.sharer.vault,
            f.item_id,
            good_row.clone(),
        ),
        (
            "key",
            "another pk_s",
            other_key,
            f.sharer.vault,
            f.item_id,
            good_row.clone(),
        ),
        (
            "vault",
            "another vault",
            pinned,
            [0x02; 16],
            f.item_id,
            good_row.clone(),
        ),
        (
            "item",
            "another item",
            pinned,
            f.sharer.vault,
            other_item,
            good_row.clone(),
        ),
    ];
    for (name, title, p, vault, item, row) in row_refusals {
        let r = row_in(&row)?;
        let code = match verify_shared_row(&p, &VaultId::from_bytes(vault), item, &r.view()) {
            Ok(()) => return Err(format!("row {name} verified").into()),
            Err(e) => e.code(),
        };
        cases.push(invalid_case(
            &format!("sharing_share/row_verify/invalid/{name}"),
            title,
            "sharing.row.verify",
            vec![],
            row_verify_input(&p, &vault, &item, row),
            code,
        ));
    }

    // ------------------------------------------------- sharing.item.open
    let item_open_input = |g: &ShareGrant, row: Value, floor: Option<u64>| {
        let mut i = open_input(&f, Some(&sharer_pub), None, g, &sharer_pub);
        i["row"] = row;
        i["floor"] = floor.map_or(Value::Null, |v| json!(v.to_string()));
        i
    };
    let book_s = book_with(&[&sharer_pub])?;
    let open_item = |g: &ShareGrant, row: &Value, floor: Option<u64>| -> Result<Opened, Error> {
        let s = match open_share(&rk, &me, &book_s, &SharingRecord::empty(), g, &sharer_pub) {
            Ok(s) => s,
            Err(e) => return Ok(Err(e.code())),
        };
        let r = row_in(row)?;
        // The floor of the vectors is one the device holds, in epoch 0.
        let mut held = SharedFloor::of(&s, &ContactBook::empty(), 0);
        if let Some(f) = floor {
            held = held.with_device_floor(f);
        }
        Ok(match decrypt_shared_item(&s, &r.view(), &held) {
            Ok(d) => Ok((d.body.to_cbor()?.to_vec(), d.read_only)),
            Err(e) => Err(e.code()),
        })
    };
    for (id, title, g, row, floor) in [
        (
            "sharing_share/item_open/valid/001",
            "a signed schema 1 row, no floor yet",
            &grant,
            good_row.clone(),
            None,
        ),
        (
            "sharing_share/item_open/valid/002",
            "at the floor",
            &grant,
            good_row.clone(),
            Some(3u64),
        ),
        (
            "sharing_share/item_open/valid/003",
            "a row of a newer schema opens read-only",
            &future_grant,
            row_json(
                &f.future,
                4,
                &future_signed.ik_commit,
                Some(&future_signed.row_sig),
            ),
            Some(3),
        ),
    ] {
        let (cbor, read_only) = open_item(g, &row, floor)?.map_err(|c| format!("{id}: {c}"))?;
        cases.push(valid_case(
            id,
            title,
            "sharing.item.open",
            vec![],
            item_open_input(g, row, floor),
            json!({ "body": h(&cbor), "read_only": read_only }),
        ));
    }
    // Refusals.
    let sign_as = |sealed_env: &[u8],
                   tag: &[u8; 32],
                   rev: u64,
                   commit: &[u8; 32]|
     -> Result<[u8; 64], Error> {
        Ok(ed25519_sign(
            &f.sharer.seed_s,
            &row_message(&f.sharer, &f.item_id, rev, 1, sealed_env, tag, commit)?,
        )?)
    };
    let rev4_sig = sign_as(&f.item.envelope, &f.item.tag, 4, &signed.ik_commit)?;
    let manifest = encrypt_manifest(
        &mut ReplayRng::new(vec![pattern(0x55, 24)]),
        &sv,
        3,
        &ferret_core::Manifest::new(1, vec![]),
    )?;
    let manifest_sig = sign_as(&manifest.envelope, &manifest.tag, 3, &signed.ik_commit)?;
    // A row under a new IK (after a stop) opened with the old grant.
    let rekeyed = rekey_shared_item(
        &mut ReplayRng::new(vec![
            pattern(0x61, 32),
            pattern(0x62, 24),
            pattern(0x63, 24),
        ]),
        &sv,
        &own_keys,
        &ContactBook::empty(),
        &SharingRecord::empty(),
        &row_of(&f, &f.item),
        &[],
        Some(&OWN_COMMIT),
        None,
    )?;
    let item_refusals: Vec<ItemRefusal<'_>> = vec![
        (
            "below_floor",
            "a revision below the floor",
            &grant,
            good_row.clone(),
            Some(4),
        ),
        (
            "unsigned",
            "a row without a signature",
            &grant,
            row_json(&f.item, 3, &signed.ik_commit, None),
            None,
        ),
        (
            "old_key",
            "the row after a stop, under a new IK, with the old grant",
            &grant,
            row_json(
                &rekeyed.item,
                rekeyed.item.rev,
                &rekeyed.row.ik_commit,
                Some(&rekeyed.row.row_sig),
            ),
            None,
        ),
        (
            "other_commit",
            "the row of the grant with the ik_commit of another row (signed)",
            &future_grant,
            row_json(&f.item, 3, &signed.ik_commit, Some(&signed.row_sig)),
            None,
        ),
        (
            "rev",
            "a signed revision that is not the body's",
            &grant,
            row_json(&f.item, 4, &signed.ik_commit, Some(&rev4_sig)),
            None,
        ),
        (
            "manifest",
            "the manifest, signed as a row",
            &grant,
            json!({
                "rev": "3",
                "envelope": h(&manifest.envelope),
                "tag": h(&manifest.tag),
                "ik_commit": h(&signed.ik_commit),
                "row_sig": h(&manifest_sig),
            }),
            None,
        ),
    ];
    for (name, title, g, row, floor) in item_refusals {
        let code = match open_item(g, &row, floor)? {
            Ok(_) => return Err(format!("item {name} opened").into()),
            Err(c) => c,
        };
        cases.push(invalid_case(
            &format!("sharing_share/item_open/invalid/{name}"),
            title,
            "sharing.item.open",
            vec![],
            item_open_input(g, row, floor),
            code,
        ));
    }
    let mut unverified = item_open_input(&grant, good_row.clone(), None);
    unverified["confirmed"] = Value::Null;
    cases.push(invalid_case(
        "sharing_share/item_open/invalid/unverified",
        "the sharer is not in the book: nothing opens",
        "sharing.item.open",
        vec![],
        unverified,
        "share_unverified",
    ));

    // ----------------------------------------------------- sharing.rekey
    let changed_old = Party::new(0x30, 1, 1)?.public()?;
    let changed_now = Party {
        seed_s: arr(pattern(0x75, 32))?,
        seed_x: arr(pattern(0x76, 32))?,
        generation: 2,
        ..Party::new(0x30, 1, 1)?
    }
    .public()?;
    let gone = Party::new(0x40, 1, 1)?.public()?;
    let share_a = ShareId::from_bytes([0xa1; 16]);
    let share_b = ShareId::from_bytes([0xa2; 16]);
    let share_c = ShareId::from_bytes([0xa3; 16]);
    let rekey_input = |sealed: &SealedItem,
                       tag: &[u8; 32],
                       own: &UserKeysPublic,
                       confirmed: &[&UserKeysPublic],
                       remaining: &[(ShareId, &UserKeysPublic)]| {
        let mut i = f.sharer.input();
        i["own"] = public_json(own);
        i["confirmed"] = Value::Array(confirmed.iter().map(|c| public_json(c)).collect());
        i["remaining"] = Value::Array(
            remaining
                .iter()
                .map(|(s, k)| json!({ "share_id": h(s.as_bytes()), "recipient": public_json(k) }))
                .collect(),
        );
        i["item_id"] = h(f.item_id.as_bytes());
        i["rev"] = json!(sealed.rev.to_string());
        i["envelope"] = h(&sealed.envelope);
        i["tag"] = h(tag);
        i
    };
    let rekey_cases: [RekeyCase<'_>; 2] = [
        (
            "sharing_share/rekey/valid/001",
            "a stop: the confirmed recipient is resealed, a changed and an unknown one end too",
            &f.item,
            vec![
                (share_a, &changed_now),
                (share_b, &recipient_pub),
                (share_c, &gone),
            ],
            vec![
                pattern(0x81, 32),
                pattern(0x82, 24),
                pattern(0x83, 24),
                pattern(0x84, 32),
            ],
        ),
        (
            "sharing_share/rekey/valid/002",
            "a re-key with no remaining share, of an item of a newer schema",
            &f.future,
            vec![],
            vec![pattern(0x85, 32), pattern(0x86, 24), pattern(0x87, 24)],
        ),
    ];
    let confirmed_set = [&recipient_pub, &changed_old];
    for (id, title, sealed, remaining, draws) in rekey_cases {
        let rem: Vec<RemainingShare<'_>> = remaining
            .iter()
            .map(|(s, k)| RemainingShare {
                share_id: *s,
                recipient: k,
            })
            .collect();
        let book = owning(book_with(&confirmed_set)?, f.item_id, &rem);
        let r = rekey_shared_item(
            &mut ReplayRng::new(draws.clone()),
            &sv,
            &own_keys,
            &book,
            &SharingRecord::empty(),
            &row_of(&f, sealed),
            &rem,
            Some(&OWN_COMMIT),
            None,
        )?;
        let new_ik = intermediate(&sv, f.item_id, r.item.rev, &r.item.envelope, &r.item.tag)?.ik;
        if new_ik.to_vec() != draws[0] {
            return Err("the re-key's IK is not the first draw".into());
        }
        check_row(&f.sharer, &f.item_id, &r.item, &r.row, &new_ik)?;
        for g in &r.reseal {
            check_grant(g, &f.sharer, &f.recipient, &new_ik)?;
        }
        cases.push(with_draws(
            valid_case(
                id,
                title,
                "sharing.rekey",
                vec![],
                rekey_input(sealed, &sealed.tag, &sharer_pub, &confirmed_set, &remaining),
                json!({
                    "item": { "rev": r.item.rev.to_string(), "envelope": h(&r.item.envelope), "tag": h(&r.item.tag) },
                    "ik_commit": h(&r.row.ik_commit),
                    "row_sig": h(&r.row.row_sig),
                    "reseal": r.reseal.iter().map(grant_json).collect::<Vec<_>>(),
                    "ended": r.ended.iter().map(|s| h(s.as_bytes())).collect::<Vec<_>>(),
                }),
            ),
            &draws,
        ));
    }
    let twice_share = [(share_b, &recipient_pub), (share_b, &changed_now)];
    let twice_recipient = [(share_a, &recipient_pub), (share_b, &recipient_pub)];
    let one_share = [(share_b, &recipient_pub)];
    let rekey_refusals: [RekeyRefusal<'_>; 5] = [
        (
            "sharing_share/rekey/invalid/tag",
            "a row whose tag does not verify is never re-keyed",
            bad_tag,
            &sharer_pub,
            &one_share,
        ),
        (
            "sharing_share/rekey/invalid/generation",
            "own keys at generation 0",
            f.item.tag,
            &generation_zero,
            &one_share,
        ),
        (
            "sharing_share/rekey/invalid/other_keys",
            "a public part the seeds do not make",
            f.item.tag,
            &other_keys,
            &one_share,
        ),
        (
            "sharing_share/rekey/invalid/share_twice",
            "one share listed twice",
            f.item.tag,
            &sharer_pub,
            &twice_share,
        ),
        (
            "sharing_share/rekey/invalid/recipient_twice",
            "one recipient under two shares",
            f.item.tag,
            &sharer_pub,
            &twice_recipient,
        ),
    ];
    for (id, title, tag, own, remaining) in rekey_refusals {
        let rem: Vec<RemainingShare<'_>> = remaining
            .iter()
            .map(|(s, k)| RemainingShare {
                share_id: *s,
                recipient: k,
            })
            .collect();
        let who = SharerKeys {
            keys: &sk,
            public: own,
        };
        let row = ItemRow {
            tag: &tag,
            ..row_of(&f, &f.item)
        };
        let code = match rekey_shared_item(
            &mut ReplayRng::new(vec![]),
            &sv,
            &who,
            &owning(book_with(&confirmed_set)?, f.item_id, &rem),
            &SharingRecord::empty(),
            &row,
            &rem,
            Some(&OWN_COMMIT),
            None,
        ) {
            Ok(_) => return Err(format!("{id} re-keyed").into()),
            Err(e) => e.code(),
        };
        cases.push(invalid_case(
            id,
            title,
            "sharing.rekey",
            vec![],
            rekey_input(&f.item, &tag, own, &confirmed_set, remaining),
            code,
        ));
    }

    let file = VectorFile {
        format: FORMAT.into(),
        group: "sharing_share".into(),
        suite: 1,
        spec: "Fase 1 § 4.4 (delivery 2), § 3.1, § 5.3 and § 8.9".into(),
        generator: generator(),
        cases,
    };
    render(&file)
}

// ------------------------------------------------- reading the inputs back

fn hx<const N: usize>(v: &Value) -> Result<[u8; N], Error> {
    let s = v.as_str().ok_or("not a string")?;
    arr(ferret_core::testing::hex_decode(s).map_err(|e| format!("{e:?}"))?)
}

fn dec(v: &Value) -> Result<u64, Error> {
    Ok(v.as_str().ok_or("not a string")?.parse()?)
}

fn public_of_json(p: &Value) -> Result<UserKeysPublic, Error> {
    Ok(UserKeysPublic {
        account_id: AccountId::from_bytes(hx(&p["account_id"])?),
        key_generation: dec(&p["key_generation"])?,
        sign_public: hx(&p["sign_public"])?,
        seal_public: hx(&p["seal_public"])?,
        self_sig: hx(&p["self_sig"])?,
    })
}

fn pinned_of_json(p: &Value) -> Result<PinnedKeys, Error> {
    Ok(PinnedKeys {
        account_id: AccountId::from_bytes(hx(&p["account_id"])?),
        key_generation: dec(&p["key_generation"])?,
        sign_public: hx(&p["sign_public"])?,
        seal_public: hx(&p["seal_public"])?,
    })
}

fn grant_of_json(g: &Value) -> Result<ShareGrant, Error> {
    Ok(ShareGrant {
        share_id: ShareId::from_bytes(hx(&g["share_id"])?),
        sharer: AccountId::from_bytes(hx(&g["sharer"])?),
        sharer_vault: VaultId::from_bytes(hx(&g["sharer_vault"])?),
        item_id: ItemId::from_bytes(hx(&g["item_id"])?),
        recipient: AccountId::from_bytes(hx(&g["recipient"])?),
        key_generation: dec(&g["key_generation"])?,
        ik_seal: hx(&g["ik_seal"])?,
        grant_sig: hx(&g["grant_sig"])?,
    })
}

struct RowIn {
    rev: u64,
    envelope: Vec<u8>,
    tag: [u8; 32],
    ik_commit: [u8; 32],
    row_sig: Option<[u8; 64]>,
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

fn row_in(r: &Value) -> Result<RowIn, Error> {
    let envelope = ferret_core::testing::hex_decode(r["envelope"].as_str().ok_or("envelope")?)
        .map_err(|e| format!("{e:?}"))?;
    Ok(RowIn {
        rev: dec(&r["rev"])?,
        envelope,
        tag: hx(&r["tag"])?,
        ik_commit: hx(&r["ik_commit"])?,
        row_sig: if r["row_sig"].is_null() {
            None
        } else {
            Some(hx(&r["row_sig"])?)
        },
    })
}
