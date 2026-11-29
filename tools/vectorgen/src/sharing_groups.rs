//! `internal/sharing_keys.json`: the keys of sharing (delivery 2).
//!
//! `K_contacts` and `K_record`, the user keys (`keys_wrap`, the
//! self-signature, opening and checking them), the fingerprint and the
//! sharing code, and the sealed contact book and sharing record.
//!
//! The derivations, the TLVs, the fingerprint and the code are worked out
//! here from the design with literal tag numbers, apart from the core, and
//! the core's result is checked against them while the file is made. The
//! sealed blobs come from the core with recorded draws (regression pins);
//! `tools/xcheck` opens them on its own.
//!
//! Every case is `native-only` until the WebAssembly binding has the sharing
//! functions.

use crate::groups::{generator, invalid_case, pattern, valid_case};
use crate::{Error, render};
use ferret_core::cbor::{self, Value as Cbor};
use ferret_core::sharing::{
    ContactBook, OwnKeysPin, SealedUserKeys, SharingRecord, UserKeysPublic, new_user_keys,
    open_contacts, open_sharing_record, open_user_keys, seal_contacts, seal_sharing_record,
    sharing_code, user_key_fingerprint,
};
use ferret_core::testing::keys::derived_keys;
use ferret_core::testing::prim::{aead_seal, ed25519_public_key, ed25519_verify, hkdf_sha256};
use ferret_core::testing::vector::{Case, FORMAT, Tag, VectorFile};
use ferret_core::testing::{ReplayRng, hex_encode};
use ferret_core::{AccountId, ItemId, UnlockedVault, VaultContext, VaultId, VaultKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SKIP: &str = "the WebAssembly binding has no sharing functions yet";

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

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn native(mut case: Case) -> Case {
    case.tags = vec![Tag::NativeOnly];
    case.skip_reason = Some(SKIP.into());
    case
}

fn draws(case: &mut Case, draws: &[&[u8]]) {
    case.rng = draws.iter().map(|d| hex_encode(d)).collect();
}

/// The entries of a CBOR map, as the edits of the record vectors take them.
type Entries = Vec<(String, Cbor)>;

/// A vault context and its key, as the vectors give them.
#[derive(Clone, Copy)]
struct Ctx {
    account: [u8; 16],
    vault: [u8; 16],
    epoch: u64,
    vk: [u8; 32],
}

impl Ctx {
    fn base() -> Result<Self, Error> {
        Ok(Self {
            account: arr(pattern(0x10, 16))?,
            vault: arr(pattern(0x30, 16))?,
            epoch: 1,
            vk: arr(pattern(0x60, 32))?,
        })
    }

    fn context(&self) -> VaultContext {
        VaultContext {
            account_id: AccountId::from_bytes(self.account),
            vault_id: VaultId::from_bytes(self.vault),
            vk_epoch: self.epoch,
        }
    }

    fn unlocked(&self) -> Result<UnlockedVault, Error> {
        Ok(UnlockedVault::from_vault_key(
            self.context(),
            VaultKey::from_test_bytes(self.vk),
        )?)
    }

    fn input(&self) -> Value {
        json!({
            "account_id": h(&self.account),
            "vault_id": h(&self.vault),
            "vk_epoch": self.epoch.to_string(),
            "vk": h(&self.vk),
        })
    }

    /// `vk_derive(name)`, written out from Fase 1 § 4.5.
    fn vk_derive(&self, name: &[u8]) -> Result<[u8; 32], Error> {
        let salt = cat(&[
            t(0x01, b"ferret/v1/vk-derive")?,
            t(0x10, &self.account)?,
            t(0x11, &self.vault)?,
            t(0x20, &self.epoch.to_be_bytes())?,
        ]);
        let mut out = [0u8; 32];
        hkdf_sha256(&salt, &self.vk, name, &mut out)?;
        Ok(out)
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

/// `self_sig`'s message, written out from Fase 1 § 4.5.
fn self_sig_message(
    account: &[u8; 16],
    generation: u64,
    seal_public: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    Ok(cat(&[
        t(0x01, b"ferret/v1/user-keys")?,
        t(0x03, &[1])?,
        t(0x10, account)?,
        t(0x24, &generation.to_be_bytes())?,
        t(0x3b, seal_public)?,
    ]))
}

/// The fingerprint and the code, written out from Fase 1 § 4.5.
fn code_by_hand(
    account: &[u8; 16],
    s: &[u8; 32],
    x: &[u8; 32],
) -> Result<([u8; 32], String), Error> {
    let msg = cat(&[
        t(0x01, b"ferret/v1/user-key-fp")?,
        t(0x03, &[1])?,
        t(0x10, account)?,
        t(0x3a, s)?,
        t(0x3b, x)?,
    ]);
    let fp: [u8; 32] = Sha256::digest(&msg).into();
    let groups: Vec<String> = fp
        .chunks(5)
        .take(6)
        .map(|c| {
            let v = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", v % 100_000)
        })
        .collect();
    Ok((fp, groups.join(" ")))
}

struct Made {
    sealed: SealedUserKeys,
    ctx: Ctx,
}

fn user_keys_seal(
    cases: &mut Vec<Case>,
    id: &str,
    title: &str,
    ctx: Ctx,
    generation: u64,
    start: u8,
) -> Result<Made, Error> {
    let seed_s = pattern(start, 32);
    let seed_x = pattern(start.wrapping_add(0x40), 32);
    let nonce = pattern(start.wrapping_add(0x80), 24);
    let mut rng = ReplayRng::new(vec![seed_s.clone(), seed_x.clone(), nonce.clone()]);
    let (_, sealed) = new_user_keys(&mut rng, &ctx.unlocked()?, generation)?;
    rng.finish().map_err(|e| format!("{e:?}"))?;
    // Cross-checks: pk_s is Ed25519(seed_s), the self-signature verifies on
    // the message of the design.
    let seed_s32: [u8; 32] = arr(seed_s.clone())?;
    if ed25519_public_key(&seed_s32) != sealed.public.sign_public {
        return Err("pk_s is not Ed25519(seed_s)".into());
    }
    let msg = self_sig_message(&ctx.account, generation, &sealed.public.seal_public)?;
    ed25519_verify(&sealed.public.sign_public, &msg, &sealed.public.self_sig)?;
    // keys_wrap = AEAD(VK, nonce, seed_s ‖ seed_x) with the AAD of the
    // design, written out with literal tags.
    let aad = cat(&[
        t(0x01, b"ferret/v1/user-keys/wrap")?,
        t(0x03, &[1])?,
        t(0x10, &ctx.account)?,
        t(0x11, &ctx.vault)?,
        t(0x20, &ctx.epoch.to_be_bytes())?,
        t(0x24, &generation.to_be_bytes())?,
    ]);
    let by_hand = aead_seal(
        &mut ReplayRng::new(vec![nonce.clone()]),
        &ctx.vk,
        &aad,
        &cat(&[seed_s.clone(), seed_x.clone()]),
    )?;
    if by_hand != sealed.keys_wrap.to_vec() {
        return Err("keys_wrap differs from the design".into());
    }
    let mut input = ctx.input();
    input["key_generation"] = json!(generation.to_string());
    let mut case = native(valid_case(
        id,
        title,
        "sharing.user_keys.seal",
        vec![],
        input,
        json!({
            "sign_public": h(&sealed.public.sign_public),
            "seal_public": h(&sealed.public.seal_public),
            "self_sig": h(&sealed.public.self_sig),
            "keys_wrap": h(&sealed.keys_wrap),
        }),
    ));
    draws(&mut case, &[&seed_s, &seed_x, &nonce]);
    case.intermediate = Some(json!({ "self_sig_message": h(&msg) }));
    cases.push(case);
    Ok(Made { sealed, ctx })
}

fn open_input(ctx: &Ctx, s: &SealedUserKeys) -> Value {
    let mut i = ctx.input();
    i["public"] = public_json(&s.public);
    i["sealed_vk_epoch"] = json!(s.vk_epoch.to_string());
    i["keys_wrap"] = h(&s.keys_wrap);
    i
}

fn open_case(
    cases: &mut Vec<Case>,
    id: &str,
    title: &str,
    ctx: &Ctx,
    s: &SealedUserKeys,
) -> Result<(), Error> {
    open_case_pinned(cases, id, title, ctx, s, None, 0)
}

/// An open with the device's own-key pin and its accepted restore epoch.
fn open_case_pinned(
    cases: &mut Vec<Case>,
    id: &str,
    title: &str,
    ctx: &Ctx,
    s: &SealedUserKeys,
    pin: Option<&OwnKeysPin>,
    restore_epoch: u64,
) -> Result<(), Error> {
    let mut input = open_input(ctx, s);
    if let Some(pin) = pin {
        input["pin"] = json!({
            "account_id": h(pin.keys.account_id.as_bytes()),
            "key_generation": pin.keys.key_generation.to_string(),
            "sign_public": h(&pin.keys.sign_public),
            "seal_public": h(&pin.keys.seal_public),
            "restore_epoch": pin.restore_epoch.to_string(),
        });
        input["restore_epoch"] = json!(restore_epoch.to_string());
    }
    let case = match open_user_keys(&ctx.unlocked()?, s, pin, restore_epoch) {
        Ok(keys) => valid_case(
            id,
            title,
            "sharing.user_keys.open",
            vec![],
            input,
            json!({ "sign_public": h(&keys.sign_public()), "seal_public": h(&keys.seal_public()) }),
        ),
        Err(e) => invalid_case(id, title, "sharing.user_keys.open", vec![], input, e.code()),
    };
    cases.push(native(case));
    Ok(())
}

fn item(n: u8) -> ItemId {
    let mut b = [0xa5u8; 16];
    b[15] = n;
    ItemId::from_bytes(b)
}

/// A book with a contact, floors of two sharers and unknown keys at every
/// level.
fn sample_book(contact: &UserKeysPublic) -> Result<Vec<u8>, Error> {
    let entry = Cbor::Map(vec![
        (
            "a".into(),
            Cbor::Bytes(contact.account_id.as_bytes().to_vec()),
        ),
        ("e".into(), Cbor::text("anna@example.test")),
        ("s".into(), Cbor::Bytes(contact.sign_public.to_vec())),
        ("x".into(), Cbor::Bytes(contact.seal_public.to_vec())),
        ("g".into(), Cbor::uint(contact.key_generation)),
        ("v".into(), Cbor::uint(1_764_400_000_000)),
        ("nick".into(), Cbor::text("Anna")),
    ]);
    let floor = |n: u8, rev: u64| {
        let mut b = item(n).as_bytes().to_vec();
        b.extend_from_slice(&rev.to_be_bytes());
        Cbor::Bytes(b)
    };
    let floors = vec![
        Cbor::Map(vec![
            (
                "a".into(),
                Cbor::Bytes(contact.account_id.as_bytes().to_vec()),
            ),
            ("f".into(), Cbor::Array(vec![floor(1, 7), floor(2, 300)])),
        ]),
        Cbor::Map(vec![
            ("a".into(), Cbor::Bytes(pattern(0xb0, 16))),
            ("f".into(), Cbor::Array(vec![floor(3, 1)])),
            ("later".into(), Cbor::Bool(true)),
        ]),
    ];
    Ok(cbor::encode(&Cbor::Map(vec![
        ("schema".into(), Cbor::uint(1)),
        ("contacts".into(), Cbor::Array(vec![entry])),
        ("floors_epoch".into(), Cbor::uint(1_764_000_000)),
        ("floors".into(), Cbor::Array(floors)),
        ("note".into(), Cbor::text("kept")),
    ]))?)
}

fn sample_record(own: &UserKeysPublic, contact: &UserKeysPublic) -> Result<Vec<u8>, Error> {
    let keys = |p: &UserKeysPublic| {
        vec![
            (
                "a".to_owned(),
                Cbor::Bytes(p.account_id.as_bytes().to_vec()),
            ),
            ("g".to_owned(), Cbor::uint(p.key_generation)),
            ("s".to_owned(), Cbor::Bytes(p.sign_public.to_vec())),
            ("x".to_owned(), Cbor::Bytes(p.seal_public.to_vec())),
        ]
    };
    let mut own_map = keys(own);
    own_map.push(("e".into(), Cbor::uint(1_764_000_000)));
    let mut it = item(1).as_bytes().to_vec();
    it.extend_from_slice(&9u64.to_be_bytes());
    it.extend_from_slice(&pattern(0xd0, 32));
    Ok(cbor::encode(&Cbor::Map(vec![
        ("schema".into(), Cbor::uint(1)),
        (
            "book".into(),
            Cbor::Map(vec![
                ("r".into(), Cbor::uint(12)),
                ("e".into(), Cbor::uint(1_764_000_000)),
            ]),
        ),
        ("own".into(), Cbor::Map(own_map)),
        ("items".into(), Cbor::Array(vec![Cbor::Bytes(it)])),
        ("pins".into(), Cbor::Array(vec![Cbor::Map(keys(contact))])),
        ("here".into(), Cbor::Array(vec![Cbor::Map(keys(contact))])),
        ("later".into(), Cbor::uint(2)),
    ]))?)
}

/// The book or record AAD, written out from Fase 1 § 4.5.
fn blob_aad(label: &[u8], ctx: &Ctx, rev: Option<u64>) -> Result<Vec<u8>, Error> {
    let mut parts = vec![
        t(0x01, label)?,
        t(0x03, &[1])?,
        t(0x10, &ctx.account)?,
        t(0x11, &ctx.vault)?,
        t(0x20, &ctx.epoch.to_be_bytes())?,
    ];
    if let Some(rev) = rev {
        parts.push(t(0x22, &rev.to_be_bytes())?);
    }
    Ok(cat(&parts))
}

/// ISO/IEC 7816-4 padding to the size classes of Fase 1 § 5.2 (small inputs
/// only: up to 4 096 bytes).
fn pad_small(plain: &[u8]) -> Result<Vec<u8>, Error> {
    let need = plain.len() + 1;
    let len = [256, 512, 1_024, 2_048, 4_096]
        .into_iter()
        .find(|n| *n >= need)
        .ok_or("too long for pad_small")?;
    let mut out = plain.to_vec();
    out.push(0x80);
    out.resize(len, 0);
    Ok(out)
}

pub(crate) fn sharing_keys() -> Result<Vec<u8>, Error> {
    let mut cases = Vec::new();
    let base = Ctx::base()?;
    let other_account = Ctx {
        account: arr(pattern(0x20, 16))?,
        ..base
    };
    let epoch2 = Ctx { epoch: 2, ..base };

    // K_contacts and K_record.
    for (id, title, ctx) in [
        ("sharing_keys/vk_derive/valid/001", "epoch 1", base),
        (
            "sharing_keys/vk_derive/valid/002",
            "epoch 2: both keys change",
            epoch2,
        ),
        (
            "sharing_keys/vk_derive/valid/003",
            "other account",
            other_account,
        ),
    ] {
        let k_contacts = ctx.vk_derive(b"ferret/v1/contacts")?;
        let k_record = ctx.vk_derive(b"ferret/v1/sharing-record")?;
        let core = derived_keys(&ctx.context(), &VaultKey::from_test_bytes(ctx.vk))?;
        if core.k_contacts != k_contacts || core.k_record != k_record {
            return Err("vk_derive of the core differs from the design".into());
        }
        cases.push(native(valid_case(
            id,
            title,
            "sharing.vk_derive",
            vec![],
            ctx.input(),
            json!({ "k_contacts": h(&k_contacts), "k_record": h(&k_record) }),
        )));
    }

    // The user keys.
    let first = user_keys_seal(
        &mut cases,
        "sharing_keys/user_keys_seal/valid/001",
        "first keys at generation 1",
        base,
        1,
        0x00,
    )?;
    let second = user_keys_seal(
        &mut cases,
        "sharing_keys/user_keys_seal/valid/002",
        "a rotation to generation 2, new seeds",
        base,
        2,
        0x11,
    )?;
    let last = user_keys_seal(
        &mut cases,
        "sharing_keys/user_keys_seal/valid/003",
        "the largest generation, 2^32 - 1, at epoch 2",
        epoch2,
        4_294_967_295,
        0x22,
    )?;
    let other = user_keys_seal(
        &mut cases,
        "sharing_keys/user_keys_seal/valid/004",
        "another account",
        other_account,
        1,
        0x33,
    )?;
    for (id, title, generation, code) in [
        (
            "sharing_keys/user_keys_seal/invalid/zero",
            "generation 0, before any draw",
            0u64,
            "malformed_user_keys",
        ),
        (
            "sharing_keys/user_keys_seal/invalid/above_max",
            "generation 2^32, before any draw",
            4_294_967_296,
            "generation_exhausted",
        ),
    ] {
        let mut input = base.input();
        input["key_generation"] = json!(generation.to_string());
        cases.push(native(invalid_case(
            id,
            title,
            "sharing.user_keys.seal",
            vec![],
            input,
            code,
        )));
    }

    for (id, title, m) in [
        (
            "sharing_keys/user_keys_open/valid/001",
            "generation 1",
            &first,
        ),
        (
            "sharing_keys/user_keys_open/valid/002",
            "generation 2",
            &second,
        ),
        (
            "sharing_keys/user_keys_open/valid/003",
            "the largest generation at epoch 2",
            &last,
        ),
    ] {
        open_case(&mut cases, id, title, &m.ctx, &m.sealed)?;
    }
    let s = &first.sealed;
    let mut changed: Vec<(&str, &str, Ctx, SealedUserKeys)> = Vec::new();
    changed.push((
        "vault_key",
        "another vault key",
        Ctx {
            vk: arr(pattern(0x61, 32))?,
            ..base
        },
        s.clone(),
    ));
    changed.push(("epoch", "the vault is at epoch 2", epoch2, s.clone()));
    let mut x = s.clone();
    x.vk_epoch = 2;
    changed.push((
        "stored_epoch",
        "the stored vk_epoch is not the vault's",
        base,
        x,
    ));
    let mut x = s.clone();
    x.public.key_generation = 2;
    changed.push(("generation", "the stored generation is 2", base, x));
    let mut x = s.clone();
    x.keys_wrap[40] ^= 0x01;
    changed.push(("wrap_byte", "one changed byte of keys_wrap", base, x));
    let mut x = s.clone();
    x.public.self_sig[63] ^= 0x01;
    changed.push((
        "self_sig",
        "one changed byte of the self-signature",
        base,
        x,
    ));
    let mut x = s.clone();
    x.public.seal_public = second.sealed.public.seal_public;
    changed.push(("seal_public", "another seal_public", base, x));
    let mut x = s.clone();
    x.public.sign_public = other.sealed.public.sign_public;
    x.public.seal_public = other.sealed.public.seal_public;
    x.public.self_sig = other.sealed.public.self_sig;
    changed.push((
        "other_keys",
        "another account's keys and self-signature",
        base,
        x,
    ));
    let mut x = s.clone();
    x.public.account_id = AccountId::from_bytes(other_account.account);
    changed.push(("account", "the public part names another account", base, x));
    let mut x = s.clone();
    x.public.key_generation = 0;
    changed.push(("generation_zero", "generation 0", base, x));
    for (name, title, ctx, x) in &changed {
        open_case(
            &mut cases,
            &format!("sharing_keys/user_keys_open/invalid/{name}"),
            title,
            ctx,
            x,
        )?;
    }
    // The device's pin is checked before anything is opened.
    let pin_first = OwnKeysPin {
        keys: first.sealed.public.pinned(),
        restore_epoch: 1_764_000_000,
    };
    let pin_second = OwnKeysPin {
        keys: second.sealed.public.pinned(),
        restore_epoch: 1_764_000_000,
    };
    open_case_pinned(
        &mut cases,
        "sharing_keys/user_keys_open/valid/004",
        "the pinned keys, in the pin's restore epoch",
        &base,
        &first.sealed,
        Some(&pin_first),
        1_764_000_000,
    )?;
    open_case_pinned(
        &mut cases,
        "sharing_keys/user_keys_open/valid/005",
        "a higher generation than the pin (another device rotated)",
        &base,
        &second.sealed,
        Some(&pin_first),
        1_764_000_000,
    )?;
    open_case_pinned(
        &mut cases,
        "sharing_keys/user_keys_open/invalid/pin_lower",
        "generation 1 shown to a device that pinned generation 2",
        &base,
        &first.sealed,
        Some(&pin_second),
        1_764_000_000,
    )?;
    open_case_pinned(
        &mut cases,
        "sharing_keys/user_keys_open/invalid/pin_newer_epoch",
        "the same after a newer accepted restore epoch: never opened, the device rotates forward",
        &base,
        &first.sealed,
        Some(&pin_second),
        1_764_000_001,
    )?;

    // verify_user_keys_public.
    let verify = |id: &str, title: &str, p: &UserKeysPublic, cases: &mut Vec<Case>| {
        let input = json!({ "public": public_json(p) });
        let case = match ferret_core::sharing::verify_user_keys_public(p) {
            Ok(()) => valid_case(
                id,
                title,
                "sharing.user_keys.verify",
                vec![],
                input,
                json!({}),
            ),
            Err(e) => invalid_case(
                id,
                title,
                "sharing.user_keys.verify",
                vec![],
                input,
                e.code(),
            ),
        };
        cases.push(native(case));
    };
    verify(
        "sharing_keys/user_keys_verify/valid/001",
        "generation 1",
        &first.sealed.public,
        &mut cases,
    );
    verify(
        "sharing_keys/user_keys_verify/valid/002",
        "generation 2^32 - 1",
        &last.sealed.public,
        &mut cases,
    );
    let mut p = first.sealed.public.clone();
    p.self_sig[0] ^= 0x80;
    verify(
        "sharing_keys/user_keys_verify/invalid/self_sig",
        "a changed self-signature",
        &p,
        &mut cases,
    );
    let mut p = first.sealed.public.clone();
    p.key_generation = 3;
    verify(
        "sharing_keys/user_keys_verify/invalid/generation",
        "the generation the signature does not cover",
        &p,
        &mut cases,
    );
    let mut p = first.sealed.public.clone();
    p.seal_public = second.sealed.public.seal_public;
    verify(
        "sharing_keys/user_keys_verify/invalid/seal_public",
        "a swapped seal_public",
        &p,
        &mut cases,
    );
    let mut p = first.sealed.public.clone();
    p.sign_public = [0; 32];
    verify(
        "sharing_keys/user_keys_verify/invalid/small_order",
        "a sign_public of small order",
        &p,
        &mut cases,
    );
    let mut p = first.sealed.public.clone();
    p.key_generation = 0;
    verify(
        "sharing_keys/user_keys_verify/invalid/zero",
        "generation 0",
        &p,
        &mut cases,
    );

    // Fingerprint and sharing code.
    let code_case = |id: &str,
                     title: &str,
                     account: &[u8; 16],
                     s: &[u8; 32],
                     x: &[u8; 32]|
     -> Result<Case, Error> {
        let (fp, code) = code_by_hand(account, s, x)?;
        let p = UserKeysPublic {
            account_id: AccountId::from_bytes(*account),
            key_generation: 1,
            sign_public: *s,
            seal_public: *x,
            self_sig: [0; 64],
        };
        if user_key_fingerprint(&p) != fp || sharing_code(&p) != code {
            return Err("the core's code differs from the design".into());
        }
        Ok(native(valid_case(
            id,
            title,
            "sharing.code",
            vec![],
            json!({ "account_id": h(account), "sign_public": h(s), "seal_public": h(x) }),
            json!({ "fingerprint": h(&fp), "code": code }),
        )))
    };
    let p = &first.sealed.public;
    cases.push(code_case(
        "sharing_keys/code/keys/001",
        "the keys of user_keys_seal/valid/001",
        &base.account,
        &p.sign_public,
        &p.seal_public,
    )?);
    let p = &other.sealed.public;
    cases.push(code_case(
        "sharing_keys/code/keys/002",
        "another account's keys",
        &other_account.account,
        &p.sign_public,
        &p.seal_public,
    )?);
    // Keys whose code has a group with a leading zero (searched over fixed
    // patterns, so the file is the same every time).
    let mut found = 0;
    for start in 0u8..=255 {
        let s: [u8; 32] = arr(pattern(start, 32))?;
        let x: [u8; 32] = arr(pattern(start.wrapping_add(1), 32))?;
        let (_, code) = code_by_hand(&base.account, &s, &x)?;
        if code.split(' ').any(|g| g.starts_with("00")) {
            found += 1;
            cases.push(code_case(
                &format!("sharing_keys/code/leading_zero/{found:03}"),
                "a group with leading zeros",
                &base.account,
                &s,
                &x,
            )?);
            if found == 2 {
                break;
            }
        }
    }
    if found < 2 {
        return Err("no codes with leading zeros found".into());
    }
    let s: [u8; 32] = arr(pattern(0x70, 32))?;
    let x: [u8; 32] = arr(pattern(0x90, 32))?;
    let mut y = x;
    y[31] ^= 0x01;
    cases.push(code_case(
        "sharing_keys/code/swap/a",
        "seal_public as given",
        &base.account,
        &s,
        &x,
    )?);
    cases.push(code_case(
        "sharing_keys/code/swap/b",
        "one bit of seal_public changed: another code",
        &base.account,
        &s,
        &y,
    )?);
    cases.push(code_case(
        "sharing_keys/code/order/001",
        "sign_public and seal_public swapped: another code",
        &base.account,
        &x,
        &s,
    )?);

    // The contact book.
    let v = base.unlocked()?;
    let empty = ContactBook::empty().to_cbor()?;
    let book = sample_book(&other.sealed.public)?;
    let k_contacts = base.vk_derive(b"ferret/v1/contacts")?;
    let mut sealed_books = Vec::new();
    for (id, title, bytes, rev, start) in [
        (
            "sharing_keys/contacts_seal/valid/001",
            "an empty book at rev 1",
            &empty,
            1u64,
            0x01u8,
        ),
        (
            "sharing_keys/contacts_seal/valid/002",
            "a contact, floors of two sharers, unknown keys, rev 7",
            &book,
            7,
            0x02,
        ),
    ] {
        let nonce = pattern(start, 24);
        let book = ContactBook::from_cbor(bytes)?;
        let blob = seal_contacts(&mut ReplayRng::new(vec![nonce.clone()]), &v, &book, rev)?;
        // Cross-check: the same as AEAD(K_contacts, pad(cbor)) with the AAD of
        // the design.
        let by_hand = aead_seal(
            &mut ReplayRng::new(vec![nonce.clone()]),
            &k_contacts,
            &blob_aad(b"ferret/v1/contacts", &base, Some(rev))?,
            &pad_small(bytes)?,
        )?;
        if by_hand != blob {
            return Err("the sealed book differs from the design".into());
        }
        let mut input = base.input();
        input["rev"] = json!(rev.to_string());
        input["book"] = h(bytes);
        let mut case = native(valid_case(
            id,
            title,
            "sharing.contacts.seal",
            vec![],
            input,
            json!({ "blob": h(&blob) }),
        ));
        draws(&mut case, &[&nonce]);
        cases.push(case);
        sealed_books.push((rev, blob, bytes.clone()));
    }
    for (n, (rev, blob, bytes)) in sealed_books.iter().enumerate() {
        let mut input = base.input();
        input["rev"] = json!(rev.to_string());
        input["blob"] = h(blob);
        let back = open_contacts(&v, *rev, blob)?.to_cbor()?;
        if &back != bytes {
            return Err("the book does not round-trip".into());
        }
        cases.push(native(valid_case(
            &format!("sharing_keys/contacts_open/valid/{:03}", n + 1),
            "opens and writes the same CBOR back",
            "sharing.contacts.open",
            vec![],
            input,
            json!({ "book": h(&back) }),
        )));
    }
    let (rev, blob, _) = &sealed_books[1];
    let open_invalid = |id: &str,
                        title: &str,
                        ctx: &Ctx,
                        rev: u64,
                        blob: &[u8],
                        cases: &mut Vec<Case>|
     -> Result<(), Error> {
        let mut input = ctx.input();
        input["rev"] = json!(rev.to_string());
        input["blob"] = h(blob);
        let code = match open_contacts(&ctx.unlocked()?, rev, blob) {
            Ok(_) => return Err(format!("{id} opened").into()),
            Err(e) => e.code(),
        };
        cases.push(native(invalid_case(
            id,
            title,
            "sharing.contacts.open",
            vec![],
            input,
            code,
        )));
        Ok(())
    };
    open_invalid(
        "sharing_keys/contacts_open/invalid/lower_rev",
        "the same blob presented at a lower rev",
        &base,
        rev - 1,
        blob,
        &mut cases,
    )?;
    open_invalid(
        "sharing_keys/contacts_open/invalid/higher_rev",
        "the same blob presented at a higher rev",
        &base,
        rev + 1,
        blob,
        &mut cases,
    )?;
    open_invalid(
        "sharing_keys/contacts_open/invalid/epoch",
        "the vault at epoch 2",
        &epoch2,
        *rev,
        blob,
        &mut cases,
    )?;
    open_invalid(
        "sharing_keys/contacts_open/invalid/account",
        "another account",
        &other_account,
        *rev,
        blob,
        &mut cases,
    )?;
    let mut x = blob.clone();
    x[30] ^= 0x01;
    open_invalid(
        "sharing_keys/contacts_open/invalid/byte",
        "one changed byte",
        &base,
        *rev,
        &x,
        &mut cases,
    )?;
    open_invalid(
        "sharing_keys/contacts_open/invalid/too_large",
        "more than 65 536 bytes",
        &base,
        *rev,
        &vec![0; 65_537],
        &mut cases,
    )?;
    // Authentic blobs whose CBOR is not a book of this version.
    let seal_raw = |cbor: &[u8], rev: u64, nonce: u8| -> Result<Vec<u8>, Error> {
        Ok(aead_seal(
            &mut ReplayRng::new(vec![pattern(nonce, 24)]),
            &k_contacts,
            &blob_aad(b"ferret/v1/contacts", &base, Some(rev))?,
            &pad_small(cbor)?,
        )?)
    };
    let schema2 = cbor::encode(&Cbor::Map(vec![("schema".into(), Cbor::uint(2))]))?;
    open_invalid(
        "sharing_keys/contacts_open/invalid/schema",
        "schema 2 is not read",
        &base,
        3,
        &seal_raw(&schema2, 3, 0x05)?,
        &mut cases,
    )?;
    let twice = {
        let mut m = cbor::decode(&book)?.into_map().map_err(|_| "not a map")?;
        if let Some((_, Cbor::Array(list))) = m.iter_mut().find(|(k, _)| k == "contacts") {
            let first = list.first().cloned().ok_or("no contact")?;
            list.push(first);
        }
        cbor::encode(&Cbor::Map(m))?
    };
    open_invalid(
        "sharing_keys/contacts_open/invalid/twice",
        "one account listed twice",
        &base,
        3,
        &seal_raw(&twice, 3, 0x06)?,
        &mut cases,
    )?;
    let item_twice = {
        let mut m = cbor::decode(&book)?.into_map().map_err(|_| "not a map")?;
        if let Some((_, Cbor::Array(groups))) = m.iter_mut().find(|(k, _)| k == "floors")
            && let Some(Cbor::Map(group)) = groups.first_mut()
            && let Some((_, Cbor::Array(list))) = group.iter_mut().find(|(k, _)| k == "f")
        {
            let first = list.first().cloned().ok_or("no floor")?;
            list.push(first);
        }
        cbor::encode(&Cbor::Map(m))?
    };
    open_invalid(
        "sharing_keys/contacts_open/invalid/item_twice",
        "one item listed twice under a sharer",
        &base,
        3,
        &seal_raw(&item_twice, 3, 0x0a)?,
        &mut cases,
    )?;

    // The sharing record.
    let k_record = base.vk_derive(b"ferret/v1/sharing-record")?;
    let empty_record = SharingRecord::empty().to_cbor()?;
    let record = sample_record(&first.sealed.public, &other.sealed.public)?;
    let mut sealed_records = Vec::new();
    for (id, title, bytes, start) in [
        (
            "sharing_keys/record_seal/valid/001",
            "an empty record",
            &empty_record,
            0x07u8,
        ),
        (
            "sharing_keys/record_seal/valid/002",
            "a record with every field and an unknown key",
            &record,
            0x08,
        ),
    ] {
        let nonce = pattern(start, 24);
        let r = SharingRecord::from_cbor(bytes)?;
        let blob = seal_sharing_record(&mut ReplayRng::new(vec![nonce.clone()]), &v, &r)?;
        let by_hand = aead_seal(
            &mut ReplayRng::new(vec![nonce.clone()]),
            &k_record,
            &blob_aad(b"ferret/v1/sharing-record", &base, None)?,
            &pad_small(bytes)?,
        )?;
        if by_hand != blob {
            return Err("the sealed record differs from the design".into());
        }
        let mut input = base.input();
        input["record"] = h(bytes);
        let mut case = native(valid_case(
            id,
            title,
            "sharing.record.seal",
            vec![],
            input,
            json!({ "blob": h(&blob) }),
        ));
        draws(&mut case, &[&nonce]);
        cases.push(case);
        sealed_records.push((blob, bytes.clone()));
    }
    for (n, (blob, bytes)) in sealed_records.iter().enumerate() {
        let back = open_sharing_record(&v, blob)?.to_cbor()?;
        if &back != bytes {
            return Err("the record does not round-trip".into());
        }
        let mut input = base.input();
        input["blob"] = h(blob);
        cases.push(native(valid_case(
            &format!("sharing_keys/record_open/valid/{:03}", n + 1),
            "opens and writes the same CBOR back",
            "sharing.record.open",
            vec![],
            input,
            json!({ "record": h(&back) }),
        )));
    }
    let (blob, _) = &sealed_records[1];
    for (id, title, ctx, blob) in [
        (
            "sharing_keys/record_open/invalid/epoch",
            "the vault at epoch 2 (after a rekey)",
            epoch2,
            blob.clone(),
        ),
        (
            "sharing_keys/record_open/invalid/account",
            "another account",
            other_account,
            blob.clone(),
        ),
        (
            "sharing_keys/record_open/invalid/contacts_key",
            "a contact book is not a record",
            base,
            sealed_books[1].1.clone(),
        ),
    ] {
        let mut input = ctx.input();
        input["blob"] = h(&blob);
        let code = match open_sharing_record(&ctx.unlocked()?, &blob) {
            Ok(_) => return Err(format!("{id} opened").into()),
            Err(e) => e.code(),
        };
        cases.push(native(invalid_case(
            id,
            title,
            "sharing.record.open",
            vec![],
            input,
            code,
        )));
    }

    // Authentic records whose CBOR this version does not read.
    let record_raw = |cbor: &[u8], nonce: u8| -> Result<Vec<u8>, Error> {
        Ok(aead_seal(
            &mut ReplayRng::new(vec![pattern(nonce, 24)]),
            &k_record,
            &blob_aad(b"ferret/v1/sharing-record", &base, None)?,
            &pad_small(cbor)?,
        )?)
    };
    let edited = |f: &dyn Fn(&mut Entries)| -> Result<Vec<u8>, Error> {
        let mut m = cbor::decode(&record)?.into_map().map_err(|_| "not a map")?;
        f(&mut m);
        Ok(cbor::encode(&Cbor::Map(m))?)
    };
    let unknown_inner = edited(&|m| {
        if let Some((_, Cbor::Map(book))) = m.iter_mut().find(|(k, _)| k == "book") {
            book.push(("z".into(), Cbor::uint(1)));
        }
    })?;
    let item_twice = edited(&|m| {
        if let Some((_, Cbor::Array(items))) = m.iter_mut().find(|(k, _)| k == "items")
            && let Some(first) = items.first().cloned()
        {
            items.push(first);
        }
    })?;
    let short_item = edited(&|m| {
        if let Some((_, Cbor::Array(items))) = m.iter_mut().find(|(k, _)| k == "items") {
            *items = vec![Cbor::Bytes(vec![0x11; 55])];
        }
    })?;
    let pin_twice = edited(&|m| {
        if let Some((_, Cbor::Array(pins))) = m.iter_mut().find(|(k, _)| k == "pins")
            && let Some(first) = pins.first().cloned()
        {
            pins.push(first);
        }
    })?;
    let missing_items = edited(&|m| m.retain(|(k, _)| k != "items"))?;
    let mut truncated = record.clone();
    truncated.pop();
    let schema2 = cbor::encode(&Cbor::Map(vec![("schema".into(), Cbor::uint(2))]))?;
    for (id, title, blob) in [
        (
            "sharing_keys/record_open/invalid/unknown_inner_key",
            "an unknown key inside the closed map book",
            record_raw(&unknown_inner, 0x0b)?,
        ),
        (
            "sharing_keys/record_open/invalid/item_twice",
            "one item listed twice",
            record_raw(&item_twice, 0x0c)?,
        ),
        (
            "sharing_keys/record_open/invalid/short_item",
            "an items entry of 55 bytes",
            record_raw(&short_item, 0x0d)?,
        ),
        (
            "sharing_keys/record_open/invalid/pin_twice",
            "one account pinned twice",
            record_raw(&pin_twice, 0x0e)?,
        ),
        (
            "sharing_keys/record_open/invalid/missing_items",
            "no items list",
            record_raw(&missing_items, 0x0f)?,
        ),
        (
            "sharing_keys/record_open/invalid/truncated",
            "CBOR cut short by one byte",
            record_raw(&truncated, 0x10)?,
        ),
        (
            "sharing_keys/record_open/invalid/schema",
            "schema 2 is not read",
            record_raw(&schema2, 0x12)?,
        ),
        (
            "sharing_keys/record_open/invalid/too_large",
            "longer than a sealed padded body (61 481 bytes)",
            vec![0; 61_481],
        ),
    ] {
        let mut input = base.input();
        input["blob"] = h(&blob);
        let code = match open_sharing_record(&v, &blob) {
            Ok(_) => return Err(format!("{id} opened").into()),
            Err(e) => e.code(),
        };
        cases.push(native(invalid_case(
            id,
            title,
            "sharing.record.open",
            vec![],
            input,
            code,
        )));
    }

    let file = VectorFile {
        format: FORMAT.into(),
        group: "sharing_keys".into(),
        suite: 1,
        spec: "Fase 1 § 4.5 (delivery 2), § 3.1 and Appendix B".into(),
        generator: generator(),
        cases,
    };
    render(&file)
}
