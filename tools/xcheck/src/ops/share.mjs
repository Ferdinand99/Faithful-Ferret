// sharing.share.*, sharing.row.*, sharing.item.open and sharing.rekey (delivery 2): an item key
// sealed to a confirmed recipient with HPKE, the grant and row signatures, opening a shared item
// and the re-key of a stop. Written from Fase 1 sections 4.4, 3.1, 5.3 and 8.9, RFC 9180 and
// OPS.md ("Sharing operations") only. HPKE is written out here from RFC 9180 (base mode,
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305), with libsodium's X25519 and
// ChaCha20-Poly1305 and Node's HMAC; it is checked against RFC 9180 Appendix A.2.1 when this
// module loads.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { unhex, hex, fail, concat, ascii, u16be, equal } from '../util.mjs';
import { label, fU8, fU64, fBytes, tlvs } from '../tlv.mjs';
import { sha256, hmac256, hkdf, aeadSeal, aeadOpen, ed25519FromSeed, ed25519Sign, ed25519Verify, sodium, ctEqual } from '../crypto.mjs';
import { encode } from '../cbor.mjs';
import { unpad, parseBody } from '../body.mjs';
import { splitEnvelope, ikAad, bodyAad, itemTag, verifyItemTag, ZERO_ID } from '../items.mjs';
import { vkDerive } from '../keys.mjs';
import { vaultFields } from './context.mjs';
import { x25519DeriveKeyPair, checkGeneration, publicOf, verifyPublic } from './sharing.mjs';

export const ops = {};

const T = { suite: 0x03, account_id: 0x10, vault_id: 0x11, item_id: 0x12, recipient_id: 0x15, share_id: 0x16, rev: 0x22, key_generation: 0x24, hash: 0x35 };

// ---- HPKE (RFC 9180) --------------------------------------------------------------------------
const KEM_SUITE = concat(ascii('KEM'), Uint8Array.of(0x00, 0x20));
const HPKE_SUITE = concat(ascii('HPKE'), Uint8Array.of(0x00, 0x20, 0x00, 0x01, 0x00, 0x03));
const V1 = ascii('HPKE-v1');

// LabeledExtract and LabeledExpand (section 4). Every output here is at most 32 bytes: one block.
const labeledExtract = (suite, salt, lab, ikm) => hmac256(salt.length ? salt : new Uint8Array(32), V1, suite, ascii(lab), ikm);
function labeledExpand(suite, prk, lab, info, len) {
  if (len > 32) throw new Error('one block only');
  return hmac256(prk, u16be(len), V1, suite, ascii(lab), info, Uint8Array.of(1)).subarray(0, len);
}

function x25519(sk, pk) {
  let out;
  try {
    out = sodium.crypto_scalarmult(sk, pk);
  } catch {
    fail('decrypt'); // the all-zero shared secret (section 7.1.4)
  }
  if (out.every((b) => b === 0)) fail('decrypt');
  return out;
}

function sharedSecret(dh, enc, pkR) {
  const prk = labeledExtract(KEM_SUITE, new Uint8Array(0), 'eae_prk', dh);
  return labeledExpand(KEM_SUITE, prk, 'shared_secret', concat(enc, pkR), 32);
}

// KeySchedule for mode_base (section 5.1): no psk, no psk_id.
function keySchedule(ss, info) {
  const pskIdHash = labeledExtract(HPKE_SUITE, new Uint8Array(0), 'psk_id_hash', new Uint8Array(0));
  const infoHash = labeledExtract(HPKE_SUITE, new Uint8Array(0), 'info_hash', info);
  const ctx = concat(Uint8Array.of(0), pskIdHash, infoHash);
  const secret = labeledExtract(HPKE_SUITE, ss, 'secret', new Uint8Array(0));
  return { key: labeledExpand(HPKE_SUITE, secret, 'key', ctx, 32), nonce: labeledExpand(HPKE_SUITE, secret, 'base_nonce', ctx, 12) };
}

// Single-shot SealBase / OpenBase: the message with sequence number 0, so the nonce is base_nonce.
export function hpkeSeal(ikmE, pkR, info, aad, pt) {
  const { sk: skE, pk: enc } = x25519DeriveKeyPair(ikmE);
  const { key, nonce } = keySchedule(sharedSecret(x25519(skE, pkR), enc, pkR), info);
  return concat(enc, sodium.crypto_aead_chacha20poly1305_ietf_encrypt(pt, aad, null, nonce, key));
}

export function hpkeOpen(seedX, sealed, info, aad) {
  if (sealed.length < 32 + 16) fail('decrypt');
  const enc = sealed.subarray(0, 32);
  const { sk, pk } = x25519DeriveKeyPair(seedX);
  const { key, nonce } = keySchedule(sharedSecret(x25519(sk, enc), enc, pk), info);
  try {
    return new Uint8Array(sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, sealed.subarray(32), aad, nonce, key));
  } catch {
    fail('decrypt');
  }
}

// RFC 9180 Appendix A.2.1, sequence 0: this HPKE must reproduce the RFC before any case runs.
{
  const here = path.dirname(fileURLToPath(import.meta.url));
  // The repository's copy, whatever directory of internal vectors the run reads.
  const file = path.resolve(here, '../../../../vectors/external/rfc9180-hpke.json');
  const v = JSON.parse(fs.readFileSync(file, 'utf8'));
  const s = v.setup;
  const e = v.encryptions[0];
  const sealed = hpkeSeal(unhex(s.ikmE), unhex(s.pkRm), unhex(s.info), unhex(e.aad), unhex(e.pt));
  if (hex(sealed) !== s.enc + e.ct) throw new Error('xcheck HPKE does not reproduce RFC 9180 A.2.1');
  if (hex(hpkeOpen(unhex(s.ikmR), sealed, unhex(s.info), unhex(e.aad))) !== e.pt) throw new Error('xcheck HPKE open fails RFC 9180 A.2.1');
}

// ---- the TLVs of section 4.4 ------------------------------------------------------------------
const shareInfo = () => tlvs(label('ferret/v1/share/info'), fU8(T.suite, 1));

function grantFields(lab, g) {
  return tlvs(label(lab), fU8(T.suite, 1), fBytes(T.account_id, g.sharer), fBytes(T.vault_id, g.sharerVault), fBytes(T.item_id, g.itemId), fBytes(T.recipient_id, g.recipient), fBytes(T.share_id, g.shareId), fU64(T.key_generation, g.gen));
}
const grantMessage = (g) => concat(grantFields('ferret/v1/share-grant', g), fBytes(T.hash, sha256(g.ikSeal)));

const ikCommit = (ik) => hkdf(null, ik, ascii('ferret/v1/ik-commit'), 32);

const rowMessage = (sharer, vaultId, itemId, rev, gen, env, tag, commit) =>
  tlvs(label('ferret/v1/shared-row'), fU8(T.suite, 1), fBytes(T.account_id, sharer), fBytes(T.vault_id, vaultId), fBytes(T.item_id, itemId), fU64(T.rev, rev), fU64(T.key_generation, gen), fBytes(T.hash, sha256(env, tag, commit)));

function grantOf(j) {
  return { shareId: unhex(j.share_id), sharer: unhex(j.sharer), sharerVault: unhex(j.sharer_vault), itemId: unhex(j.item_id), recipient: unhex(j.recipient), gen: BigInt(j.key_generation), ikSeal: unhex(j.ik_seal), sig: unhex(j.grant_sig) };
}
function grantJson(g) {
  return { share_id: hex(g.shareId), sharer: hex(g.sharer), sharer_vault: hex(g.sharerVault), item_id: hex(g.itemId), recipient: hex(g.recipient), key_generation: g.gen.toString(), ik_seal: hex(g.ikSeal), grant_sig: hex(g.sig) };
}
const pinnedOf = (p) => ({ accountId: unhex(p.account_id), gen: BigInt(p.key_generation), s: unhex(p.sign_public), x: unhex(p.seal_public) });
const sameKeys = (a, b) => equal(a.s, b.s) && equal(a.x, b.x);

// What the contact book (and the device's pin) say about the keys shown for an account
// (section 4.5, "States"): 'verified', 'changed' or 'unknown', or a refusal.
function stateOf(book, shownJson, pinJson) {
  const shown = publicOf(shownJson);
  verifyPublic(shown);
  if (pinJson) {
    const pin = pinnedOf(pinJson);
    if (!equal(pin.accountId, shown.accountId)) fail('input_other_account');
    if (shown.gen < pin.gen || (shown.gen === pin.gen && !sameKeys(pin, shown))) fail('contact_key_older');
  }
  const c = book.map(publicOf).find((k) => equal(k.accountId, shown.accountId));
  if (!c) return 'unknown';
  if (shown.gen < c.gen) fail('contact_key_older');
  return shown.gen === c.gen && sameKeys(c, shown) ? 'verified' : 'changed';
}
const bookOf = (confirmed) => (confirmed === null || confirmed === undefined ? [] : Array.isArray(confirmed) ? confirmed : [confirmed]);

// The header of an item envelope: anything but version 1, suite 1, kind 1 is the same decrypt as
// any other change (section 5.3), before the structure.
function itemParts(env) {
  if (env.length > 65536) fail('too_large');
  if (env.length < 3) fail('malformed_envelope');
  if (env[0] !== 1 || env[1] !== 1 || env[2] !== 1) fail('decrypt');
  return splitEnvelope(env, true);
}
const checkItemId = (itemId) => {
  if (equal(itemId, ZERO_ID)) fail('malformed_envelope');
};
const HDR = { version: 1, suite: 1, kind: 1 };

// The sharer opens a row completely: tag, ik_wrap, body.
function openRow(v, keys, itemId, rev, env, tag) {
  checkItemId(itemId);
  const { ikWrap, body } = itemParts(env);
  verifyItemTag(keys.kHead, itemId, rev, env, tag);
  const ik = aeadOpen(v.vk, ikWrap, ikAad(HDR, v.vaultId, itemId, v.vkEpoch));
  if (ik.length !== 32) fail('decrypt');
  const padded = aeadOpen(ik, body, bodyAad(HDR, v.vaultId, itemId, rev));
  return { ik, padded };
}

function sealGrant(v, seedS, ik, itemId, recipientJson, shareId, ikmE) {
  const r = publicOf(recipientJson);
  const g = { shareId, sharer: v.accountId, sharerVault: v.vaultId, itemId, recipient: r.accountId, gen: r.gen };
  const info = shareInfo();
  const aad = grantFields('ferret/v1/share', g);
  g.ikSeal = hpkeSeal(ikmE, r.x, info, aad, ik);
  const msg = grantMessage(g);
  g.sig = ed25519Sign(msg, ed25519FromSeed(seedS).sk);
  return { g, info, aad, msg };
}

function signRow(v, seedS, gen, itemId, rev, env, tag, ik) {
  const commit = ikCommit(ik);
  const msg = rowMessage(v.accountId, v.vaultId, itemId, rev, gen, env, tag, commit);
  return { commit, sig: ed25519Sign(msg, ed25519FromSeed(seedS).sk), msg };
}

// ---- the ops ----------------------------------------------------------------------------------
ops['sharing.share.seal'] = ({ input, rng }) => {
  const v = vaultFields(input);
  const state = stateOf(bookOf(input.confirmed), input.recipient, input.pin);
  if (state === 'unknown') fail('contact_unverified');
  if (state === 'changed') fail('contact_key_changed');
  const itemId = unhex(input.item_id);
  // The row is opened completely, as for any read: tag, ik_wrap, body.
  const { ik } = openRow(v, vkDerive(v.accountId, v.vaultId, v.vkEpoch, v.vk), itemId, BigInt(input.rev), unhex(input.envelope), unhex(input.tag));
  const { g, info, aad, msg } = sealGrant(v, unhex(input.seed_s), ik, itemId, input.recipient, unhex(input.share_id), rng.draw(32));
  return { expect: { grant: grantJson(g) }, intermediate: { info: hex(info), aad: hex(aad), grant_message: hex(msg) } };
};

ops['sharing.share.verify_grant'] = ({ input }) => {
  const g = grantOf(input.grant);
  if (!ed25519Verify(g.sig, grantMessage(g), unhex(input.sharer_sign_public))) fail('decrypt');
  return { expect: {} };
};

function openShare(input) {
  const g = grantOf(input.grant);
  const sharer = publicOf(input.sharer);
  if (!equal(sharer.accountId, g.sharer)) fail('input_other_account');
  const state = stateOf(bookOf(input.confirmed), input.sharer, input.pin);
  if (state === 'unknown') fail('share_unverified');
  if (state === 'changed') fail('share_key_changed');
  if (!ed25519Verify(g.sig, grantMessage(g), sharer.s)) fail('decrypt');
  if (!equal(g.recipient, unhex(input.me))) fail('decrypt');
  const ik = hpkeOpen(unhex(input.seed_x), g.ikSeal, shareInfo(), grantFields('ferret/v1/share', g));
  if (ik.length !== 32) fail('decrypt');
  return { g, sharer, ik };
}

ops['sharing.share.open'] = ({ input }) => ({ expect: { ik_commit: hex(ikCommit(openShare(input).ik)) } });

// The sharer's own public part must be the vault account's, at a valid generation, and be the one
// the sharer's seeds make; the generation of the row signatures is taken from it.
function ownGeneration(v, input) {
  const own = publicOf(input.own);
  if (!equal(own.accountId, v.accountId)) fail('input_other_account');
  checkGeneration(own.gen);
  if (!equal(ed25519FromSeed(unhex(input.seed_s)).pk, own.s) || !equal(x25519DeriveKeyPair(unhex(input.seed_x)).pk, own.x)) fail('decrypt');
  return own.gen;
}

ops['sharing.row.sign'] = ({ input }) => {
  const v = vaultFields(input);
  const gen = ownGeneration(v, input);
  const itemId = unhex(input.item_id);
  const rev = BigInt(input.rev);
  const env = unhex(input.envelope);
  const tag = unhex(input.tag);
  const { ik } = openRow(v, vkDerive(v.accountId, v.vaultId, v.vkEpoch, v.vk), itemId, rev, env, tag);
  const r = signRow(v, unhex(input.seed_s), gen, itemId, rev, env, tag, ik);
  return { expect: { ik_commit: hex(r.commit), row_sig: hex(r.sig) }, intermediate: { message: hex(r.msg) } };
};

function verifyRow(sharer, vaultId, itemId, row) {
  if (row.row_sig === null || row.row_sig === undefined) fail('shared_row_unsigned');
  const msg = rowMessage(sharer.accountId, vaultId, itemId, BigInt(row.rev), sharer.gen, unhex(row.envelope), unhex(row.tag), unhex(row.ik_commit));
  if (!ed25519Verify(unhex(row.row_sig), msg, sharer.s)) fail('shared_row_invalid');
}

ops['sharing.row.verify'] = ({ input }) => {
  verifyRow(pinnedOf(input.sharer), unhex(input.sharer_vault), unhex(input.item_id), input.row);
  return { expect: {} };
};

ops['sharing.item.open'] = ({ input }) => {
  const { g, sharer, ik } = openShare(input);
  const row = input.row;
  verifyRow(sharer, g.sharerVault, g.itemId, row);
  if (!ctEqual(ikCommit(ik), unhex(row.ik_commit))) fail('shared_row_invalid');
  const rev = BigInt(row.rev);
  if (input.floor !== null && input.floor !== undefined && rev < BigInt(input.floor)) fail('shared_rev_lower');
  checkItemId(g.itemId);
  const { body } = itemParts(unhex(row.envelope));
  const plain = unpad(aeadOpen(ik, body, bodyAad(HDR, g.sharerVault, g.itemId, rev)));
  const { value, readOnly } = parseBody(plain);
  return { expect: { body: hex(encode(value)), read_only: readOnly } };
};

ops['sharing.rekey'] = ({ input, rng }) => {
  const v = vaultFields(input);
  const gen = ownGeneration(v, input);
  // One share or one recipient account listed twice: refused before anything is drawn.
  const ids = input.remaining.map((r) => r.share_id);
  const accounts = input.remaining.map((r) => r.recipient.account_id);
  if (new Set(ids).size !== ids.length || new Set(accounts).size !== accounts.length) fail('malformed_entries');
  const itemId = unhex(input.item_id);
  const rev = BigInt(input.rev);
  const keys = vkDerive(v.accountId, v.vaultId, v.vkEpoch, v.vk);
  if (rev === 2n ** 64n - 1n) fail('malformed_envelope');
  const { padded } = openRow(v, keys, itemId, rev, unhex(input.envelope), unhex(input.tag));
  // The padded plaintext again, as it is, under a fresh IK at rev + 1 (the CBOR is never read).
  const newRev = rev + 1n;
  const ik = rng.draw(32);
  const ikWrap = aeadSeal(v.vk, rng.draw(24), ik, ikAad(HDR, v.vaultId, itemId, v.vkEpoch));
  const body = aeadSeal(ik, rng.draw(24), padded, bodyAad(HDR, v.vaultId, itemId, newRev));
  const env = concat(Uint8Array.of(1, 1, 1), ikWrap, body);
  const tag = itemTag(keys.kHead, itemId, newRev, env).tag;
  const r = signRow(v, unhex(input.seed_s), gen, itemId, newRev, env, tag, ik);
  const reseal = [];
  const ended = [];
  for (const share of input.remaining) {
    let state;
    try {
      state = stateOf(input.confirmed, share.recipient, null);
    } catch {
      state = 'refused';
    }
    if (state === 'verified') {
      reseal.push(grantJson(sealGrant(v, unhex(input.seed_s), ik, itemId, share.recipient, unhex(share.share_id), rng.draw(32)).g));
    } else {
      ended.push(share.share_id);
    }
  }
  return {
    expect: {
      item: { rev: newRev.toString(), envelope: hex(env), tag: hex(tag) },
      ik_commit: hex(r.commit),
      row_sig: hex(r.sig),
      reseal,
      ended,
    },
  };
};
