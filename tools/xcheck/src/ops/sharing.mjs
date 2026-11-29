// sharing.* (delivery 2): K_contacts and K_record, the user keys, the fingerprint and the sharing
// code, the contact book and the device's sharing record. Written from Fase 1 section 4.5,
// section 3.1, Appendix B and OPS.md ("Sharing operations") only.
import { unhex, hex, fail, concat, ascii, utf8, u16be } from '../util.mjs';
import { label, fU8, fU64, fBytes, tlvs } from '../tlv.mjs';
import { sha256, hmac256, hkdf, aeadSeal, aeadOpen, ed25519FromSeed, ed25519Sign, ed25519Verify, sodium } from '../crypto.mjs';
import { decode, encode } from '../cbor.mjs';
import { pad, unpad, MAX_PADDED } from '../body.mjs';
import { vaultFields } from './context.mjs';

export const ops = {};

// The five tags of delivery 2 (section 3.1).
const T = { label: 0x01, suite: 0x03, account_id: 0x10, vault_id: 0x11, vk_epoch: 0x20, rev: 0x22, key_generation: 0x24, s_public: 0x3a, x_public: 0x3b };
const MAX_GEN = 4294967295n;

function vkDerive(v, name) {
  const salt = tlvs(label('ferret/v1/vk-derive'), fBytes(T.account_id, v.accountId), fBytes(T.vault_id, v.vaultId), fU64(T.vk_epoch, v.vkEpoch));
  return hkdf(salt, v.vk, ascii(name), 32);
}

// RFC 9180 section 7.1.3 DeriveKeyPair for DHKEM(X25519, HKDF-SHA256) (kem_id 0x0020), with the
// LabeledExtract and LabeledExpand of section 4: HKDF-SHA256 by hand, one block of output.
export function x25519DeriveKeyPair(ikm) {
  const suiteId = concat(ascii('KEM'), Uint8Array.of(0x00, 0x20));
  const prk = hmac256(new Uint8Array(32), ascii('HPKE-v1'), suiteId, ascii('dkp_prk'), ikm);
  const info = concat(u16be(32), ascii('HPKE-v1'), suiteId, ascii('sk'));
  const sk = hmac256(prk, info, Uint8Array.of(1));
  sk[0] &= 248;
  sk[31] &= 127;
  sk[31] |= 64;
  return { sk, pk: sodium.crypto_scalarmult_base(sk) };
}

export function checkGeneration(g) {
  if (g < 1n || g > MAX_GEN) fail('malformed_user_keys');
}

const selfSigMessage = (accountId, gen, sealPublic) =>
  tlvs(label('ferret/v1/user-keys'), fU8(T.suite, 1), fBytes(T.account_id, accountId), fU64(T.key_generation, gen), fBytes(T.x_public, sealPublic));

const wrapAad = (v, gen) =>
  tlvs(label('ferret/v1/user-keys/wrap'), fU8(T.suite, 1), fBytes(T.account_id, v.accountId), fBytes(T.vault_id, v.vaultId), fU64(T.vk_epoch, v.vkEpoch), fU64(T.key_generation, gen));

export function publicOf(p) {
  return { accountId: unhex(p.account_id), gen: BigInt(p.key_generation), s: unhex(p.sign_public), x: unhex(p.seal_public), sig: unhex(p.self_sig) };
}

export function verifyPublic(p) {
  checkGeneration(p.gen);
  if (!ed25519Verify(p.sig, selfSigMessage(p.accountId, p.gen, p.x), p.s)) fail('decrypt');
}

ops['sharing.vk_derive'] = ({ input }) => {
  const v = vaultFields(input);
  return { expect: { k_contacts: hex(vkDerive(v, 'ferret/v1/contacts')), k_record: hex(vkDerive(v, 'ferret/v1/sharing-record')) } };
};

ops['sharing.user_keys.seal'] = ({ input, rng }) => {
  const v = vaultFields(input);
  const gen = BigInt(input.key_generation);
  if (gen > MAX_GEN) fail('generation_exhausted');
  checkGeneration(gen);
  const seedS = rng.draw(32);
  const seedX = rng.draw(32);
  const nonce = rng.draw(24);
  const { sk, pk } = ed25519FromSeed(seedS);
  const x = x25519DeriveKeyPair(seedX).pk;
  const msg = selfSigMessage(v.accountId, gen, x);
  return {
    expect: {
      sign_public: hex(pk),
      seal_public: hex(x),
      self_sig: hex(ed25519Sign(msg, sk)),
      keys_wrap: hex(aeadSeal(v.vk, nonce, concat(seedS, seedX), wrapAad(v, gen))),
    },
    intermediate: { self_sig_message: hex(msg) },
  };
};

ops['sharing.user_keys.open'] = ({ input }) => {
  const v = vaultFields(input);
  const p = publicOf(input.public);
  checkGeneration(p.gen);
  // The device's own-key pin (section 4.5, "Opening them"): only keys at or above the pinned
  // generation, and the pinned keys themselves at that generation, are ever opened. Lower or
  // other keys are refused inside the pin's restore epoch, and after a newer one the device
  // rotates forward instead; neither opens them.
  if (input.pin) {
    const pinGen = BigInt(input.pin.key_generation);
    const same = input.pin.sign_public === input.public.sign_public && input.pin.seal_public === input.public.seal_public;
    if (p.gen < pinGen || (p.gen === pinGen && !same)) fail('user_keys_older');
  }
  if (hex(p.accountId) !== hex(v.accountId) || BigInt(input.sealed_vk_epoch) !== v.vkEpoch) fail('decrypt');
  const seeds = aeadOpen(v.vk, unhex(input.keys_wrap), wrapAad(v, p.gen));
  if (seeds.length !== 64) fail('decrypt');
  const s = ed25519FromSeed(seeds.subarray(0, 32)).pk;
  const x = x25519DeriveKeyPair(seeds.subarray(32)).pk;
  if (hex(s) !== hex(p.s) || hex(x) !== hex(p.x)) fail('decrypt');
  verifyPublic(p);
  return { expect: { sign_public: hex(s), seal_public: hex(x) } };
};

ops['sharing.user_keys.verify'] = ({ input }) => {
  verifyPublic(publicOf(input.public));
  return { expect: {} };
};

ops['sharing.code'] = ({ input }) => {
  const fp = sha256(tlvs(label('ferret/v1/user-key-fp'), fU8(T.suite, 1), fBytes(T.account_id, unhex(input.account_id)), fBytes(T.s_public, unhex(input.sign_public)), fBytes(T.x_public, unhex(input.seal_public))));
  const groups = [];
  for (let i = 0; i < 6; i++) {
    let n = 0n;
    for (const b of fp.subarray(5 * i, 5 * i + 5)) n = (n << 8n) | BigInt(b);
    groups.push((n % 100000n).toString().padStart(5, '0'));
  }
  return { expect: { fingerprint: hex(fp), code: groups.join(' ') } };
};

// ---- the contact book (Appendix B) ---------------------------------------------------------

const isMap = (v) => v && v.k === 'map';
const get = (m, key) => m.v.find(([k]) => k === key)?.[1];

// Known keys first in the given order, then the others in the order read.
function ordered(m, order) {
  const known = order.map((k) => m.v.find(([key]) => key === k)).filter(Boolean);
  return { k: 'map', v: [...known, ...m.v.filter(([k]) => !order.includes(k))] };
}

function readBook(bytes) {
  const bad = () => fail('malformed_contact_book');
  const book = decode(bytes);
  if (!isMap(book)) bad();
  const schema = get(book, 'schema');
  if (!schema || schema.k !== 'int' || schema.v < 0n) bad();
  if (schema.v !== 1n) fail('unsupported');
  const contacts = get(book, 'contacts');
  if (!contacts || contacts.k !== 'array' || contacts.v.length > 100) bad();
  const seen = new Set();
  for (const c of contacts.v) {
    if (!isMap(c)) bad();
    const a = get(c, 'a');
    const e = get(c, 'e');
    const g = get(c, 'g');
    const v = get(c, 'v');
    if (a?.k !== 'bytes' || a.v.length !== 16) bad();
    if (e?.k !== 'text' || utf8(e.v).length < 1 || utf8(e.v).length > 254) bad();
    for (const k of ['s', 'x']) if (get(c, k)?.k !== 'bytes' || get(c, k).v.length !== 32) bad();
    if (g?.k !== 'int' || g.v < 1n || g.v > MAX_GEN) bad();
    if (v?.k !== 'int' || v.v < 0n) bad();
    if (seen.has(hex(a.v))) bad();
    seen.add(hex(a.v));
  }
  const epoch = get(book, 'floors_epoch');
  if (epoch?.k !== 'int' || epoch.v < 0n) bad();
  const floors = get(book, 'floors');
  if (floors?.k !== 'array') bad();
  const sharers = new Set();
  let count = 0;
  for (const f of floors.v) {
    if (!isMap(f)) bad();
    const a = get(f, 'a');
    const list = get(f, 'f');
    if (a?.k !== 'bytes' || a.v.length !== 16 || sharers.has(hex(a.v))) bad();
    sharers.add(hex(a.v));
    if (list?.k !== 'array') bad();
    const items = new Set();
    for (const x of list.v) {
      if (x.k !== 'bytes' || x.v.length !== 24) bad();
      const id = hex(x.v.subarray(0, 16));
      if (items.has(id)) bad();
      items.add(id);
    }
    count += list.v.length;
    if (count > 1000) bad();
  }
  return ordered(
    {
      k: 'map',
      v: book.v.map(([k, v]) => {
        if (k === 'contacts') return [k, { k: 'array', v: v.v.map((c) => ordered(c, ['a', 'e', 's', 'x', 'g', 'v'])) }];
        if (k === 'floors') return [k, { k: 'array', v: v.v.map((f) => ordered(f, ['a', 'f'])) }];
        return [k, v];
      }),
    },
    ['schema', 'contacts', 'floors_epoch', 'floors'],
  );
}

const bookAad = (v, rev) =>
  tlvs(label('ferret/v1/contacts'), fU8(T.suite, 1), fBytes(T.account_id, v.accountId), fBytes(T.vault_id, v.vaultId), fU64(T.vk_epoch, v.vkEpoch), fU64(T.rev, BigInt(rev)));

ops['sharing.contacts.seal'] = ({ input, rng }) => {
  const v = vaultFields(input);
  const cbor = encode(readBook(unhex(input.book)));
  return { expect: { blob: hex(aeadSeal(vkDerive(v, 'ferret/v1/contacts'), rng.draw(24), pad(cbor), bookAad(v, input.rev))) } };
};

ops['sharing.contacts.open'] = ({ input }) => {
  const v = vaultFields(input);
  const blob = unhex(input.blob);
  if (blob.length > 65536) fail('too_large');
  const plain = unpad(aeadOpen(vkDerive(v, 'ferret/v1/contacts'), blob, bookAad(v, input.rev)));
  return { expect: { book: hex(encode(readBook(plain))) } };
};

// ---- the device's sharing record (OPS.md, "Sharing operations") ----------------------------

function readRecord(bytes) {
  const bad = () => fail('malformed_sharing_record');
  const r = decode(bytes);
  if (!isMap(r)) bad();
  const schema = get(r, 'schema');
  if (schema?.k !== 'int' || schema.v < 0n) bad();
  if (schema.v !== 1n) fail('unsupported');
  const uint = (x) => x?.k === 'int' && x.v >= 0n;
  // A closed map has exactly these keys.
  const closed = (m, keys) => {
    if (!isMap(m) || m.v.length !== keys.length || !keys.every((k) => get(m, k) !== undefined)) bad();
  };
  const keysOk = (m) => {
    const a = get(m, 'a');
    const g = get(m, 'g');
    if (a?.k !== 'bytes' || a.v.length !== 16) bad();
    if (!uint(g) || g.v < 1n || g.v > MAX_GEN) bad();
    for (const k of ['s', 'x']) if (get(m, k)?.k !== 'bytes' || get(m, k).v.length !== 32) bad();
    return hex(a.v);
  };
  const book = get(r, 'book');
  if (book !== undefined) {
    closed(book, ['r', 'e']);
    if (!uint(get(book, 'r')) || !uint(get(book, 'e'))) bad();
  }
  const own = get(r, 'own');
  if (own !== undefined) {
    closed(own, ['a', 'g', 's', 'x', 'e']);
    keysOk(own);
    if (!uint(get(own, 'e'))) bad();
  }
  const items = get(r, 'items');
  if (items?.k !== 'array') bad();
  const ids = new Set();
  for (const i of items.v) {
    if (i.k !== 'bytes' || i.v.length !== 64) bad();
    const id = hex(i.v.subarray(0, 16));
    if (ids.has(id)) bad();
    ids.add(id);
  }
  for (const name of ['pins', 'here']) {
    const list = get(r, name);
    if (list?.k !== 'array') bad();
    const seen = new Set();
    for (const m of list.v) {
      closed(m, ['a', 'g', 's', 'x']);
      const a = keysOk(m);
      if (seen.has(a)) bad();
      seen.add(a);
    }
  }
  const inner = (m, order) => ordered(m, order);
  return ordered(
    {
      k: 'map',
      v: r.v.map(([k, v]) => {
        if (k === 'book') return [k, inner(v, ['r', 'e'])];
        if (k === 'own') return [k, inner(v, ['a', 'g', 's', 'x', 'e'])];
        if (k === 'pins' || k === 'here') return [k, { k: 'array', v: v.v.map((m) => inner(m, ['a', 'g', 's', 'x'])) }];
        return [k, v];
      }),
    },
    ['schema', 'book', 'own', 'items', 'pins', 'here'],
  );
}

const recordAad = (v) =>
  tlvs(label('ferret/v1/sharing-record'), fU8(T.suite, 1), fBytes(T.account_id, v.accountId), fBytes(T.vault_id, v.vaultId), fU64(T.vk_epoch, v.vkEpoch));

ops['sharing.record.seal'] = ({ input, rng }) => {
  const v = vaultFields(input);
  const cbor = encode(readRecord(unhex(input.record)));
  return { expect: { blob: hex(aeadSeal(vkDerive(v, 'ferret/v1/sharing-record'), rng.draw(24), pad(cbor), recordAad(v))) } };
};

ops['sharing.record.open'] = ({ input }) => {
  const v = vaultFields(input);
  const blob = unhex(input.blob);
  if (blob.length > MAX_PADDED + 40) fail('too_large');
  const plain = unpad(aeadOpen(vkDerive(v, 'ferret/v1/sharing-record'), blob, recordAad(v)));
  return { expect: { record: hex(encode(readRecord(plain))) } };
};

