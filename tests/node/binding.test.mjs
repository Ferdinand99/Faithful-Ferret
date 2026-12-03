// The binding end to end, in Node, against the build with `test-support`:
// accounts, sign-in, the account flows, items, passkeys, export and import.
// Run: node --test tests/node/
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { test } from "node:test";
import {
  CTX, IDS, LOGIN_DRAFT, NO_EXISTING, NOW, PASSWORD, PASSWORD_2, URL_, codeOf, enc, fill, firstUse,
  PIN_RULE, newAccount, passkeyCreate, pinWrapOf, pinned, reauthToken, row, signIn, wasm,
} from "./helpers.mjs";

const ITEM = fill(16, 0x41);

function code(fn) {
  const e = codeOf(fn);
  assert.equal(e.name, "FerretError");
  assert.equal(e.message, e.code, "the message is the code and nothing else");
  return e.code;
}

function open(vault, itemId, sealed) {
  return vault.open_item(itemId, sealed.rev, sealed.envelope, sealed.tag);
}

// ---------------------------------------------------------------- errors

test("errors_are_codes_only", () => {
  const { vault } = newAccount("errors");
  const sealed = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const sabotaged = sealed.envelope.slice();
  sabotaged[sabotaged.length - 5] ^= 1;
  const err = codeOf(() => vault.open_item(ITEM, 1, sabotaged, sealed.tag));
  assert.ok(err instanceof Error);
  assert.equal(err.code, "decrypt");
  assert.equal(err.message, "decrypt");
  // Nothing from the input is in the error: not the bytes, not the id.
  for (const text of [err.message, err.code, err.name]) {
    assert.ok(!text.includes("hunter2"));
    assert.ok(!/[0-9a-f]{8}/i.test(text.replace(/decrypt|FerretError/g, "")), "no hex in the error");
  }
  assert.deepEqual(Object.keys(err).sort(), ["code", "name"], "own properties: the code and the name");
  // A wrong tag, a wrong revision and a wrong id are the same code.
  assert.equal(code(() => vault.open_item(ITEM, 1, sealed.envelope, fill(32, 0))), "decrypt");
  assert.equal(code(() => vault.open_item(ITEM, 2, sealed.envelope, sealed.tag)), "decrypt");
  assert.equal(code(() => vault.open_item(fill(16, 0x42), 1, sealed.envelope, sealed.tag)), "decrypt");
  // A mistake in the call is a code of its own, still without data.
  assert.equal(code(() => vault.open_item(fill(15, 1), 1, sealed.envelope, sealed.tag)), "invalid_input");
  assert.equal(code(() => vault.encrypt_item(ITEM, 1.5, LOGIN_DRAFT, undefined, NOW)), "invalid_input");
  assert.equal(code(() => vault.item_view(999)), "invalid_handle");
  assert.equal(code(() => vault.encrypt_item(ITEM, 1, { ...LOGIN_DRAFT, priv: "x" }, undefined, NOW)), "invalid_input");
  vault.lock();
  assert.equal(code(() => vault.context()), "vault_locked");
  assert.equal(vault.is_locked(), true);
});

// ----------------------------------------------------------------- items

test("item_view_hides_secrets", () => {
  const { vault } = newAccount("view");
  const sealed = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, sealed);
  const view = vault.item_view(h);
  const text = JSON.stringify(view);
  for (const secret of ["hunter2-secret", "JBSWY3DPEHPK3PXP", "private note text", "otpauth"]) {
    assert.ok(!text.includes(secret), secret);
  }
  assert.equal(view.fields[0].value, "alice");
  assert.equal(view.fields[1].value, null, "a password field has no value in the view");
  assert.equal(view.has_totp, true);
  assert.equal(view.has_notes, true);
  assert.equal(view.urls[0].url, "https://example.com");
  // One secret at a time, on request.
  assert.equal(vault.reveal_item_field(h, 1), "hunter2-secret");
  assert.equal(vault.reveal_item_notes(h), "private note text");
  assert.ok(vault.reveal_totp_secret(h).includes("JBSWY3DPEHPK3PXP"));
  assert.equal(code(() => vault.reveal_item_field(h, 9)), "invalid_input");
  vault.close_item(h);
  assert.equal(code(() => vault.item_view(h)), "invalid_handle");
});

test("an_edit_keeps_what_the_draft_does_not_mention", () => {
  const { vault } = newAccount("edit");
  const first = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, first);
  // Only the name, and the value of one field: the hidden password, the TOTP
  // address, the notes and the addresses stay.
  const second = vault.encrypt_item(
    ITEM, 2,
    { name: "Renamed", fields: [{ id: "user", value: "bob" }, { id: "pass" }] },
    h, NOW + 1000,
  );
  const h2 = open(vault, ITEM, second);
  const view = vault.item_view(h2);
  assert.equal(view.name, "Renamed");
  assert.equal(view.fields[0].value, "bob");
  assert.equal(view.fields[0].label, "User", "label kept");
  assert.equal(view.fields[1].kind, "password", "kind kept");
  assert.equal(vault.reveal_item_field(h2, 1), "hunter2-secret");
  assert.ok(vault.reveal_totp_secret(h2).includes("JBSWY3DPEHPK3PXP"));
  assert.equal(vault.reveal_item_notes(h2), "private note text");
  assert.equal(view.urls[0].url, "https://example.com");
  assert.equal(view.created, NOW);
  assert.equal(view.modified, NOW + 1000);
  // The item key is kept on an edit: the 72-byte ik_wrap is the same.
  assert.deepEqual(first.envelope.slice(3, 75), second.envelope.slice(3, 75));
  // Removals are explicit.
  const third = vault.encrypt_item(ITEM, 3, { remove_totp: true, remove_notes: true }, h2, NOW + 2000);
  const view3 = vault.item_view(open(vault, ITEM, third));
  assert.equal(view3.has_totp, false);
  assert.equal(view3.has_notes, false);
  // A draft for another item id than the handle is refused.
  assert.equal(code(() => vault.encrypt_item(fill(16, 9), 4, { name: "x" }, h2, NOW)), "invalid_input");
  // A new item needs its type and name.
  assert.equal(code(() => vault.encrypt_item(fill(16, 9), 1, { name: "x" }, undefined, NOW)), "invalid_input");
});

test("totp_time_and_address_are_validated_in_the_glue", () => {
  const { vault } = newAccount("totp");
  const h = open(vault, ITEM, vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW));
  // RFC 6238, SHA-1, 6 digits: 59 s.
  assert.equal(vault.totp_code(h, 59).code.length, 6);
  assert.equal(vault.totp_code(h, 59.9).code, vault.totp_code(h, 59).code, "the fraction is dropped");
  assert.equal(vault.totp_code(h, 0).seconds_left, 30);
  vault.totp_code(h, 2 ** 53);
  for (const bad of [NaN, Infinity, -Infinity, -1, 2 ** 53 + 2, 1e300]) {
    assert.equal(code(() => vault.totp_code(h, bad)), "invalid_input", String(bad));
  }
  assert.equal(code(() => vault.totp_code(h, undefined)), "invalid_input", "undefined is NaN");
  // The address is trimmed, the algorithm may be lower case, the issuer is
  // trimmed.
  const loose =
    "  otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&algorithm=sha1&issuer=%20Acme%20  ";
  const info = wasm.totp_parse(loose);
  assert.deepEqual(
    [info.algorithm, info.issuer, info.digits, info.period],
    ["SHA1", "Acme", 6, 30],
  );
  assert.ok(!JSON.stringify(info).includes("JBSWY3DP"), "no secret in the parsed view");
  const sealed = vault.encrypt_item(fill(16, 5), 1, { item_type: "login", name: "A", totp: { uri: loose } }, undefined, NOW);
  const h2 = open(vault, fill(16, 5), sealed);
  assert.ok(vault.reveal_totp_secret(h2).startsWith("otpauth://totp/Acme:bob?"));
  assert.ok(vault.reveal_totp_secret(h2).includes("algorithm=SHA1"));
  // What the strict parser refuses stays refused.
  assert.equal(code(() => wasm.totp_parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&foo=1")), "malformed_otpauth");
  assert.equal(
    code(() => vault.encrypt_item(fill(16, 6), 1, { item_type: "login", name: "A", totp: { uri: "https://x" } }, undefined, NOW)),
    "malformed_otpauth",
  );
});

// -------------------------------------------------------------- passkeys

const CALLER = { origin: "https://example.com", top_origin_is_same: true };
const UV = { user_present: true, user_verified: true };
const CREATE = {
  challenge: fill(32, 9),
  rp_id: "example.com",
  rp_name: "Example",
  user_id: fill(8, 1),
  user_name: "alice",
  user_display_name: "Alice",
  algorithms: [-7],
  exclude: [],
  user_verification: "preferred",
  prf: {},
};
const GET = { challenge: fill(32, 3), rp_id: "example.com", allow: [], user_verification: "required" };

function assertSignature(created, got) {
  const key = createPublicKey({ key: Buffer.from(created.response.public_key_spki), format: "der", type: "spki" });
  const signed = Buffer.concat([
    Buffer.from(got.authenticator_data),
    createHash("sha256").update(Buffer.from(got.client_data_json)).digest(),
  ]);
  assert.ok(verify("sha256", signed, { key, dsaEncoding: "der" }, Buffer.from(got.signature)));
}

test("item_view_of_a_passkey_hides_the_key_and_the_seeds", () => {
  const { vault } = newAccount("pk-view");
  const id = fill(16, 0x51);
  const created = passkeyCreate(vault, id, 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  // The address of the site is set on a new item.
  const h = open(vault, id, created.item);
  const view = vault.item_view(h);
  assert.deepEqual(view.urls.map((u) => u.url), ["https://example.com"]);
  assert.equal(view.passkey.rp_id, "example.com");
  assert.equal(view.passkey.has_prf, true);
  // The public ids are shown, so excludeCredentials and allowCredentials can be built.
  assert.deepEqual(view.passkey.cred_id, created.response.id);
  assert.deepEqual(view.passkey.user_handle, CREATE.user_id);
  const text = JSON.stringify(view);
  for (const key of ["priv", "prf_seed", "private_key", "secret"]) {
    assert.ok(!text.includes(key), key);
  }
  assert.equal(created.response.alg, -7);
  assert.equal(created.response.prf.enabled, true);
  // The password-less item has nothing to reveal.
  assert.equal(code(() => vault.reveal_totp_secret(h)), "invalid_input");
});

test("edit_keeps_unchanged_secrets_inside_wasm", () => {
  const { vault } = newAccount("pk-edit");
  const id = fill(16, 0x52);
  const created = passkeyCreate(vault, id, 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  let h = open(vault, id, created.item);
  const before = vault.passkey_get(h, GET, CALLER, UV);
  assertSignature(created, before);
  // Rename the item, and the user name of the passkey: the key is still the
  // one that signs.
  const edited = vault.encrypt_item(id, 2, { name: "Renamed", passkey: { user_name: "alice@work" } }, h, NOW + 5);
  h = open(vault, id, edited);
  const view = vault.item_view(h);
  assert.equal(view.name, "Renamed");
  assert.equal(view.passkey.user_name, "alice@work");
  assert.deepEqual(view.urls.map((u) => u.url), ["https://example.com"]);
  const after = vault.passkey_get(h, GET, CALLER, UV);
  assertSignature(created, after);
  // A draft cannot carry the key or the seeds, and cannot add a passkey.
  assert.equal(code(() => vault.encrypt_item(id, 3, { passkey: { user_name: "x", priv: "00" } }, h, NOW)), "invalid_input");
  const plain = vault.encrypt_item(fill(16, 0x53), 1, { item_type: "login", name: "L" }, undefined, NOW);
  const ph = open(vault, fill(16, 0x53), plain);
  assert.equal(code(() => vault.encrypt_item(fill(16, 0x53), 2, { passkey: { user_name: "x" } }, ph, NOW)), "invalid_input");
  // A passkey attached to a login that exists changes nothing else in it.
  const attached = passkeyCreate(vault,
    fill(16, 0x41), 2, "ignored",
    { ...CREATE, user_name: "carol" }, CALLER, UV, NO_EXISTING, NOW + 9,
    (() => {
      const first = vault.encrypt_item(fill(16, 0x41), 1, LOGIN_DRAFT, undefined, NOW);
      return open(vault, fill(16, 0x41), first);
    })(),
  );
  const ah = open(vault, fill(16, 0x41), attached.item);
  const aview = vault.item_view(ah);
  assert.equal(aview.name, "Example");
  assert.equal(aview.fields.length, 2);
  assert.equal(vault.reveal_item_field(ah, 1), "hunter2-secret");
  assert.ok(vault.reveal_totp_secret(ah).includes("JBSWY3DPEHPK3PXP"));
  assert.equal(aview.passkey.user_name, "carol");
  assertSignature(attached, vault.passkey_get(ah, GET, CALLER, UV));
  // A second passkey is not put over the first one: invalid_state.
  assert.equal(
    code(() => passkeyCreate(vault, fill(16, 0x41), 3, "ignored", { ...CREATE, user_name: "dave" }, CALLER, UV, NO_EXISTING, NOW + 20, ah)),
    "invalid_state",
  );
  assertSignature(attached, vault.passkey_get(ah, GET, CALLER, UV));
});

test("passkey_rules_hold_in_the_binding", () => {
  const { vault } = newAccount("pk-rules");
  const id = fill(16, 0x54);
  const created = passkeyCreate(vault, id, 1, "E", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const h = open(vault, id, created.item);
  // Cross-origin and a wrong RP ID are the one value, not_allowed.
  assert.equal(code(() => vault.passkey_get(h, GET, { ...CALLER, top_origin_is_same: false }, UV)), "not_allowed");
  assert.equal(code(() => vault.passkey_get(h, { ...GET, rp_id: "other.com" }, { origin: "https://other.com", top_origin_is_same: true }, UV)), "not_allowed");
  assert.equal(code(() => vault.passkey_get(h, GET, CALLER, { user_present: true, user_verified: false })), "not_allowed");
  // An existing credential in excludeCredentials is invalid_state; the
  // item is not made.
  const credId = created.response.id;
  assert.equal(
    code(() => passkeyCreate(vault, fill(16, 0x55), 1, "E", { ...CREATE, exclude: [credId] }, CALLER, UV, [{ rp_id: "example.com", id: credId }], NOW, undefined)),
    "invalid_state",
  );
  assert.equal(code(() => passkeyCreate(vault, fill(16, 0x55), 1, "E", { ...CREATE, extra: 1 }, CALLER, UV, NO_EXISTING, NOW, undefined)), "invalid_input");
});

test("candidates_return_handles_of_open_items_only", () => {
  const { vault } = newAccount("pk-candidates");
  const make = (n, caller, request = CREATE) =>
    passkeyCreate(vault, fill(16, n), 1, `Item ${n}`, request, caller, UV, NO_EXISTING, NOW, undefined);
  const a = make(0x61, CALLER);
  const b = make(0x62, CALLER, { ...CREATE, user_id: fill(8, 2), user_name: "bob" });
  const other = { origin: "https://other.com", top_origin_is_same: true };
  const c = make(0x63, other, { ...CREATE, rp_id: "other.com" });
  const plain = vault.encrypt_item(fill(16, 0x64), 1, LOGIN_DRAFT, undefined, NOW);
  const login = open(vault, fill(16, 0x64), plain);
  const sorted = (list) => [...list].sort((x, y) => x - y);
  const handles = (request, caller = CALLER) => vault.passkey_candidates(caller, request);

  // The passkeys of the RP ID, as plain numbers; a login without a passkey and a passkey of another site are not in it.
  const both = handles(GET);
  assert.ok(Array.isArray(both) && both.every((h) => typeof h === "number"));
  assert.deepEqual(sorted(both), sorted([a.handle, b.handle]));
  assert.ok(!both.includes(c.handle) && !both.includes(login));
  assert.deepEqual(handles({ ...GET, rp_id: null }), both, "no rp_id means the host of the origin");
  assert.deepEqual(handles({ ...GET, rp_id: undefined }), both);
  assert.deepEqual(handles({ ...GET, rp_id: "other.com" }, other), [c.handle]);

  // allowCredentials narrows by credential id; an id of another site gives nothing.
  assert.deepEqual(handles({ ...GET, allow: [a.response.id] }), [a.handle]);
  assert.equal(handles({ ...GET, allow: [a.response.id, b.response.id] }).length, 2);
  assert.deepEqual(handles({ ...GET, allow: [c.response.id] }), []);
  assert.deepEqual(handles({ ...GET, allow: [fill(32, 0x99)] }), []);

  // The RP ID is matched exactly: a sub-domain with no rp_id gets nothing, and the parent's passkeys are reached only by naming it.
  const sub = { origin: "https://login.example.com", top_origin_is_same: true };
  assert.deepEqual(handles({ ...GET, rp_id: null }, sub), []);
  assert.deepEqual(sorted(handles(GET, sub)), sorted([a.handle, b.handle]));
  // A trailing dot is the same site.
  assert.deepEqual(sorted(handles({ ...GET, rp_id: "example.com." })), sorted([a.handle, b.handle]));

  // A passkey that is made but not confirmed is not open, and one that is closed is gone.
  const waiting = vault.passkey_create(fill(16, 0x65), 1, "Waiting", { ...CREATE, user_id: fill(8, 3) }, CALLER, UV, NO_EXISTING, NOW, undefined);
  assert.deepEqual(sorted(handles(GET)), sorted([a.handle, b.handle]));
  vault.passkey_create_abort(waiting.pending);
  vault.close_item(b.handle);
  assert.deepEqual(handles(GET), [a.handle]);

  // A request the core refuses gives the error of passkey_get, and says nothing of the vault.
  assert.equal(code(() => handles(GET, { ...CALLER, top_origin_is_same: false })), "not_allowed");
  assert.equal(code(() => handles({ ...GET, rp_id: "com" })), "malformed_rp_id");
  assert.equal(code(() => handles({ ...GET, rp_id: "other.com" })), "malformed_rp_id");
  assert.equal(code(() => handles({ ...GET, challenge: new Uint8Array(2048) })), "too_large");
  assert.equal(code(() => handles({ ...GET, allow: Array.from({ length: 201 }, (_, i) => fill(32, i)) })), "too_large");
  // The whole request is checked first, as passkey_get checks it (the input of prf names a credential that is not allowed).
  const prfBad = { ...GET, prf: { eval_by_credential: [{ id: fill(32, 0x98), first: fill(4, 1) }] } };
  assert.equal(code(() => handles(prfBad)), code(() => vault.passkey_get(a.handle, prfBad, CALLER, UV)));
  assert.equal(code(() => handles({ ...GET, user_verification: "maybe" })), "invalid_input");
  assert.equal(code(() => handles({ ...GET, extra: 1 })), "invalid_input");
  assert.equal(code(() => handles(GET, { origin: "https://example.com" })), "invalid_input");
  const empty = newAccount("pk-candidates-empty").vault;
  for (const bad of [{ ...GET, rp_id: "com" }, { ...GET, challenge: new Uint8Array(2048) }]) {
    assert.equal(code(() => empty.passkey_candidates(CALLER, bad)), code(() => handles(bad)));
  }
  assert.deepEqual(empty.passkey_candidates(CALLER, GET), []);
  // A locked vault answers nothing.
  vault.lock();
  assert.equal(code(() => vault.passkey_candidates(CALLER, GET)), "vault_locked");
  assert.equal(code(() => vault.passkey_site(CALLER, null)), "vault_locked");
});

test("passkey_site_gives_the_site_the_chooser_shows", () => {
  const { vault } = newAccount("pk-site");
  assert.deepEqual(vault.passkey_site(CALLER, null), {
    origin: "https://example.com", host_unicode: "example.com", rp_id: "example.com", rp_id_unicode: "example.com",
  });
  assert.deepEqual(vault.passkey_site({ origin: "https://login.example.com.", top_origin_is_same: true }, "example.com."), {
    origin: "https://login.example.com", host_unicode: "login.example.com", rp_id: "example.com", rp_id_unicode: "example.com",
  });
  const idn = vault.passkey_site({ origin: "https://xn--bcher-kva.example", top_origin_is_same: true }, undefined);
  assert.equal(idn.rp_id, "xn--bcher-kva.example");
  assert.equal(idn.rp_id_unicode, "bücher.example");
  assert.equal(code(() => vault.passkey_site({ ...CALLER, top_origin_is_same: false }, null)), "not_allowed");
  assert.equal(code(() => vault.passkey_site(CALLER, "com")), "malformed_rp_id");
  assert.equal(code(() => vault.passkey_site(CALLER, "other.com")), "malformed_rp_id");
  assert.equal(code(() => vault.passkey_site(CALLER, "x".repeat(2000))), "too_large");
  assert.equal(code(() => vault.passkey_site({ ...CALLER, extra: 1 }, null)), "invalid_input");
});

test("the_new_response_fields_cross_the_binding", () => {
  const { vault } = newAccount("pk-fields");
  const plain = passkeyCreate(vault, fill(16, 0x66), 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  // The attachment and the transports are always there, as text; credProps only when the site asked for it.
  assert.equal(plain.response.authenticator_attachment, "platform");
  assert.deepEqual(plain.response.transports, ["hybrid", "internal"]);
  assert.ok(plain.response.transports.every((t) => typeof t === "string"));
  assert.equal(plain.response.cred_props, null);
  const asked = passkeyCreate(vault, fill(16, 0x67), 1, "Example", { ...CREATE, user_id: fill(8, 4), cred_props: true }, CALLER, UV, NO_EXISTING, NOW, undefined);
  assert.deepEqual(asked.response.cred_props, { rk: true });
  assert.equal(asked.response.authenticator_attachment, "platform");
  assert.deepEqual(asked.response.transports, ["hybrid", "internal"]);
  assert.equal(code(() => vault.passkey_create(fill(16, 0x68), 1, "x", { ...CREATE, cred_props: "yes" }, CALLER, UV, NO_EXISTING, NOW, undefined)), "invalid_input");
  // The answer of a get has the attachment too.
  const got = vault.passkey_get(asked.handle, GET, CALLER, UV);
  assert.equal(got.authenticator_attachment, "platform");
  assertSignature(asked, got);
  // The names the site gave are in the view of the item, as text.
  const view = vault.item_view(plain.handle);
  assert.equal(view.passkey.rp_name, "Example");
  assert.equal(view.passkey.user_display_name, "Alice");
  // A passkey without them shows null.
  const bare = vault.test_passkey_open("example.com", fill(32, 0x77));
  assert.equal(vault.item_view(bare).passkey.rp_name, null);
  assert.equal(vault.item_view(bare).passkey.user_display_name, null);
  // Names that an older body or an import holds are cleaned on the way out (bidi controls, separators, zero-width space, byte order mark).
  const dirty = vault.test_passkey_open(
    "example.com", fill(32, 0x78), "al‮ice ", "Ex‮moc.elgoog​", "⁦Al﻿ice⁩",
  );
  const shown = vault.item_view(dirty).passkey;
  assert.equal(shown.user_name, "alice");
  assert.equal(shown.rp_name, "Exmoc.elgoog");
  assert.equal(shown.user_display_name, "Alice");
  // A name that is nothing but refused characters is no name; the zero-width joiner of an emoji stays.
  const empty = vault.test_passkey_open("example.com", fill(32, 0x79), "⁦", "‮‬", "👩‍💻");
  assert.equal(vault.item_view(empty).passkey.rp_name, null);
  assert.equal(vault.item_view(empty).passkey.user_name, "");
  assert.equal(vault.item_view(empty).passkey.user_display_name, "👩‍💻");
});

test("item_view_still_hides_priv_and_seeds", () => {
  const { vault } = newAccount("pk-view-hides");
  const made = passkeyCreate(vault, fill(16, 0x69), 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const view = vault.item_view(made.handle);
  // Exactly the public side of the passkey, and nothing that signs.
  assert.deepEqual(Object.keys(view.passkey).sort(), [
    "created", "cred_id", "has_prf", "rp_id", "rp_name", "user_display_name", "user_handle", "user_name",
  ]);
  const secrets = ["scalar", "pkcs8", "seed_uv", "seed_nouv"].map((w) => vault.test_passkey_secret(made.handle, w));
  assert.ok(secrets.every((s) => s && s.length >= 32));
  const hexes = secrets.map((s) => Buffer.from(s).toString("hex"));
  const walk = (v) => (v instanceof Uint8Array ? [Buffer.from(v).toString("hex")] : v && typeof v === "object" ? Object.values(v).flatMap(walk) : []);
  const shown = [view, vault.passkey_candidates(CALLER, GET)].flatMap(walk).join(" ") + JSON.stringify(view);
  for (const hex of hexes) assert.ok(!shown.includes(hex), "a secret of the passkey is in what JavaScript gets");
});

test("a_passkey_is_released_only_after_the_item_is_confirmed_stored", () => {
  const { vault } = newAccount("pk-pending");
  const id = fill(16, 0x56);
  const made = vault.passkey_create(id, 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  // The call returns the sealed item and a handle, and nothing for the page.
  assert.deepEqual(Object.keys(made).sort(), ["item", "item_id", "pending"]);
  assert.equal(typeof made.pending, "number");
  assert.equal(made.response, undefined);
  // The item is not open yet: the binding holds nothing the server has not accepted.
  assert.equal(code(() => vault.item_view(made.pending)), "invalid_handle");
  // The answer for the page comes with the confirmation, once.
  const done = vault.passkey_create_confirm(made.pending);
  assert.equal(done.response.alg, -7);
  assert.equal(done.response.id.length > 0, true);
  assert.equal(vault.item_view(done.handle).passkey.rp_id, "example.com");
  assert.equal(code(() => vault.passkey_create_confirm(made.pending)), "invalid_handle", "nothing is kept after the confirmation");
  assert.equal(code(() => vault.passkey_create_abort(made.pending)), "invalid_handle");
  // The sealed item is the one the answer belongs to.
  const h = open(vault, id, made.item);
  assertSignature(done, vault.passkey_get(h, GET, CALLER, UV));
});

test("an_aborted_or_replaced_passkey_is_never_released", () => {
  const { vault } = newAccount("pk-abort");
  const id = fill(16, 0x57);
  const first = vault.passkey_create(id, 1, "A", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  vault.passkey_create_abort(first.pending);
  assert.equal(code(() => vault.passkey_create_confirm(first.pending)), "invalid_handle");
  // The next passkey replaces one that is waiting.
  const second = vault.passkey_create(id, 1, "B", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const third = vault.passkey_create(id, 1, "C", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  assert.notEqual(second.pending, third.pending);
  assert.equal(code(() => vault.passkey_create_confirm(second.pending)), "invalid_handle");
  assert.equal(vault.passkey_create_confirm(third.pending).response.alg, -7);
  // A failed call leaves nothing waiting.
  assert.equal(code(() => vault.passkey_create(id, 1, "D", { ...CREATE, extra: 1 }, CALLER, UV, NO_EXISTING, NOW, undefined)), "invalid_input");
  // Locking drops what waits.
  const waiting = vault.passkey_create(fill(16, 0x58), 1, "E", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  vault.lock();
  assert.equal(code(() => vault.passkey_create_confirm(waiting.pending)), "vault_locked");
});

test("a_passkey_added_to_an_open_item_is_confirmed_only_if_the_item_is_unchanged", () => {
  const { vault } = newAccount("pk-attach");
  const id = fill(16, 0x59);
  const first = vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, id, first);
  const made = vault.passkey_create(id, 2, "x", CREATE, CALLER, UV, NO_EXISTING, NOW + 1, h);
  // Until the confirmation the open item has no passkey.
  assert.equal(vault.item_view(h).passkey, null);
  // The item is edited in the meantime: the sealed item is out of date.
  vault.encrypt_item(id, 2, { name: "Edited" }, h, NOW + 2);
  assert.equal(code(() => vault.passkey_create_confirm(made.pending)), "invalid_state");
  assert.equal(vault.item_view(h).passkey, null);
  vault.passkey_create_abort(made.pending);
  // Without an edit it is applied to the same handle.
  const again = vault.passkey_create(id, 3, "x", CREATE, CALLER, UV, NO_EXISTING, NOW + 3, h);
  const done = vault.passkey_create_confirm(again.pending);
  assert.equal(done.handle, h);
  assert.equal(vault.item_view(h).passkey.rp_id, "example.com");
  assert.equal(vault.item_view(h).name, "Edited");
  // The item was closed before the confirmation: invalid_handle.
  const other = fill(16, 0x5a);
  const oh = open(vault, other, vault.encrypt_item(other, 1, LOGIN_DRAFT, undefined, NOW));
  const pending = vault.passkey_create(other, 2, "x", CREATE, CALLER, UV, NO_EXISTING, NOW + 4, oh);
  vault.close_item(oh);
  assert.equal(code(() => vault.passkey_create_confirm(pending.pending)), "invalid_handle");
});

test("existing_must_be_given_and_the_open_passkeys_are_always_checked", () => {
  const { vault } = newAccount("pk-existing");
  const id = fill(16, 0x5b);
  // Nothing, an empty array, or something that is not a list is not "none".
  for (const bad of [undefined, null, [], {}, "none", "", 5]) {
    assert.equal(code(() => vault.passkey_create(id, 1, "E", CREATE, CALLER, UV, bad, NOW, undefined)), "invalid_input", String(bad));
  }
  // The passkeys of the open items count even when the caller says "none".
  const made = passkeyCreate(vault, id, 1, "E", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const again = { ...CREATE, exclude: [made.response.id] };
  assert.equal(
    code(() => vault.passkey_create(fill(16, 0x5c), 1, "E", again, CALLER, UV, NO_EXISTING, NOW, undefined)),
    "invalid_state",
  );
  // Another site is not excluded by it.
  const other = { ...CREATE, rp_id: "other.com", exclude: [made.response.id] };
  const ok = vault.passkey_create(fill(16, 0x5d), 1, "E", other, { origin: "https://other.com", top_origin_is_same: true }, UV, NO_EXISTING, NOW, undefined);
  vault.passkey_create_abort(ok.pending);
  // A listed passkey that the vault does not have open is checked too.
  const listed = [{ rp_id: "example.com", id: fill(24, 0x77) }];
  assert.equal(
    code(() => vault.passkey_create(fill(16, 0x5e), 1, "E", { ...CREATE, exclude: [fill(24, 0x77)] }, CALLER, UV, listed, NOW, undefined)),
    "invalid_state",
  );
  assert.equal(
    code(() => vault.passkey_create(fill(16, 0x5e), 1, "E", { ...CREATE, exclude: [fill(24, 0x77)] }, CALLER, UV, [{ rp_id: "example.com", id: 5 }], NOW, undefined)),
    "invalid_input",
  );
});

test("a_passkey_of_the_vault_cannot_become_an_unlock_method", () => {
  const { vault } = newAccount("pk-circular");
  const id = fill(16, 0x5f);
  const made = passkeyCreate(vault, id, 1, "E", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const credId = made.response.id;
  const prf = () => fill(32, 0x33);
  const wrap = (cred, aaguid, stored) => vault.wrap_prf(cred, fill(32, 0x55), prf(), fill(16, 0x76), 1, aaguid, stored);
  const ferret = wasm.ferret_aaguid();
  assert.equal(ferret.length, 16);
  // Ferret's own authenticator.
  assert.equal(code(() => wrap(fill(24, 0x44), ferret, "no_stored_passkeys")), "invalid_state");
  // A credential id of an open passkey, whatever the AAGUID says.
  assert.equal(code(() => wrap(credId, fill(16, 0xaa), "no_stored_passkeys")), "invalid_state");
  // A credential id that only the list knows (an item that is not open).
  assert.equal(code(() => wrap(fill(24, 0x44), fill(16, 0xaa), [fill(24, 0x44)])), "invalid_state");
  assert.equal(code(() => wrap(fill(24, 0x44), fill(16, 0xaa), [new Uint8Array([1]), fill(24, 0x44)])), "invalid_state");
  // The list and the AAGUID are required, and typed.
  assert.equal(code(() => wrap(fill(24, 0x44), fill(16, 0xaa), undefined)), "invalid_input");
  assert.equal(code(() => wrap(fill(24, 0x44), fill(16, 0xaa), "none")), "invalid_input");
  assert.equal(code(() => wrap(fill(24, 0x44), fill(16, 0xaa), [])), "invalid_input", "an empty list is not the marker for none");
  assert.equal(code(() => wrap(fill(24, 0x44), fill(15, 0xaa), "no_stored_passkeys")), "invalid_input");
  // Another authenticator, a credential the vault does not hold: fine. So is
  // the all-zero AAGUID that platform authenticators report.
  assert.equal(wrap(fill(24, 0x44), fill(16, 0xaa), [fill(24, 0x45)]).method.type, "prf");
  assert.equal(wrap(fill(24, 0x46), new Uint8Array(16), "no_stored_passkeys").method.type, "prf");
});

test("item_handles_of_an_earlier_session_do_not_name_another_item", () => {
  const account = newAccount("handles");
  const { vault, server, created, record } = account;
  const id = fill(16, 0x41);
  const sealed = vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW);
  const h1 = open(vault, id, sealed);
  const sk = vault.reveal_secret_key_code();
  const second = signIn(server, record, PASSWORD, sk, pinned(created.pinned), created.wraps[0]).vault;
  // The stale handle is not open in the new session.
  assert.equal(code(() => second.item_view(h1)), "invalid_handle");
  assert.equal(code(() => second.reveal_item_notes(h1)), "invalid_handle");
  assert.equal(code(() => second.close_item(h1)), "invalid_handle");
  // The new session numbers from its own start, and counts up from there.
  const a = open(second, id, sealed);
  const b = open(second, id, sealed);
  assert.equal(b, (a + 1) % 2 ** 32);
  assert.notEqual(a, h1);
  assert.equal(Number.isInteger(a) && a >= 0 && a < 2 ** 32, true);
});

// ----------------------------------------------------- sign-in and flows

test("the_pin_state_is_always_required", () => {
  const { server, created, record } = newAccount("pin-required");
  const job = new wasm.UnlockJob();
  const ke1 = job.login_start(enc.encode(PASSWORD), created.vault.reveal_secret_key_code());
  const ke2 = server.login_start(record, IDS.account_id, ke1);
  for (const bad of [undefined, null, {}, { kind: "none" }, { kind: "pinned" }, { kind: "first_use", record: created.pinned }, "pinned"]) {
    assert.equal(code(() => job.login_finish(ke2, 1, bad)), "invalid_input", JSON.stringify(bad));
  }
  // A login that failed on the pin state left no state to continue with.
  assert.equal(code(() => job.unlock_password(URL_, CTX, created.wraps[0], pinned(created.pinned))), "invalid_input");
  // The other unlocks take it too.
  const job2 = new wasm.UnlockJob();
  assert.equal(code(() => job2.pin_unlock(enc.encode("123456"), undefined, created.wraps[0], PIN_RULE)), "invalid_input");
  assert.equal(code(() => job2.unlock_recovery(URL_, CTX, "FFR1-", created.wraps[1], undefined)), "invalid_input");
  assert.equal(code(() => job2.recover(URL_, CTX, "x", created.wraps[1], created.manifest, undefined, null)), "invalid_input");
});

test("sign_in_checks_the_pins_and_returns_the_record", () => {
  const { server, created, record } = newAccount("sign-in");
  const sk = created.vault.reveal_secret_key_code();
  // A device with the record.
  const out = signIn(server, record, PASSWORD, sk, pinned(created.pinned), created.wraps[0]);
  assert.equal(out.vault.context().vk_epoch, 1);
  assert.deepEqual(out.vault.auth_public_key(), created.pk_a);
  assert.deepEqual(out.pinned.server_public_key, created.pinned.server_public_key);
  // A new device: trust on first use; the key is pinned from the login.
  const fresh = signIn(server, record, PASSWORD, sk, firstUse(true), created.wraps[0]);
  assert.deepEqual(fresh.pinned.server_public_key, server.public_key());
  assert.equal(fresh.pinned.sk_bit, true);
  assert.deepEqual(fresh.pinned.kek_generation_max.map((f) => [f.type, f.generation]), [["password", 1]]);
  // The recovery floor is added from the manifest.
  const seeded = fresh.vault.seed_pinned(fresh.pinned, created.manifest);
  assert.deepEqual(seeded.kek_generation_max.map((f) => f.type).sort(), ["password", "recovery"]);
  // The SK bit is the user's input: a pinned account with a secret key
  // refuses a sign-in without one, before Argon2 runs.
  const job = new wasm.UnlockJob();
  const ke1 = job.login_start(enc.encode(PASSWORD), null);
  const ke2 = server.login_start(record, IDS.account_id, ke1);
  assert.equal(code(() => job.login_finish(ke2, 1, pinned(created.pinned))), "pinned_sk_bit");
  // A wrong password is decrypt, a wrong secret key too.
  const bad = new wasm.UnlockJob();
  const ke1b = bad.login_start(enc.encode("another password!!"), sk);
  const ke2b = server.login_start(record, IDS.account_id, ke1b);
  assert.equal(code(() => bad.login_finish(ke2b, 1, pinned(created.pinned))), "decrypt");
  // An unknown KSF profile is refused before anything else.
  const job3 = new wasm.UnlockJob();
  const ke1c = job3.login_start(enc.encode(PASSWORD), sk);
  const ke2c = server.login_start(record, IDS.account_id, ke1c);
  assert.equal(code(() => job3.login_finish(ke2c, 2, pinned(created.pinned))), "kdf_profile_unknown");
  // A record for another server key is a hard error.
  const other = structuredClone(created.pinned);
  other.server_public_key = fill(32, 7);
  const job4 = new wasm.UnlockJob();
  const ke1d = job4.login_start(enc.encode(PASSWORD), sk);
  const ke2d = server.login_start(record, IDS.account_id, ke1d);
  assert.ok(["pinned_server_key", "decrypt"].includes(code(() => job4.login_finish(ke2d, 1, pinned(other)))));
});

test("recovery_key_and_secret_key_confirmation_at_setup", () => {
  const { created, vault } = newAccount("confirm");
  const rk = vault.reveal_recovery_code();
  const sk = vault.reveal_secret_key_code();
  assert.match(rk, /^FFR1-/);
  assert.match(sk, /^FFS1-/);
  // The sheet carries the QR payload; the host is for the user to confirm.
  const sheet = vault.reveal_emergency_sheet(URL_, "alice@example.com");
  assert.equal(sheet.access.secret_key_code, sk);
  assert.equal(sheet.recovery_key_code, rk);
  const qr = wasm.setup_qr_parse(sheet.access.qr_payload);
  assert.equal(qr.host, "ferret.example");
  assert.equal(qr.scheme, "https");
  assert.equal(qr.port, null);
  assert.equal(qr.sk_bit, true);
  assert.deepEqual(qr.server_public_key, created.server_public_key);
  // A typo is checksum; another valid key is decrypt; neither confirms.
  const typo = rk.slice(0, -1) + (rk.endsWith("0") ? "1" : "0");
  assert.equal(code(() => vault.verify_recovery_setup(typo, created.wraps[1])), "checksum");
  assert.equal(code(() => vault.verify_secret_key_entry(sk.slice(0, -1) + (sk.endsWith("0") ? "1" : "0"))), "checksum");
  const other = newAccount("confirm-2").vault;
  assert.equal(code(() => vault.verify_recovery_setup(other.reveal_recovery_code(), created.wraps[1])), "decrypt");
  assert.equal(vault.reveal_recovery_code(), rk, "still there after the failures");
  // The recovery key typed back is not the end: the secret key is still held.
  vault.verify_recovery_setup(rk, created.wraps[1]);
  assert.equal(vault.reveal_secret_key_code(), sk);
  // When every key the setup holds has been typed back, they are gone.
  vault.verify_secret_key_entry(sk);
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input");
  assert.equal(code(() => vault.reveal_secret_key_code()), "invalid_input");
  assert.equal(code(() => vault.reveal_emergency_sheet(URL_, "a@example.com")), "invalid_input");
  // clear_setup_secrets stays for a client that does not ask for the typing.
  const again = newAccount("confirm-3").vault;
  again.clear_setup_secrets();
  assert.equal(code(() => again.reveal_recovery_code()), "invalid_input");
});

test("the_host_shown_is_the_host_a_browser_connects_to", () => {
  const key = fill(32, 1);
  const parse = (url) => wasm.setup_qr_parse(wasm.setup_qr_build(url, IDS.account_id, 1, false, key));
  const BS = String.fromCharCode(92);
  // A backslash, user information and a percent escape cannot be written, so
  // they cannot be confirmed as the wrong host.
  for (const bad of [
    `https://evil.example${BS}@good.example/`,
    "https://good.example@evil.example/",
    "https://a.example%2F@b.example",
    "http://vault.example",
  ]) {
    assert.equal(code(() => wasm.setup_qr_build(bad, IDS.account_id, 1, false, key)), "malformed_setup_qr", bad);
  }
  // And a payload that was made by something else is refused on reading.
  const good = wasm.setup_qr_build("https://vault.example", IDS.account_id, 1, false, key);
  for (const host of ["good.example%40evil.example", `evil.example%5C%40good.example`]) {
    assert.equal(code(() => wasm.setup_qr_parse(good.replace("vault.example", host))), "malformed_setup_qr", host);
  }
  const mixed = parse("https://Vault.EXAMPLE:8443/Path");
  assert.deepEqual([mixed.scheme, mixed.host, mixed.port], ["https", "vault.example", 8443]);
  assert.equal(mixed.server_url, "https://Vault.EXAMPLE:8443/Path", "the address is kept as written");
  const lan = parse("http://192.0.2.26:3001");
  assert.deepEqual([lan.scheme, lan.host, lan.port], ["http", "192.0.2.26", 3001]);
  assert.equal(parse("https://[2001:DB8::1]:8443/x").host, "[2001:db8::1]");
});

test("change_password_returns_the_new_pinned_record", () => {
  const acct = newAccount("change");
  const { server, created, vault } = acct;
  const sk = vault.reveal_secret_key_code();
  const job = new wasm.UnlockJob();
  const request = job.register_start(enc.encode(PASSWORD_2), { kind: "code", code: sk });
  const registration = job.register_finish(server.register_response(IDS.account_id, request), 1);
  const changed = job.change_password(vault, created.pinned, created.wraps[0], created.manifest);
  assert.equal(changed.wrap.kek_generation, 2);
  assert.equal(changed.manifest.rev, 2);
  assert.equal(changed.pinned.kek_generation_max.find((f) => f.type === "password").generation, 2);
  assert.equal(changed.pinned.kek_generation_max.find((f) => f.type === "recovery").generation, 1);
  assert.deepEqual(changed.server_public_key, registration.server_public_key);
  // The proof of the request is made by the vault.
  assert.equal(vault.auth_sign("unlock-method.password.put", fill(32, 1), enc.encode("body")).length, 64);
  assert.equal(code(() => vault.auth_sign("recover", fill(32, 1), new Uint8Array())), "unsupported");
  assert.equal(code(() => vault.auth_sign("nonsense", fill(32, 1), new Uint8Array())), "invalid_input");
  // The new password signs in with the new wrap under the new record; the old
  // wrap is refused as a rollback.
  const next = signIn(server, changed.registration_record, PASSWORD_2, sk, pinned(changed.pinned), changed.wrap);
  assert.deepEqual(next.vault.auth_public_key(), created.pk_a);
  assert.equal(
    code(() => signIn(server, changed.registration_record, PASSWORD_2, sk, pinned(changed.pinned), created.wraps[0])),
    "pinned_kek_generation",
  );
  // A registration that a server with another key made is refused.
  const imposter = new wasm.TestServer(enc.encode("imposter"));
  const job2 = new wasm.UnlockJob();
  const request2 = job2.register_start(enc.encode(PASSWORD_2), { kind: "code", code: sk });
  job2.register_finish(imposter.register_response(IDS.account_id, request2), 1);
  assert.equal(
    code(() => job2.change_password(vault, created.pinned, created.wraps[0], created.manifest)),
    "pinned_server_key",
  );
  // Dropping the secret key is refused.
  const job3 = new wasm.UnlockJob();
  const request3 = job3.register_start(enc.encode(PASSWORD_2), { kind: "none" });
  job3.register_finish(server.register_response(IDS.account_id, request3), 1);
  assert.equal(
    code(() => job3.change_password(vault, created.pinned, created.wraps[0], created.manifest)),
    "pinned_sk_bit",
  );
});

test("recovery_compares_the_qr_server_key_inside_wasm", () => {
  const { server, created, vault } = newAccount("recover");
  const rk = vault.reveal_recovery_code();
  const sk = vault.reveal_secret_key_code();
  // The text of a scanned QR code for this account.
  const qrOf = (key, url = URL_, account = IDS.account_id) => wasm.setup_qr_build(url, account, 1, true, key);
  const recoverWith = (pin, qr, text = rk) => {
    const job = new wasm.UnlockJob();
    const request = job.register_start(enc.encode(PASSWORD_2), { kind: "code", code: sk });
    job.register_finish(server.register_response(IDS.account_id, request), 1);
    return { job, call: () => job.recover(URL_, CTX, text, created.wraps[1], created.manifest, pin, qr) };
  };

  // A new device needs the value of the scanned QR code.
  assert.equal(code(() => recoverWith(firstUse(true), null).call()), "invalid_input");
  assert.equal(code(() => recoverWith(firstUse(true), undefined).call()), "invalid_input");
  // A different key is a hard error and nothing is returned.
  const wrong = created.server_public_key.slice();
  wrong[0] ^= 1;
  assert.equal(code(() => recoverWith(firstUse(true), qrOf(wrong)).call()), "pinned_server_key");
  // So is a QR code for another address (the record would pin that one) or
  // another account.
  assert.equal(code(() => recoverWith(firstUse(true), qrOf(created.server_public_key, "https://other.example")).call()), "pinned_server_url");
  assert.equal(code(() => recoverWith(firstUse(true), qrOf(created.server_public_key, URL_, fill(16, 0x99))).call()), "pinned_account_id");
  assert.equal(code(() => recoverWith(firstUse(true), "not a qr code").call()), "malformed_setup_qr");
  // The sheet's secret key bit must be the one of the new password input and
  // the answer given.
  const noSk = wasm.setup_qr_build(URL_, IDS.account_id, 1, false, created.server_public_key);
  assert.equal(code(() => recoverWith(firstUse(false), noSk).call()), "pinned_sk_bit");
  assert.equal(code(() => recoverWith(firstUse(false), qrOf(created.server_public_key)).call()), "pinned_sk_bit");
  // A typo in the code is checksum, a wrong key decrypt.
  assert.equal(code(() => recoverWith(firstUse(true), qrOf(created.server_public_key), rk.slice(0, -1) + (rk.endsWith("0") ? "1" : "0")).call()), "checksum");
  // The right one works, and returns the record to store.
  const { job, call } = recoverWith(firstUse(true), qrOf(created.server_public_key));
  const out = call();
  assert.equal(out.sk_bit, true);
  assert.equal(out.password_wrap.kek_generation, 2);
  assert.equal(out.recovery_wrap.kek_generation, 2);
  // Both wraps keep the ids the server stores them under.
  assert.deepEqual(out.password_wrap.method_id, created.wraps[0].method_id);
  assert.deepEqual(out.recovery_wrap.method_id, created.wraps[1].method_id);
  assert.deepEqual(out.pinned.server_public_key, created.server_public_key);
  assert.equal(out.pinned.server_url, URL_);
  assert.deepEqual(out.pinned.kek_generation_max.map((f) => f.generation), [2, 2]);
  // The vault is the same, and the new recovery key is the one to show.
  assert.deepEqual(out.vault.auth_public_key(), created.pk_a);
  const newRk = out.vault.reveal_recovery_code();
  assert.notEqual(newRk, rk);
  out.vault.verify_recovery_setup(newRk, out.recovery_wrap);
  assert.equal(code(() => out.vault.reveal_recovery_code()), "invalid_input", "typed back, so gone");
  // The proof is made with the old recovery key, then it is wiped.
  assert.equal(job.recover_sign(fill(32, 2), enc.encode("request")).length, 64);
  job.recover_done();
  assert.equal(code(() => job.recover_sign(fill(32, 2), new Uint8Array())), "invalid_input");
  // The new record unlocks with the new password wrap.
  const next = signIn(server, out.registration_record, PASSWORD_2, sk, pinned(out.pinned), out.password_wrap);
  assert.deepEqual(next.vault.auth_public_key(), created.pk_a);
  // The new recovery key opens the new recovery wrap, which a renewal then
  // replaces under the same id.
  const again = new wasm.UnlockJob();
  const reopened = again.unlock_recovery(URL_, CTX, newRk, out.recovery_wrap, pinned(out.pinned, { server_public_key: out.pinned.server_public_key }));
  assert.deepEqual(reopened.vault.auth_public_key(), created.pk_a);
  const renewed = out.vault.renew_recovery(out.pinned, out.recovery_wrap, out.manifest);
  assert.deepEqual(renewed.wrap.method_id, created.wraps[1].method_id);
  assert.equal(renewed.wrap.kek_generation, 3);

  // A device with the record compares with it, and gets the raised floors.
  const known = recoverWith(pinned(created.pinned), null).call();
  assert.deepEqual(known.pinned.kek_generation_max.map((f) => f.generation), [2, 2]);
  const other = structuredClone(created.pinned);
  other.server_public_key = fill(32, 5);
  assert.equal(code(() => recoverWith(pinned(other), null).call()), "pinned_server_key");
  // A QR value that differs is refused on a pinned device too.
  assert.equal(code(() => recoverWith(pinned(created.pinned), qrOf(wrong)).call()), "pinned_server_key");
});

test("a_rekey_is_signed_by_the_old_vault_and_put_into_force_after", () => {
  const { server, created, vault } = newAccount("rekey");
  const sk = vault.reveal_secret_key_code();
  const idA = fill(16, 0x61);
  const item = vault.encrypt_item(idA, 1, LOGIN_DRAFT, undefined, NOW);
  // A checkpoint of the state: the manifest row and the item.
  const sha = (b) => new Uint8Array(createHash("sha256").update(Buffer.from(b)).digest());
  const tomb = vault.make_tombstone(fill(16, 0x62), 4);
  assert.equal(tomb.tomb.length, 40);
  const checkpoint = vault.make_checkpoint(7, [
    { item_id: new Uint8Array(16), rev: created.manifest.rev, hash: sha(created.manifest.envelope) },
    { item_id: idA, rev: 1, hash: sha(item.envelope) },
    { item_id: fill(16, 0x62), rev: 4, hash: null },
  ]);
  const memory = vault.verify_checkpoint(
    checkpoint,
    [
      { item_id: new Uint8Array(16), rev: created.manifest.rev, state: "live", envelope: created.manifest.envelope, tag: created.manifest.tag },
      { item_id: idA, rev: 1, state: "live", envelope: item.envelope, tag: item.tag },
      { item_id: fill(16, 0x62), rev: 4, state: "deleted", tomb: tomb.tomb },
    ],
    7,
    wasm.sync_memory_new(),
  );

  // A sign-in for KEK_pw.
  const job = new wasm.UnlockJob();
  const ke1 = job.login_start(enc.encode(PASSWORD), sk);
  const ke2 = server.login_start(created.registration_record, IDS.account_id, ke1);
  job.login_finish(ke2, 1, pinned(created.pinned));
  const plan = job.rekey(
    vault,
    {
      base_seq: 7,
      old_checkpoint: checkpoint,
      old_manifest: created.manifest,
      items: [row(idA, item)],
      tombstones: [{ item_id: fill(16, 0x62), rev: 4, tomb: tomb.tomb }],
      password_method_id: IDS.password_method_id,
      recovery_method_id: fill(16, 0x74),
      user_keys: null,
      sharing_record: null,
    },
    created.pinned,
    memory,
  );
  assert.equal(plan.vk_epoch, 2);
  assert.deepEqual(plan.sync_memory, memory, "the rekey was based on the state the memory already holds");
  assert.equal(plan.items[0].rev, 2);
  assert.equal(plan.pinned.vk_epoch_max, 2);
  assert.deepEqual(plan.pinned.pk_a, plan.pk_a);
  assert.notDeepEqual(plan.pk_a, created.pk_a);
  // The old vault still is the vault and signs the request.
  assert.equal(vault.context().vk_epoch, 1);
  assert.equal(vault.auth_sign("rekey", fill(32, 4), enc.encode("rekey body")).length, 64);
  const oldRecovery = vault.reveal_recovery_code();
  vault.rekey_commit();
  assert.equal(vault.context().vk_epoch, 2);
  assert.deepEqual(vault.auth_public_key(), plan.pk_a);
  assert.notEqual(vault.reveal_recovery_code(), oldRecovery);
  // The item under the new keys opens; the old envelope does not.
  const h = vault.open_item(idA, plan.items[0].rev, plan.items[0].envelope, plan.items[0].tag);
  assert.equal(vault.reveal_item_field(h, 1), "hunter2-secret");
  assert.equal(code(() => vault.open_item(idA, 1, item.envelope, item.tag)), "decrypt");
  assert.equal(code(() => vault.rekey_commit()), "invalid_input", "nothing pending");
});

test("the_wasm_binding_makes_only_profile_1_pin_wraps", () => {
  const { vault, created } = newAccount("pin-profile");
  const made = vault.wrap_pin(enc.encode("123456"), fill(16, 0x75), PIN_RULE);
  assert.equal(made.profile, 1);
  assert.equal(made.device_salt.length, 16);
  assert.equal(made.wrap.length, 104);
  // The device-secret argument is gone: the arguments are the PIN, the id and the rule.
  assert.equal(wasm.Vault.prototype.wrap_pin.length, 3);
  assert.equal(wasm.UnlockJob.prototype.pin_unlock.length, 4);
  const pinWrap = pinWrapOf(made);
  // A mobile wrap is neither read nor opened by the binding: it has no place in the shape.
  const mobile = { ...pinWrap, type: "pin_mobile", method: { type: "pin_mobile", device_salt: pinWrap.device_salt } };
  assert.equal(code(() => new wasm.UnlockJob().pin_unlock(enc.encode("123456"), created.pinned, mobile, PIN_RULE)), "invalid_input");
  // An unknown or missing PIN profile is refused before Argon2id.
  for (const profile of [0, 2, 255, undefined]) {
    const odd = { ...pinWrap, profile };
    const c = code(() => new wasm.UnlockJob().pin_unlock(enc.encode("123456"), created.pinned, odd, PIN_RULE));
    assert.ok(["kdf_profile_unknown", "invalid_input"].includes(c), `${profile}: ${c}`);
  }
  // A PIN below the floor of four is refused when the wrap is made, whatever the rule says.
  const lax = { allowed: true, after_restart: true, min_length: 1 };
  assert.equal(code(() => vault.wrap_pin(enc.encode("123"), fill(16, 0x75), lax)), "input_too_short");
});

test("pin_and_passkey_unlock_go_through_the_same_checks", () => {
  const { vault, created } = newAccount("pin-prf");
  // PIN: Argon2id runs in this worker, the record is required.
  const made = vault.wrap_pin(enc.encode("123456"), fill(16, 0x75), PIN_RULE);
  const pinWrap = pinWrapOf(made);
  assert.equal(made.wrap.length, 104);
  const job = new wasm.UnlockJob();
  const out = job.pin_unlock(enc.encode("123456"), created.pinned, pinWrap, PIN_RULE);
  assert.deepEqual(out.vault.auth_public_key(), created.pk_a);
  assert.equal(code(() => new wasm.UnlockJob().pin_unlock(enc.encode("654321"), created.pinned, pinWrap, PIN_RULE)), "decrypt");
  assert.equal(code(() => new wasm.UnlockJob().pin_unlock(enc.encode("12	456"), created.pinned, pinWrap, PIN_RULE)), "input_forbidden_character");
  // Passkey (PRF): the 32 bytes the authenticator gave.
  const prf = fill(32, 0x33);
  const prfWrap = vault.wrap_prf(fill(24, 0x44), fill(32, 0x55), prf.slice(), fill(16, 0x76), 1, fill(16, 0xaa), "no_stored_passkeys");
  assert.equal(prfWrap.wrap.length, 72);
  const withKey = pinned(created.pinned, { server_public_key: created.pinned.server_public_key });
  const viaPrf = new wasm.UnlockJob().unlock_prf(URL_, CTX, prf.slice(), prfWrap, withKey);
  assert.deepEqual(viaPrf.vault.auth_public_key(), created.pk_a);
  assert.ok(viaPrf.pinned.kek_generation_max.some((f) => f.type === "prf"));
  assert.equal(code(() => new wasm.UnlockJob().unlock_prf(URL_, CTX, prf.slice(), prfWrap, pinned(created.pinned))), "pinned_server_key");
  assert.equal(code(() => new wasm.UnlockJob().unlock_prf(URL_, CTX, fill(31, 0), prfWrap, withKey)), "input_too_short");
  assert.equal(code(() => new wasm.UnlockJob().unlock_prf(URL_, CTX, fill(32, 0x34), prfWrap, withKey)), "decrypt");
  // Recovery key unlock, first use: the SK bit is the user's answer.
  const rk = vault.reveal_recovery_code();
  // On a new device the scanned sheet is required and binds the address, the
  // account, the secret key bit and the server key.
  const sheetQr = (key = created.server_public_key, url = URL_, sk = true, account = IDS.account_id) =>
    wasm.setup_qr_build(url, account, 1, sk, key);
  const unlockRecovery = (pin, qr) => new wasm.UnlockJob().unlock_recovery(URL_, CTX, rk, created.wraps[1], pin, qr);
  const rec = unlockRecovery(firstUse(true), sheetQr());
  assert.equal(rec.pinned.sk_bit, true);
  assert.deepEqual(rec.pinned.server_public_key, created.server_public_key, "the record pins the sheet's key");
  assert.equal(rec.pinned.server_url, URL_);
  assert.equal(code(() => unlockRecovery(firstUse(true), null)), "invalid_input");
  assert.equal(unlockRecovery({ kind: "first_use" }, sheetQr()).pinned.sk_bit, true, "the bit comes from the sheet");
  assert.equal(code(() => unlockRecovery(firstUse(true), sheetQr(created.server_public_key, "https://other.example"))), "pinned_server_url");
  assert.equal(code(() => unlockRecovery(firstUse(true), sheetQr(created.server_public_key, URL_, true, fill(16, 9)))), "pinned_account_id");
  assert.equal(code(() => unlockRecovery(firstUse(false), sheetQr())), "pinned_sk_bit");
  assert.equal(code(() => unlockRecovery(firstUse(true, { server_public_key: fill(32, 1) }), sheetQr())), "pinned_server_key");
  // A passkey unlock needs the record of the device: there is no first-use path.
  assert.equal(code(() => new wasm.UnlockJob().unlock_prf(URL_, CTX, prf.slice(), prfWrap, firstUse(true))), "invalid_input");
  // A pinned device may bring the sheet; a key that is not the record's is refused.
  unlockRecovery(pinned(created.pinned, { server_public_key: created.pinned.server_public_key }), sheetQr());
  assert.equal(code(() => unlockRecovery(pinned(created.pinned, { server_public_key: created.pinned.server_public_key }), sheetQr(fill(32, 2)))), "pinned_server_key");
});

// ----------------------------------------------------- export and import

test("export_and_import_split_the_slow_step_into_the_job_worker", () => {
  const { vault } = newAccount("export");
  const ids = [fill(16, 0x41), fill(16, 0x42)];
  const rows = [
    row(ids[0], vault.encrypt_item(ids[0], 1, LOGIN_DRAFT, undefined, NOW)),
    row(ids[1], vault.encrypt_item(ids[1], 1, { item_type: "note", name: "Second", notes: "n" }, undefined, NOW)),
  ];
  const kdf = { m_kib: 65536, t: 3, p: 1 };
  const started = vault.test_export_begin(rows, NOW, kdf);
  assert.equal(started.salt.length, 16);
  assert.deepEqual(started.kdf, kdf);
  const exportPassword = "export password for tests";
  // The master password is required when a file is written, and the export
  // password may not equal it.
  assert.equal(code(() => wasm.argon2_export_key(enc.encode(exportPassword), started.salt, started.kdf, "write", null)), "invalid_input");
  assert.equal(code(() => wasm.argon2_export_key(enc.encode(PASSWORD), started.salt, started.kdf, "write", enc.encode(PASSWORD))), "input_same_as_master_password");
  assert.equal(code(() => wasm.argon2_export_key(enc.encode("short"), started.salt, started.kdf, "write", enc.encode(PASSWORD))), "input_too_short");
  assert.equal(code(() => wasm.argon2_export_key(enc.encode(exportPassword), started.salt, { m_kib: 1024, t: 3, p: 1 }, "write", enc.encode(PASSWORD))), "kdf_out_of_range");
  assert.equal(code(() => wasm.argon2_export_key(enc.encode(exportPassword), started.salt, started.kdf, "other", null)), "invalid_input");
  const wrapKey = wasm.argon2_export_key(enc.encode(exportPassword), started.salt, started.kdf, "write", enc.encode(PASSWORD));
  assert.equal(wrapKey.length, 32);
  const file = vault.export_finish(wrapKey.slice());
  assert.equal(code(() => vault.export_finish(wrapKey.slice())), "invalid_input", "one finish per begin");

  // Import: the header first, then the slow step, then the items stay in WASM.
  const header = wasm.import_header(file);
  assert.deepEqual(header.salt, started.salt);
  assert.deepEqual(header.kdf, kdf);
  assert.equal(header.created_at, NOW);
  const key = wasm.argon2_export_key(enc.encode(exportPassword), header.salt, header.kdf, "open", null);
  assert.deepEqual(key, wrapKey);
  const opened = vault.import_open(file, key.slice());
  assert.equal(opened.count, 2);
  const names = [0, 1].map((i) => vault.import_view(i).view.name).sort();
  assert.deepEqual(names, ["Example", "Second"]);
  const view = vault.import_view(0);
  assert.ok(!JSON.stringify(view).includes("hunter2-secret"));
  const index = vault.import_view(0).view.name === "Example" ? 0 : 1;
  const sealed = vault.import_seal(index, fill(16, 0x91), 1);
  const h = open(vault, fill(16, 0x91), sealed);
  assert.equal(vault.reveal_item_field(h, 1), "hunter2-secret");
  vault.import_close();
  assert.equal(code(() => vault.import_view(0)), "invalid_input");
  // A wrong password and a changed byte are decrypt.
  const wrong = wasm.argon2_export_key(enc.encode("another export password"), header.salt, header.kdf, "open", null);
  assert.equal(code(() => vault.import_open(file, wrong)), "decrypt");
  const damaged = file.slice();
  damaged[damaged.length - 1] ^= 1;
  assert.equal(code(() => vault.import_open(damaged, key.slice())), "decrypt");
  assert.equal(code(() => wasm.import_header(new Uint8Array(10))), "malformed_export_header");
});

test("export_begin_refuses_kdf_parameters_below_the_default", () => {
  const account = newAccount("export-floor");
  const { vault } = account;
  const id = fill(16, 0x41);
  const rows = [row(id, vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW))];
  for (const kdf of [
    { m_kib: 65536, t: 3, p: 1 },
    { m_kib: 262144, t: 2, p: 1 },
    { m_kib: 131072, t: 9, p: 1 },
    { m_kib: 262143, t: 3, p: 1 },
  ]) {
    assert.equal(code(() => vault.export_begin(rows, NOW, kdf, reauthToken(account))), "kdf_out_of_range", JSON.stringify(kdf));
  }
  // The default (256 MiB, 3 passes) and anything stronger is fine; only the
  // draft is made here, no Argon2id runs.
  assert.deepEqual(vault.export_begin(rows, NOW, undefined, reauthToken(account)).kdf, { m_kib: 262144, t: 3, p: 1 });
  assert.deepEqual(vault.export_begin(rows, NOW, { m_kib: 262144, t: 4, p: 1 }, reauthToken(account)).kdf, { m_kib: 262144, t: 4, p: 1 });
  // A key that is refused (here: too short) leaves the draft in place, so the
  // export can be finished with the right key.
  assert.equal(code(() => vault.export_finish(fill(31, 7))), "input_too_short");
  assert.ok(vault.export_finish(fill(32, 7)).length > 100);
});

test("an_encrypted_export_needs_a_one_time_token_from_a_fresh_sign_in", () => {
  const account = newAccount("export-token");
  const { vault } = account;
  const id = fill(16, 0x41);
  const rows = [row(id, vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW))];
  const begin = (token, now = NOW, kdf = undefined) => vault.export_begin(rows, now, kdf, token);
  // No token, a short one, a zero one, a made-up one: reauth_required, no draft, and each attempt uses the grant up.
  const first = reauthToken(account);
  assert.equal(code(() => begin(undefined)), "reauth_required");
  assert.equal(code(() => begin(first.slice())), "reauth_required", "used up by the attempt without a token");
  const second = reauthToken(account);
  assert.equal(code(() => begin(new Uint8Array(0))), "reauth_required");
  assert.equal(code(() => begin(second.slice())), "reauth_required");
  const third = reauthToken(account);
  assert.equal(code(() => begin(fill(32, 7))), "reauth_required");
  assert.equal(code(() => begin(third.slice())), "reauth_required");
  assert.equal(code(() => vault.export_finish(fill(32, 7))), "invalid_input", "a refused begin leaves no draft");
  // A grant for the plaintext export is the same permission and is not kept for this one.
  const plain = reauthToken(account);
  assert.ok(vault.reveal_plain_export(rows, "json", false, plain.slice(), NOW).length > 0);
  assert.equal(code(() => begin(plain)), "reauth_required", "one grant, one use");
  // Five minutes and no more; the clock cannot go back; an attempt uses the token up.
  assert.ok(begin(reauthToken(account), NOW + 300_000).salt.length === 16);
  const late = reauthToken(account);
  assert.equal(code(() => begin(late.slice(), NOW + 300_001)), "reauth_required");
  assert.equal(code(() => begin(late.slice())), "reauth_required", "used up by the late attempt");
  const early = reauthToken(account);
  assert.equal(code(() => begin(early.slice(), NOW - 1)), "reauth_required");
  assert.equal(code(() => begin(early.slice())), "reauth_required");
  // A mistake of the page (a time that is not a time, parameters that are too weak) keeps the token.
  const kept = reauthToken(account);
  assert.equal(code(() => begin(kept.slice(), NaN)), "invalid_input");
  assert.equal(code(() => begin(kept.slice(), -5)), "invalid_input");
  assert.equal(code(() => begin(kept.slice(), NOW, { m_kib: 65536, t: 3, p: 1 })), "kdf_out_of_range");
  // A kdf that is not the shape of one (a wrong type, a missing or an extra field) is a mistake of the page as well.
  for (const bad of [{ m_kib: "x", t: 3, p: 1 }, { m_kib: 262144 }, { m_kib: 262144, t: 3, p: 1, extra: 1 }, "argon2id", 7]) {
    assert.equal(code(() => begin(kept.slice(), NOW, bad)), "invalid_input", JSON.stringify(bad));
  }
  const started = begin(kept, NOW + 1);
  assert.equal(started.salt.length, 16);
  assert.ok(vault.export_finish(fill(32, 7)).length > 100);
  // A row that does not open is found after the token is checked: the token is used up, no draft is made, and the
  // same token is `reauth_required` afterwards (the page finds such rows with open_item, which spends no grant).
  const damaged = [row(id, { ...vault.encrypt_item(id, 2, LOGIN_DRAFT, undefined, NOW), tag: fill(32, 0) })];
  const spent = reauthToken(account);
  assert.equal(code(() => vault.export_begin(damaged, NOW, undefined, spent.slice())), "decrypt");
  assert.equal(code(() => vault.export_finish(fill(32, 7))), "invalid_input", "no draft after a row that does not open");
  assert.equal(code(() => begin(spent.slice())), "reauth_required", "the failed attempt used the token up");
  // A new token replaces the one before it.
  const old = reauthToken(account);
  const newer = reauthToken(account);
  assert.equal(code(() => begin(old)), "reauth_required");
  assert.equal(code(() => begin(newer)), "reauth_required", "the failed attempt used it up");
  // Locking drops the grant.
  const dropped = reauthToken(account);
  vault.lock();
  assert.equal(code(() => begin(dropped)), "vault_locked");
});

test("a_plaintext_export_needs_a_one_time_token_from_a_fresh_sign_in", () => {
  const account = newAccount("plain-token");
  const { vault } = account;
  const id = fill(16, 0x41);
  const rows = [row(id, vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW))];
  const token = reauthToken(account);
  assert.equal(token.length, 32);
  // No token, a short one, a zero one, a wrong one: reauth_required, and each
  // attempt uses up the grant.
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, new Uint8Array(0), NOW)), "reauth_required");
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, token.slice(), NOW)), "reauth_required", "used up by the failed attempt");
  const second = reauthToken(account);
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, fill(32, 7), NOW)), "reauth_required");
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, second.slice(), NOW)), "reauth_required");
  // A format mistake is invalid_input and leaves the token valid.
  const third = reauthToken(account);
  assert.equal(code(() => vault.reveal_plain_export(rows, "xml", false, third.slice(), NOW)), "invalid_input");
  const json = vault.reveal_plain_export(rows, "json", false, third.slice(), NOW);
  assert.ok(json.includes("hunter2-secret"));
  // One use only.
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, third.slice(), NOW)), "reauth_required");
  const csv = vault.reveal_plain_export(rows, "csv", false, reauthToken(account), NOW);
  assert.ok(csv.startsWith("id,type,name"));
  // A new token replaces the one before it.
  const old = reauthToken(account);
  const newer = reauthToken(account);
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, old, NOW)), "reauth_required");
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, newer, NOW)), "reauth_required", "the failed attempt used it up");
  // Locking drops the grant.
  const kept = reauthToken(account);
  vault.lock();
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, kept, NOW)), "vault_locked");
});

test("reauth_grant_needs_a_fresh_sign_in_for_this_vault", () => {
  const account = newAccount("grant-checks");
  const other = newAccount("grant-other", { password: PASSWORD_2 });
  const { vault, server, created, record } = account;
  // No sign-in at all.
  assert.equal(code(() => new wasm.UnlockJob().reauth_grant(vault, created.wraps[0], NOW)), "invalid_input");
  // A sign-in to another account does not open this vault's password wrap.
  const job = new wasm.UnlockJob();
  const ke1 = job.login_start(enc.encode(PASSWORD_2), other.vault.reveal_secret_key_code());
  const ke2 = other.server.login_start(other.record, IDS.account_id, ke1);
  job.login_finish(ke2, 1, pinned(other.created.pinned));
  assert.equal(code(() => job.reauth_grant(vault, created.wraps[0], NOW)), "decrypt");
  // The recovery wrap is not a password wrap.
  const job2 = new wasm.UnlockJob();
  const k1 = job2.login_start(enc.encode(PASSWORD), vault.reveal_secret_key_code());
  job2.login_finish(server.login_start(record, IDS.account_id, k1), 1, pinned(created.pinned));
  assert.equal(code(() => job2.reauth_grant(vault, created.wraps[1], NOW)), "invalid_input");
  // The sign-in is used up by a grant.
  assert.equal(job2.reauth_grant(vault, created.wraps[0], NOW).length, 32);
  assert.equal(code(() => job2.reauth_grant(vault, created.wraps[0], NOW)), "invalid_input");
});

// ------------------------------------------------------------ the memory

test("lock_zeroizes_vault_memory", () => {
  const { vault } = newAccount("lock");
  const [ptr, len] = vault.test_vk_region();
  assert.equal(len, 32);
  const before = wasm.test_read_memory(ptr, len);
  assert.ok(before.some((b) => b !== 0), "the key is in memory while the vault is open");
  vault.lock();
  const after = wasm.test_read_memory(ptr, len);
  assert.ok(after.every((b) => b === 0), "the key region is wiped");
  assert.throws(() => vault.test_vk_region());
});

test("argon2_oom_maps_to_code", () => {
  // 3 GiB of Argon2id memory cannot be had by a 1 GiB linear memory.
  assert.equal(wasm.test_argon2_unchecked(3 * 1024 * 1024), "kdf_out_of_memory");
  // The instance is still usable afterwards (the client ends its worker
  // anyway).
  assert.equal(wasm.test_argon2_unchecked(64), "ok");
});

// ------------------------------------------- rollback memory and the methods

const sha256 = (b) => new Uint8Array(createHash("sha256").update(Buffer.from(b)).digest());

/** A checkpoint and the rows it describes: the manifest and one item. */
function snapshot(vault, created, id, sealed, seq) {
  const checkpoint = vault.make_checkpoint(seq, [
    { item_id: new Uint8Array(16), rev: created.manifest.rev, hash: sha256(created.manifest.envelope) },
    { item_id: id, rev: sealed.rev, hash: sha256(sealed.envelope) },
  ]);
  const rows = [
    { item_id: new Uint8Array(16), rev: created.manifest.rev, state: "live", envelope: created.manifest.envelope, tag: created.manifest.tag },
    { item_id: id, rev: sealed.rev, state: "live", envelope: sealed.envelope, tag: sealed.tag },
  ];
  return { checkpoint, rows, seq };
}

test("the_rollback_memory_refuses_a_lower_rev_or_seq_and_round_trips", () => {
  const { vault, created } = newAccount("rollback");
  const id = fill(16, 0x71);
  const v1 = vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW);
  const v2 = vault.encrypt_item(id, 2, { name: "Second" }, open(vault, id, v1), NOW + 1);
  const s1 = snapshot(vault, created, id, v1, 5);
  const s2 = snapshot(vault, created, id, v2, 6);
  const verify = (s, memory) => vault.verify_checkpoint(s.checkpoint, s.rows, s.seq, memory);

  const empty = wasm.sync_memory_new();
  assert.ok(empty instanceof Uint8Array && empty.length === 21, "version, two seqs and a count");
  const m1 = verify(s1, empty);
  const m2 = verify(s2, m1);
  assert.ok(m2.length > empty.length);
  assert.notDeepEqual(m1, m2);
  // The memory round-trips: the same state again gives the same bytes.
  assert.deepEqual(verify(s2, m2), m2);
  assert.deepEqual(verify(s1, empty), m1);

  // A lower checkpoint seq is refused; the bytes the client holds stay valid.
  assert.equal(code(() => verify(s1, m2)), "checkpoint_seq_below_remembered");
  // A newer checkpoint that shows an older revision of an item is refused.
  const lowRev = snapshot(vault, created, id, v1, 7);
  assert.equal(code(() => verify(lowRev, m2)), "checkpoint_rev_below_remembered");
  assert.deepEqual(verify(s2, m2), m2, "a refusal changes nothing");
  // The memory is required and must be what the binding wrote.
  for (const bad of [new Uint8Array(0), fill(21, 7), m2.slice(0, 30)]) {
    assert.equal(code(() => verify(s2, bad)), "malformed_sync_memory", String(bad));
  }
  assert.equal(code(() => verify(s2, fill(5, 1))), "malformed_sync_memory");
  // A checkpoint that does not verify on its own is refused before the memory counts.
  assert.equal(code(() => vault.verify_checkpoint(s2.checkpoint, s2.rows.slice(1), s2.seq, m2)).startsWith("checkpoint_"), true);
});

test("older_state_is_accepted_only_by_its_own_call_and_prune_is_explicit", () => {
  const { vault, created } = newAccount("older");
  const id = fill(16, 0x72);
  const v1 = vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW);
  const v2 = vault.encrypt_item(id, 2, { name: "Second" }, open(vault, id, v1), NOW + 1);
  const s1 = snapshot(vault, created, id, v1, 5);
  const s2 = snapshot(vault, created, id, v2, 6);
  const verify = (s, memory) => vault.verify_checkpoint(s.checkpoint, s.rows, s.seq, memory);
  const m2 = verify(s2, verify(s1, wasm.sync_memory_new()));
  assert.equal(code(() => verify(s1, m2)), "checkpoint_seq_below_remembered");

  // After the user has confirmed, the older state replaces the record.
  const older = vault.accept_older_state(s1.checkpoint, s1.rows, s1.seq);
  assert.deepEqual(older, verify(s1, wasm.sync_memory_new()), "the record is the state of that checkpoint");
  assert.deepEqual(verify(s1, older), older);
  assert.deepEqual(verify(s2, older), m2, "and the newer state is accepted again from there");
  // It has to verify on its own: a checkpoint of the rows of another state does not.
  assert.equal(code(() => vault.accept_older_state(s1.checkpoint, s2.rows, s1.seq)).startsWith("checkpoint_"), true);

  // Pruning drops the floor of an item that no longer exists, and only that.
  const pruned = wasm.sync_memory_prune(m2, [id, fill(16, 0x99)]);
  assert.equal(pruned.dropped, 1);
  assert.ok(pruned.sync_memory.length < m2.length);
  const low = snapshot(vault, created, id, v1, 7);
  assert.equal(code(() => verify(low, m2)), "checkpoint_rev_below_remembered");
  assert.ok(verify(low, pruned.sync_memory).length > 0, "the dropped floor is gone");
  assert.equal(wasm.sync_memory_prune(m2, [fill(16, 0x98)]).dropped, 0);
  assert.equal(code(() => wasm.sync_memory_prune(m2, [fill(15, 1)])), "invalid_input");
  assert.equal(code(() => wasm.sync_memory_prune(fill(3, 1), [id])), "malformed_sync_memory");
});

// ------------------------------------------------------------- tombstones

test("verify_tombstone_accepts_a_tombstone_from_make_tombstone", () => {
  const { vault } = newAccount("tomb-ok");
  const id = fill(16, 0x81);
  const t = vault.make_tombstone(id, 3);
  assert.equal(t.rev, 3);
  assert.equal(t.tomb.length, 40);
  assert.equal(vault.verify_tombstone(id, 3, t.tomb), undefined);
  // A second revision of the same item has its own tombstone.
  const t4 = vault.make_tombstone(id, 4);
  assert.equal(vault.verify_tombstone(id, 4, t4.tomb), undefined);
  // The check does not change the vault: the tombstone still verifies.
  assert.equal(vault.verify_tombstone(id, 3, t.tomb), undefined);
});

test("verify_tombstone_rejects_wrong_rev_other_item_id_flipped_byte_and_wrong_length", () => {
  const { vault } = newAccount("tomb-bad");
  const id = fill(16, 0x82);
  const t = vault.make_tombstone(id, 5);
  assert.equal(code(() => vault.verify_tombstone(id, 4, t.tomb)), "tombstone_invalid", "wrong rev");
  assert.equal(code(() => vault.verify_tombstone(id, 6, t.tomb)), "tombstone_invalid", "wrong rev");
  assert.equal(code(() => vault.verify_tombstone(fill(16, 0x83), 5, t.tomb)), "tombstone_invalid", "other item id");
  for (const at of [0, 11, 12, 23, 24, 39]) {
    const flipped = t.tomb.slice();
    flipped[at] ^= 1;
    assert.equal(code(() => vault.verify_tombstone(id, 5, flipped)), "tombstone_invalid", `byte ${at}`);
  }
  for (const length of [0, 1, 39, 41, 56]) {
    assert.equal(code(() => vault.verify_tombstone(id, 5, fill(length, 7))), "tombstone_invalid", `length ${length}`);
  }
  assert.equal(code(() => vault.verify_tombstone(id, 5, t.tomb.slice(0, 39))), "tombstone_invalid", "truncated");
  assert.equal(code(() => vault.verify_tombstone(id, 5, new Uint8Array([...t.tomb, 0]))), "tombstone_invalid", "extended");
  // A tombstone of another vault does not verify here.
  const other = newAccount("tomb-other").vault.make_tombstone(id, 5);
  assert.equal(code(() => vault.verify_tombstone(id, 5, other.tomb)), "tombstone_invalid", "another vault");
  // A mistake in the call is not the verdict on the tombstone.
  assert.equal(code(() => vault.verify_tombstone(fill(15, 0x82), 5, t.tomb)), "invalid_input", "short item id");
  assert.equal(code(() => vault.verify_tombstone(fill(17, 0x82), 5, t.tomb)), "invalid_input", "long item id");
  assert.equal(code(() => vault.verify_tombstone(id, 1.5, t.tomb)), "invalid_input", "rev is a whole number");
  assert.equal(code(() => vault.verify_tombstone(id, -1, t.tomb)), "invalid_input");
  assert.equal(code(() => vault.verify_tombstone(id, 2 ** 53 + 2, t.tomb)), "invalid_input");
  // The right tombstone still verifies after all of that.
  assert.equal(vault.verify_tombstone(id, 5, t.tomb), undefined);
});

test("verify_tombstone_on_a_locked_vault_is_vault_locked", () => {
  const { vault } = newAccount("tomb-locked");
  const id = fill(16, 0x84);
  const t = vault.make_tombstone(id, 2);
  vault.lock();
  assert.equal(code(() => vault.verify_tombstone(id, 2, t.tomb)), "vault_locked");
});

// ------------------------------------------------------------ accept_rows

const liveRow = (id, sealed) => ({ item_id: id, rev: sealed.rev, state: "live", envelope: sealed.envelope, tag: sealed.tag });

test("accept_rows_raises_floors_and_refuses_lower_revs_through_the_binding", () => {
  const { vault } = newAccount("accept-rows");
  const id = fill(16, 0x91);
  const v1 = vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW);
  const v2 = vault.encrypt_item(id, 2, { name: "Second" }, open(vault, id, v1), NOW + 1);
  const gone = fill(16, 0x92);
  const tomb = vault.make_tombstone(gone, 4);
  const empty = wasm.sync_memory_new();

  const m1 = vault.accept_rows([liveRow(id, v1)], 5, empty);
  assert.ok(m1 instanceof Uint8Array && m1.length > empty.length);
  const m2 = vault.accept_rows([liveRow(id, v2), { item_id: gone, rev: 4, state: "deleted", tomb: tomb.tomb }], 7, m1);
  assert.ok(m2.length > m1.length, "a new item is tracked");
  // The floor is the highest rev seen: the older revision is refused.
  assert.equal(code(() => vault.accept_rows([liveRow(id, v1)], 7, m2)), "checkpoint_rev_below_remembered");
  // The top seq never goes down either.
  assert.equal(code(() => vault.accept_rows([], 6, m2)), "checkpoint_top_seq_below_remembered");
  // The same state again changes nothing, and an empty page at the same seq is fine.
  assert.deepEqual(vault.accept_rows([liveRow(id, v2)], 7, m2), m2);
  assert.deepEqual(vault.accept_rows([], 7, m2), m2);
  // The floors the rows raised are the ones a checkpoint is held to.
  const checkpoint = vault.make_checkpoint(8, [{ item_id: id, rev: 1, hash: sha256(v1.envelope) }]);
  assert.equal(
    code(() => vault.verify_checkpoint(checkpoint, [liveRow(id, v1)], 8, m2)),
    "checkpoint_rev_below_remembered",
  );
  // A tombstone raises the floor of its item too.
  const older = vault.encrypt_item(gone, 3, LOGIN_DRAFT, undefined, NOW);
  assert.equal(code(() => vault.accept_rows([liveRow(gone, older)], 7, m2)), "checkpoint_rev_below_remembered");
  // Two steps give the same bytes as one.
  assert.deepEqual(
    vault.accept_rows([liveRow(id, v2)], 7, vault.accept_rows([liveRow(id, v1)], 5, empty)),
    vault.accept_rows([liveRow(id, v2)], 7, empty),
  );
});

test("accept_rows_returns_new_memory_bytes_and_leaves_the_old_valid_on_error", () => {
  const { vault } = newAccount("accept-rows-old");
  const id = fill(16, 0x93);
  const v1 = vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW);
  const v2 = vault.encrypt_item(id, 2, { name: "Second" }, open(vault, id, v1), NOW + 1);
  const empty = wasm.sync_memory_new();
  const emptyCopy = empty.slice();
  const m1 = vault.accept_rows([liveRow(id, v1)], 5, empty);
  assert.deepEqual(empty, emptyCopy, "the bytes passed in are not changed");
  assert.notDeepEqual(m1, empty);
  const m1Copy = m1.slice();

  // Every refusal leaves the old bytes valid and unchanged.
  const bad = vault.make_tombstone(id, 9).tomb;
  bad[3] ^= 1;
  const m6 = vault.accept_rows([liveRow(id, v2)], 6, m1);
  const failures = [
    ["tombstone_invalid", () => vault.accept_rows([{ item_id: id, rev: 9, state: "deleted", tomb: bad }], 9, m1)],
    ["decrypt", () => vault.accept_rows([{ ...liveRow(id, v2), tag: fill(32, 0) }], 9, m1)],
    ["checkpoint_top_seq_below_remembered", () => vault.accept_rows([], 4, m1)],
    ["checkpoint_rev_below_remembered", () => vault.accept_rows([liveRow(id, v1)], 9, m6)],
    ["invalid_input", () => vault.accept_rows([{ item_id: id, rev: 2, state: "unknown" }], 9, m1)],
    ["invalid_input", () => vault.accept_rows([], 1.5, m1)],
    ["malformed_sync_memory", () => vault.accept_rows([], 9, m1.slice(0, 10))],
  ];
  for (const [expected, fn] of failures) {
    assert.equal(code(fn), expected);
    assert.deepEqual(m1, m1Copy, `${expected} left the old bytes alone`);
  }
  // And the old bytes still take the next page.
  assert.deepEqual(vault.accept_rows([liveRow(id, v2)], 6, m1), m6);
  assert.notDeepEqual(m6, m1);
});

test("the_method_list_is_checked_and_changed_through_the_manifest", () => {
  const { vault, created } = newAccount("methods");
  const typeOf = { password: 1, recovery: 2, prf: 3 };
  const listOf = (wraps) =>
    wraps.map((w) => ({ method_type: typeOf[w.method.type], method_id: w.method_id, kek_generation: w.kek_generation }));
  const server = listOf(created.wraps);
  assert.equal(server.length, 2);
  vault.check_server_methods(created.manifest, server);
  // Each kind of difference has its own code.
  assert.equal(code(() => vault.check_server_methods(created.manifest, [...server, { method_type: 3, method_id: fill(16, 9), kek_generation: 1 }])), "method_list_unknown");
  assert.equal(code(() => vault.check_server_methods(created.manifest, [{ ...server[0], kek_generation: 9 }, server[1]])), "method_list_changed");
  assert.equal(code(() => vault.check_server_methods(created.manifest, [server[0]])), "method_list_missing");
  assert.equal(code(() => vault.check_server_methods(created.manifest, [{ ...server[0], extra: 1 }, server[1]])), "invalid_input");
  assert.equal(code(() => vault.check_server_methods({ ...created.manifest, rev: 99 }, server)), "decrypt");

  // The last password and the last recovery method cannot be removed.
  for (const w of created.wraps) {
    assert.equal(code(() => vault.manifest_remove_method(created.manifest, w.method_id)), "input_last_method");
  }
  assert.equal(code(() => vault.manifest_remove_method(created.manifest, fill(16, 0x55))).length > 0, true);

  // Add a passkey method: a new manifest row and the body that is signed.
  const salt = wasm.prf_salt_new();
  const wrap = vault.wrap_prf(fill(24, 0x44), salt, fill(32, 0x33), fill(16, 0x76), 1, fill(16, 0xaa), "no_stored_passkeys");
  const aaguid = fill(16, 0xaa);
  const add = vault.manifest_add_method(created.manifest, wrap, aaguid, "Work key", false, false);
  assert.equal(add.op, "unlock-method.add");
  assert.equal(add.sealed.rev, created.manifest.rev + 1);
  assert.deepEqual(add.pk_a, created.pk_a);
  const body = Buffer.from(add.body).toString("utf8");
  assert.match(body, /"method_type":3/);
  assert.match(body, new RegExp(`"method_id":"${"76".repeat(16)}"`));
  // The AAGUID is in the body after the salt; the name and the flags are not.
  assert.match(body, new RegExp(`"prf_salt":"[0-9a-f]{64}","aaguid":"${"aa".repeat(16)}","manifest":\\{`));
  assert.ok(!body.includes("Work key") && !body.includes("\"be\""));
  assert.equal(vault.auth_sign(add.op, fill(32, 1), add.body).length, 64);
  // The same passkey is not added twice, and a wrap that is not a passkey wrap is refused.
  assert.ok(code(() => vault.manifest_add_method(add.sealed, wrap, aaguid, "Again", false, false)).length > 0);
  assert.ok(code(() => vault.manifest_add_method(created.manifest, created.wraps[1], aaguid, "Recovery", false, false)).length > 0);
  // The server's list with the new method agrees with the new manifest.
  vault.check_server_methods(add.sealed, [...server, ...listOf([wrap])]);
  assert.equal(code(() => vault.check_server_methods(add.sealed, server)), "method_list_missing");

  // Removing it again: the new row and the body, signed with the other name.
  const remove = vault.manifest_remove_method(add.sealed, wrap.method_id);
  assert.equal(remove.op, "unlock-method.remove");
  assert.equal(remove.sealed.rev, add.sealed.rev + 1);
  assert.match(Buffer.from(remove.body).toString("utf8"), new RegExp(`"method_id":"${"76".repeat(16)}"`));
  assert.equal(vault.auth_sign(remove.op, fill(32, 2), remove.body).length, 64);
  vault.check_server_methods(remove.sealed, server);
  // The last-method rule still holds after the passkey is gone.
  assert.equal(code(() => vault.manifest_remove_method(remove.sealed, created.wraps[0].method_id)), "input_last_method");
});

test("a_passkey_method_has_a_name_a_synced_flag_and_an_aaguid", () => {
  const { vault, created } = newAccount("prfmeta");
  const wrapFor = (n) => vault.wrap_prf(fill(24, n), wasm.prf_salt_new(), fill(32, 0x33), fill(16, n), 1, fill(16, 0xaa), "no_stored_passkeys");
  const add = (row, n, aaguid, label, be, bs) => vault.manifest_add_method(row, wrapFor(n), aaguid, label, be, bs);

  // Ferret's own AAGUID is refused, an all-zero one is accepted and is in the body.
  assert.equal(code(() => add(created.manifest, 0x51, wasm.ferret_aaguid(), "Own", false, false)), "invalid_state");
  const zero = add(created.manifest, 0x52, new Uint8Array(16), "Anonymous key", false, false);
  assert.match(Buffer.from(zero.body).toString("utf8"), new RegExp(`"aaguid":"${"00".repeat(16)}","manifest"`));
  assert.equal(code(() => add(created.manifest, 0x53, fill(15, 1), "Short", false, false)), "invalid_input");

  // The name follows the folder-name rule, with a typed error for each break.
  assert.equal(code(() => add(created.manifest, 0x54, fill(16, 1), "", false, false)), "method_name_empty");
  assert.equal(code(() => add(created.manifest, 0x54, fill(16, 1), " \t ", false, false)), "method_name_empty");
  assert.equal(code(() => add(created.manifest, 0x54, fill(16, 1), "x".repeat(65), false, false)), "method_name_too_long");
  assert.equal(code(() => add(created.manifest, 0x54, fill(16, 1), "a\nb", false, false)), "method_name_bad_character");
  assert.equal(code(() => add(created.manifest, 0x54, fill(16, 1), "a\u202eb", false, false)), "method_name_bad_character");
  add(created.manifest, 0x54, fill(16, 1), "x".repeat(64), false, false);

  // The list: name in NFC and trimmed, "synced" from BE (never BS), BS as information.
  let row = created.manifest;
  const plain = add(row, 0x61, fill(16, 1), "  Cafe\u0301  ", false, false);
  row = plain.sealed;
  const phone = add(row, 0x62, fill(16, 2), "Phone", true, false);
  row = phone.sealed;
  const mac = add(row, 0x63, fill(16, 3), "Touch ID", true, true);
  row = mac.sealed;
  // BS without BE is refused.
  assert.equal(code(() => add(row, 0x64, fill(16, 4), "Odd one", false, true)), "invalid_state");
  const listed = vault.prf_methods(row);
  assert.deepEqual(
    listed.map((m) => [m.name, m.synced, m.bs]),
    [["Caf\u00e9", false, false], ["Phone", true, false], ["Touch ID", true, true]],
  );
  assert.deepEqual(Array.from(listed[0].credential_id), Array.from(fill(24, 0x61)));
  assert.equal(listed[0].method_id.length, 16);
  assert.equal(listed[0].kek_generation, 1);
  // No password or recovery method is a passkey method, and a row of another vault is not read.
  assert.equal(vault.prf_methods(created.manifest).length, 0);
  assert.equal(code(() => vault.prf_methods({ ...row, rev: row.rev + 1 })), "decrypt");
  assert.equal(code(() => vault.prf_methods({ ...row, extra: 1 })), "invalid_input");

  // Removing one keeps the names of the others.
  const gone = vault.manifest_remove_method(row, fill(16, 0x62));
  assert.deepEqual(vault.prf_methods(gone.sealed).map((m) => m.name), ["Caf\u00e9", "Touch ID"]);
  // The name is not in anything the server reads.
  for (const change of [plain, phone, mac, gone]) {
    assert.ok(!Buffer.from(change.body).includes("Touch ID"));
    assert.ok(!Buffer.from(change.sealed.envelope).includes("Touch ID"));
  }
});

test("prf_salts_are_fresh_and_all_zero_keys_are_refused_by_the_core", () => {
  const a = wasm.prf_salt_new();
  const b = wasm.prf_salt_new();
  assert.equal(a.length, 32);
  assert.ok(a.some((x) => x !== 0));
  assert.notDeepEqual(a, b);
  const account = newAccount("zero-keys");
  const { vault, created } = account;
  const wrap = (salt, prf) => vault.wrap_prf(fill(24, 0x44), salt, prf, fill(16, 0x76), 1, fill(16, 0xaa), "no_stored_passkeys");
  assert.equal(code(() => wrap(new Uint8Array(32), fill(32, 0x33))), "input_all_zero", "a salt of zeros");
  assert.equal(code(() => wrap(a, new Uint8Array(32))), "input_all_zero", "a PRF output of zeros");
  assert.equal(code(() => wrap(fill(31, 5), fill(32, 0x33))), "invalid_input", "a salt of another length");
  assert.equal(wrap(a, fill(32, 0x33)).method.type, "prf");
  assert.equal(code(() => new wasm.UnlockJob().unlock_prf(URL_, CTX, new Uint8Array(32), wrap(a, fill(32, 0x33)), pinned(created.pinned))), "input_all_zero");
  const id = fill(16, 0x41);
  vault.export_begin([row(id, vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW))], NOW, undefined, reauthToken(account));
  assert.equal(code(() => vault.export_finish(new Uint8Array(32))), "input_all_zero");
  assert.ok(vault.export_finish(fill(32, 7)).length > 100, "the draft was kept");
});

test("the_token_is_good_for_five_minutes_and_the_clock_cannot_go_back", () => {
  const account = newAccount("plain-ttl");
  const { vault } = account;
  const id = fill(16, 0x41);
  const rows = [row(id, vault.encrypt_item(id, 1, LOGIN_DRAFT, undefined, NOW))];
  const reveal = (token, now) => vault.reveal_plain_export(rows, "json", false, token, now);
  // Exactly five minutes after the grant is still inside.
  assert.ok(reveal(reauthToken(account), NOW + 300_000).includes("hunter2-secret"));
  // One millisecond more is not, and the attempt uses the token up.
  const late = reauthToken(account);
  assert.equal(code(() => reveal(late.slice(), NOW + 300_001)), "reauth_required");
  assert.equal(code(() => reveal(late.slice(), NOW)), "reauth_required", "used up by the late attempt");
  // A clock earlier than the time of the grant is refused, not wrapped around.
  const early = reauthToken(account);
  assert.equal(code(() => reveal(early.slice(), NOW - 1)), "reauth_required");
  assert.equal(code(() => reveal(early.slice(), NOW)), "reauth_required");
  // The grant time is the one given to reauth_grant, not the export's.
  const sameTime = reauthToken(account);
  assert.ok(reveal(sameTime, NOW).length > 0);
  // The clock has to be a time; a mistake there keeps the token.
  const kept = reauthToken(account);
  assert.equal(code(() => reveal(kept.slice(), NaN)), "invalid_input");
  assert.equal(code(() => reveal(kept.slice(), -5)), "invalid_input");
  assert.ok(reveal(kept, NOW + 1).length > 0);
  // No token at all is reauth_required (not a type error), and uses the grant up.
  const unused = reauthToken(account);
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, undefined, NOW)), "reauth_required");
  assert.equal(code(() => reveal(unused, NOW)), "reauth_required");
  assert.equal(code(() => vault.reveal_plain_export(rows, "json", false, null, NOW)), "reauth_required");
});

// ------------------------------------------------------------- copy_item

const COPY = fill(16, 0x61);
const COPY_AT = NOW + 10_000;

/** A minimal CBOR encoder for the hand-made body of a newer schema. */
function cbor(value) {
  const head = (major, n) => (n < 24 ? [(major << 5) | n] : [(major << 5) | 24, n]);
  if (typeof value === "number") return head(0, value);
  if (typeof value === "boolean") return [value ? 0xf5 : 0xf4];
  if (typeof value === "string") return [...head(3, value.length), ...enc.encode(value)];
  if (Array.isArray(value)) return [...head(4, value.length), ...value.flatMap(cbor)];
  return [...head(5, Object.keys(value).length), ...Object.entries(value).flatMap(([k, v]) => [...cbor(k), ...cbor(v)])];
}

test("copy_item_opens_under_the_new_id_at_rev_1_with_the_same_view", () => {
  const { vault } = newAccount("copy-view");
  const first = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, first);
  // The item has been edited before, so the original is at rev 3.
  const third = vault.encrypt_item(ITEM, 3, { name: "Edited", favorite: true }, h, NOW + 5);
  const before = vault.item_view(h);

  const copy = vault.copy_item(h, COPY, COPY_AT);
  assert.deepEqual(Object.keys(copy).sort(), ["envelope", "rev", "tag"], "only the sealed row leaves");
  assert.equal(copy.rev, 1, "a new item starts at rev 1");
  assert.ok(copy.envelope instanceof Uint8Array && copy.tag.length === 32);
  assert.notDeepEqual(copy.envelope, third.envelope);

  // It opens under the new id at rev 1, and only there.
  const ch = open(vault, COPY, copy);
  assert.notEqual(ch, h);
  assert.equal(code(() => vault.open_item(ITEM, 1, copy.envelope, copy.tag)), "decrypt", "not under the old id");
  assert.equal(code(() => vault.open_item(COPY, 2, copy.envelope, copy.tag)), "decrypt", "not at another rev");
  const view = vault.item_view(ch);
  assert.equal(view.modified, COPY_AT, "modified is the time of the copy");
  assert.deepEqual({ ...view, modified: 0 }, { ...before, modified: 0 }, "the rest of the view is the same");
  assert.equal(view.name, "Edited");
  assert.equal(view.favorite, true);

  // The open item was not touched: it is the same item, and still edits to rev 4.
  assert.deepEqual(vault.item_view(h), before);
  const fourth = vault.encrypt_item(ITEM, 4, { name: "Edited again" }, h, NOW + 20_000);
  assert.equal(fourth.rev, 4);
  assert.equal(vault.item_view(ch).name, "Edited", "the copy is its own item");
});

test("copy_item_stamps_the_device_name_when_given_and_keeps_the_old_one_when_not", () => {
  const { vault } = newAccount("copy-device");
  const first = vault.encrypt_item(ITEM, 1, { ...LOGIN_DRAFT, device: "Firefox on Windows" }, undefined, NOW);
  const h = open(vault, ITEM, first);
  assert.equal(vault.item_view(h).device, "Firefox on Windows");

  // With a name: the copy carries it, `modified` is the time of the copy, the rest is the same.
  const stamped = open(vault, COPY, vault.copy_item(h, COPY, COPY_AT, "Safari on iPhone"));
  const view = vault.item_view(stamped);
  assert.equal(view.device, "Safari on iPhone");
  assert.equal(view.modified, COPY_AT);
  const before = vault.item_view(h);
  assert.deepEqual({ ...view, device: "", modified: 0 }, { ...before, device: "", modified: 0 });
  assert.equal(vault.item_view(h).device, "Firefox on Windows", "the open item keeps its own");

  // Without a name (left out, undefined or null): the device of the original stays.
  for (const [n, args] of [[0x71, []], [0x72, [undefined]], [0x73, [null]]]) {
    const id = fill(16, n);
    const kept = open(vault, id, vault.copy_item(h, id, COPY_AT, ...args));
    const keptView = vault.item_view(kept);
    assert.equal(keptView.device, "Firefox on Windows", `argument ${JSON.stringify(args)}`);
    assert.equal(keptView.modified, COPY_AT);
  }

  // An item with no device stays without one.
  const bare = vault.encrypt_item(fill(16, 0x74), 1, { item_type: "note", name: "n" }, undefined, NOW);
  const bh = open(vault, fill(16, 0x74), bare);
  const bareCopy = open(vault, fill(16, 0x75), vault.copy_item(bh, fill(16, 0x75), COPY_AT));
  assert.equal(vault.item_view(bareCopy).device, null);
});

test("copy_has_a_new_item_key", () => {
  const { vault } = newAccount("copy-key");
  const first = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, first);
  const ikOf = (id, sealed) => vault.test_item_key(id, sealed.rev, sealed.envelope, sealed.tag);
  const fingerprint = (key) => createHash("sha256").update(Buffer.from(key)).digest("hex");
  const original = fingerprint(ikOf(ITEM, first));

  // The control: an edit keeps the item key, and the fingerprint sees that.
  const edited = vault.encrypt_item(ITEM, 2, { name: "Edited" }, h, NOW + 1);
  assert.equal(fingerprint(ikOf(ITEM, edited)), original, "the control: an edit keeps the item key");

  // The copy has another key, also a copy of a copy.
  const copy = vault.copy_item(h, COPY, COPY_AT);
  const copyKey = fingerprint(ikOf(COPY, copy));
  assert.notEqual(copyKey, original, "the copy has a new item key");
  // The wrapped key (`ik_wrap`, bytes 3 to 75 of the envelope) differs for any
  // copy, whatever key is inside: it is sealed under another item id with a
  // fresh nonce. So comparing it says nothing about a reused key; the
  // fingerprint of the key is what does.
  assert.notDeepEqual(copy.envelope.slice(3, 75), first.envelope.slice(3, 75));
  const again = vault.copy_item(h, fill(16, 0x62), COPY_AT);
  const againKey = fingerprint(ikOf(fill(16, 0x62), again));
  assert.notEqual(againKey, original);
  assert.notEqual(againKey, copyKey, "every copy has its own key");
  const copyOfCopy = vault.copy_item(open(vault, COPY, copy), fill(16, 0x63), COPY_AT);
  assert.notEqual(fingerprint(ikOf(fill(16, 0x63), copyOfCopy)), copyKey);
});

test("copy_keeps_hidden_fields_without_revealing_them", () => {
  const { vault } = newAccount("copy-hidden");
  const first = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, first);
  const copy = vault.copy_item(h, COPY, COPY_AT);
  // Nothing in what came back is a secret, in plain or as text.
  assert.ok(!JSON.stringify(copy).includes("hunter2"));
  assert.ok(!Buffer.from(copy.envelope).includes(Buffer.from("hunter2-secret")));

  const ch = open(vault, COPY, copy);
  // The view hides the same things as the view of the original.
  const view = vault.item_view(ch);
  const hidden = view.fields.find((f) => f.id === "pass");
  assert.equal(hidden.value, null, "the hidden field is still hidden");
  assert.equal(view.has_totp, true);
  assert.equal(view.has_notes, true);
  assert.ok(!JSON.stringify(view).includes("hunter2-secret"));
  assert.ok(!JSON.stringify(view).includes("JBSWY3DPEHPK3PXP"));
  assert.ok(!JSON.stringify(view).includes("private note text"));
  // And it is the same secrets, kept inside WASM, that a reveal gives.
  const index = view.fields.findIndex((f) => f.id === "pass");
  assert.equal(vault.reveal_item_field(ch, index), vault.reveal_item_field(h, index));
  assert.equal(vault.reveal_item_field(ch, index), "hunter2-secret");
  assert.equal(vault.reveal_item_notes(ch), "private note text");
  assert.equal(vault.reveal_totp_secret(ch), vault.reveal_totp_secret(h));
  assert.deepEqual(vault.totp_code(ch, 59), vault.totp_code(h, 59));
});

test("copy_to_the_same_id_or_the_manifest_id_is_invalid_input", () => {
  const { vault } = newAccount("copy-ids");
  const first = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, first);
  assert.equal(code(() => vault.copy_item(h, ITEM, COPY_AT)), "invalid_input", "the id of the open item");
  assert.equal(code(() => vault.copy_item(h, new Uint8Array(16), COPY_AT)), "invalid_input", "the id of the manifest");
  for (const length of [0, 15, 17, 32]) {
    assert.equal(code(() => vault.copy_item(h, fill(length, 7), COPY_AT)), "invalid_input", `${length} bytes`);
  }
  for (const bad of [NaN, Infinity, -1, 1e20]) {
    assert.equal(code(() => vault.copy_item(h, COPY, bad)), "invalid_input", `time ${bad}`);
  }
  assert.equal(code(() => vault.copy_item(4242, COPY, COPY_AT)), "invalid_handle");
  // Nothing was made, and a good call after the failures works.
  assert.equal(vault.copy_item(h, COPY, COPY_AT).rev, 1);
});

test("copy_of_a_passkey_item_is_invalid_state", () => {
  const { vault } = newAccount("copy-passkey");
  const id = fill(16, 0x52);
  const created = passkeyCreate(vault, id, 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const h = open(vault, id, created.item);
  assert.equal(code(() => vault.copy_item(h, COPY, COPY_AT)), "invalid_state");
  // The passkey is still there and still signs.
  assertSignature(created, vault.passkey_get(h, GET, CALLER, UV));
  // A login that had its passkey removed can be copied.
  const stripped = vault.encrypt_item(id, 2, { remove_passkey: true }, h, NOW + 1);
  const sh = open(vault, id, stripped);
  assert.equal(vault.copy_item(sh, COPY, COPY_AT).rev, 1);
});

test("copy_of_a_read_only_schema_item_is_read_only_schema", () => {
  const { vault } = newAccount("copy-future");
  const future = vault.test_seal_plaintext(
    ITEM,
    1,
    new Uint8Array(cbor({ schema: 2, type: "login", name: "From the future", fields: [], urls: [], created: 1, modified: 2, favorite: true })),
  );
  const h = open(vault, ITEM, future);
  assert.equal(vault.item_view(h).read_only, true);
  assert.equal(code(() => vault.copy_item(h, COPY, COPY_AT)), "read_only_schema");
  assert.equal(code(() => vault.encrypt_item(ITEM, 2, { name: "x" }, h, NOW)), "read_only_schema", "the same code as an edit");
});

test("copy_on_a_locked_vault_is_vault_locked", () => {
  const { vault } = newAccount("copy-locked");
  const first = vault.encrypt_item(ITEM, 1, LOGIN_DRAFT, undefined, NOW);
  const h = open(vault, ITEM, first);
  vault.lock();
  assert.equal(code(() => vault.copy_item(h, COPY, COPY_AT)), "vault_locked");
});

// ---------------------------------------------------------------- folders

const FOLDER_ITEM = fill(16, 0x46);

/** A schema 1 body as a version before folders wrote it, with one unknown key. */
const OLD_BODY = { schema: 1, type: "login", name: "Old", fields: [], urls: [], created: 1, modified: 2, favorite: false, zeta: "kept" };

test("folders_round_trip_through_a_draft_and_the_view", () => {
  const { vault } = newAccount("folders-round-trip");
  const sealed = vault.encrypt_item(FOLDER_ITEM, 1, { ...LOGIN_DRAFT, folders: [" Work ", "Personal", "Æsj"] }, undefined, NOW);
  const h = open(vault, FOLDER_ITEM, sealed);
  assert.deepEqual(vault.item_view(h).folders, ["Work", "Personal", "Æsj"], "trimmed, in the order given");
  // The names are inside the encrypted body only.
  const hex = Buffer.from(sealed.envelope).toString("hex");
  assert.ok(!hex.includes(Buffer.from("Personal").toString("hex")), "no folder name in the clear");
  // A copy keeps them.
  const copy = vault.copy_item(h, fill(16, 0x47), NOW + 5);
  assert.deepEqual(vault.item_view(open(vault, fill(16, 0x47), copy)).folders, ["Work", "Personal", "Æsj"]);
});

test("an_item_written_before_folders_opens_with_none", () => {
  const { vault } = newAccount("folders-old");
  // A new item without the key, and a body sealed as an older version wrote it.
  const h = open(vault, FOLDER_ITEM, vault.encrypt_item(FOLDER_ITEM, 1, LOGIN_DRAFT, undefined, NOW));
  assert.deepEqual(vault.item_view(h).folders, []);
  const old = vault.test_seal_plaintext(fill(16, 0x48), 1, new Uint8Array(cbor(OLD_BODY)));
  const view = vault.item_view(open(vault, fill(16, 0x48), old));
  assert.deepEqual(view.folders, []);
  assert.equal(view.read_only, false);
});

test("a_draft_without_folders_keeps_them_and_an_empty_list_clears_them", () => {
  const { vault } = newAccount("folders-edit");
  let sealed = vault.encrypt_item(FOLDER_ITEM, 1, { ...LOGIN_DRAFT, folders: ["Work", "Home"] }, undefined, NOW);
  let h = open(vault, FOLDER_ITEM, sealed);
  const step = (rev, draft) => {
    sealed = vault.encrypt_item(FOLDER_ITEM, rev, draft, h, NOW + rev);
    h = open(vault, FOLDER_ITEM, sealed);
    return vault.item_view(h).folders;
  };
  // Absent: kept, through every kind of edit that does not name them.
  assert.deepEqual(step(2, { name: "Renamed" }), ["Work", "Home"]);
  assert.deepEqual(step(3, { favorite: true, notes: "n", fields: [{ id: "user", value: "bob" }] }), ["Work", "Home"]);
  assert.deepEqual(step(4, {}), ["Work", "Home"]);
  // `null` is the same as absent.
  assert.deepEqual(step(5, { folders: null }), ["Work", "Home"]);
  // A list replaces them; an empty list clears them.
  assert.deepEqual(step(6, { folders: ["home", "Travel"] }), ["home", "Travel"]);
  assert.deepEqual(step(7, { folders: [] }), []);
  assert.deepEqual(step(8, { name: "Again" }), []);
  // Names are stored and shown in NFC; ZWJ and ZWNJ are allowed.
  assert.deepEqual(step(9, { folders: ["Blåbær", "\u{1F469}‍\u{1F4BB}"] }), ["Blåbær", "\u{1F469}‍\u{1F4BB}"]);
  assert.equal(vault.item_view(h).folders[0], "Blåbær");
  // A new item with an empty list has none.
  const fresh = vault.encrypt_item(fill(16, 0x49), 1, { ...LOGIN_DRAFT, folders: [] }, undefined, NOW);
  assert.deepEqual(vault.item_view(open(vault, fill(16, 0x49), fresh)).folders, []);
});

test("folder_names_that_break_a_rule_are_refused_with_a_code", () => {
  const { vault } = newAccount("folders-rules");
  const h = open(vault, FOLDER_ITEM, vault.encrypt_item(FOLDER_ITEM, 1, { ...LOGIN_DRAFT, folders: ["Work"] }, undefined, NOW));
  const twenty = Array.from({ length: 20 }, (_, i) => `F${i}`);
  const cases = [
    ["folder_empty", [""]],
    ["folder_empty", ["Work", "   "]],
    ["folder_too_long", ["x".repeat(65)]],
    ["folder_too_long", ["ø".repeat(64) + "x"]],
    ["folder_too_many", [...twenty, "F20"]],
    ["folder_duplicate", ["Work", "work"]],
    ["folder_duplicate", ["Ærlig", " ærlig "]],
    ["folder_duplicate", ["å", "å"]],
    ["folder_bad_character", ["Wo\nrk"]],
    ["folder_bad_character", ["‮kcab"]],
    ["folder_bad_character", ["⁦x⁩"]],
    ["folder_bad_character", ["​"]],
    ["folder_bad_character", ["﻿"]],
    ["invalid_input", [1]],
    ["invalid_input", [null]],
    ["invalid_input", "Work"],
    ["invalid_input", { 0: "Work" }],
  ];
  for (const [expected, folders] of cases) {
    // On an edit and on a new item; nothing is sealed, the open item stays.
    assert.equal(code(() => vault.encrypt_item(FOLDER_ITEM, 2, { folders }, h, NOW + 1)), expected, JSON.stringify(folders));
    assert.equal(code(() => vault.encrypt_item(fill(16, 0x4a), 1, { ...LOGIN_DRAFT, folders }, undefined, NOW)), expected, JSON.stringify(folders));
    assert.deepEqual(vault.item_view(h).folders, ["Work"]);
  }
  // The limits themselves pass: 20 names, 64 characters (not bytes).
  const sealed = vault.encrypt_item(FOLDER_ITEM, 2, { folders: [...twenty.slice(0, 19), "ø".repeat(64)] }, h, NOW + 1);
  assert.equal(vault.item_view(open(vault, FOLDER_ITEM, sealed)).folders.length, 20);
});

test("unknown_body_keys_survive_edits_with_and_without_folders", () => {
  const account = newAccount("folders-unknown");
  const { vault } = account;
  let sealed = vault.test_seal_plaintext(FOLDER_ITEM, 1, new Uint8Array(cbor({ ...OLD_BODY, folders: ["A", "a", ""] })));
  let h = open(vault, FOLDER_ITEM, sealed);
  // A stored value against the rules is shown leniently.
  assert.deepEqual(vault.item_view(h).folders, ["A"]);
  const bodyOf = (s) => {
    const text = vault.reveal_plain_export([row(FOLDER_ITEM, s)], "json", false, reauthToken(account), NOW + 10);
    return JSON.parse(text).items[0].body;
  };
  // Not named in the draft: the stored value is kept exactly, and so is the unknown key.
  sealed = vault.encrypt_item(FOLDER_ITEM, 2, { name: "Edited" }, h, NOW + 1);
  h = open(vault, FOLDER_ITEM, sealed);
  let body = bodyOf(sealed);
  assert.equal(body.zeta, "kept");
  assert.deepEqual(body.folders, ["A", "a", ""]);
  // Set: replaced by the checked list, the unknown key still there.
  sealed = vault.encrypt_item(FOLDER_ITEM, 3, { folders: ["B"] }, h, NOW + 2);
  h = open(vault, FOLDER_ITEM, sealed);
  body = bodyOf(sealed);
  assert.equal(body.zeta, "kept");
  assert.deepEqual(body.folders, ["B"]);
  // Cleared: the key is gone, the unknown key stays.
  sealed = vault.encrypt_item(FOLDER_ITEM, 4, { folders: [] }, h, NOW + 3);
  body = bodyOf(sealed);
  assert.equal(body.zeta, "kept");
  assert.equal("folders" in body, false);
});

test("an_encrypted_export_and_its_import_keep_folders", () => {
  const { vault } = newAccount("folders-export");
  const ids = [fill(16, 0x41), fill(16, 0x42)];
  const rows = [
    row(ids[0], vault.encrypt_item(ids[0], 1, { ...LOGIN_DRAFT, folders: ["Work", "Personal"] }, undefined, NOW)),
    row(ids[1], vault.encrypt_item(ids[1], 1, { item_type: "note", name: "Second", notes: "n" }, undefined, NOW)),
  ];
  const kdf = { m_kib: 65536, t: 3, p: 1 };
  const started = vault.test_export_begin(rows, NOW, kdf);
  const exportPassword = "export password for tests";
  const wrapKey = wasm.argon2_export_key(enc.encode(exportPassword), started.salt, started.kdf, "write", enc.encode(PASSWORD));
  const file = vault.export_finish(wrapKey);
  const header = wasm.import_header(file);
  const key = wasm.argon2_export_key(enc.encode(exportPassword), header.salt, header.kdf, "open", null);
  assert.equal(vault.import_open(file, key).count, 2);
  const views = [0, 1].map((i) => vault.import_view(i));
  const index = views.findIndex((v) => v.view.name === "Example");
  assert.deepEqual(views[index].view.folders, ["Work", "Personal"]);
  assert.deepEqual(views[1 - index].view.folders, []);
  const newId = fill(16, 0x92);
  const sealed = vault.import_seal(index, newId, 1);
  assert.deepEqual(vault.item_view(open(vault, newId, sealed)).folders, ["Work", "Personal"]);
  vault.import_close();
});

// ------------------------------------------------------- new recovery key

const floorOf = (p, type) => p.kek_generation_max.find((f) => f.type === type).generation;

/** A new account whose setup secrets have been typed back (none held). */
function confirmedAccount(seed, options) {
  const acct = newAccount(seed, options);
  const { vault, created } = acct;
  const oldCode = vault.reveal_recovery_code();
  vault.verify_recovery_setup(oldCode, created.wraps[1]);
  if (options?.secretKey !== false) vault.verify_secret_key_entry(vault.reveal_secret_key_code());
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input");
  return { ...acct, oldCode };
}

test("renew_recovery_returns_the_request_and_the_new_pinned_record", () => {
  const { created, vault, oldCode } = confirmedAccount("renew");
  const renewed = vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  assert.deepEqual(Object.keys(renewed).sort(), ["manifest", "pinned", "pk_r", "wrap"]);
  // Same method id, the next generation, the manifest one revision up.
  assert.deepEqual(renewed.wrap.method_id, created.wraps[1].method_id);
  assert.equal(renewed.wrap.kek_generation, 2);
  assert.equal(renewed.wrap.method.type, "recovery");
  assert.equal(renewed.manifest.rev, created.manifest.rev + 1);
  assert.equal(renewed.pk_r.length, 32);
  assert.notDeepEqual(renewed.pk_r, created.pk_r);
  // The record to store: the recovery floor is the new generation.
  assert.equal(floorOf(renewed.pinned, "recovery"), 2);
  assert.equal(floorOf(renewed.pinned, "password"), 1);
  // The new key opens the new wrap under the new record; the old wrap is a
  // rollback for it, and the old key does not open the new wrap.
  const newCode = vault.reveal_recovery_code();
  assert.notEqual(newCode, oldCode);
  const unlock = (rkText, wrap, record) =>
    new wasm.UnlockJob().unlock_recovery(URL_, CTX, rkText, wrap, pinned(record, { server_public_key: record.server_public_key }));
  const opened = unlock(newCode, renewed.wrap, renewed.pinned);
  assert.deepEqual(opened.vault.auth_public_key(), created.pk_a);
  assert.equal(code(() => unlock(oldCode, created.wraps[1], renewed.pinned)), "pinned_kek_generation");
  assert.equal(code(() => unlock(oldCode, renewed.wrap, renewed.pinned)), "decrypt");
  // A renewal while the new key is still held is refused, and nothing is made.
  assert.equal(code(() => vault.renew_recovery(created.pinned, created.wraps[1], created.manifest)), "invalid_state");
  assert.equal(vault.reveal_recovery_code(), newCode, "the held key is untouched");
  vault.clear_setup_secrets();
  // A current wrap below the pinned floor is refused, before anything is made.
  assert.equal(
    code(() => vault.renew_recovery(renewed.pinned, created.wraps[1], created.manifest)),
    "pinned_kek_generation",
  );
  // The password wrap is not a recovery wrap; a record without a server key
  // cannot make the sheet of the new key.
  assert.equal(code(() => vault.renew_recovery(created.pinned, created.wraps[0], created.manifest)), "unsupported");
  assert.equal(
    code(() => vault.renew_recovery({ ...created.pinned, server_public_key: null }, created.wraps[1], created.manifest)),
    "pinned_server_key",
  );
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input", "no refusal left a key behind");
});

test("renewal_refuses_while_setup_secrets_are_pending", () => {
  // A new account holds its recovery key and secret key until they are typed
  // back: a renewal does not wipe them silently.
  const { created, vault } = newAccount("renew-pending");
  const rk = vault.reveal_recovery_code();
  const sk = vault.reveal_secret_key_code();
  assert.equal(code(() => vault.renew_recovery(created.pinned, created.wraps[1], created.manifest)), "invalid_state");
  assert.equal(
    code(() => vault.renew_recovery_after_restore(created.pinned, created.wraps[1], created.manifest)),
    "invalid_state",
  );
  assert.equal(vault.reveal_recovery_code(), rk);
  assert.equal(vault.reveal_secret_key_code(), sk);
  // Discarding them is an explicit call; then the renewal goes through.
  vault.clear_setup_secrets();
  assert.equal(vault.renew_recovery(created.pinned, created.wraps[1], created.manifest).wrap.kek_generation, 2);
});

test("after_an_accepted_restore_the_renewal_goes_above_the_floor", () => {
  const { created, vault } = confirmedAccount("renew-restore");
  // The device has seen recovery generation 3; the restored server shows 1.
  const record = structuredClone(created.pinned);
  record.kek_generation_max.find((f) => f.type === "recovery").generation = 3;
  assert.equal(code(() => vault.renew_recovery(record, created.wraps[1], created.manifest)), "pinned_kek_generation");
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input", "the refusal made nothing");
  const renewed = vault.renew_recovery_after_restore(record, created.wraps[1], created.manifest);
  assert.equal(renewed.wrap.kek_generation, 4);
  assert.deepEqual(renewed.wrap.method_id, created.wraps[1].method_id);
  assert.equal(floorOf(renewed.pinned, "recovery"), 4, "the record only goes up");
  const rk = vault.reveal_recovery_code();
  vault.verify_recovery_setup(rk, renewed.wrap);
  // Every other check still applies.
  assert.equal(code(() => vault.renew_recovery_after_restore(record, created.wraps[0], created.manifest)), "unsupported");
  assert.equal(
    code(() => vault.renew_recovery_after_restore({ ...record, pk_a: fill(32, 9) }, created.wraps[1], created.manifest)),
    "pinned_auth_key",
  );
  assert.equal(
    code(() => vault.renew_recovery_after_restore({ ...record, server_public_key: null }, created.wraps[1], created.manifest)),
    "pinned_server_key",
  );
  vault.lock();
  assert.equal(code(() => vault.renew_recovery_after_restore(record, created.wraps[1], created.manifest)), "vault_locked");
});

test("auth_sign_accepts_unlock_method_recovery_put", () => {
  const { created, vault } = confirmedAccount("renew-sign");
  vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  const nonce = fill(32, 5);
  const body = enc.encode('{"wrap":"..."}');
  const sig = vault.auth_sign("unlock-method.recovery.put", nonce, body);
  assert.equal(sig.length, 64);
  // The proof is over the operation: another op name gives another signature.
  assert.notDeepEqual(vault.auth_sign("unlock-method.password.put", nonce, body), sig);
  // It checks against pk_a for that operation (the check the server makes),
  // and not for another one.
  const hex = (b) => Buffer.from(b).toString("hex");
  const verifyAs = (op) =>
    JSON.parse(
      wasm.test_run_case(
        "proof_verify",
        JSON.stringify({
          op: "proof.verify",
          input: {
            pk: hex(created.pk_a), op, account_id: hex(IDS.account_id), nonce: hex(nonce),
            vk_epoch: "1", body: hex(body), proof: hex(sig),
          },
          rng: [],
        }),
      ),
    );
  assert.deepEqual(verifyAs("unlock-method.recovery.put").output, { ok: true });
  assert.equal(verifyAs("unlock-method.password.put").code, "decrypt");
});

test("the_new_key_is_shown_until_typed_back_and_then_cleared", () => {
  const { created, vault, oldCode } = confirmedAccount("renew-show");
  const renewed = vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  const rk = vault.reveal_recovery_code();
  assert.match(rk, /^FFR1-/);
  assert.equal(vault.reveal_recovery_code(), rk, "shown again until it is typed back");
  // The old wrap does not confirm the new key, and a typo is a checksum.
  assert.equal(code(() => vault.verify_recovery_setup(rk, created.wraps[1])), "decrypt");
  const typo = rk.slice(0, -1) + (rk.endsWith("0") ? "1" : "0");
  assert.equal(code(() => vault.verify_recovery_setup(typo, renewed.wrap)), "checksum");
  assert.equal(vault.reveal_recovery_code(), rk);
  // Typed back against the new wrap: the key is gone.
  vault.verify_recovery_setup(rk, renewed.wrap);
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input");
  assert.notEqual(oldCode, rk);

  // Not typed back: clear_setup_secrets drops it.
  const again = vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  assert.match(vault.reveal_recovery_code(), /^FFR1-/);
  vault.clear_setup_secrets();
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input");
  assert.equal(again.wrap.kek_generation, 2);
  // And the lock drops it as well.
  vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  vault.lock();
  assert.equal(code(() => vault.reveal_recovery_code()), "vault_locked");
});

test("typing_back_the_old_key_does_not_confirm_the_renewal", () => {
  const { created, vault, oldCode } = confirmedAccount("renew-old-key");
  const renewed = vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  const rk = vault.reveal_recovery_code();
  // The old key opens the old wrap, but it is not the key the setup holds.
  assert.equal(code(() => vault.verify_recovery_setup(oldCode, created.wraps[1])), "decrypt");
  assert.equal(vault.reveal_recovery_code(), rk, "the new key is still held");
  vault.verify_recovery_setup(rk, renewed.wrap);
  assert.equal(code(() => vault.reveal_recovery_code()), "invalid_input");
  // With nothing held, the check is the wrap alone, as before.
  vault.verify_recovery_setup(rk, renewed.wrap);
});

test("the_full_sheet_is_refused_after_renew_and_recover_for_an_account_with_a_secret_key", () => {
  // After a renewal: page 1 would say "no secret key", so the full sheet is
  // refused; page 2 alone is reveal_recovery_code.
  const { created, vault } = confirmedAccount("sheet-renew");
  vault.renew_recovery(created.pinned, created.wraps[1], created.manifest);
  assert.equal(code(() => vault.reveal_emergency_sheet(URL_, "alice@example.com")), "secret_key_not_held");
  assert.match(vault.reveal_recovery_code(), /^FFR1-/);

  // After a recovery of an account with a secret key: the same.
  const acct = newAccount("sheet-recover");
  const sk = acct.vault.reveal_secret_key_code();
  const rkCode = acct.vault.reveal_recovery_code();
  const job = new wasm.UnlockJob();
  const request = job.register_start(enc.encode(PASSWORD_2), { kind: "code", code: sk });
  job.register_finish(acct.server.register_response(IDS.account_id, request), 1);
  const recovered = job.recover(
    URL_, CTX, rkCode, acct.created.wraps[1], acct.created.manifest, pinned(acct.created.pinned),
  );
  assert.equal(recovered.sk_bit, true);
  assert.equal(code(() => recovered.vault.reveal_emergency_sheet(URL_, "alice@example.com")), "secret_key_not_held");
  assert.match(recovered.vault.reveal_recovery_code(), /^FFR1-/);

  // An account without a secret key: s=0 is the truth, and the full sheet is made.
  const plain = confirmedAccount("sheet-plain", { secretKey: false });
  assert.equal(plain.created.pinned.sk_bit, false);
  plain.vault.renew_recovery(plain.created.pinned, plain.created.wraps[1], plain.created.manifest);
  const sheet = plain.vault.reveal_emergency_sheet(URL_, "alice@example.com");
  assert.equal(sheet.access.secret_key_code, null);
  assert.equal(wasm.setup_qr_parse(sheet.access.qr_payload).sk_bit, false);
  assert.equal(sheet.recovery_key_code, plain.vault.reveal_recovery_code());

  // And a new account with a secret key still gets its full sheet.
  const fresh = newAccount("sheet-fresh");
  assert.equal(wasm.setup_qr_parse(fresh.vault.reveal_emergency_sheet(URL_, "a@example.com").access.qr_payload).sk_bit, true);
});

test("renew_on_a_locked_vault_is_vault_locked", () => {
  const { created, vault } = newAccount("renew-locked");
  vault.lock();
  assert.equal(
    code(() => vault.renew_recovery(created.pinned, created.wraps[1], created.manifest)),
    "vault_locked",
  );
});
