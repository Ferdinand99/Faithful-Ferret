// The writer of the extension's edit form (extension/src/background/itemWrite.mjs) over the real core: an edit made from
// what the form shows changes what was edited and nothing else of the item (folders, notes, the passkey, the one-time
// code, custom and hidden fields, other addresses and keys the core does not know stay as they were), a new password moves
// the old one into the item's history, and a card edit with the number and security code left empty keeps both. The
// engine here is a small stand-in that seals and opens through the core as the sync engine does.
// Run: node --test tests/node/itemWrite.test.mjs (against pkg-node-test).
//
// The writer imports the shared draft rules as a package of the extension has them (shared/items/), so this test lays
// out the few modules it needs that way in a temporary folder, from the same source files the build copies.
import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { after, test } from "node:test";
import { NO_EXISTING, NOW, fill, newAccount, passkeyCreate, reauthToken, root, row, wasm } from "./helpers.mjs";

const ORIGIN = "https://login.example.net";
const OLD = "Old-pässword-of-the-item";
const NEW = "New-password-typed-in-the-form";
const NUMBER = "4111111111111111";
const CODE = "737";

const CALLER = { origin: ORIGIN, top_origin_is_same: true };
const UV = { user_present: true, user_verified: true };
const CREATE = {
  challenge: fill(32, 9),
  rp_id: "login.example.net",
  rp_name: "Example",
  user_id: fill(8, 1),
  user_name: "ola",
  user_display_name: "Ola",
  algorithms: [-7],
  exclude: [],
  user_verification: "preferred",
  prf: {},
};

const laidOut = mkdtempSync(join(tmpdir(), "ferret-item-write-"));
after(() => rmSync(laidOut, { recursive: true, force: true }));

/** The writer module, with its imports where a package has them. */
async function writerModule() {
  cpSync(join(root, "extension", "src", "shared"), join(laidOut, "shared"), { recursive: true });
  cpSync(join(root, "web", "src", "items"), join(laidOut, "shared", "items"), { recursive: true });
  mkdirSync(join(laidOut, "background"), { recursive: true });
  for (const name of ["itemWrite.mjs", "offerWrite.mjs", "match.mjs"]) {
    cpSync(join(root, "extension", "src", "background", name), join(laidOut, "background", name));
  }
  return import(pathToFileURL(join(laidOut, "background", "itemWrite.mjs")).href);
}

/** @param {Uint8Array} bytes */
const hex = (bytes) => Buffer.from(bytes).toString("hex");

/** A minimal CBOR encoder for a hand-made body (short texts and small numbers). */
function cbor(value) {
  const head = (major, n) => (n < 24 ? [(major << 5) | n] : [(major << 5) | 24, n]);
  if (typeof value === "number") return head(0, value);
  if (typeof value === "boolean") return [value ? 0xf5 : 0xf4];
  if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    return [...head(3, bytes.length), ...bytes];
  }
  if (Array.isArray(value)) return [...head(4, value.length), ...value.flatMap(cbor)];
  return [...head(5, Object.keys(value).length), ...Object.entries(value).flatMap(([k, v]) => [...cbor(k), ...cbor(v)])];
}

/**
 * The part of the sync engine the writer uses for an edit and a new item, over the real core: rows sealed by the core,
 * opened by the core, an edit sealed from the open item with the draft (as the engine's `update` does).
 * @param {any} vault
 */
function realEngine(vault) {
  const rows = new Map();
  let clock = NOW;
  const put = (idBytes, sealed) => rows.set(hex(idBytes), { idBytes, rev: sealed.rev, envelope: sealed.envelope, tag: sealed.tag });
  const openRow = (r) => vault.open_item(r.idBytes.slice(), r.rev, r.envelope, r.tag);
  return {
    rows,
    put,
    list() {
      return [...rows.entries()].map(([id, r]) => {
        const h = openRow(r);
        try {
          const view = vault.item_view(h);
          return {
            id, rev: r.rev, type: view.item_type, name: view.name, favorite: view.favorite, urls: view.urls.map((u) => u.url), folders: view.folders,
            readOnly: view.read_only, hasPasskey: view.passkey !== null, passkeySite: view.passkey?.rp_id ?? null, pending: false,
            damaged: false, quarantined: false, blocked: false, conflict: false, missingOnServer: false,
          };
        } finally {
          vault.close_item(h);
        }
      });
    },
    async open(id) {
      const handle = openRow(rows.get(id));
      const view = vault.item_view(handle);
      return { handle, view, close: async () => vault.close_item(handle) };
    },
    async create(draft) {
      const idBytes = fill(16, 0x40 + rows.size);
      clock += 1;
      put(idBytes, vault.encrypt_item(idBytes.slice(), 1, draft, undefined, clock));
      return hex(idBytes);
    },
    async update(id, draft, expectedRev) {
      const r = rows.get(id);
      if (r.rev !== expectedRev) throw Object.assign(new Error("item_changed"), { code: "item_changed" });
      const h = openRow(r);
      try {
        clock += 1;
        put(r.idBytes, vault.encrypt_item(r.idBytes.slice(), r.rev + 1, draft, h, clock));
      } finally {
        vault.close_item(h);
      }
    },
  };
}

/** The core as the worker client shows it to the background: `totp_parse` is one of the functions it offers on `vault`. */
const asClient = (vault) => new Proxy(vault, {
  get(target, method) {
    if (method === "totp_parse") return (...args) => wasm.totp_parse(...args);
    const value = target[method];
    return typeof value === "function" ? (...args) => value.apply(target, args) : value;
  },
});

const field = (id, kind, value, label = id) => ({ id, label, kind, value });

/** The whole stored body of an item, read with a fresh re-authentication (the plain export). */
function bodyOf(account, engine, id) {
  const r = engine.rows.get(id);
  const text = account.vault.reveal_plain_export([row(r.idBytes, r)], "json", false, reauthToken(account), NOW);
  return JSON.parse(text).items[0].body;
}

/** The form the popup sends for what it was shown, with `over` changed. */
const formOf = (view, over = {}) => ({
  type: view.type, name: view.name, username: view.username, email: view.email, url: view.url, notes: view.notes, ...over,
});

test("an_edit_keeps_folders_notes_passkey_custom_fields_and_unknown_keys", async () => {
  const { createItemWriter } = await writerModule();
  const account = newAccount("item-write-edit");
  const { vault } = account;
  const engine = realEngine(vault);

  // A passkey item, then given a user name, an e-mail, a password, custom fields, folders, a one-time code, notes and addresses.
  const pkId = fill(16, 0x31);
  const made = passkeyCreate(vault, pkId.slice(), 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  engine.put(pkId, vault.encrypt_item(pkId.slice(), 2, {
    fields: [
      field("username", "text", "ola", "User name"), field("password", "password", OLD, "Password"), field("email", "email", "ola@example.net", "E-mail"),
      field("pin", "hidden", "1234"), field("custom", "text", "kept"),
    ],
    folders: ["Work", "Bank"],
    totp: { uri: "otpauth://totp/Example:ola?secret=JBSWY3DPEHPK3PXP&issuer=Example" },
    notes: "private notes",
    urls: [{ url: ORIGIN, matching: "host" }, { url: "https://example.net", matching: "domain" }, { url: "https://login.example.net/x?y=1", matching: "exact" }],
    favorite: true,
  }, made.handle, NOW + 1));
  const passkeyItem = hex(pkId);

  // A body written by a newer version: keys the core does not know, on the body, a field and an address.
  const oldId = fill(16, 0x32);
  const hand = {
    schema: 1, type: "login", name: "Hand made",
    fields: [{ id: "username", label: "User name", kind: "text", value: "kari", zz: "field key" }, { id: "password", label: "Password", kind: "password", value: OLD }],
    urls: [{ url: ORIGIN, match: "host", qq: "url key" }],
    created: 1, modified: 2, favorite: false, folders: ["Old folder"], zeta: "body key",
  };
  engine.put(oldId, vault.test_seal_plaintext(oldId.slice(), 1, new Uint8Array(cbor(hand))));
  const unknownItem = hex(oldId);

  const writer = createItemWriter({ engine, liveClient: { vault: asClient(vault) }, language: "en" });
  /** Everything but what was edited and the time of the change. */
  const comparable = (body, edited) => {
    const copy = structuredClone(body);
    delete copy.modified;
    copy.fields = copy.fields.map((f) => (f.id === edited ? { ...f, value: "*" } : f));
    return copy;
  };

  // The passkey item: only the e-mail changes.
  const view = await writer.open(passkeyItem);
  assert.deepEqual([view.editable, view.email, view.notes, view.passkeySite, view.hasPassword, view.hasTotp], [true, "ola@example.net", "private notes", "login.example.net", true, true]);
  const before = bodyOf(account, engine, passkeyItem);
  await writer.save({ itemId: passkeyItem, rev: view.rev }, formOf(view, { email: "new@example.net" }));
  const after = bodyOf(account, engine, passkeyItem);
  assert.deepEqual(comparable(after, "email"), comparable(before, "email"));
  assert.equal(after.fields.find((f) => f.id === "email").value, "new@example.net");
  assert.ok(after.passkey, "the passkey is kept");
  assert.equal(after.totp.uri, before.totp.uri, "the one-time code is kept");
  assert.equal(after.notes, "private notes");
  assert.equal(after.password_history, undefined, "no password changed, so no history");

  // The newer version's body: only the user name changes, and its unknown keys are still there.
  const shown = await writer.open(unknownItem);
  const was = bodyOf(account, engine, unknownItem);
  await writer.save({ itemId: unknownItem, rev: shown.rev }, formOf(shown, { username: "kari2" }));
  const kept = bodyOf(account, engine, unknownItem);
  assert.deepEqual(comparable(kept, "username"), comparable(was, "username"));
  assert.equal(kept.zeta, "body key");
  assert.equal(kept.fields[0].zz, "field key");
  assert.equal(kept.fields[0].value, "kari2");
  assert.equal(kept.urls[0].qq, "url key");
});

test("the_old_password_shows_in_the_history_after_an_edit", async () => {
  const { createItemWriter } = await writerModule();
  const account = newAccount("item-write-history");
  const { vault } = account;
  const engine = realEngine(vault);
  const id = await engine.create({ item_type: "login", name: "Example", fields: [field("username", "text", "ola", "User name"), field("password", "password", OLD, "Password")], urls: [{ url: ORIGIN, matching: "host" }] });
  const writer = createItemWriter({ engine, liveClient: { vault: asClient(vault) }, language: "en" });
  const view = await writer.open(id);
  // A bare secret pasted into the form is checked by the real parser and stored as an address labelled with the name.
  await writer.save({ itemId: id, rev: view.rev }, formOf(view, { password: NEW, totpSecret: "jbsw y3dp ehpk 3pxp" }));
  const r = engine.rows.get(id);
  const h = vault.open_item(r.idBytes.slice(), r.rev, r.envelope, r.tag);
  try {
    assert.equal(vault.item_field_equals(h, "password", NEW), true);
    assert.equal(vault.item_view(h).password_history.length, 1);
    assert.equal(vault.reveal_password_history(h, 0), OLD);
    assert.equal(vault.reveal_totp_secret(h), "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30");
  } finally {
    vault.close_item(h);
  }
  // An address the real parser refuses is one refusal, and nothing is written.
  const rev = engine.rows.get(id).rev;
  await assert.rejects(writer.save({ itemId: id, rev }, formOf(await writer.open(id), { totpSecret: "otpauth://hotp/Example?secret=JBSWY3DPEHPK3PXP&counter=1" })), { code: "malformed_otpauth" });
  assert.equal(engine.rows.get(id).rev, rev);
});

test("a_card_edit_with_empty_number_and_code_keeps_both", async () => {
  const { createItemWriter } = await writerModule();
  const account = newAccount("item-write-card");
  const { vault } = account;
  const engine = realEngine(vault);
  const writer = createItemWriter({ engine, liveClient: { vault: asClient(vault) }, language: "en" });
  // A new card made by the writer, with every field of the importer.
  const { id } = await writer.save(null, { type: "card", name: "Visa", card: { cardholder_name: "Ola Normann", brand: "Visa", number: NUMBER, exp_month: "12", exp_year: "2030", code: CODE } });
  const view = await writer.open(id);
  assert.deepEqual(view.card, { cardholder_name: "Ola Normann", brand: "Visa", exp_month: "12", exp_year: "2030" });
  assert.deepEqual([view.hasCardNumber, view.hasCardCode], [true, true]);
  assert.equal(JSON.stringify(view).includes(NUMBER) || JSON.stringify(view).includes(CODE), false);
  // The holder changes; the number and code fields are left empty, as the form shows them.
  await writer.save({ itemId: id, rev: view.rev }, { type: "card", name: "Visa", card: { ...view.card, cardholder_name: "Kari Normann" } });
  const body = bodyOf(account, engine, id);
  assert.deepEqual(body.fields.map((f) => [f.id, f.label, f.kind, f.value]), [
    ["cardholder_name", "Cardholder name", "text", "Kari Normann"],
    ["brand", "Brand", "text", "Visa"],
    ["number", "Card number", "hidden", NUMBER],
    ["exp_month", "Expiry month", "text", "12"],
    ["exp_year", "Expiry year", "text", "2030"],
    ["code", "Security code", "hidden", CODE],
  ]);
  // A new number replaces the stored one, and the code stays.
  const again = await writer.open(id);
  await writer.save({ itemId: id, rev: again.rev }, { type: "card", name: "Visa", card: { ...again.card, number: "5555444433331111" } });
  const changed = bodyOf(account, engine, id);
  assert.equal(changed.fields.find((f) => f.id === "number").value, "5555444433331111");
  assert.equal(changed.fields.find((f) => f.id === "code").value, CODE);
  assert.equal(changed.password_history, undefined, "a card field is no password");
});
