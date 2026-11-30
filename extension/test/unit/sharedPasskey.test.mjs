// Passkeys in items another account shares with the user (spec Fase 1 § 8.9; L2 task 10): such a passkey signs in like an
// own one (a sign-in writes nothing), the window and the popup's list for a conditional request mark it "Shared by
// <e-mail>" (the core says which handle is shared: `item_view(handle).shared`), a new passkey whose page excludes it is
// refused as for an own one, and a shared item never takes a passkey of the user's (`shared_read_only`).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { byRole, one, settle, textsOf, useDocument } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";
import { SHARER } from "./sharedWorld.mjs";

const ID = (/** @type {number} */ n) => n.toString(16).padStart(32, "0");
const RP = "https://rp-a.test";
const OWN = ID(1);
const SHARED = ID(2);
/** @param {number} n @param {number} fill */
const bytes = (n, fill) => new Uint8Array(n).fill(fill);

/** The package's modules. @param {string} path */
async function load(path) {
  const { dir } = await pkg();
  return import(pathToFileURL(join(dir, ...path.split("/"))).href);
}

/**
 * The get side over a vault with an own passkey and a shared one for rp-a.test, with a broker and a verification that let
 * every request through (their own rules are tested in passkeyGet.test.mjs).
 */
async function getWorld() {
  const { createPasskeyGet } = await load("background/passkeyGet.mjs");
  const items = new Map([
    [OWN, { name: "RP A", user: "anna", cred: bytes(16, 1), shared: false }],
    [SHARED, { name: "RP A (family)", user: "family", cred: bytes(16, 2), shared: true }],
  ]);
  /** @type {Map<number, string>} */
  const open = new Map();
  let next = 10;
  /** @type {any[]} */
  const signed = [];
  /** @type {string[]} */
  const writes = [];
  const counts = { lists: 0 };
  const source = {
    // The merged list: the shared item as the feed lists it (`shared.by` from the contact book).
    list: () => (counts.lists += 1, [...items]).map(([id, i]) => ({ id, name: i.name, hasPasskey: true, passkeySite: "rp-a.test", ...(i.shared ? { source: "shared", shared: { by: SHARER, verified: true }, readOnly: true } : {}) })),
    open: async (/** @type {string} */ id) => {
      const handle = next++;
      open.set(handle, id);
      return { handle, close: async () => void open.delete(handle) };
    },
    update: async () => void writes.push("update"),
    remove: async () => void writes.push("remove"),
  };
  const client = {
    vault: {
      passkey_candidates: async () => [...open.keys()],
      // The core's view: `shared` for an item another account shares with this one.
      item_view: async (/** @type {number} */ h) => {
        const i = /** @type {any} */ (items.get(/** @type {string} */ (open.get(h))));
        return { name: i.name, shared: i.shared, read_only: i.shared, passkey: { rp_id: "rp-a.test", user_name: i.user, created: 1_700_000_000_000, cred_id: i.cred } };
      },
      passkey_get: async (/** @type {number} */ h, /** @type {any} */ request) => {
        signed.push({ item: open.get(h), prf: request.prf !== undefined });
        return {
          id: items.get(/** @type {string} */ (open.get(h)))?.cred, authenticator_attachment: "platform", authenticator_data: bytes(37, 5), client_data_json: bytes(40, 9),
          signature: bytes(70, 8), user_handle: bytes(8, 6), ...(request.prf ? { prf: { first: bytes(32, 0xa1) } } : {}),
        };
      },
      passkey_site: async () => ({ origin: RP, host_unicode: "rp-a.test", rp_id: "rp-a.test", rp_id_unicode: "rp-a.test" }),
    },
  };
  const REQUEST_ID = "c1".repeat(16);
  const SESSION = "5e".repeat(16);
  /** @type {any[]} */
  const answers = [];
  const options = { challenge: Buffer.alloc(32, 3).toString("base64url"), allow_credentials: [], hints: [], extensions: { prf: { eval: { first: Buffer.alloc(32, 4).toString("base64url") } } }, user_verification: "preferred", rp_id: "rp-a.test" };
  const requests = {
    requestOf: (/** @type {string} */ id, /** @type {string} */ s) => (id === REQUEST_ID && s === SESSION ? { kind: "get", options } : null),
    callerOf: (/** @type {string} */ id, /** @type {string} */ s) => (id === REQUEST_ID && s === SESSION ? { origin: RP, top_origin_is_same: true } : null),
    answer: async (/** @type {string} */ _id, /** @type {string} */ _s, /** @type {any} */ response) => (answers.push(response), true),
    fail: () => true,
    tabRef: () => ({ request_id: REQUEST_ID, session: SESSION, origin: RP }),
    popupTabOk: async () => true,
    tabSite: async () => null,
  };
  const verify = {
    methods: async () => ({ pin: true, password: true, prf: false, online: true }),
    recent: async () => true,
    decide: async () => ({ ok: true, uv: true }),
    restore: () => {},
    verify: async () => ({ ok: true }),
  };
  const get = createPasskeyGet({ requests: /** @type {any} */ (requests), verify: /** @type {any} */ (verify), items: () => source });
  return { get, client, signed, writes, answers, REQUEST_ID, SESSION, counts };
}

/** A click, as the browser makes it for the person. @param {any} target */
async function tap(target) {
  const event = { type: "click", isTrusted: true, target, defaultPrevented: false, preventDefault() {} };
  for (const [type, fn] of target.listeners) if (type === "click") fn(event);
  await settle();
}

test("the_chooser_and_conditional_list_mark_shared_passkeys", async () => {
  // The background: the window's list and the popup's list name who shares a passkey; an own one has no mark.
  const w = await getWorld();
  const listed = await w.get.ops.passkey_candidates.run(w.client, { request_id: w.REQUEST_ID, session: w.SESSION });
  assert.equal(listed.ok, true);
  assert.equal(w.counts.lists, 1, "one list per listing, not one per candidate");
  const byItem = Object.fromEntries(listed.candidates.map((/** @type {any} */ c) => [c.item_id, c.shared_by ?? null]));
  assert.deepEqual(byItem, { [OWN]: null, [SHARED]: SHARER });
  const tab = await w.get.ops.passkey_tab_list.run(w.client, { tab_id: 4 });
  assert.equal(tab.mode, "pick");
  assert.deepEqual(tab.candidates.map((/** @type {any} */ c) => [c.item_id, c.shared_by ?? null]).sort(), [[OWN, null], [SHARED, SHARER]].sort());
  // Both pass the protocol's schemas.
  const { encode } = await load("shared/protocol.mjs");
  encode("passkey_candidates", listed, { id: "a".repeat(16), reply: true });
  encode("passkey_tab_list", tab, { id: "a".repeat(16), reply: true });
  // The shared passkey signs in (also with PRF), and the item is written to nowhere.
  assert.deepEqual(await w.get.ops.passkey_choose.run(w.client, { request_id: w.REQUEST_ID, session: w.SESSION, kind: "get", item_id: SHARED }), { ok: true });
  assert.deepEqual(w.signed, [{ item: SHARED, prf: true }]);
  assert.equal(w.answers.length, 1);
  assert.deepEqual(w.writes, []);

  // The window: a mark under the shared passkey's row.
  useDocument();
  const { dir } = await pkg();
  const catalog = JSON.parse(readFileSync(join(dir, "locales.en.json"), "utf8"));
  const texts = textsOf(catalog, "en");
  const [flow, view] = await Promise.all([load("pages/passkeyFlow.mjs"), load("pages/passkeyChooser.mjs")]);
  const SITE = { origin: RP, host_unicode: "rp-a.test", rp_id: "rp-a.test", rp_id_unicode: "rp-a.test" };
  const raw = { ok: true, kind: "get", state: "ready", origin: RP, site: SITE, rp_name: null, user: {}, online: true, foreign: false, candidates: listed.candidates, targets: [], existing: null, folders: [], recent: true };
  const parsed = flow.viewOf(raw);
  assert.deepEqual(parsed.candidates.map((/** @type {any} */ c) => [c.itemId, c.sharedBy]).sort(), [[OWN, null], [SHARED, SHARER]].sort());
  const chooser = view.createChooser({
    texts,
    backend: { alive: async () => ({ ok: true }), view: async () => ({ ok: true, view: parsed }), choose: async () => ({ ok: true }), browser: async () => ({ ok: true }), never: async () => ({ ok: true }), cancel: async () => ({ ok: true }) },
    now: () => 0, schedule: () => 1, cancel: () => {}, closeWindow: () => {}, pollMs: 0,
  });
  await chooser.loaded;
  await settle();
  const rows = byRole(chooser.root, "passkey-candidate");
  const markOf = (/** @type {string} */ id) => {
    const row = rows.find((r) => r.getAttribute("data-item") === id);
    const mark = row ? one(row, "passkey-shared-by") : null;
    return mark === null ? null : /** @type {any} */ (mark).textContent;
  };
  assert.equal(markOf(SHARED), `Shared by ${SHARER}`);
  assert.equal(markOf(OWN), null);

  // The popup's list of a conditional request: the same mark.
  const part = await load("pages/popupPasskeys.mjs");
  const REQ = { request_id: "a1".repeat(16), origin: RP };
  const request = async (/** @type {string} */ type) => {
    if (type === "passkey_tab") return { ok: true, waiting: null, conditional: true, request: REQ, again: null, foreign: false };
    if (type === "passkey_tab_list") return { ...tab, request_id: REQ.request_id, origin: REQ.origin };
    return { ok: true };
  };
  const popup = part.createPopupPasskeys({ texts, request, tabId: 7, unlocked: true, now: () => 0, schedule: () => 1, cancel: () => {} });
  await popup.start();
  const picks = byRole(popup.root, "passkey-popup-pick");
  const shared = picks.find((r) => r.getAttribute("data-item") === SHARED);
  assert.ok(shared);
  assert.equal(/** @type {any} */ (one(shared, "passkey-shared-by")).textContent, `Shared by ${SHARER}`);
  assert.equal(one(/** @type {any} */ (picks.find((r) => r.getAttribute("data-item") === OWN)), "passkey-shared-by"), null);
  popup.stop();
  void tap;
  // The texts are in both languages.
  const nb = JSON.parse(readFileSync(join(dir, "locales.nb.json"), "utf8"));
  assert.equal(nb["passkeys.shared_by"], "Delt av {email}");
  assert.equal(nb["passkeys.shared_with_you"], "Delt med deg");
});

test("exclude_credentials_counts_shared_passkeys", async () => {
  const { createPasskeyWrite } = await load("background/passkeyWrite.mjs");
  const sharedCred = bytes(16, 7);
  /** @type {Map<number, any>} */
  const handles = new Map();
  let next = 1;
  /** @param {any} it */
  const opener = (it) => async () => {
    const h = next++;
    handles.set(h, it);
    return { handle: h, view: structuredClone(it.view), close: async () => void handles.delete(h) };
  };
  const ownItem = { id: OWN, view: { item_type: "login", name: "Own login", fields: [], passkey: null } };
  const sharedItem = { id: SHARED, view: { item_type: "login", name: "Family login", fields: [], passkey: { rp_id: "rp-a.test", cred_id: sharedCred, user_handle: bytes(4, 1) } } };
  /** @type {any[]} */
  const writes = [];
  const engine = {
    list: () => [{ id: OWN, rev: 1, type: "login", name: "Own login", urls: [`${RP}/`], folders: [], hasPasskey: false, passkeySite: null, pending: false, readOnly: false, damaged: false, quarantined: false, blocked: false, conflict: false, missingOnServer: false }],
    open: opener(ownItem),
    update: async () => void writes.push("update"),
    remove: async () => void writes.push("remove"),
    health: () => ({ halted: null, warnings: [] }),
    syncNow: async () => {},
  };
  const shared = {
    list: () => [{ id: SHARED, itemId: "5b".repeat(16), rev: 1, type: "login", name: "Family login", urls: [`${RP}/`], folders: [], hasPasskey: true, passkeySite: "rp-a.test", readOnly: true, source: "shared", shared: { by: SHARER, verified: true } }],
    open: opener(sharedItem),
  };
  /** @type {any[]} */
  const created = [];
  const vault = {
    match_page: async (/** @type {string} */ _url, /** @type {number[]} */ hs) => hs.map((h) => ({ handle: h, how: "host" })),
    passkey_create: async (/** @type {any[]} */ ...args) => {
      created.push(args);
      return { item: { rev: 1, envelope: new Uint8Array([1]), tag: new Uint8Array(32) }, pending: 7 };
    },
    passkey_create_abort: async () => {},
  };
  const writer = createPasskeyWrite({ engine, vault, api: { put: async () => ({ rev: 1, seq: 1, replayed: false }) }, shared, epoch: async () => 0, scope: "s", leftovers: new Map() });
  const scanned = await writer.scan({ url: `${RP}/signup`, rpId: "rp-a.test", userId: bytes(4, 9), userName: "anna" });
  // The shared passkey is one of the vault's passkeys for excludeCredentials (the core compares) …
  assert.deepEqual(scanned.stored.map((/** @type {any} */ s) => [s.rp_id, [...s.id]]), [["rp-a.test", [...sharedCred]]]);
  // … but the shared item is never a target to add a passkey to, even when it matches the page.
  assert.deepEqual(scanned.targets.map((/** @type {any} */ t) => t.item_id), [OWN]);
  assert.equal(handles.size, 0, "every handle was closed");
  // A write that names it anyway is refused before the core makes anything.
  const refused = await writer.save(
    { request: {}, caller: {}, uv: { user_present: true, user_verified: true }, stored: scanned.stored, name: "x", attach: { item_id: SHARED, rev: 1 }, rpId: "rp-a.test" },
    { wanted: () => true },
  );
  assert.deepEqual(refused, { kind: "refused", reason: "shared_read_only" });
  assert.equal(writer.isShared(SHARED), true);
  assert.equal(writer.isShared("5b".repeat(16)), true, "by the sharer's item id too");
  assert.equal(writer.isShared(OWN), false);
  assert.deepEqual(created, []);
  assert.deepEqual(writes, []);
  writer.stop();
});
