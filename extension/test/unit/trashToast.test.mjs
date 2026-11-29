// The line over the list after "Move to trash" (trashToast.mjs, shown by popupList.mjs), on a small stand-in for the DOM
// with the texts of the built package (the test variant, `edit` on), against a canned background:
//
// - after a deletion the list is back and shows "<name> moved to trash", the 30 days and "Undo" for ten seconds;
// - "Undo" waits for the background (which waits for the server's word that the deletion is there), brings the row back
//   and hides the line; without a network the line says where the item is;
// - the line names the passkey when the item had one;
// - a lock hides the line, and an answer that comes after it shows nothing.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { FakeElement, click, one, settle, textsOf, useDocument } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "..", "..", "src");

const EDIT_ID = "e".repeat(32);
const UNDO_ID = "u".repeat(32);
const REF = "r".repeat(32);

const OPENED = Object.freeze({
  ok: true, edit_id: EDIT_ID, type: "login", editable: true, name: "Example", email: "", username: "anna", url: "", notes: "", has_password: true, has_totp: false,
});

/** The package's modules and its texts. */
async function parts() {
  const { dir, load } = await pkg();
  const catalog = (/** @type {string} */ lang) => JSON.parse(readFileSync(join(dir, `locales.${lang}.json`), "utf8"));
  const [{ createItemForm }, { readOptions }, { createVaultList }, toast] = await Promise.all([
    load("pages/itemForm.mjs"),
    load("pages/generatorView.mjs"),
    load("pages/popupList.mjs"),
    load("pages/trashToast.mjs"),
  ]);
  return { createItemForm, readOptions, createVaultList, toast, texts: (/** @type {string} */ lang = "en") => textsOf(catalog(lang), lang) };
}

/** Timers the test runs by hand: what waits, and for how long. */
function manualTimers() {
  /** @type {Map<number, { fn: () => void, ms: number }>} */
  const waiting = new Map();
  let next = 0;
  return {
    setTimeout: (/** @type {() => void} */ fn, /** @type {number} */ ms) => {
      next += 1;
      waiting.set(next, { fn, ms });
      return next;
    },
    clearTimeout: (/** @type {number} */ id) => void waiting.delete(id),
    /** The delays that wait now. */
    delays: () => [...waiting.values()].map((w) => w.ms),
    /** Runs every timer that waits. */
    runAll() {
      const all = [...waiting.values()];
      waiting.clear();
      for (const w of all) w.fn();
    },
  };
}

/** Whether an element is there and shown: neither it nor a box around it is hidden. @param {any} element */
function visible(element) {
  if (element === null) return false;
  for (let at = element; at; at = at.parentNode) if (at instanceof FakeElement && at.hidden) return false;
  return true;
}

/**
 * The vault with one item, its edit form open, and "Move to trash" pressed; the line's timers are the test's.
 * @param {{ deleted?: any, undo?: (body: any) => any, name?: string, lang?: string }} [o] `deleted`: the answer of
 *   `item_delete`; `undo`: of `item_undo`
 */
async function deletedWorld({ deleted = { ok: true, undo_id: UNDO_ID, pending: false, has_passkey: false }, undo = () => ({ ok: true }), name = "Example", lang = "en" } = {}) {
  const doc = /** @type {any} */ (useDocument());
  doc.addEventListener = () => {};
  const p = await parts();
  const timers = manualTimers();
  const row = { ref: REF, name, username: "anna", favorite: false, type: "login", site: false, hasTotp: false, insecure: false, frameId: null };
  // The vault holds the item until it is deleted, and again after an Undo.
  let inVault = true;
  const list = {
    page: async () => null,
    list: async () => ({ favorites: null, all: { rows: inVault ? [row] : [], total: inVault ? 1 : 0 }, count: inVault ? 1 : 0 }),
    search: async () => ({ rows: [], total: 0 }),
    item: async () => ({ ok: true, name, username: "anna", type: "login", favorite: false, urls: [], copyable: ["username"], editable: true }),
    copy: async () => ({ ok: true }),
    openSite: async () => ({ ok: true }),
    itemCode: async () => ({ ok: false, reason: "not_found" }),
    fill: async () => ({ ok: false, reason: "not_offered" }),
  };
  /** @type {Array<{ type: string, body: any }>} */
  const requests = [];
  const request = async (/** @type {string} */ type, /** @type {any} */ body) => {
    requests.push({ type, body: structuredClone(body) });
    if (type === "item_edit_open") return { ...OPENED, name };
    if (type === "item_delete") {
      if (deleted.ok) inVault = false;
      return deleted;
    }
    if (type === "item_undo") {
      const reply = await undo(body);
      if (reply?.ok) inVault = true;
      return reply;
    }
    if (type === "generate") return { ok: true, generation_id: "g".repeat(32), value: "x", kind: "password", bits: 120, expires_at: 1 };
    return { ok: false, reason: "internal" };
  };
  const vault = p.createVaultList({
    texts: p.texts(lang),
    list,
    tabId: null,
    onFilled: () => {},
    onGrant: () => {},
    edit: {
      createForm: p.createItemForm,
      createToast: (/** @type {any} */ o) => p.toast.createTrashToast({ ...o, timers }),
      ui: { request },
      options: { load: async () => p.readOptions(null) },
      serverHost: "vault.example.com",
      openWebVault: () => {},
    },
  });
  await vault.reload();
  await click(one(vault.root, "menu-view"));
  await click(one(vault.root, "item-edit"));
  await click(one(vault.root, "edit-trash"));
  return { p, vault, timers, requests, el: (/** @type {string} */ role) => /** @type {any} */ (one(vault.root, role)) };
}

test("after_delete_the_list_shows_the_line_with_undo_for_ten_seconds", async () => {
  const w = await deletedWorld();
  assert.equal(w.p.toast.UNDO_SHOW_MS, 10_000);
  // The list is back, without the item, and the line is over it.
  assert.equal(w.el("item-form"), null);
  assert.equal(w.el("item-row"), null);
  assert.ok(visible(w.el("search")));
  const line = w.el("trash-line");
  assert.ok(visible(line));
  assert.equal(line.getAttribute("data-feature"), "edit");
  assert.equal(w.el("trash-title").textContent, "Example moved to trash");
  assert.equal(w.el("trash-body").textContent, "It stays in the trash for 30 days.");
  assert.equal(w.el("trash-passkey"), null);
  const undo = w.el("trash-undo");
  assert.deepEqual([undo.textContent, undo.getAttribute("type")], ["Undo", "button"]);
  // What the line says is read out; the plain toast of the list says nothing over it.
  assert.equal(w.el("trash-text").getAttribute("role"), "status");
  assert.equal(w.el("toast").hidden, true);
  // Ten seconds, then it is gone and nothing was sent.
  assert.deepEqual(w.timers.delays(), [w.p.toast.UNDO_SHOW_MS]);
  w.timers.runAll();
  assert.equal(visible(w.el("trash-line")), false);
  assert.equal(w.requests.some((r) => r.type === "item_undo"), false);
  // A deletion the background refused shows no line, and says why in the form.
  const refused = await deletedWorld({ deleted: { ok: false, reason: "not_editable" } });
  assert.equal(visible(refused.el("trash-line")), false);
  assert.equal(refused.el("edit-error").textContent, refused.p.texts().t("edit.error.not_editable"));
  // An item without a name has the popup's word for one.
  const unnamed = await deletedWorld({ name: "" });
  assert.equal(unnamed.el("trash-title").textContent, `${unnamed.p.texts().t("popup.item.unnamed")} moved to trash`);
});

test("undo_brings_the_row_back_and_hides_the_line", async () => {
  /** @type {(reply: any) => void} */
  let answer = () => {};
  const w = await deletedWorld({ undo: () => new Promise((resolve) => (answer = resolve)) });
  await click(w.el("trash-undo"));
  // The Undo reference goes up, nothing else.
  assert.deepEqual(w.requests.filter((r) => r.type === "item_undo").map((r) => r.body), [{ undo_id: UNDO_ID }]);
  // While the background waits for the server, the line stays (its ten seconds are stopped) and says so; a second
  // click sends nothing.
  assert.equal(w.el("trash-status").textContent, "Waiting until the deletion is confirmed. Ferret then puts it back.");
  assert.equal(w.el("trash-undo").hasAttribute("disabled"), true);
  assert.deepEqual(w.timers.delays(), []);
  await click(w.el("trash-undo"));
  assert.equal(w.requests.filter((r) => r.type === "item_undo").length, 1);
  // Put back: the line is gone, the row is back in the list, and the list says so.
  answer({ ok: true });
  await settle();
  assert.equal(visible(w.el("trash-line")), false);
  assert.ok(w.el("item-row"));
  assert.equal(w.el("toast").textContent, "Example is back.");
});

test("undo_offline_shows_where_the_item_is", async () => {
  const w = await deletedWorld({ undo: () => ({ ok: false, reason: "undo_offline" }) });
  await click(w.el("trash-undo"));
  // The line stays and says where the item is; the Undo reference is spent, so "Undo" is gone.
  assert.ok(visible(w.el("trash-line")));
  assert.equal(w.el("trash-status").textContent, "Can't undo without a network. The item is in the trash of the web vault for 30 days once the deletion is sent.");
  assert.equal(w.el("trash-undo"), null);
  assert.equal(w.el("item-row"), null, "nothing came back");
  // It goes after its own ten seconds.
  assert.deepEqual(w.timers.delays(), [w.p.toast.UNDO_SHOW_MS]);
  w.timers.runAll();
  assert.equal(visible(w.el("trash-line")), false);
  // The same in Norwegian, and the other refusals with their own text.
  const nb = await deletedWorld({ lang: "nb", undo: () => ({ ok: false, reason: "undo_offline" }) });
  await click(nb.el("trash-undo"));
  assert.equal(nb.el("trash-status").textContent, nb.p.texts("nb").t("edit.error.undo_offline"));
  // Any other answer leaves the outcome unknown (the background may have put the item back): the line says where to look,
  // and never "try again" with no Undo left.
  for (const [reason, key] of [["not_in_trash", "edit.error.not_in_trash"], ["internal", "edit.undo_failed"], ["vault_locked", "edit.undo_failed"], ["something_else", "edit.undo_failed"]]) {
    const r = await deletedWorld({ undo: () => ({ ok: false, reason }) });
    await click(r.el("trash-undo"));
    assert.equal(r.el("trash-status").textContent, r.p.texts().t(key), reason);
  }
  // A port that failed is a refusal too.
  const gone = await deletedWorld({ undo: () => Promise.reject(Object.assign(new Error("x"), { code: "disconnected" })) });
  await click(gone.el("trash-undo"));
  assert.equal(gone.el("trash-status").textContent, gone.p.texts().t("edit.undo_failed"));
  assert.equal(gone.el("trash-status").textContent, "Ferret could not confirm that the item is back. Look for it in the list, or in the trash of the web vault.");
  assert.doesNotMatch(gone.el("trash-status").textContent, /try again|nothing was saved/i);
});

test("the_line_names_the_passkey_when_the_item_has_one", async () => {
  const w = await deletedWorld({ deleted: { ok: true, undo_id: UNDO_ID, pending: true, has_passkey: true } });
  assert.equal(w.el("trash-passkey").textContent, "Its passkey is in the trash too.");
  assert.equal(w.el("trash-title").textContent, "Example moved to trash");
  // The line on its own: the same.
  useDocument();
  const line = w.p.toast.createTrashToast({ texts: w.p.texts(), ui: { request: async () => ({ ok: true }) }, onUndone: () => {}, timers: manualTimers() });
  line.show({ name: "Mail", undoId: UNDO_ID, hasPasskey: true });
  assert.equal(/** @type {any} */ (one(line.root, "trash-passkey")).textContent, "Its passkey is in the trash too.");
  line.show({ name: "Mail", undoId: UNDO_ID, hasPasskey: false });
  assert.equal(one(line.root, "trash-passkey"), null, "a second line replaces the first");
});

test("a_lock_hides_the_line", async () => {
  /** @type {(reply: any) => void} */
  let answer = () => {};
  const w = await deletedWorld({ undo: () => new Promise((resolve) => (answer = resolve)) });
  assert.ok(visible(w.el("trash-line")));
  await click(w.el("trash-undo"));
  // The vault locks (the popup empties the list's parts): the line is gone with its name.
  w.vault.wipe();
  assert.equal(visible(w.el("trash-line")), false);
  assert.equal(w.el("trash-title"), null);
  // The background ends the Undo on the lock; whatever it answers then shows nothing.
  answer({ ok: false, reason: "vault_locked" });
  await settle();
  assert.equal(visible(w.el("trash-line")), false);
  assert.equal(w.el("toast").hidden, true);
  // The popup empties the list's parts when its view is built again (the lock) and when it closes, and hands the line in
  // through the generated module of the feature.
  const popup = readFileSync(join(src, "pages", "popup.mjs"), "utf8");
  const teardown = /teardown = \(\) => \{([\s\S]*?)\n {4}\};/.exec(popup)?.[1] ?? "";
  assert.match(teardown, /vault\.wipe\(\)/);
  assert.match(popup, /import \{[^}]*\bcreateTrashToast\b[^}]*\} from "\.\/edit\.gen\.mjs"/);
  assert.match(popup, /createToast: typeof createTrashToast === "function" \? createTrashToast : null/);
});
