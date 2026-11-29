// A new item from the popup (itemForm.mjs in mode `new`, "+ New" in popupList.mjs) and "Move to trash" in the edit form,
// on a small stand-in for the DOM with the texts of the built package (the test variant, `edit` on), against a canned
// background:
//
// - a new login is filled in from the open tab (its name and address, with the line that says so) and gets a generated
//   password at once, shown; without a web page nothing is filled in and nothing is said about the tab;
// - the type choice shows the fields of a login, a note or a card, and a switch empties the fields of the old type;
// - "+ Add a one-time code" opens the one-time code field;
// - a new card sends its fields as the card keys, a new note its name and text only, and no new item carries an edit or
//   Undo reference;
// - "Move to trash" asks nothing and is never the form's default button.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { FakeElement, click, fire, one, settle, textsOf, useDocument } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";

const EDIT_ID = "e".repeat(32);
const UNDO_ID = "u".repeat(32);
const REF = "r".repeat(32);
const TYPED_SECRET = "JBSWY3DPEHPK3PXP";
const GENERATED = "Generated-Zq9!-Sentinel-41";
const CARD_NUMBER = "4111111111111111";
const CARD_CODE = "737";

/** The answer of `item_new_prefill` for a tab on a web page. */
const PREFILL = Object.freeze({ ok: true, name: "example.com", url: "https://www.example.com", host: "www.example.com" });

/** The answer of `item_edit_open` for a login (the edit form, for "Move to trash"). */
const OPENED = Object.freeze({
  ok: true, edit_id: EDIT_ID, type: "login", editable: true, name: "Example", email: "anna@example.com", username: "anna",
  url: "https://login.example.com", notes: "", has_password: true, has_totp: false,
});

const PREVIEW = Object.freeze({ ok: true, issuer: "Example", label: "anna", digits: 6, period: 30, algorithm: "SHA1", code: "482913", seconds_left: 21, own_host: false });

/** Timers that run at once: the 300 ms of the preview are the flow's test (itemFormFlow.test.mjs). */
const IMMEDIATE = { setTimeout: (/** @type {() => void} */ fn) => (fn(), 1), clearTimeout: () => {} };

/** The package's modules and its texts. */
async function parts() {
  const { dir, load } = await pkg();
  const catalog = (/** @type {string} */ lang) => JSON.parse(readFileSync(join(dir, `locales.${lang}.json`), "utf8"));
  const [{ createItemForm }, { readOptions, requestOf }, { createVaultList }, { createTrashToast }] = await Promise.all([
    load("pages/itemForm.mjs"),
    load("pages/generatorView.mjs"),
    load("pages/popupList.mjs"),
    load("pages/trashToast.mjs"),
  ]);
  return { createItemForm, readOptions, requestOf, createVaultList, createTrashToast, texts: (/** @type {string} */ lang = "en") => textsOf(catalog(lang), lang) };
}

/**
 * A canned background: every request is kept; `answer` may answer one instead of the defaults.
 * @param {(type: string, body: any) => any} [answer]
 */
function background(answer) {
  /** @type {Array<{ type: string, body: any }>} */
  const requests = [];
  let made = 0;
  const request = async (/** @type {string} */ type, /** @type {any} */ body) => {
    requests.push({ type, body: structuredClone(body) });
    const own = answer?.(type, body);
    if (own !== undefined) return own;
    if (type === "item_save") return { ok: true, pending: true };
    if (type === "item_delete") return { ok: true, undo_id: UNDO_ID, pending: true, has_passkey: false };
    if (type === "item_new_prefill") return { ...PREFILL };
    if (type === "totp_preview") return { ...PREVIEW };
    if (type === "generate") {
      made += 1;
      return { ok: true, generation_id: "g".repeat(32), value: made === 1 ? GENERATED : `${GENERATED}-${made}`, kind: "password", bits: 120, expires_at: 1 };
    }
    return { ok: false, reason: "internal" };
  };
  return { requests, request, types: () => requests.map((r) => r.type), saved: () => requests.find((r) => r.type === "item_save")?.body };
}

/**
 * A new-item form on its own, with what it reported.
 * @param {{ start?: any, answer?: (type: string, body: any) => any, lang?: string }} [o]
 */
async function newWorld({ start = PREFILL, answer, lang = "en" } = {}) {
  const doc = useDocument();
  const p = await parts();
  const bg = background(answer);
  /** @type {any[]} */
  const events = [];
  const form = p.createItemForm({
    texts: p.texts(lang),
    ui: { request: bg.request },
    mode: "new",
    start,
    options: { load: async () => p.readOptions(null) },
    onSaved: (/** @type {any} */ r) => events.push(["saved", r]),
    onCancel: () => events.push(["cancelled"]),
    onDeleted: (/** @type {any} */ r) => events.push(["deleted", r]),
    serverHost: "vault.example.com",
    timers: IMMEDIATE,
  });
  await settle();
  return { doc, p, bg, form, events, el: (/** @type {string} */ role) => /** @type {any} */ (one(form.root, role)) };
}

/** Types `text` into a field as a person does (the value, then the input event). @param {any} input @param {string} text */
async function typeInto(input, text) {
  input.value = text;
  fire(input, "input");
  await settle();
}

/** Every element below `root`. @param {any} root @returns {FakeElement[]} */
function elements(root) {
  /** @type {FakeElement[]} */
  const out = [];
  const walk = (/** @type {any} */ n) => {
    if (n instanceof FakeElement) out.push(n);
    for (const c of n.childNodes ?? []) walk(c);
  };
  walk(root);
  return out;
}

/** What the page shows or carries apart from the fields' values: every text and every attribute. @param {any} root */
const shownText = (root) => elements(root).map((e) => [e.textContent, ...e.attributes.values()].join(" ")).join(" ");

/** Whether an element is there and shown: neither it nor a box around it is hidden. @param {any} element */
function visible(element) {
  if (element === null) return false;
  for (let at = element; at; at = at.parentNode) if (at instanceof FakeElement && at.hidden) return false;
  return true;
}

/** The label of a field (the text of the label that names it). @param {any} root @param {any} input */
const labelOf = (root, input) => elements(root).find((e) => e.tagName === "LABEL" && e.getAttribute("for") === input.getAttribute("id"))?.textContent ?? null;

/** The roles of the fields of each type. */
const LOGIN = ["edit-url", "edit-username", "edit-password", "edit-password-generate", "edit-totp-add"];
const NOTE = ["edit-notes"];
const CARD = ["edit-card-holder", "edit-card-brand", "edit-card-number", "edit-card-exp-month", "edit-card-exp-year", "edit-card-code"];

/**
 * The vault list with "+ New" and an item whose view has "Edit", wired to a canned background. `timers` is the clock of the
 * list's search delay (the real one by default); `queries` keeps the query of every list the vault built.
 * @param {{ tabId?: number | null, answer?: (type: string, body: any) => any, timers?: any }} [o]
 */
async function listWorld({ tabId = 7, answer, timers = globalThis } = {}) {
  const doc = /** @type {any} */ (useDocument());
  doc.addEventListener = () => {};
  const p = await parts();
  const row = { ref: REF, name: "Example", username: "anna", favorite: false, type: "login", site: false, hasTotp: false, insecure: false, frameId: null };
  const view = { ok: true, name: "Example", username: "anna", type: "login", favorite: false, urls: [], copyable: ["username"], editable: true };
  /** @type {string[]} */
  const queries = [];
  const list = {
    page: async () => null,
    list: async (/** @type {{ query: string }} */ { query }) => {
      queries.push(query);
      return { favorites: null, all: { rows: [row], total: 1 }, count: 1 };
    },
    search: async () => ({ rows: [], total: 0 }),
    item: async () => structuredClone(view),
    copy: async () => ({ ok: true }),
    openSite: async () => ({ ok: true }),
    itemCode: async () => ({ ok: false, reason: "not_found" }),
    fill: async () => ({ ok: false, reason: "not_offered" }),
  };
  const bg = background((type, body) => answer?.(type, body) ?? (type === "item_edit_open" ? structuredClone(OPENED) : undefined));
  const vault = p.createVaultList({
    texts: p.texts(),
    list,
    tabId,
    onFilled: () => {},
    onGrant: () => {},
    edit: { createForm: p.createItemForm, createToast: p.createTrashToast, ui: { request: bg.request }, options: { load: async () => p.readOptions(null) }, serverHost: "vault.example.com", openWebVault: () => {} },
    timers,
  });
  await vault.reload();
  return { doc, p, bg, vault, queries, el: (/** @type {string} */ role) => /** @type {any} */ (one(vault.root, role)) };
}

/** A clock whose timers run only when the test says so: `due()` counts the waiting ones, `run()` runs them. */
function manualClock() {
  /** @type {Map<number, () => void>} */
  const waiting = new Map();
  let next = 1;
  return {
    timers: {
      setTimeout: (/** @type {() => void} */ fn) => {
        waiting.set(next, fn);
        return next++;
      },
      clearTimeout: (/** @type {number} */ id) => void waiting.delete(id),
    },
    due: () => waiting.size,
    async run() {
      const fns = [...waiting.values()];
      waiting.clear();
      for (const fn of fns) fn();
      await settle();
    },
  };
}

test("a_new_login_is_prefilled_from_the_tab_and_has_a_generated_password", async () => {
  const w = await newWorld();
  assert.equal(w.el("edit-title").textContent, "New login");
  // The line that says where the values came from, with the host to show.
  assert.ok(visible(w.el("edit-prefill")));
  assert.equal(w.el("edit-prefill").textContent, "Filled in from the open tab: www.example.com");
  assert.deepEqual([w.el("edit-name").value, w.el("edit-url").value], ["example.com", "https://www.example.com"]);
  // The password is generated with the popup's options as the form opens, and shown.
  assert.deepEqual(w.bg.requests.filter((r) => r.type === "generate").map((r) => r.body), [w.p.requestOf(w.p.readOptions(null))]);
  const password = w.el("edit-password");
  assert.equal(password.value, GENERATED);
  assert.deepEqual([password.getAttribute("data-masked"), w.el("edit-password-show").getAttribute("aria-pressed")], ["false", "true"]);
  assert.equal(shownText(w.form.root).includes(GENERATED), false, "only in the field");
  // "E-mail or user name" is one field, saved as the user name; a new item has no e-mail field and nothing to delete.
  assert.equal(labelOf(w.form.root, w.el("edit-username")), "E-mail or user name");
  assert.equal(visible(w.el("edit-email")), false);
  assert.equal(w.el("edit-trash"), null);
  assert.equal(w.el("edit-password-unchanged"), null, "nothing is stored, so nothing is unchanged");
  // The order of the sketch: name, website, e-mail or user name, password, then the one-time code.
  const order = elements(w.form.root).map((e) => e.getAttribute("data-role")).filter((r) => ["edit-name", "edit-url", "edit-username", "edit-password", "edit-totp-add"].includes(String(r)));
  assert.deepEqual(order, ["edit-name", "edit-url", "edit-username", "edit-password", "edit-totp-add"]);
  // Save: what the form holds, the type, and no reference of any kind (a new item is made, nothing else).
  await typeInto(w.el("edit-username"), "anna@example.com");
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { type: "login", name: "example.com", url: "https://www.example.com", username: "anna@example.com", password: GENERATED });
  assert.deepEqual(w.events, [["saved", { pending: true, ref: null, name: "example.com" }]]);
  // "+ New" in the vault asks the background for the tab's values by the tab's id, never with an address.
  const l = await listWorld({ tabId: 7 });
  assert.equal(l.el("vault-new").textContent, "+ New");
  assert.equal(l.el("vault-new").getAttribute("data-feature"), "edit");
  await click(l.el("vault-new"));
  assert.deepEqual(l.bg.requests.find((r) => r.type === "item_new_prefill")?.body, { tab_id: 7 });
  assert.ok(l.el("item-form"));
  assert.equal(l.el("edit-prefill").textContent, "Filled in from the open tab: www.example.com");
  assert.equal(l.vault.busy(), true);
  // Saved: back on the list, which says so.
  fire(l.el("edit-form"), "submit");
  await settle();
  assert.equal(l.el("item-form"), null);
  assert.ok(l.el("item-row"));
  assert.equal(l.el("toast").textContent, "Saved. Waiting for sync.");
  assert.equal(Object.hasOwn(l.bg.saved(), "edit_id"), false);
  assert.equal(Object.hasOwn(l.bg.saved(), "undo_id"), false);
});

test("a_new_login_without_a_web_page_starts_empty_and_says_nothing_about_the_tab", async () => {
  // The background found no web page in the tab (about:addons, a page of the browser, a file).
  for (const start of [{ ok: true }, {}, null]) {
    const w = await newWorld({ start });
    assert.equal(w.el("edit-prefill"), null, JSON.stringify(start));
    assert.deepEqual([w.el("edit-name").value, w.el("edit-url").value, w.el("edit-username").value], ["", "", ""]);
    // The password is generated all the same: a new login gets one.
    assert.equal(w.el("edit-password").value, GENERATED);
    // Without a name nothing is sent.
    fire(w.el("edit-form"), "submit");
    await settle();
    assert.equal(w.bg.types().includes("item_save"), false);
    assert.equal(w.el("edit-error").textContent, "Give the item a name.");
  }
  // A popup that is about no tab asks nothing about one, and a refused prefill fills nothing in.
  const none = await listWorld({ tabId: null });
  await click(none.el("vault-new"));
  assert.equal(none.bg.types().includes("item_new_prefill"), false);
  assert.ok(none.el("item-form"));
  assert.equal(none.el("edit-prefill"), null);
  assert.equal(none.el("edit-name").value, "");
  const refused = await listWorld({ answer: (type) => (type === "item_new_prefill" ? Promise.reject(Object.assign(new Error("x"), { code: "vault_locked" })) : undefined) });
  await click(refused.el("vault-new"));
  assert.ok(refused.el("item-form"));
  assert.equal(refused.el("edit-prefill"), null);
  assert.equal(refused.el("edit-url").value, "");
  // Cancel goes back to the list, and nothing was saved.
  await click(refused.el("edit-cancel"));
  assert.equal(refused.el("item-form"), null);
  assert.ok(refused.el("item-row"));
  assert.ok(visible(refused.el("search")));
  assert.equal(refused.bg.types().includes("item_save"), false);
});

test("a_sync_while_the_tab_values_load_keeps_the_new_form", async () => {
  // The tab's values are on their way when the sync changes something and the popup reads the list again by itself.
  /** @type {(reply: any) => void} */
  let answer = () => {};
  const w = await listWorld({ answer: (type) => (type === "item_new_prefill" ? new Promise((resolve) => (answer = resolve)) : undefined) });
  await click(w.el("vault-new"));
  assert.equal(w.vault.busy(), true, "the popup does not build the list again now");
  await w.vault.reload({ automatic: true });
  assert.equal(w.el("item-row"), null, "the list was not built under the form that is opening");
  assert.equal(visible(w.el("search")), false);
  // The values come: the form opens as if nothing happened.
  answer({ ...PREFILL });
  await settle();
  assert.ok(w.el("item-form"));
  assert.equal(w.el("edit-prefill").textContent, "Filled in from the open tab: www.example.com");
  // Cancel: the list is back with its search and "+ New".
  await click(w.el("edit-cancel"));
  assert.ok(w.el("item-row"));
  assert.ok(visible(w.el("search")));
  assert.ok(visible(w.el("vault-new")));
});

test("the_type_choice_shows_the_fields_of_login_note_and_card", async () => {
  const w = await newWorld();
  const choice = w.el("edit-type");
  assert.equal(choice.getAttribute("aria-label"), "Type");
  const buttons = ["login", "note", "card"].map((type) => w.el(`edit-type-${type}`));
  assert.deepEqual(buttons.map((b) => b.textContent), ["Login", "Note", "Card"]);
  assert.ok(buttons.every((b) => b.getAttribute("type") === "button"), "a type is no submit");
  /** @param {string} type */
  const expect = (type) => {
    assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["login", "note", "card"].map((t) => String(t === type)), type);
    assert.ok(visible(w.el("edit-name")), `${type}: every type has a name`);
    for (const role of LOGIN) assert.equal(visible(w.el(role)), type === "login", `${type}: ${role}`);
    for (const role of NOTE) assert.equal(visible(w.el(role)), type === "note", `${type}: ${role}`);
    for (const role of CARD) assert.equal(visible(w.el(role)), type === "card", `${type}: ${role}`);
    assert.equal(visible(w.el("edit-prefill")), type === "login", `${type}: the line about the tab is the login's`);
    assert.equal(w.el("edit-title").textContent, { login: "New login", note: "New note", card: "New card" }[type]);
  };
  expect("login");
  await click(w.el("edit-type-note"));
  expect("note");
  assert.equal(labelOf(w.form.root, w.el("edit-notes")), "Text");
  await click(w.el("edit-type-card"));
  expect("card");
  assert.deepEqual(CARD.map((role) => labelOf(w.form.root, w.el(role))), ["Cardholder", "Brand", "Card number", "Expiry month", "Expiry year", "Security code"]);
  // The card number and the security code are hidden as they are typed, with a show button each. They are text fields
  // whose characters the style sheet hides, never password fields: the browser's password manager would take a field
  // that ever was one for a password to save. No card field asks the browser to fill or keep it.
  for (const role of CARD) assert.equal(w.el(role).getAttribute("autocomplete"), "off", role);
  for (const [role, show] of [["edit-card-number", "Show card number"], ["edit-card-code", "Show security code"]]) {
    const input = w.el(role);
    assert.deepEqual([input.getAttribute("type"), input.getAttribute("data-masked")], ["text", "true"], role);
    for (const hint of ["data-1p-ignore", "data-lpignore", "data-bwignore"]) assert.equal(input.getAttribute(hint), "true", `${role}: ${hint}`);
    assert.equal(w.el(`${role}-show`).getAttribute("aria-label"), show);
  }
  await click(w.el("edit-type-login"));
  expect("login");
  // Every control has a name in both languages.
  for (const lang of ["en", "nb"]) {
    const n = await newWorld({ lang });
    for (const type of ["note", "card", "login"]) {
      await click(n.el(`edit-type-${type}`));
      const all = elements(n.form.root);
      const labels = all.filter((e) => e.tagName === "LABEL").map((e) => e.getAttribute("for"));
      for (const control of all) {
        if (control.tagName === "BUTTON") assert.ok((control.getAttribute("aria-label") ?? control.textContent.trim()) !== "", `${lang} ${type}: ${control.getAttribute("data-role")}`);
        if (control.tagName === "INPUT" || control.tagName === "TEXTAREA") assert.ok(labels.includes(control.getAttribute("id")), `${lang} ${type}: ${control.getAttribute("data-role")} has a label`);
      }
    }
  }
});

test("add_a_one_time_code_opens_the_totp_field", async () => {
  const w = await newWorld();
  // Closed at first: only the button.
  assert.equal(w.el("edit-totp-add").textContent, "+ Add a one-time code");
  assert.equal(w.el("edit-totp-add").getAttribute("type"), "button");
  assert.equal(visible(w.el("edit-totp")), false);
  await click(w.el("edit-totp-add"));
  // Open: the field (hidden text, like a password), and the button is gone; the field has the focus.
  assert.ok(visible(w.el("edit-totp")));
  assert.equal(visible(w.el("edit-totp-add")), false);
  assert.equal(w.doc.activeElement, w.el("edit-totp"));
  assert.deepEqual([w.el("edit-totp").getAttribute("type"), w.el("edit-totp").getAttribute("data-masked")], ["text", "true"]);
  // A new item has no stored code: nothing is kept, and there is nothing to remove.
  assert.equal(w.el("edit-totp-kept"), null);
  assert.equal(w.el("edit-totp-remove"), null);
  // The preview works as in the edit form, and Save sends the pasted text.
  await typeInto(w.el("edit-totp"), TYPED_SECRET);
  assert.deepEqual(w.bg.requests.filter((r) => r.type === "totp_preview").map((r) => r.body), [{ totp_secret: TYPED_SECRET, name: "example.com" }]);
  assert.equal(w.el("edit-totp-preview").textContent, "Preview: 482 913");
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { type: "login", name: "example.com", url: "https://www.example.com", password: GENERATED, totp_secret: TYPED_SECRET });
  assert.equal(shownText(w.form.root).includes(TYPED_SECRET), false);
});

test("a_new_card_sends_its_fields_as_card_keys", async () => {
  const w = await newWorld();
  await click(w.el("edit-type-card"));
  await typeInto(w.el("edit-name"), "Visa");
  await typeInto(w.el("edit-card-holder"), "Anna Example");
  await typeInto(w.el("edit-card-brand"), "Visa");
  await typeInto(w.el("edit-card-number"), CARD_NUMBER);
  await typeInto(w.el("edit-card-exp-month"), "08");
  await typeInto(w.el("edit-card-exp-year"), "2029");
  await typeInto(w.el("edit-card-code"), CARD_CODE);
  // "show" shows only what was typed, and the values live only in the fields.
  await click(w.el("edit-card-number-show"));
  assert.deepEqual([w.el("edit-card-number").getAttribute("data-masked"), w.el("edit-card-number-show").getAttribute("aria-pressed")], ["false", "true"]);
  assert.equal(w.el("edit-card-number").getAttribute("type"), "text", "never a password field");
  assert.equal(shownText(w.form.root).includes(CARD_NUMBER), false);
  assert.equal(shownText(w.form.root).includes(CARD_CODE), false);
  fire(w.el("edit-form"), "submit");
  await settle();
  // The card keys of `item_save`, and nothing of a login (the generated password stays behind).
  assert.deepEqual(w.bg.saved(), {
    type: "card", name: "Visa", card_holder: "Anna Example", card_brand: "Visa", card_number: CARD_NUMBER, card_exp_month: "08", card_exp_year: "2029", card_code: CARD_CODE,
  });
  // Empty fields are left out.
  const bare = await newWorld({ start: { ok: true } });
  await click(bare.el("edit-type-card"));
  await typeInto(bare.el("edit-name"), "Card");
  fire(bare.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(bare.bg.saved(), { type: "card", name: "Card" });
});

test("a_new_note_sends_name_and_text_only", async () => {
  const w = await newWorld();
  await click(w.el("edit-type-note"));
  // The name typed for the item stays; the note has no address, no password and no code.
  await typeInto(w.el("edit-name"), "Recovery codes");
  await typeInto(w.el("edit-notes"), "one\ntwo\nthree");
  assert.equal(w.el("edit-notes").tagName, "TEXTAREA");
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { type: "note", name: "Recovery codes", notes: "one\ntwo\nthree" });
  // A note with no text: the name alone.
  const empty = await newWorld();
  await click(empty.el("edit-type-note"));
  fire(empty.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(empty.bg.saved(), { type: "note", name: "example.com" });
});

test("switching_type_wipes_the_fields_of_the_old_type", async () => {
  const w = await newWorld();
  await typeInto(w.el("edit-username"), "anna");
  await typeInto(w.el("edit-url"), "https://typed.example.com");
  await click(w.el("edit-totp-add"));
  await typeInto(w.el("edit-totp"), TYPED_SECRET);
  // To a card: nothing of the login is left in its fields, and its preview is gone.
  await click(w.el("edit-type-card"));
  for (const role of ["edit-url", "edit-username", "edit-password", "edit-totp"]) assert.equal(w.el(role).value, "", role);
  assert.equal(w.el("edit-totp-info").childNodes.length, 0);
  assert.equal(w.el("edit-password").getAttribute("data-masked"), "true", "the password field is closed again");
  await typeInto(w.el("edit-card-number"), CARD_NUMBER);
  await click(w.el("edit-card-number-show"));
  await typeInto(w.el("edit-card-code"), CARD_CODE);
  // To a note: nothing of the card is left.
  await click(w.el("edit-type-note"));
  for (const role of CARD) assert.equal(w.el(role).value, "", role);
  assert.equal(w.el("edit-card-number").getAttribute("data-masked"), "true", "hidden again");
  await typeInto(w.el("edit-notes"), "a note");
  // Back to a login: the note's text is gone, the tab's values come back, a new password is generated and the code is closed.
  await click(w.el("edit-type-login"));
  assert.equal(w.el("edit-notes").value, "");
  assert.deepEqual([w.el("edit-url").value, w.el("edit-username").value], ["https://www.example.com", ""]);
  assert.equal(w.el("edit-password").value, `${GENERATED}-2`);
  assert.equal(visible(w.el("edit-totp")), false);
  assert.ok(visible(w.el("edit-totp-add")));
  assert.equal(w.el("edit-name").value, "example.com", "the name is every type's");
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { type: "login", name: "example.com", url: "https://www.example.com", password: `${GENERATED}-2` });
  // A password that the core gives after the switch never lands in the closed login.
  /** @type {(reply: any) => void} */
  let late = () => {};
  const slow = await newWorld({ answer: (type) => (type === "generate" ? new Promise((resolve) => (late = resolve)) : undefined) });
  await click(slow.el("edit-type-note"));
  late({ ok: true, generation_id: "g".repeat(32), value: GENERATED, kind: "password", bits: 120, expires_at: 1 });
  await settle();
  assert.equal(slow.el("edit-password").value, "");
  fire(slow.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(slow.bg.saved(), { type: "note", name: "example.com" });
});

test("delete_needs_no_confirmation_and_is_never_the_default_button", async () => {
  const asked = [];
  const before = /** @type {any} */ (globalThis).confirm;
  /** @type {any} */ (globalThis).confirm = () => {
    asked.push("confirm");
    return false;
  };
  try {
    const w = await listWorld();
    await click(w.el("menu-view"));
    await click(w.el("item-edit"));
    const form = w.el("edit-form");
    const trash = w.el("edit-trash");
    // A plain button at the foot, never the form's submit, never the focus at the start, after every field.
    assert.equal(trash.getAttribute("type"), "button");
    assert.notEqual(w.doc.activeElement, trash);
    const controls = elements(form).filter((e) => ["BUTTON", "INPUT", "TEXTAREA"].includes(e.tagName));
    assert.equal(controls.at(-1), trash, "the last control of the form");
    assert.deepEqual(controls.filter((c) => c.getAttribute("type") === "submit").map((c) => c.getAttribute("data-role")), ["edit-save"]);
    // Enter (the form's submit) saves and never deletes.
    fire(form, "submit");
    await settle();
    assert.equal(w.bg.types().includes("item_delete"), false);
    // One click moves the item to the trash: no question, no second step, only the edit reference goes up.
    const d = await listWorld();
    await click(d.el("menu-view"));
    await click(d.el("item-edit"));
    await click(d.el("edit-trash"));
    assert.deepEqual(asked, []);
    assert.deepEqual(d.bg.requests.filter((r) => r.type === "item_delete").map((r) => r.body), [{ edit_id: EDIT_ID }]);
    assert.equal(d.el("item-form"), null, "the list is back at once");
    assert.ok(visible(d.el("trash-line")));
    // A new item has nothing to delete.
    const n = await newWorld();
    assert.equal(n.el("edit-trash"), null);
  } finally {
    /** @type {any} */ (globalThis).confirm = before;
  }
});

test("a_search_that_would_land_late_never_takes_the_view_a_form_or_a_menu_away", async () => {
  // The control: a search that nobody interrupts is made when its delay is over.
  const c = manualClock();
  const plain = await listWorld({ timers: c.timers });
  await typeInto(plain.el("search"), "Exa");
  assert.equal(c.due(), 1, "the search waits for the typing to stop");
  await c.run();
  assert.equal(plain.queries.at(-1), "Exa", "the list is built for the typed text");

  // An item's view opened from a row while the search still waits: the view stays, and back in the list the search is the box's.
  const v = manualClock();
  const viewed = await listWorld({ timers: v.timers });
  await typeInto(viewed.el("search"), "Exa");
  await click(viewed.el("menu-view"));
  assert.equal(v.due(), 0, "opening the item's view drops the waiting search");
  await v.run();
  assert.ok(viewed.el("item-name"), "the item's view is still there");
  assert.equal(viewed.el("item-row"), null, "no list was built in its place");
  // The edit form opened from that view stays too.
  await click(viewed.el("item-edit"));
  await v.run();
  assert.ok(viewed.el("item-form"), "the edit form is still there");
  await click(viewed.el("edit-cancel"));
  await click(viewed.el("back"));
  assert.equal(viewed.queries.at(-1), "Exa", "the list after the view searches for what the box holds");

  // "+ New" while the search still waits: the new form stays.
  const n = manualClock();
  const fresh = await listWorld({ timers: n.timers });
  await typeInto(fresh.el("search"), "Exa");
  await click(fresh.el("vault-new"));
  assert.equal(n.due(), 0, "opening the new form drops the waiting search");
  await n.run();
  assert.ok(fresh.el("item-form"), "the new form is still there");
  await click(fresh.el("edit-cancel"));
  assert.equal(fresh.queries.at(-1), "Exa");

  // A row's menu opened while the search still waits: the menu stays open on the row the user chose.
  const m = manualClock();
  const menu = await listWorld({ timers: m.timers });
  const before = menu.queries.length;
  await typeInto(menu.el("search"), "Exa");
  // The menu moves the focus to its first entry; the stand-in page has no selector queries.
  menu.el("row-menu").querySelector = () => null;
  await click(menu.el("more"));
  assert.equal(m.due(), 0, "opening a row's menu drops the waiting search");
  await m.run();
  assert.equal(menu.queries.length, before, "no list was built under the menu");
  assert.equal(menu.el("row-menu").hidden, false, "the menu is still open");
});
