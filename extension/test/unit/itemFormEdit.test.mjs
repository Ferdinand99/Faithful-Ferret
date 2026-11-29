// The popup's edit form for an existing note or card (itemForm.mjs in mode `edit` with a note or a card, "Edit" in
// popupList.mjs), the masked secret fields of every form, and the list after a failed reload, on a small stand-in for the
// DOM with the texts of the built package (the test variant, `edit` on), against a canned background:
//
// - a note's form shows its text and saves only a change; a card's form shows the holder, the brand and the expiry;
// - the card number and the security code start empty with the "Unchanged" hint, are left out when empty (the stored ones
//   are kept), and "show" shows only what was typed;
// - the forms are emptied on save, cancel and lock, and `item_changed` keeps nothing;
// - an identity (or another type) has no form here and is sent to the web vault; a stored value over a limit is refused
//   and never clipped;
// - no field of any form is ever a password field to the browser (its password manager would offer to save it): the
//   password, the one-time code, the card number and the security code are text fields whose characters are hidden, each
//   described as hidden to a screen reader, and nothing typed is ever logged;
// - the list is built again by the sync after the reload that follows a closed form failed.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { FakeElement, click, fire, one, settle, textsOf, useDocument } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";

const EDIT_ID = "e".repeat(32);
const REF = "r".repeat(32);
const CARD_NUMBER = "4111111111111111";
const CARD_CODE = "737";
const TYPED = "Typed7Password3Needle9q";
const TYPED_SECRET = "JBSWY3DPEHPK3PXP";
const GENERATED = "Generated-Zq9!-Sentinel-41";

/** The answer of `item_edit_open` for a note. */
const NOTE = Object.freeze({ ok: true, edit_id: EDIT_ID, type: "note", editable: true, name: "Recovery codes", notes: "one\ntwo\nthree" });
/** The answer of `item_edit_open` for a card with a number and a security code stored (never sent). */
const CARD = Object.freeze({
  ok: true, edit_id: EDIT_ID, type: "card", editable: true, name: "Visa", card_holder: "Anna Example", card_brand: "Visa",
  card_exp_month: "08", card_exp_year: "2029", has_card_number: true, has_card_code: true,
});
/** A login (the masked password and one-time code fields). */
const LOGIN = Object.freeze({
  ok: true, edit_id: EDIT_ID, type: "login", editable: true, name: "Example", email: "anna@example.com", username: "anna",
  url: "https://login.example.com", notes: "", has_password: true, has_totp: true,
});

const PREVIEW = Object.freeze({ ok: true, issuer: "Example", label: "anna", digits: 6, period: 30, algorithm: "SHA1", code: "482913", seconds_left: 21, own_host: false });

/** Timers that run at once: the 300 ms of the preview are the flow's test (itemFormFlow.test.mjs). */
const IMMEDIATE = { setTimeout: (/** @type {() => void} */ fn) => (fn(), 1), clearTimeout: () => {} };

/** The card's fields in the order of the form. */
const CARD_ROLES = Object.freeze(["edit-card-holder", "edit-card-brand", "edit-card-number", "edit-card-exp-month", "edit-card-exp-year", "edit-card-code"]);

/** The package's modules and its texts. */
async function parts() {
  const { dir, load } = await pkg();
  const catalog = (/** @type {string} */ lang) => JSON.parse(readFileSync(join(dir, `locales.${lang}.json`), "utf8"));
  const [{ createItemForm }, { readOptions }, { createVaultList }, { EDIT_LIMITS }] = await Promise.all([
    load("pages/itemForm.mjs"),
    load("pages/generatorView.mjs"),
    load("pages/popupList.mjs"),
    load("shared/protocol.mjs"),
  ]);
  return { createItemForm, readOptions, createVaultList, EDIT_LIMITS, texts: (/** @type {string} */ lang = "en") => textsOf(catalog(lang), lang) };
}

/**
 * A canned background: every request is kept; `answer` may answer one instead of the defaults.
 * @param {(type: string, body: any) => any} [answer]
 */
function background(answer) {
  /** @type {Array<{ type: string, body: any }>} */
  const requests = [];
  const request = async (/** @type {string} */ type, /** @type {any} */ body) => {
    requests.push({ type, body: structuredClone(body) });
    const own = answer?.(type, body);
    if (own !== undefined) return own;
    if (type === "item_save") return { ok: true, pending: true };
    if (type === "item_delete") return { ok: true, undo_id: "u".repeat(32), pending: true, has_passkey: false };
    if (type === "totp_preview") return { ...PREVIEW };
    if (type === "generate") return { ok: true, generation_id: "g".repeat(32), value: GENERATED, kind: "password", bits: 120, expires_at: 1 };
    if (type === "item_new_prefill") return { ok: true, name: "example.com", url: "https://www.example.com", host: "www.example.com" };
    return { ok: false, reason: "internal" };
  };
  return { requests, request, types: () => requests.map((r) => r.type), saved: () => requests.find((r) => r.type === "item_save")?.body };
}

/**
 * Records every `type` a field of the document is ever given: a field that once was `type=password` is a password field
 * to Firefox's password manager for good.
 * @param {any} doc @returns {string[]}
 */
function typesEverSet(doc) {
  /** @type {string[]} */
  const seen = [];
  const make = doc.createElement;
  doc.createElement = (/** @type {string} */ tag) => {
    const element = make(tag);
    if (tag !== "input") return element;
    const set = element.setAttribute.bind(element);
    element.setAttribute = (/** @type {string} */ name, /** @type {string} */ value) => {
      if (name === "type") seen.push(String(value));
      set(name, value);
    };
    return element;
  };
  return seen;
}

/**
 * Makes the stand-in document's fields rewrite a value as a browser does when it is put in (HTML value sanitisation): a
 * text area turns CR LF and a lone CR into LF, a one-line field drops CR and LF.
 * @param {any} doc
 */
function sanitising(doc) {
  const make = doc.createElement;
  doc.createElement = (/** @type {string} */ tag) => {
    const element = make(tag);
    if (tag !== "input" && tag !== "textarea") return element;
    let value = "";
    Object.defineProperty(element, "value", {
      get: () => value,
      set: (/** @type {unknown} */ next) => {
        const text = String(next);
        value = tag === "textarea" ? text.replace(/\r\n?/g, "\n") : text.replace(/[\r\n]/g, "");
      },
    });
    return element;
  };
}

/**
 * A form on its own, with what it reported.
 * @param {{ start?: any, mode?: "edit" | "new", answer?: (type: string, body: any) => any, lang?: string, browserValues?: boolean }} [o]
 *   `browserValues`: the fields rewrite what is put in them as a browser does
 */
async function formWorld({ start = NOTE, mode = "edit", answer, lang = "en", browserValues = false } = {}) {
  const doc = useDocument();
  if (browserValues) sanitising(doc);
  const types = typesEverSet(doc);
  const p = await parts();
  const bg = background(answer);
  /** @type {any[]} */
  const events = [];
  const form = p.createItemForm({
    texts: p.texts(lang),
    ui: { request: bg.request },
    mode,
    start,
    options: { load: async () => p.readOptions(null) },
    onSaved: (/** @type {any} */ r) => events.push(["saved", r]),
    onCancel: () => events.push(["cancelled"]),
    onDeleted: (/** @type {any} */ r) => events.push(["deleted", r]),
    onReopen: () => events.push(["reopened"]),
    serverHost: "vault.example.com",
    timers: IMMEDIATE,
  });
  await settle();
  return { doc, p, bg, form, events, types, el: (/** @type {string} */ role) => /** @type {any} */ (one(form.root, role)) };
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

/** The fields of the form that hold a value. @param {any} root */
const fieldValues = (root) => elements(root).filter((e) => e.tagName === "INPUT" || e.tagName === "TEXTAREA").map((e) => e.value);

/** The text of the label of a field. @param {any} root @param {any} input */
const labelOf = (root, input) => elements(root).find((e) => e.tagName === "LABEL" && e.getAttribute("for") === input.getAttribute("id"))?.textContent ?? null;

/** Whether an element is there and shown: neither it nor a box around it is hidden. @param {any} element */
function visible(element) {
  if (element === null) return false;
  for (let at = element; at; at = at.parentNode) if (at instanceof FakeElement && at.hidden) return false;
  return true;
}

/** The ids an element's `aria-describedby` names. @param {any} element */
const describedBy = (element) => String(element.getAttribute("aria-describedby") ?? "").split(" ").filter(Boolean);

// ---------------------------------------------------------------- a note

test("a_note_edit_shows_the_text_and_saves_only_a_change", async () => {
  const w = await formWorld();
  // The name and the note's text, and nothing of a login or a card.
  assert.equal(w.el("edit-title").textContent, "Edit Recovery codes");
  assert.equal(w.el("edit-name").value, "Recovery codes");
  const text = w.el("edit-notes");
  assert.equal(text.tagName, "TEXTAREA");
  assert.equal(text.value, "one\ntwo\nthree");
  assert.equal(labelOf(w.form.root, text), "Text");
  assert.equal(text.getAttribute("maxlength"), String(w.p.EDIT_LIMITS.notes));
  for (const role of ["edit-email", "edit-username", "edit-password", "edit-totp", "edit-url", ...CARD_ROLES]) assert.equal(visible(w.el(role)), false, role);
  // "Move to trash" at the bottom, as for a login.
  assert.equal(w.el("edit-trash").textContent, "Move to trash");
  // Untouched: the name alone goes up, by the edit reference.
  assert.equal(w.form.dirty(), false);
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { edit_id: EDIT_ID, type: "note", name: "Recovery codes" });
  // A changed text goes up as typed.
  const changed = await formWorld();
  await typeInto(changed.el("edit-notes"), "one\ntwo");
  assert.equal(changed.form.dirty(), true);
  fire(changed.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(changed.bg.saved(), { edit_id: EDIT_ID, type: "note", name: "Recovery codes", notes: "one\ntwo" });
  // An emptied text is sent empty: the writer removes the notes.
  const emptied = await formWorld();
  await typeInto(emptied.el("edit-notes"), "");
  fire(emptied.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(emptied.bg.saved(), { edit_id: EDIT_ID, type: "note", name: "Recovery codes", notes: "" });
  // A text the browser rewrote as it filled the field (CR LF) goes up as stored when it was not touched.
  const rewritten = await formWorld({ start: { ...NOTE, notes: "a\r\nb" }, browserValues: true });
  assert.equal(rewritten.el("edit-notes").value, "a\nb");
  fire(rewritten.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(rewritten.bg.saved(), { edit_id: EDIT_ID, type: "note", name: "Recovery codes" });
  // A note without text: an empty field, and nothing goes up for it.
  const bare = await formWorld({ start: { ok: true, edit_id: EDIT_ID, type: "note", editable: true, name: "Bare" } });
  assert.equal(bare.el("edit-notes").value, "");
  fire(bare.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(bare.bg.saved(), { edit_id: EDIT_ID, type: "note", name: "Bare" });
});

// ---------------------------------------------------------------- a card

test("a_card_edit_shows_holder_brand_and_expiry", async () => {
  const w = await formWorld({ start: CARD });
  assert.equal(w.el("edit-title").textContent, "Edit Visa");
  assert.deepEqual(CARD_ROLES.map((role) => w.el(role).value), ["Anna Example", "Visa", "", "08", "2029", ""]);
  assert.deepEqual(CARD_ROLES.map((role) => labelOf(w.form.root, w.el(role))), ["Cardholder", "Brand", "Card number", "Expiry month", "Expiry year", "Security code"]);
  for (const role of CARD_ROLES) {
    assert.ok(visible(w.el(role)), role);
    assert.equal(w.el(role).getAttribute("autocomplete"), "off", role);
    assert.equal(w.el(role).getAttribute("maxlength"), String(w.p.EDIT_LIMITS.card), role);
  }
  // Nothing of a login or of a note's text (a card's notes are not in its form).
  for (const role of ["edit-email", "edit-username", "edit-password", "edit-totp", "edit-url", "edit-notes"]) assert.equal(visible(w.el(role)), false, role);
  assert.equal(w.el("edit-type"), null, "no type choice when it edits");
  // Untouched: the name alone.
  assert.equal(w.form.dirty(), false);
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa" });
  // A changed holder and a cleared brand go up; the expiry, untouched, does not.
  const changed = await formWorld({ start: CARD });
  await typeInto(changed.el("edit-card-holder"), "Anna B. Example");
  await typeInto(changed.el("edit-card-brand"), "");
  assert.equal(changed.form.dirty(), true);
  fire(changed.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(changed.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa", card_holder: "Anna B. Example", card_brand: "" });
  // A stored holder with a line break, which a one-line field drops as it is filled: untouched, it goes up as stored.
  const rewritten = await formWorld({ start: { ...CARD, card_holder: "Anna\nExample" }, browserValues: true });
  assert.equal(rewritten.el("edit-card-holder").value, "AnnaExample");
  fire(rewritten.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(rewritten.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa" });
});

test("card_number_and_code_start_empty_with_the_unchanged_hint", async () => {
  const w = await formWorld({ start: CARD });
  for (const [role, hint] of [["edit-card-number", "edit-card-number-unchanged"], ["edit-card-code", "edit-card-code-unchanged"]]) {
    const input = w.el(role);
    assert.equal(input.value, "", `${role}: never the stored value`);
    assert.equal(input.getAttribute("placeholder"), "Unchanged", role);
    assert.equal(w.el(hint).textContent, "Leave it empty to keep the stored one.", role);
    assert.ok(describedBy(input).includes(w.el(hint).getAttribute("id")), `${role}: the hint is read with the field`);
    assert.deepEqual([input.getAttribute("type"), input.getAttribute("data-masked")], ["text", "true"], `${role}: a masked text field`);
  }
  // In Norwegian.
  const nb = await formWorld({ start: CARD, lang: "nb" });
  assert.equal(nb.el("edit-card-number").getAttribute("placeholder"), "Uendret");
  // A card with neither stored: no "Unchanged", no hint.
  const none = await formWorld({ start: { ...CARD, has_card_number: false, has_card_code: false } });
  for (const role of ["edit-card-number", "edit-card-code"]) {
    assert.equal(none.el(role).hasAttribute("placeholder"), false, role);
    assert.equal(none.el(`${role}-unchanged`), null, role);
  }
  // The form never asks the background for anything as it opens (so never for a stored number or code).
  assert.deepEqual(w.bg.types(), [], "no request on opening");
  // A reply that broke the contract and carried a stored number and code: neither reaches a field, a text or an attribute.
  const planted = await formWorld({ start: { ...CARD, card_number: "4999888877776666", card_code: "9182", number: "4999888877776666", code: "9182" } });
  for (const value of ["4999888877776666", "9182"]) {
    assert.equal(fieldValues(planted.form.root).includes(value), false, `${value}: in no field`);
    assert.equal(shownText(planted.form.root).includes(value), false, `${value}: in no text or attribute`);
  }
  // The control: a shown fact of the same reply does reach its field.
  assert.equal(fieldValues(planted.form.root).includes("Anna Example"), true);
  assert.deepEqual(planted.bg.types(), []);
});

test("a_card_number_or_code_of_only_spaces_is_left_out_and_keeps_the_stored_one", async () => {
  // A number or security code of only white space is a slip: it is left out like an empty field, so the stored one stays.
  for (const blank of [" ", "   ", "\t", "   "]) {
    const w = await formWorld({ start: CARD });
    await typeInto(w.el("edit-card-number"), blank);
    await typeInto(w.el("edit-card-code"), blank);
    assert.equal(w.form.dirty(), false, JSON.stringify(blank));
    fire(w.el("edit-form"), "submit");
    await settle();
    assert.deepEqual(w.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa" }, JSON.stringify(blank));
  }
  // A new card the same: a number of spaces is no number.
  const fresh = await formWorld({ mode: "new", start: { ok: true, name: "", url: "", host: "" } });
  await click(fresh.el("edit-type-card"));
  await typeInto(fresh.el("edit-name"), "Card");
  await typeInto(fresh.el("edit-card-number"), "  ");
  await typeInto(fresh.el("edit-card-code"), " ");
  fire(fresh.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(fresh.bg.saved(), { type: "card", name: "Card" });
  // A number with spaces between its digits is a number, and goes up as typed.
  const spaced = await formWorld({ start: CARD });
  await typeInto(spaced.el("edit-card-number"), "4111 1111 1111 1111");
  fire(spaced.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(spaced.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa", card_number: "4111 1111 1111 1111" });
});

test("an_empty_card_number_or_code_is_left_out_and_keeps_the_stored_one", async () => {
  const w = await formWorld({ start: CARD });
  await typeInto(w.el("edit-card-exp-year"), "2030");
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa", card_exp_year: "2030" }, "no number, no code: both stay as stored");
  // A typed number goes up; the code, left empty, is kept.
  const typed = await formWorld({ start: CARD });
  await typeInto(typed.el("edit-card-number"), CARD_NUMBER);
  fire(typed.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(typed.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa", card_number: CARD_NUMBER });
  // Typed and emptied again: left out.
  const back = await formWorld({ start: CARD });
  await typeInto(back.el("edit-card-code"), CARD_CODE);
  await typeInto(back.el("edit-card-code"), "");
  assert.equal(back.form.dirty(), false);
  fire(back.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(back.bg.saved(), { edit_id: EDIT_ID, type: "card", name: "Visa" });
});

test("show_toggles_only_a_typed_card_number_or_code", async () => {
  const w = await formWorld({ start: CARD });
  for (const [role, label, value] of [["edit-card-number", "Show card number", CARD_NUMBER], ["edit-card-code", "Show security code", CARD_CODE]]) {
    const input = w.el(role);
    const show = w.el(`${role}-show`);
    assert.equal(show.getAttribute("aria-label"), label);
    assert.equal(show.getAttribute("aria-controls"), input.getAttribute("id"));
    // On the empty field "show" shows nothing: the stored value is not in the popup.
    await click(show);
    assert.deepEqual([input.getAttribute("data-masked"), show.getAttribute("aria-pressed"), input.value], ["false", "true", ""], role);
    await click(show);
    assert.deepEqual([input.getAttribute("data-masked"), show.getAttribute("aria-pressed")], ["true", "false"], role);
    // What was typed shows when asked, and lives only in the field.
    await typeInto(input, value);
    await click(show);
    assert.equal(input.getAttribute("data-masked"), "false", role);
    assert.equal(input.getAttribute("type"), "text", `${role}: still a text field`);
    assert.equal(shownText(w.form.root).includes(value), false, `${role}: in no text or attribute`);
  }
  assert.equal(w.types.includes("password"), false, "no field was ever a password field");
});

// ---------------------------------------------------------------- both

test("note_and_card_forms_are_wiped_on_save_cancel_and_lock", async () => {
  for (const start of [NOTE, CARD]) {
    const kind = start.type;
    /** @param {any} w */
    const fill = async (w) => {
      if (kind === "note") await typeInto(w.el("edit-notes"), "a typed text");
      else {
        await typeInto(w.el("edit-card-number"), CARD_NUMBER);
        await click(w.el("edit-card-number-show"));
        await typeInto(w.el("edit-card-code"), CARD_CODE);
      }
    };
    // Save.
    const saved = await formWorld({ start });
    await fill(saved);
    fire(saved.el("edit-form"), "submit");
    await settle();
    assert.equal(saved.events[0]?.[0], "saved", kind);
    assert.deepEqual(fieldValues(saved.form.root).filter((v) => v !== ""), [], `${kind}: emptied on save`);
    if (kind === "card") assert.equal(saved.el("edit-card-number").getAttribute("data-masked"), "true", "hidden again");
    assert.equal(saved.form.dirty(), false, kind);
    // Cancel: nothing is sent.
    const cancelled = await formWorld({ start });
    await fill(cancelled);
    await click(cancelled.el("edit-cancel"));
    assert.deepEqual(cancelled.events, [["cancelled"]], kind);
    assert.deepEqual(cancelled.bg.types(), [], kind);
    assert.deepEqual(fieldValues(cancelled.form.root).filter((v) => v !== ""), [], `${kind}: emptied on cancel`);
    // The lock (the popup calls `wipe`): emptied, and a submit afterwards sends nothing.
    const locked = await formWorld({ start });
    await fill(locked);
    locked.form.wipe();
    assert.deepEqual(fieldValues(locked.form.root).filter((v) => v !== ""), [], `${kind}: emptied on lock`);
    fire(locked.el("edit-form"), "submit");
    await settle();
    assert.deepEqual(locked.bg.types(), [], `${kind}: a wiped form saves nothing`);
  }
});

test("item_changed_on_a_note_or_card_keeps_nothing", async () => {
  for (const start of [NOTE, CARD]) {
    const w = await formWorld({ start, answer: (type) => (type === "item_save" ? { ok: false, reason: "item_changed" } : undefined) });
    if (start.type === "note") await typeInto(w.el("edit-notes"), "typed before the change");
    else await typeInto(w.el("edit-card-number"), CARD_NUMBER);
    fire(w.el("edit-form"), "submit");
    await settle();
    assert.equal(w.el("edit-form").hidden, true, start.type);
    assert.equal(w.el("edit-changed").hidden, false, start.type);
    assert.equal(w.el("edit-changed-title").textContent, "Changed elsewhere");
    assert.deepEqual(fieldValues(w.form.root).filter((v) => v !== ""), [], `${start.type}: nothing typed is kept`);
    await click(w.el("edit-open-again"));
    assert.deepEqual(w.events, [["reopened"]], start.type);
  }
});

// ---------------------------------------------------------------- "Edit" in the item's view

/**
 * The list of the vault with one item and its view open, "Edit" wired to a canned background.
 * @param {{ view: any, open?: any, list?: (n: number) => any }} o `open`: the answer of `item_edit_open`; `list`: the
 *   answer of the n-th read of the list (the default: the one row)
 */
async function listWorld({ view, open = NOTE, list: listed }) {
  const doc = /** @type {any} */ (useDocument());
  doc.addEventListener = () => {};
  const p = await parts();
  const row = { ref: REF, name: String(view.name ?? "Item"), username: "", favorite: false, type: view.type, site: false, hasTotp: false, insecure: false, frameId: null };
  let reads = 0;
  const list = {
    page: async () => null,
    list: async () => {
      reads += 1;
      return listed?.(reads) ?? { favorites: null, all: { rows: [row], total: 1 }, count: 1 };
    },
    search: async () => ({ rows: [], total: 0 }),
    item: async () => structuredClone(view),
    copy: async () => ({ ok: true }),
    openSite: async () => ({ ok: true }),
    itemCode: async () => ({ ok: false, reason: "not_found" }),
    fill: async () => ({ ok: false, reason: "not_offered" }),
  };
  const bg = background((type) => (type === "item_edit_open" ? structuredClone(open) : undefined));
  let webVault = 0;
  const vault = p.createVaultList({
    texts: p.texts(),
    list,
    tabId: null,
    onFilled: () => {},
    onGrant: () => {},
    edit: { createForm: p.createItemForm, ui: { request: bg.request }, options: { load: async () => p.readOptions(null) }, serverHost: "vault.example.com", openWebVault: () => (webVault += 1) },
  });
  await vault.reload();
  await click(one(vault.root, "menu-view"));
  await settle();
  return { doc, p, bg, vault, webVault: () => webVault, el: (/** @type {string} */ role) => /** @type {any} */ (one(vault.root, role)) };
}

test("edit_opens_the_form_of_a_note_and_of_a_card", async () => {
  for (const open of [NOTE, CARD]) {
    const w = await listWorld({ view: { ok: true, name: open.name, type: open.type, favorite: false, urls: [], copyable: [], editable: true }, open });
    assert.equal(w.el("item-edit")?.textContent, "Edit", open.type);
    assert.equal(w.el("item-edit-reason"), null, open.type);
    await click(w.el("item-edit"));
    assert.deepEqual(w.bg.requests.find((r) => r.type === "item_edit_open")?.body, { ref: REF });
    assert.ok(w.el("item-form"), `${open.type}: the form`);
    assert.equal(w.el("edit-title").textContent, `Edit ${open.name}`);
    fire(w.el("edit-form"), "submit");
    await settle();
    assert.deepEqual(w.bg.saved(), { edit_id: EDIT_ID, type: open.type, name: open.name });
    assert.equal(w.el("item-form"), null, `${open.type}: back on the list`);
    assert.equal(w.el("toast").textContent, "Saved. Waiting for sync.");
  }
});

test("an_identity_shows_edit_in_the_web_vault", async () => {
  // The background says an identity (or another type) is edited in the web vault: the reason and the way there.
  const identity = { ok: true, name: "Anna", type: "identity", favorite: false, urls: [], copyable: [] };
  const w = await listWorld({ view: { ...identity, editable: false, edit_reason: "web_only" } });
  assert.equal(w.el("item-edit"), null);
  assert.equal(w.el("item-edit-reason")?.getAttribute("data-reason"), "web_only");
  assert.ok(w.el("item-edit-reason").textContent.startsWith("Edit this in the web vault."));
  await click(w.el("item-edit-web-vault"));
  assert.equal(w.webVault(), 1);
  // Even an answer that says it could be written gets no form here: the popup's form is a login's, a note's or a card's.
  const odd = await listWorld({ view: { ...identity, editable: true }, open: { ok: true, edit_id: EDIT_ID, type: "identity", name: "Anna", editable: true } });
  assert.equal(odd.el("item-edit"), null);
  assert.equal(odd.el("item-edit-reason")?.getAttribute("data-reason"), "web_only");
  assert.equal(odd.bg.types().includes("item_edit_open"), false, "no edit reference is asked for");
  // The form itself refuses any other type.
  const p = await parts();
  useDocument();
  assert.throws(
    () => p.createItemForm({ texts: p.texts(), ui: { request: async () => ({}) }, mode: "edit", start: { ...NOTE, type: "identity" }, options: { load: async () => ({}) }, onSaved() {}, onCancel() {}, onDeleted() {} }),
    /a login, a note or a card/,
  );
});

test("a_stored_value_over_the_limits_is_refused_and_never_clipped", async () => {
  const p = await parts();
  const limits = p.EDIT_LIMITS;
  // The background refuses it (`too_long`): the reason and the way to the web vault, no form.
  const refused = await listWorld({ view: { ok: true, name: "Long", type: "note", favorite: false, urls: [], copyable: [], editable: true }, open: { ok: true, type: "note", editable: false, edit_reason: "too_long" } });
  await click(refused.el("item-edit"));
  assert.equal(refused.el("item-form"), null);
  assert.equal(refused.el("item-edit-reason")?.getAttribute("data-reason"), "too_long");
  assert.ok(refused.el("item-edit-web-vault"));
  // An answer that holds a value over its limit anyway gets no form either: the form would clip it.
  const view = { ok: true, name: "Item", favorite: false, urls: [], copyable: [], editable: true };
  for (const open of [
    { ...NOTE, notes: "n".repeat(limits.notes + 1) },
    { ...NOTE, name: "n".repeat(limits.name + 1) },
    { ...CARD, card_holder: "h".repeat(limits.card + 1) },
    { ...CARD, card_exp_year: "9".repeat(limits.card + 1) },
    { ...LOGIN, url: `https://example.com/${"p".repeat(limits.url)}` },
  ]) {
    const w = await listWorld({ view: { ...view, type: open.type }, open });
    await click(w.el("item-edit"));
    assert.equal(w.el("item-form"), null, `${open.type}: no form`);
    assert.equal(w.el("item-edit-reason")?.getAttribute("data-reason"), "too_long", open.type);
  }
  // A value at the limit is shown whole, and an untouched one is never sent back.
  const full = "x".repeat(limits.notes);
  const w = await formWorld({ start: { ...NOTE, notes: full } });
  assert.equal(w.el("edit-notes").value.length, limits.notes);
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.saved(), { edit_id: EDIT_ID, type: "note", name: "Recovery codes" });
});

// ---------------------------------------------------------------- the masked fields of every form

test("no_field_is_ever_a_password_field_for_the_browser", async () => {
  // A login's form: the password and the one-time code are masked text fields, and show, generate, remove and keep never
  // make them password fields.
  const login = await formWorld({ start: LOGIN });
  for (const role of ["edit-password", "edit-totp"]) {
    const input = login.el(role);
    assert.deepEqual([input.getAttribute("type"), input.getAttribute("data-masked"), input.getAttribute("autocomplete")], ["text", "true", "off"], role);
    assert.ok(String(input.getAttribute("class")).includes("ff-edit-masked"), role);
    for (const hint of ["data-1p-ignore", "data-lpignore", "data-bwignore"]) assert.equal(input.getAttribute(hint), "true", `${role}: ${hint}`);
  }
  await typeInto(login.el("edit-password"), TYPED);
  await click(login.el("edit-password-show"));
  assert.equal(login.el("edit-password").getAttribute("data-masked"), "false");
  await click(login.el("edit-password-show"));
  await click(login.el("edit-password-generate"));
  assert.deepEqual([login.el("edit-password").value, login.el("edit-password").getAttribute("data-masked")], [GENERATED, "false"], "a generated password is shown");
  await typeInto(login.el("edit-totp"), TYPED_SECRET);
  await click(login.el("edit-totp-show"));
  await click(login.el("edit-totp-remove"));
  await click(login.el("edit-totp-keep"));
  fire(login.el("edit-form"), "submit");
  await settle();
  // A new item of each type, and a card's form.
  const fresh = await formWorld({ mode: "new", start: { ok: true, name: "example.com", url: "https://www.example.com", host: "www.example.com" } });
  await click(fresh.el("edit-password-show"));
  await click(fresh.el("edit-totp-add"));
  await click(fresh.el("edit-type-card"));
  await click(fresh.el("edit-card-code-show"));
  await click(fresh.el("edit-type-note"));
  await click(fresh.el("edit-type-login"));
  const card = await formWorld({ start: CARD });
  await click(card.el("edit-card-number-show"));
  for (const [name, w] of /** @type {const} */ ([["login", login], ["new", fresh], ["card", card]])) {
    assert.equal(w.types.includes("password"), false, `${name}: no field was ever type=password`);
  }
});

test("masked_fields_say_their_content_is_hidden_and_log_nothing", async () => {
  /** @type {unknown[][]} */
  const logged = [];
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug };
  for (const name of /** @type {const} */ (["log", "info", "warn", "error", "debug"])) console[name] = (...args) => void logged.push(args);
  try {
    for (const lang of ["en", "nb"]) {
      const login = await formWorld({ start: LOGIN, lang });
      const card = await formWorld({ start: CARD, lang });
      const hidden = lang === "en" ? "The text is hidden." : "Teksten er skjult.";
      const shown = lang === "en" ? "The text is shown." : "Teksten vises.";
      for (const [w, role] of /** @type {const} */ ([[login, "edit-password"], [login, "edit-totp"], [card, "edit-card-number"], [card, "edit-card-code"]])) {
        const input = w.el(role);
        const state = w.el(`${role}-masked`);
        // A screen reader hears with the field that what it holds is hidden; the text is for screen readers only.
        assert.ok(state !== null, `${lang} ${role}: a state`);
        assert.ok(describedBy(input).includes(state.getAttribute("id")), `${lang} ${role}: described by its state`);
        assert.equal(state.getAttribute("class"), "ff-sr", `${lang} ${role}`);
        assert.equal(state.textContent, hidden, `${lang} ${role}`);
        await click(w.el(`${role}-show`));
        assert.equal(state.textContent, shown, `${lang} ${role}: shown`);
        await click(w.el(`${role}-show`));
        assert.equal(state.textContent, hidden, `${lang} ${role}: hidden again`);
        // A hidden value cannot be copied or cut out of the field, as from a password field; a shown one can.
        await typeInto(input, role === "edit-totp" ? TYPED_SECRET : TYPED);
        for (const kind of ["copy", "cut"]) assert.equal(fire(input, kind)?.defaultPrevented, true, `${lang} ${role}: no ${kind} while hidden`);
        await click(w.el(`${role}-show`));
        assert.equal(fire(input, "copy")?.defaultPrevented, false, `${lang} ${role}: a shown value can be copied`);
      }
      fire(login.el("edit-form"), "submit");
      fire(card.el("edit-form"), "submit");
      await settle();
    }
  } finally {
    Object.assign(console, saved);
  }
  assert.deepEqual(logged, [], "nothing is logged");
});

// ---------------------------------------------------------------- the list after a failed reload

test("a_failed_reload_after_a_form_lets_the_sync_build_the_list", async () => {
  // The read of the list that follows a save fails (the background went away for a moment): the form is gone all the
  // same, and the next read the popup makes by itself (the sync) builds the list again.
  const row = { ref: REF, name: "Recovery codes", username: "", favorite: false, type: "note", site: false, hasTotp: false, insecure: false, frameId: null };
  const w = await listWorld({
    view: { ok: true, name: "Recovery codes", type: "note", favorite: false, urls: [], copyable: [], editable: true },
    list: (n) => (n === 2 ? Promise.reject(Object.assign(new Error("gone"), { code: "disconnected" })) : { favorites: null, all: { rows: [row], total: 1 }, count: 1 }),
  });
  await click(w.el("item-edit"));
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.ok(w.el("item-form"), "the emptied form is still on show: the list could not be read");
  await w.vault.reload({ automatic: true });
  assert.equal(w.el("item-form"), null);
  assert.ok(w.el("all"), "the list is built again");
});
