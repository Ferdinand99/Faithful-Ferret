// The popup's edit form (itemForm.mjs) and "Edit" in an item's view (popupList.mjs), on a small stand-in for the DOM with
// the texts of the built package (the test variant, `edit` on), against a canned background:
//
// - the password and the one-time code fields start empty, with the hint that empty keeps what is stored; "show" shows
//   only what was typed or generated; "Generate" fills the field from the core and shows it;
// - the preview of a pasted code shows its facts and code, one text for every refusal, and the warning about a code of
//   the Ferret account itself; "Remove code" takes effect on save and "Keep" takes it back;
// - `item_changed` keeps nothing and offers "Open again"; a pending save says it waits for the sync;
// - the form is emptied on save, cancel and lock; Enter saves and never deletes;
// - an item that cannot be edited says why and has no "Edit"; a passkey item has the passkey note;
// - every control has an accessible name.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { FakeElement, click, fire, one, settle, textsOf, useDocument } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, "..", "..", "src");

const EDIT_ID = "e".repeat(32);
const UNDO_ID = "u".repeat(32);
const REF = "r".repeat(32);
const TYPED = "Typed7Password3Needle9q";
const TYPED_SECRET = "JBSWY3DPEHPK3PXP";
const GENERATED = "Generated-Zq9!-Sentinel-41";

/** The answer of `item_edit_open` for a login with a password, a one-time code, a passkey and notes. */
const OPENED = Object.freeze({
  ok: true, edit_id: EDIT_ID, type: "login", editable: true, name: "Example", email: "anna@example.com", username: "anna",
  url: "https://login.example.com", notes: "Old notes", has_password: true, has_totp: true, passkey_site: "login.example.com",
});
/** A login with nothing stored but its name and user name. */
const PLAIN = Object.freeze({ ok: true, edit_id: EDIT_ID, type: "login", editable: true, name: "Plain", email: "", username: "anna", url: "", notes: "", has_password: false, has_totp: false });

const PREVIEW = Object.freeze({ ok: true, issuer: "Example", label: "anna@example.com", digits: 6, period: 30, algorithm: "SHA1", code: "482913", seconds_left: 21, own_host: false });

/** Timers that run at once: the 300 ms of the preview are the flow's test (itemFormFlow.test.mjs). */
const IMMEDIATE = { setTimeout: (/** @type {() => void} */ fn) => (fn(), 1), clearTimeout: () => {} };

/** The package's module, its texts and its generator options. */
async function parts() {
  const { dir, load } = await pkg();
  const catalog = (/** @type {string} */ lang) => JSON.parse(readFileSync(join(dir, `locales.${lang}.json`), "utf8"));
  const [{ createItemForm }, { readOptions, requestOf }, { createVaultList }] = await Promise.all([
    load("pages/itemForm.mjs"),
    load("pages/generatorView.mjs"),
    load("pages/popupList.mjs"),
  ]);
  return { createItemForm, readOptions, requestOf, createVaultList, texts: (/** @type {string} */ lang = "en") => textsOf(catalog(lang), lang), catalog };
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
    if (type === "item_delete") return { ok: true, undo_id: UNDO_ID, pending: true, has_passkey: false };
    if (type === "totp_preview") return { ...PREVIEW };
    if (type === "generate") return { ok: true, generation_id: "g".repeat(32), value: GENERATED, kind: "password", bits: 120, expires_at: 1 };
    return { ok: false, reason: "internal" };
  };
  return { requests, request, types: () => requests.map((r) => r.type) };
}

/**
 * Makes the stand-in document's fields rewrite a value as a browser does when it is put in (HTML value sanitisation): a
 * text area turns CR LF and a lone CR into LF, a one-line field drops CR and LF, an e-mail field also trims spaces.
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
        if (tag === "textarea") value = text.replace(/\r\n?/g, "\n");
        else if (element.getAttribute("type") === "email") value = text.replace(/[\r\n]/g, "").trim();
        else value = text.replace(/[\r\n]/g, "");
      },
    });
    return element;
  };
}

/**
 * A form on its own, with what it reported.
 * @param {{ start?: any, answer?: (type: string, body: any) => any, lang?: string, reopen?: boolean, browserValues?: boolean }} [o]
 *   `browserValues`: the fields rewrite what is put in them as a browser does
 */
async function formWorld({ start = OPENED, answer, lang = "en", reopen = true, browserValues = false } = {}) {
  const doc = useDocument();
  if (browserValues) sanitising(doc);
  const p = await parts();
  const bg = background(answer);
  /** @type {any[]} */
  const events = [];
  const form = p.createItemForm({
    texts: p.texts(lang),
    ui: { request: bg.request },
    mode: "edit",
    start,
    options: { load: async () => p.readOptions(null) },
    onSaved: (/** @type {any} */ r) => events.push(["saved", r]),
    onCancel: () => events.push(["cancelled"]),
    onDeleted: (/** @type {any} */ r) => events.push(["deleted", r]),
    onReopen: reopen ? () => events.push(["reopened"]) : null,
    serverHost: "vault.example.com",
    timers: IMMEDIATE,
  });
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

/** The fields of the form that hold a value. @param {any} root */
const fieldValues = (root) => elements(root).filter((e) => e.tagName === "INPUT" || e.tagName === "TEXTAREA").map((e) => e.value);

test("the_password_field_starts_empty_with_the_unchanged_hint", async () => {
  const w = await formWorld();
  const password = w.el("edit-password");
  assert.equal(password.value, "", "never the stored password");
  // A text field whose characters are hidden, never a password field: Firefox's password manager would offer to save
  // what a password field held when the form is sent (54-edit.spec.mjs proves it does not for this one).
  assert.deepEqual([password.getAttribute("type"), password.getAttribute("data-masked")], ["text", "true"]);
  assert.equal(password.getAttribute("placeholder"), "Unchanged");
  assert.equal(password.getAttribute("autocomplete"), "off");
  assert.equal(w.el("edit-password-unchanged").textContent, "Leave it empty to keep the stored password.");
  assert.equal(w.el("edit-password-history").textContent, "The old password goes to the item's history when you save.");
  // The hints are tied to the field, so a screen reader hears them with it.
  const described = String(password.getAttribute("aria-describedby")).split(" ");
  assert.deepEqual(described, [w.el("edit-password-masked").getAttribute("id"), w.el("edit-password-unchanged").getAttribute("id"), w.el("edit-password-history").getAttribute("id")]);
  // The one-time code field starts empty too, hidden like a password, and says the stored code is kept.
  const totp = w.el("edit-totp");
  assert.deepEqual([totp.value, totp.getAttribute("type"), totp.getAttribute("data-masked"), totp.getAttribute("autocomplete")], ["", "text", "true", "off"]);
  assert.equal(w.el("edit-totp-kept").textContent, "The stored code is kept");
  // Other password managers are asked to leave both alone, as in the web vault.
  for (const field of [password, totp]) {
    for (const hint of ["data-1p-ignore", "data-lpignore", "data-bwignore"]) assert.equal(field.getAttribute(hint), "true", `${field.getAttribute("data-role")}: ${hint}`);
  }
  // The other fields hold what the item holds; a login's notes are editable too.
  assert.deepEqual(["edit-name", "edit-email", "edit-username", "edit-url", "edit-notes"].map((r) => w.el(r).value), ["Example", "anna@example.com", "anna", "https://login.example.com", "Old notes"]);
  // An item without a password: no "Unchanged", no history note, and "Generate a password".
  const plain = await formWorld({ start: PLAIN });
  assert.equal(plain.el("edit-password").hasAttribute("placeholder"), false);
  assert.equal(plain.el("edit-password-unchanged"), null);
  assert.equal(plain.el("edit-password-history"), null);
  assert.equal(plain.el("edit-totp-kept"), null);
  assert.equal(plain.el("edit-password-generate").getAttribute("aria-label"), "Generate a password");
  assert.equal(w.el("edit-password-generate").getAttribute("aria-label"), "Generate a new password");
});

test("show_toggles_only_what_was_typed_or_generated", async () => {
  const w = await formWorld();
  const password = w.el("edit-password");
  const show = w.el("edit-password-show");
  // On an empty field "show" shows nothing: there is nothing stored in it to show.
  await click(show);
  assert.deepEqual([password.getAttribute("data-masked"), show.getAttribute("aria-pressed"), password.value], ["false", "true", ""]);
  await click(show);
  assert.deepEqual([password.getAttribute("data-masked"), show.getAttribute("aria-pressed")], ["true", "false"]);
  // What was typed shows when asked, and lives only in the field: never in a text or an attribute of the page.
  await typeInto(password, TYPED);
  await click(show);
  assert.deepEqual([password.getAttribute("data-masked"), password.getAttribute("type")], ["false", "text"]);
  assert.equal(shownText(w.form.root).includes(TYPED), false);
  // One name, and the state in aria-pressed.
  assert.equal(show.getAttribute("aria-label"), "Show password");
  // The one-time code field the same way.
  const totp = w.el("edit-totp");
  const totpShow = w.el("edit-totp-show");
  await typeInto(totp, TYPED_SECRET);
  await click(totpShow);
  assert.deepEqual([totp.getAttribute("data-masked"), totpShow.getAttribute("aria-pressed")], ["false", "true"]);
  await click(totpShow);
  assert.equal(totp.getAttribute("data-masked"), "true");
  assert.equal(shownText(w.form.root).includes(TYPED_SECRET), false);
});

test("generate_fills_the_field_from_the_core_and_shows_it", async () => {
  const w = await formWorld();
  await click(w.el("edit-password-generate"));
  // The generator's own request, with the popup's options (UK143).
  const asked = w.bg.requests.filter((r) => r.type === "generate");
  assert.deepEqual(asked.map((r) => r.body), [w.p.requestOf(w.p.readOptions(null))]);
  const password = w.el("edit-password");
  assert.equal(password.value, GENERATED);
  assert.deepEqual([password.getAttribute("data-masked"), w.el("edit-password-show").getAttribute("aria-pressed")], ["false", "true"], "shown at once");
  assert.equal(shownText(w.form.root).includes(GENERATED), false, "only in the field");
  // Save sends it as the new password.
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.equal(w.bg.requests.find((r) => r.type === "item_save")?.body.password, GENERATED);
  // A refusal of the generator says why, and the field stays as it was.
  const refused = await formWorld({ answer: (type) => (type === "generate" ? { ok: false, reason: "vault_locked" } : undefined) });
  await click(refused.el("edit-password-generate"));
  assert.equal(refused.el("edit-password").value, "");
  assert.equal(refused.el("edit-error").hidden, false);
  assert.equal(refused.el("edit-error").textContent, refused.p.texts().t("generator.error.vault_locked"));
});

test("remove_code_takes_effect_on_save_and_keep_takes_it_back", async () => {
  const w = await formWorld();
  const totp = w.el("edit-totp");
  await typeInto(totp, TYPED_SECRET);
  await click(w.el("edit-totp-remove"));
  // Nothing is sent yet, and the field is empty and closed; "Keep" has the focus.
  assert.deepEqual(w.bg.types().filter((t) => t !== "totp_preview"), []);
  assert.deepEqual([totp.value, totp.hasAttribute("disabled")], ["", true]);
  assert.equal(w.el("edit-totp-removed").hidden, false);
  assert.equal(w.el("edit-totp-removed").textContent, "The code is removed when you save.");
  assert.deepEqual([w.el("edit-totp-remove").hidden, w.el("edit-totp-keep").hidden], [true, false]);
  assert.equal(w.doc.activeElement, w.el("edit-totp-keep"));
  assert.equal(w.form.dirty(), true);
  // "Keep" takes it back, with no question.
  await click(w.el("edit-totp-keep"));
  assert.deepEqual([totp.hasAttribute("disabled"), w.el("edit-totp-removed").hidden, w.el("edit-totp-remove").hidden], [false, true, false]);
  assert.equal(w.doc.activeElement, w.el("edit-totp-remove"));
  assert.equal(w.form.dirty(), false);
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.requests.find((r) => r.type === "item_save")?.body, { edit_id: EDIT_ID, type: "login", name: "Example" });
  // Removed and saved: the mark and no code.
  const again = await formWorld();
  await click(again.el("edit-totp-remove"));
  fire(again.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(again.bg.requests.find((r) => r.type === "item_save")?.body, { edit_id: EDIT_ID, type: "login", name: "Example", remove_totp: true });
  // An item without a code has nothing to remove.
  const plain = await formWorld({ start: PLAIN });
  assert.equal(plain.el("edit-totp-remove"), null);
});

test("the_own_host_warning_is_shown", async () => {
  let ownHost = true;
  const w = await formWorld({ answer: (type) => (type === "totp_preview" ? { ...PREVIEW, own_host: ownHost } : undefined) });
  await typeInto(w.el("edit-totp"), TYPED_SECRET);
  // The text and the item's name went up, nothing else; the facts and the code came down.
  assert.deepEqual(w.bg.requests.filter((r) => r.type === "totp_preview").map((r) => r.body), [{ totp_secret: TYPED_SECRET, name: "Example" }]);
  assert.equal(w.el("edit-totp-preview").textContent, "Preview: 482 913", "grouped as in the item's view");
  assert.equal(w.el("edit-totp-issuer").textContent, "Issuer: Example");
  assert.equal(w.el("edit-totp-account").textContent, "Account: anna@example.com");
  assert.equal(w.el("edit-totp-facts").textContent, "6 digits, a new code every 30 seconds, SHA1");
  const warning = w.el("edit-totp-own-host");
  assert.ok(warning, "the warning");
  assert.match(warning.textContent, /your Ferret account on vault\.example\.com/);
  // Another site's code has no warning.
  ownHost = false;
  await typeInto(w.el("edit-totp"), `${TYPED_SECRET}A`);
  assert.equal(w.el("edit-totp-own-host"), null);
  assert.ok(w.el("edit-totp-preview"));
  // Every refusal is the one text, and the field says it is not valid.
  for (const reason of ["malformed_otpauth", "too_large", "invalid_input"]) {
    const refused = await formWorld({ answer: (type) => (type === "totp_preview" ? { ok: false, reason } : undefined) });
    await typeInto(refused.el("edit-totp"), "steam://ABCDEFGH");
    assert.equal(refused.el("edit-totp-invalid").textContent, refused.p.texts().t("edit.totp.invalid"), reason);
    assert.equal(refused.el("edit-totp").getAttribute("aria-invalid"), "true", reason);
    assert.equal(refused.el("edit-totp-preview"), null, reason);
  }
  // An emptied field shows nothing and asks nothing.
  const before = w.bg.requests.length;
  await typeInto(w.el("edit-totp"), "");
  assert.equal(w.bg.requests.length, before);
  assert.equal(w.el("edit-totp-info").childNodes.length, 0);
});

test("item_changed_keeps_nothing_and_offers_open_again", async () => {
  const w = await formWorld({ answer: (type) => (type === "item_save" ? { ok: false, reason: "item_changed" } : undefined) });
  await typeInto(w.el("edit-password"), TYPED);
  await typeInto(w.el("edit-email"), "anna@example.net");
  fire(w.el("edit-form"), "submit");
  await settle();
  // Nothing of what was typed stays, and the form says what happened.
  assert.deepEqual(fieldValues(w.form.root).filter((v) => v !== ""), []);
  assert.equal(w.el("edit-form").hidden, true);
  assert.equal(w.el("edit-changed").hidden, false);
  assert.equal(w.el("edit-changed-title").textContent, "Changed elsewhere");
  assert.equal(w.el("edit-changed-body").textContent, w.p.texts().t("edit.changed_body"));
  assert.equal(w.doc.activeElement, w.el("edit-changed-title"));
  assert.equal(w.form.dirty(), false);
  // "Open again" asks the popup for a new form; Cancel goes back.
  await click(w.el("edit-open-again"));
  assert.deepEqual(w.events, [["reopened"]]);
  await click(w.el("edit-changed-cancel"));
  assert.deepEqual(w.events.at(-1), ["cancelled"]);
  // A deletion of an item that changed elsewhere: the same.
  const deleted = await formWorld({ answer: (type) => (type === "item_delete" ? { ok: false, reason: "item_changed" } : undefined) });
  await typeInto(deleted.el("edit-password"), TYPED);
  await click(deleted.el("edit-trash"));
  assert.equal(deleted.el("edit-changed").hidden, false);
  assert.deepEqual(fieldValues(deleted.form.root).filter((v) => v !== ""), []);
  // Any other refusal keeps the form as it is, with its text.
  const locked = await formWorld({ answer: (type) => (type === "item_save" ? { ok: false, reason: "vault_locked" } : undefined) });
  await typeInto(locked.el("edit-email"), "anna@example.net");
  fire(locked.el("edit-form"), "submit");
  await settle();
  assert.equal(locked.el("edit-email").value, "anna@example.net");
  assert.equal(locked.el("edit-error").textContent, locked.p.texts().t("edit.error.vault_locked"));
  // A refusal of the port itself (the background went away) has a text too: the reply is lost, so it does not say that
  // nothing was saved (a retry could make a second item).
  const gone = await formWorld({ answer: (type) => (type === "item_save" ? Promise.reject(Object.assign(new Error("x"), { code: "disconnected" })) : undefined) });
  fire(gone.el("edit-form"), "submit");
  await settle();
  assert.equal(gone.el("edit-error").textContent, gone.p.texts().t("edit.error.unconfirmed"));
  assert.notEqual(gone.p.texts().t("edit.error.unconfirmed"), gone.p.texts().t("edit.error.internal"));
  assert.doesNotMatch(gone.p.texts().t("edit.error.unconfirmed"), /nothing was saved/i);
  // Any other failure of the request (an unknown code) still says nothing was saved.
  const odd = await formWorld({ answer: (type) => (type === "item_save" ? Promise.reject(Object.assign(new Error("x"), { code: "nope" })) : undefined) });
  fire(odd.el("edit-form"), "submit");
  await settle();
  assert.equal(odd.el("edit-error").textContent, odd.p.texts().t("edit.error.internal"));
});

test("the_form_is_wiped_on_save_cancel_and_lock", async () => {
  // Save.
  const saved = await formWorld();
  await typeInto(saved.el("edit-password"), TYPED);
  await typeInto(saved.el("edit-totp"), TYPED_SECRET);
  assert.equal(saved.form.dirty(), true);
  fire(saved.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(saved.bg.requests.find((r) => r.type === "item_save")?.body, { edit_id: EDIT_ID, type: "login", name: "Example", password: TYPED, totp_secret: TYPED_SECRET });
  assert.deepEqual(saved.events, [["saved", { pending: true, ref: null, name: "Example" }]]);
  assert.deepEqual(fieldValues(saved.form.root).filter((v) => v !== ""), []);
  assert.equal(saved.el("edit-totp-info").childNodes.length, 0, "the preview is gone too");
  assert.equal(saved.el("edit-password").getAttribute("data-masked"), "true");
  assert.equal(saved.form.dirty(), false);
  // Cancel: nothing is sent.
  const cancelled = await formWorld();
  await typeInto(cancelled.el("edit-password"), TYPED);
  await click(cancelled.el("edit-cancel"));
  assert.deepEqual(cancelled.events, [["cancelled"]]);
  assert.deepEqual(cancelled.bg.types(), []);
  assert.deepEqual(fieldValues(cancelled.form.root).filter((v) => v !== ""), []);
  // The lock (the popup calls `wipe`): the fields empty, and an answer that comes later changes nothing.
  /** @type {(reply: any) => void} */
  let late = () => {};
  const locked = await formWorld({ answer: (type) => (type === "totp_preview" ? new Promise((resolve) => (late = resolve)) : undefined) });
  await typeInto(locked.el("edit-password"), TYPED);
  await typeInto(locked.el("edit-totp"), TYPED_SECRET);
  locked.form.wipe();
  late({ ...PREVIEW });
  await settle();
  assert.deepEqual(fieldValues(locked.form.root).filter((v) => v !== ""), []);
  assert.equal(locked.el("edit-totp-info").childNodes.length, 0);
  fire(locked.el("edit-form"), "submit");
  await settle();
  assert.equal(locked.bg.types().includes("item_save"), false, "a wiped form saves nothing");
  // The popup empties the form when its view is built again (a lock, another view) and when it closes.
  const popup = readFileSync(join(src, "pages", "popup.mjs"), "utf8");
  const teardown = /teardown = \(\) => \{([\s\S]*?)\n {4}\};/.exec(popup)?.[1] ?? "";
  assert.match(teardown, /vault\.wipe\(\)/);
  assert.match(popup, /window\.addEventListener\("pagehide", \(\) => teardown\?\.\(\)\)/);
});

test("a_field_the_browser_rewrote_goes_up_as_stored_when_it_was_not_touched", async () => {
  // Imported values the fields cannot show as they are: CR LF notes, a name and a user name with a line break, an e-mail
  // with a space at the end, an address with a line break.
  const odd = { ...OPENED, name: "Example\nline", email: "anna@example.com ", username: "an\rna", url: "https://login.example.com\n", notes: "a\r\nb\rc" };
  const w = await formWorld({ start: odd, browserValues: true });
  // The fields show what the browser made of them...
  assert.deepEqual(["edit-name", "edit-email", "edit-username", "edit-url", "edit-notes"].map((r) => w.el(r).value), ["Exampleline", "anna@example.com", "anna", "https://login.example.com", "a\nb\nc"]);
  // ...but nothing was changed, and a save sends the name as stored and nothing else.
  assert.equal(w.form.dirty(), false);
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.requests.find((r) => r.type === "item_save")?.body, { edit_id: EDIT_ID, type: "login", name: "Example\nline" });
  // A field the user did change goes up as typed; the others still go by their id.
  const edited = await formWorld({ start: odd, browserValues: true });
  await typeInto(edited.el("edit-notes"), "a\nb\nc\nd");
  assert.equal(edited.form.dirty(), true);
  fire(edited.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(edited.bg.requests.find((r) => r.type === "item_save")?.body, { edit_id: EDIT_ID, type: "login", name: "Example\nline", notes: "a\nb\nc\nd" });
});

test("enter_saves_and_never_deletes", async () => {
  const w = await formWorld();
  w.form.focus();
  // The focus starts on the name, never on "Move to trash".
  assert.equal(w.doc.activeElement, w.el("edit-name"));
  // Save is the form's one submit button (Enter in a field presses it); "Move to trash" is a plain button.
  const buttons = elements(w.form.root).filter((e) => e.tagName === "BUTTON");
  assert.deepEqual(buttons.filter((b) => b.getAttribute("type") === "submit").map((b) => b.getAttribute("data-role")), ["edit-save"]);
  assert.ok(buttons.every((b) => ["submit", "button"].includes(String(b.getAttribute("type")))));
  assert.equal(w.el("edit-trash").getAttribute("type"), "button");
  assert.equal(w.el("edit-trash").textContent, "Move to trash");
  // Enter (the form's submit) saves.
  const event = fire(w.el("edit-form"), "submit");
  await settle();
  assert.equal(event?.defaultPrevented, true, "the page is not sent anywhere");
  assert.deepEqual(w.bg.types(), ["item_save"]);
  // "Move to trash" deletes when it is clicked, with no question, and names the edit reference only.
  const d = await formWorld();
  await click(d.el("edit-trash"));
  assert.deepEqual(d.bg.requests, [{ type: "item_delete", body: { edit_id: EDIT_ID } }]);
  assert.deepEqual(d.events, [["deleted", { undoId: UNDO_ID, pending: true, hasPasskey: false, name: "Example" }]]);
  // A name is needed, and the form says so before it sends anything.
  const unnamed = await formWorld();
  await typeInto(unnamed.el("edit-name"), "  ");
  fire(unnamed.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(unnamed.bg.types(), []);
  assert.equal(unnamed.el("edit-error").textContent, "Give the item a name.");
  assert.equal(unnamed.doc.activeElement, unnamed.el("edit-name"));
});

test("a_passkey_item_shows_the_passkey_note", async () => {
  const w = await formWorld();
  assert.equal(w.el("edit-passkey-note").textContent, "This item has a passkey for login.example.com. Ferret keeps it as it is; passkeys are changed in the web vault.");
  const nb = await formWorld({ lang: "nb" });
  assert.match(nb.el("edit-passkey-note").textContent, /passkey for login\.example\.com/);
  const plain = await formWorld({ start: PLAIN });
  assert.equal(plain.el("edit-passkey-note"), null);
  // The passkey is never part of a save.
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.equal(JSON.stringify(w.bg.requests).includes("passkey"), false);
});

test("every_control_has_an_accessible_name", async () => {
  for (const lang of ["en", "nb"]) {
    const w = await formWorld({ lang });
    // The panel after `item_changed` as well.
    const changed = await formWorld({ lang, answer: (type) => (type === "item_save" ? { ok: false, reason: "item_changed" } : undefined) });
    fire(changed.el("edit-form"), "submit");
    await settle();
    for (const root of [w.form.root, changed.form.root]) {
      const all = elements(root);
      const labels = all.filter((e) => e.tagName === "LABEL").map((e) => e.getAttribute("for"));
      for (const control of all) {
        const role = control.getAttribute("data-role");
        if (control.tagName === "BUTTON") {
          const name = control.getAttribute("aria-label") ?? control.textContent.trim();
          assert.ok(name !== "", `${lang}: ${role} has a name`);
        }
        if (control.tagName === "INPUT" || control.tagName === "TEXTAREA") {
          const id = control.getAttribute("id");
          assert.ok(id !== null && labels.includes(id), `${lang}: ${role} has a label`);
        }
      }
      // The toggles say whether they are on.
      for (const role of ["edit-password-show", "edit-totp-show"]) {
        const toggle = /** @type {any} */ (one(root, role));
        if (toggle !== null) assert.equal(toggle.getAttribute("aria-pressed"), "false", `${lang}: ${role}`);
      }
    }
    // The ids are the form's own: a second form on the page has others.
    const ids = elements(w.form.root).map((e) => e.getAttribute("id")).filter(Boolean);
    assert.equal(new Set(ids).size, ids.length);
    const other = elements(changed.form.root).map((e) => e.getAttribute("id")).filter(Boolean);
    assert.equal(ids.some((id) => other.includes(id)), false);
    // The form is named by its title, and the error is read out.
    assert.equal(w.el("edit-form").getAttribute("aria-labelledby"), w.el("edit-title").getAttribute("id"));
    assert.equal(w.el("edit-error").getAttribute("role"), "alert");
    assert.equal(w.el("edit-title").textContent, lang === "en" ? "Edit Example" : "Rediger Example");
  }
});

// ---------------------------------------------------------------- "Edit" in the item's view

/**
 * The list of the vault with one item and its view open, "Edit" wired to a canned background.
 * @param {{ view: any, open?: any, save?: any, edit?: boolean }} o `open`: the answer of `item_edit_open`; `save`: of `item_save`
 */
async function listWorld({ view, open = OPENED, save = { ok: true, pending: true }, edit = true }) {
  const doc = /** @type {any} */ (useDocument());
  doc.addEventListener = () => {};
  const p = await parts();
  const row = { ref: REF, name: "Example", username: "anna", favorite: false, type: "login", site: false, hasTotp: false, insecure: false, frameId: null };
  const list = {
    page: async () => null,
    list: async () => ({ favorites: null, all: { rows: [row], total: 1 }, count: 1 }),
    search: async () => ({ rows: [], total: 0 }),
    item: async () => structuredClone(view),
    copy: async () => ({ ok: true }),
    openSite: async () => ({ ok: true }),
    itemCode: async () => ({ ok: false, reason: "not_found" }),
    fill: async () => ({ ok: false, reason: "not_offered" }),
  };
  const bg = background((type) => (type === "item_edit_open" ? structuredClone(open) : type === "item_save" ? save : undefined));
  let webVault = 0;
  const vault = p.createVaultList({
    texts: p.texts(),
    list,
    tabId: null,
    onFilled: () => {},
    onGrant: () => {},
    edit: edit
      ? { createForm: p.createItemForm, ui: { request: bg.request }, options: { load: async () => p.readOptions(null) }, serverHost: "vault.example.com", openWebVault: () => (webVault += 1) }
      : null,
  });
  await vault.reload();
  await click(one(vault.root, "menu-view"));
  await settle();
  return { doc, p, bg, vault, webVault: () => webVault, el: (/** @type {string} */ role) => /** @type {any} */ (one(vault.root, role)) };
}

const VIEW = Object.freeze({ ok: true, name: "Example", username: "anna", type: "login", favorite: false, urls: [], copyable: ["username", "password"] });

test("a_not_editable_item_shows_why_and_no_edit_button", async () => {
  // An item the background says can be edited: "Edit", marked as a control of the feature.
  const editable = await listWorld({ view: { ...VIEW, editable: true } });
  assert.ok(editable.el("item-view"));
  assert.equal(editable.el("item-edit")?.textContent, "Edit");
  assert.equal(editable.el("item-edit").getAttribute("data-feature"), "edit");
  assert.equal(editable.el("item-edit-reason"), null);
  // An item that cannot be edited here: why, and no "Edit".
  for (const reason of ["conflict", "blocked", "damaged", "quarantined", "missing", "shared"]) {
    const w = await listWorld({ view: { ...VIEW, editable: false, edit_reason: reason } });
    assert.equal(w.el("item-edit"), null, reason);
    assert.equal(w.el("item-edit-reason")?.textContent, w.p.texts().t(`edit.reason.${reason}`), reason);
    assert.equal(w.el("item-edit-web-vault"), null, `${reason}: the web vault is no way on here`);
  }
  // Where the web vault can change it, the way there.
  for (const reason of ["web_only", "read_only", "too_long"]) {
    const w = await listWorld({ view: { ...VIEW, editable: false, edit_reason: reason } });
    assert.equal(w.el("item-edit"), null, reason);
    assert.ok(w.el("item-edit-reason").textContent.startsWith(w.p.texts().t(`edit.reason.${reason}`)), reason);
    await click(w.el("item-edit-web-vault"));
    assert.equal(w.webVault(), 1, reason);
  }
  // A type the popup's form does not edit (an identity, another type), even when the answer says it could be written: no
  // "Edit" and no form, but the way to the web vault. Notes and cards have a form of their own (itemFormEdit.test.mjs).
  for (const type of ["identity", "other"]) {
    const w = await listWorld({ view: { ...VIEW, type, copyable: [], editable: true }, open: { ok: true, edit_id: EDIT_ID, type, name: "Example", editable: true } });
    assert.equal(w.el("item-edit"), null, type);
    assert.equal(w.el("item-edit-reason")?.getAttribute("data-reason"), "web_only", type);
    assert.ok(w.el("item-edit-web-vault"), type);
    assert.equal(w.bg.types().includes("item_edit_open"), false, `${type}: no edit reference is asked for`);
  }
  // The form itself refuses any other type.
  const p = await parts();
  useDocument();
  assert.throws(() => p.createItemForm({ texts: p.texts(), ui: { request: async () => ({}) }, mode: "edit", start: { ...OPENED, type: "identity" }, options: { load: async () => ({}) }, onSaved() {}, onCancel() {}, onDeleted() {} }), /a login, a note or a card/);
  // A refusal without a reason: the plain text, and no way to the web vault.
  const bare = await listWorld({ view: { ...VIEW, editable: false } });
  assert.equal(bare.el("item-edit-reason")?.textContent, bare.p.texts().t("edit.error.not_editable"));
  assert.equal(bare.el("item-edit-web-vault"), null);
  // A build without the feature (no `editable` in the answer, or no form): neither.
  for (const w of [await listWorld({ view: VIEW }), await listWorld({ view: { ...VIEW, editable: true }, edit: false })]) {
    assert.ok(w.el("item-view"));
    assert.equal(w.el("item-edit"), null);
    assert.equal(w.el("item-edit-reason"), null);
  }
  // The item changed between the view and "Edit": the answer's reason, no form.
  const late = await listWorld({ view: { ...VIEW, editable: true }, open: { ok: true, type: "login", editable: false, edit_reason: "too_long" } });
  await click(late.el("item-edit"));
  assert.equal(late.el("item-form"), null);
  assert.equal(late.el("item-edit-reason")?.getAttribute("data-reason"), "too_long");
  assert.deepEqual(late.bg.requests.find((r) => r.type === "item_edit_open")?.body, { ref: REF });
  const gone = await listWorld({ view: { ...VIEW, editable: true }, open: { ok: false, reason: "not_found" } });
  await click(gone.el("item-edit"));
  assert.equal(gone.el("item-edit-error")?.textContent, gone.p.texts().t("edit.error.not_found"));
});

test("pending_says_waiting_for_sync", async () => {
  const w = await listWorld({ view: { ...VIEW, editable: true } });
  await click(w.el("item-edit"));
  // The form takes the list's place; the list built again by itself (the sync) leaves it alone.
  assert.ok(w.el("item-form"));
  assert.equal(w.el("list").getAttribute("data-editing"), "1");
  assert.equal(w.vault.busy(), true);
  await w.vault.reload({ automatic: true });
  assert.ok(w.el("item-form"), "an automatic reload keeps the form");
  await typeInto(w.el("edit-email"), "anna@example.net");
  fire(w.el("edit-form"), "submit");
  await settle();
  assert.deepEqual(w.bg.requests.find((r) => r.type === "item_save")?.body, { edit_id: EDIT_ID, type: "login", name: "Example", email: "anna@example.net" });
  // Back on the list, which says the change waits for the sync.
  assert.equal(w.el("item-form"), null);
  assert.equal(w.el("list").hasAttribute("data-editing"), false);
  assert.equal(w.el("toast").hidden, false);
  assert.equal(w.el("toast").textContent, "Saved. Waiting for sync.");
  // Sent already: plain "Saved.".
  const sent = await listWorld({ view: { ...VIEW, editable: true }, save: { ok: true, pending: false } });
  await click(sent.el("item-edit"));
  fire(sent.el("edit-form"), "submit");
  await settle();
  assert.equal(sent.el("toast").textContent, "Saved.");
  // The lock: the popup empties the list's form.
  const locked = await listWorld({ view: { ...VIEW, editable: true } });
  await click(locked.el("item-edit"));
  const password = locked.el("edit-password");
  await typeInto(password, TYPED);
  locked.vault.wipe();
  assert.equal(password.value, "");
  // Cancel goes back to the item's view; "Open again" after a change elsewhere asks for a new edit reference.
  const back = await listWorld({ view: { ...VIEW, editable: true } });
  await click(back.el("item-edit"));
  await click(back.el("edit-cancel"));
  assert.ok(back.el("item-view"));
  assert.equal(back.el("item-form"), null);
  const changed = await listWorld({ view: { ...VIEW, editable: true }, save: { ok: false, reason: "item_changed" } });
  await click(changed.el("item-edit"));
  fire(changed.el("edit-form"), "submit");
  await settle();
  await click(changed.el("edit-open-again"));
  assert.equal(changed.bg.requests.filter((r) => r.type === "item_edit_open").length, 2);
  assert.ok(changed.el("item-form"));
  assert.equal(changed.el("edit-changed").hidden, true, "a new form");
});
