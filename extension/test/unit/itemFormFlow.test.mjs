// The logic of the popup's edit form (itemFormFlow.mjs), with no DOM: "Save" sends the edit reference, the type, the name and
// only what changed; an empty password or one-time code field is left out and keeps the stored one; "Remove code" sends
// `remove_totp` and no code; the preview of a one-time code waits 300 ms after the last key and drops an answer to an older
// text; and every reason the background can give has a text in every language.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import {
  EDIT_ERRORS, PREVIEW_DELAY_MS, createPreviewer, errorKey, isDirty, previewOf, saveRequest, stateOfEdit, stateOfNew,
} from "../../src/pages/itemFormFlow.mjs";
import { pkg } from "./sessionHelpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const locales = join(here, "..", "..", "src", "locales");
const EDIT_ID = "e".repeat(32);
const TYPED = "Typed7Password3Needle9q";

/** The answer of `item_edit_open` for a login with a password, a one-time code and notes. */
const OPENED = Object.freeze({
  ok: true, edit_id: EDIT_ID, type: "login", editable: true, name: "Example", email: "anna@example.com", username: "anna",
  url: "https://login.example.com", notes: "Old notes", has_password: true, has_totp: true, passkey_site: "login.example.com",
});

/** A state with some values typed over the start. @param {Record<string, string>} values @param {Partial<import("../../src/pages/itemFormFlow.mjs").FormState>} [over] */
const typed = (values, over = {}) => {
  const state = stateOfEdit(OPENED);
  return { ...state, ...over, values: { ...state.values, ...values } };
};

test("save_request_sends_only_what_changed", () => {
  const start = stateOfEdit(OPENED);
  // The form starts with what the item holds, the password and the code empty.
  assert.deepEqual(start.values, { name: "Example", email: "anna@example.com", username: "anna", password: "", totp: "", url: "https://login.example.com", notes: "Old notes" });
  assert.deepEqual(start.start.passkeySite, "login.example.com");
  // Nothing changed: the reference, the type and the name, and nothing else goes up.
  assert.deepEqual(saveRequest(start), { edit_id: EDIT_ID, type: "login", name: "Example" });
  assert.equal(isDirty(start), false);
  // Each field alone.
  assert.deepEqual(saveRequest(typed({ email: "anna@example.net" })), { edit_id: EDIT_ID, type: "login", name: "Example", email: "anna@example.net" });
  assert.deepEqual(saveRequest(typed({ username: "" })), { edit_id: EDIT_ID, type: "login", name: "Example", username: "" }, "a cleared user name is sent empty");
  assert.deepEqual(saveRequest(typed({ url: "https://example.org" })), { edit_id: EDIT_ID, type: "login", name: "Example", url: "https://example.org" });
  assert.deepEqual(saveRequest(typed({ notes: "New notes" })), { edit_id: EDIT_ID, type: "login", name: "Example", notes: "New notes" });
  assert.deepEqual(saveRequest(typed({ name: "Renamed" })), { edit_id: EDIT_ID, type: "login", name: "Renamed" });
  for (const values of [{ email: "x@example.net" }, { name: "Renamed" }, { password: TYPED }, { totp: "JBSWY3DPEHPK3PXP" }]) assert.equal(isDirty(typed(values)), true, JSON.stringify(values));
  // A value typed and typed back is no change.
  assert.equal(isDirty(typed({ email: "anna@example.com" })), false);
  // A form without a notes field (the answer had none) never sends notes.
  const { notes: _notes, ...withoutNotes } = OPENED;
  const noNotes = stateOfEdit(withoutNotes);
  assert.equal(noNotes.start.notes, null);
  assert.deepEqual(saveRequest({ ...noNotes, values: { ...noNotes.values, notes: "x" } }), { edit_id: EDIT_ID, type: "login", name: "Example" });
  // A new login sends every field that holds something, and no reference.
  const fresh = stateOfNew({ name: "example.com", url: "https://example.com" });
  assert.deepEqual(saveRequest(fresh), { type: "login", name: "example.com", url: "https://example.com" });
  assert.deepEqual(saveRequest({ ...fresh, values: { ...fresh.values, username: "anna", password: TYPED } }), {
    type: "login", name: "example.com", url: "https://example.com", username: "anna", password: TYPED,
  });
});

test("an_empty_password_field_is_left_out_and_keeps_the_stored_one", () => {
  // Empty: no `password` key at all, so the stored one stays (the schema refuses an empty one).
  assert.equal(Object.hasOwn(saveRequest(stateOfEdit(OPENED)), "password"), false);
  assert.equal(saveRequest(typed({ password: TYPED })).password, TYPED, "what was typed goes up as it is");
  // The same for the one-time code: empty or blank keeps the stored code.
  for (const totp of ["", "   "]) assert.equal(Object.hasOwn(saveRequest(typed({ totp })), "totp_secret"), false, JSON.stringify(totp));
  assert.equal(saveRequest(typed({ totp: "JBSWY3DPEHPK3PXP" })).totp_secret, "JBSWY3DPEHPK3PXP");
  // "Remove code" sends the mark and no code; on an item without a code there is nothing to remove.
  assert.deepEqual(saveRequest(typed({ totp: "JBSWY3DPEHPK3PXP" }, { removeTotp: true })), { edit_id: EDIT_ID, type: "login", name: "Example", remove_totp: true });
  const noCode = stateOfEdit({ ...OPENED, has_totp: false });
  assert.deepEqual(saveRequest({ ...noCode, removeTotp: true }), { edit_id: EDIT_ID, type: "login", name: "Example" });
  assert.equal(isDirty(typed({}, { removeTotp: true })), true);
});

test("the_preview_waits_300_ms_and_drops_an_older_answer", async () => {
  assert.equal(PREVIEW_DELAY_MS, 300);
  /** A clock of its own: timers run only when the test moves it. */
  let now = 0;
  /** @type {Array<{ at: number, fn: () => void, id: number }>} */
  let due = [];
  let ids = 0;
  const timers = {
    setTimeout: (/** @type {() => void} */ fn, /** @type {number} */ ms) => {
      ids += 1;
      due.push({ at: now + ms, fn, id: ids });
      return ids;
    },
    clearTimeout: (/** @type {number} */ id) => {
      due = due.filter((d) => d.id !== id);
    },
  };
  const advance = async (/** @type {number} */ ms) => {
    now += ms;
    for (const d of due.filter((x) => x.at <= now)) {
      due = due.filter((x) => x !== d);
      d.fn();
    }
    for (let i = 0; i < 5; i += 1) await Promise.resolve();
  };
  /** @type {Array<{ text: string, name: string, answer: (reply: any) => void }>} */
  const asked = [];
  /** @type {any[]} */
  const answers = [];
  const previewer = createPreviewer({
    preview: (text, name) => new Promise((resolve) => asked.push({ text, name, answer: resolve })),
    onAnswer: (reply) => answers.push(reply),
    timers,
  });
  // Keys a moment apart: nothing is asked until 300 ms after the last one.
  previewer.typed("J", "Example");
  await advance(200);
  previewer.typed("JB", "Example");
  await advance(299);
  assert.equal(asked.length, 0, "not before 300 ms after the last key");
  await advance(1);
  assert.deepEqual(asked.map((a) => [a.text, a.name]), [["JB", "Example"]]);
  // A newer text is asked while the older answer is still on its way: the older answer is dropped when it comes.
  previewer.typed("JBSWY3DPEHPK3PXP", "Example");
  await advance(300);
  assert.equal(asked.length, 2);
  asked[1].answer({ ok: true, code: "222222" });
  await advance(0);
  asked[0].answer({ ok: true, code: "111111" });
  await advance(0);
  assert.deepEqual(answers, [{ ok: true, code: "222222" }], "only the answer to the newest text");
  // An emptied field is answered at once with nothing, and asks nothing; `cancel` drops what is on its way.
  previewer.typed("  ", "Example");
  assert.deepEqual(answers.at(-1), null);
  previewer.typed("JBSWY3DPEHPK3PXQ", "Example");
  await advance(300);
  previewer.cancel();
  asked[2].answer({ ok: true, code: "333333" });
  await advance(0);
  assert.equal(answers.length, 2, "nothing after cancel");
  assert.equal(asked.length, 3);
  // A refusal of the port is a reason, like a refused preview.
  const failing = createPreviewer({ preview: () => Promise.reject(Object.assign(new Error("x"), { code: "disconnected" })), onAnswer: (r) => answers.push(r), timers });
  failing.typed("JBSWY3DPEHPK3PXP", "x");
  await advance(300);
  assert.deepEqual(answers.at(-1), { ok: false, reason: "disconnected" });
  // What the form shows of each answer: every refusal is one text, `throttled` is asked again.
  assert.deepEqual(previewOf(null), { kind: "empty" });
  for (const reason of ["malformed_otpauth", "too_large", "invalid_input", "vault_locked", "disconnected"]) assert.deepEqual(previewOf({ ok: false, reason }), { kind: "invalid" }, reason);
  assert.deepEqual(previewOf({ ok: false, reason: "throttled" }), { kind: "throttled" });
  assert.deepEqual(previewOf({ ok: true, issuer: "Example", label: "anna", digits: 6, period: 30, algorithm: "SHA1", code: "482913", own_host: true }), {
    kind: "code", code: "482913", issuer: "Example", label: "anna", digits: 6, period: 30, algorithm: "SHA1", ownHost: true,
  });
});

test("every_reason_of_the_edit_operations_has_a_text_in_every_language", async () => {
  const { load } = await pkg();
  const { REASONS } = await load("background/handlers/itemEdit.handler.mjs");
  for (const reason of REASONS) assert.ok(EDIT_ERRORS.includes(reason), reason);
  assert.equal(errorKey("item_changed"), "edit.error.item_changed");
  for (const unknown of ["", "nope", 7, null, undefined, "__proto__"]) assert.equal(errorKey(unknown), "edit.error.internal", String(unknown));
  for (const lang of readdirSync(locales)) {
    const catalog = JSON.parse(readFileSync(join(locales, lang, "edit.json"), "utf8"));
    for (const reason of EDIT_ERRORS) assert.ok(typeof catalog[`edit.error.${reason}`] === "string", `${lang}: ${reason}`);
  }
  // A save that lands while the vault locks may be queued: its text never claims that nothing was saved.
  const en = JSON.parse(readFileSync(join(locales, "en", "edit.json"), "utf8"));
  const nb = JSON.parse(readFileSync(join(locales, "nb", "edit.json"), "utf8"));
  assert.doesNotMatch(en["edit.error.vault_locked"], /nothing was saved/i);
  assert.doesNotMatch(nb["edit.error.vault_locked"], /ingenting ble lagret/i);
});
