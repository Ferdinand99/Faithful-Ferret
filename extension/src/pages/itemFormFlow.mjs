// The logic of the popup's edit form (itemForm.mjs), with no DOM: what the form starts from, what "Save" sends, whether
// anything was changed, the text of a refusal and the preview of a pasted one-time code. The `edit` feature only (design
// document, section 10.11).
//
// What the form starts from is the answer of `item_edit_open`: the name, the e-mail, the user name, the first address, a
// login's notes, and marks for what is stored and never sent here (a password, a one-time code, a passkey's site). The
// password and the one-time code fields start empty: an empty field is left out of the save and keeps the stored value,
// so a stored secret never has to come to the popup (UK134). "Save" sends the edit reference, the type and the name, and
// of the other fields only the ones the user changed (UK137: an unchanged field goes by its id alone). "Remove code" is
// a mark that takes effect on save; "Keep" takes it back.
//
// A new item (`stateOfNew`) is a login, a note or a card (UK138): a login starts with the name and the address the open tab
// gave, a note and a card with the name only. "Save" sends the type, the name and the fields of that type that hold
// something, and no edit or Undo reference: a new item is made and nothing else.
//
// Nothing here is kept outside memory: a typed value lives in the form's fields and in the one request that carries it.

/** How long the preview of a one-time code waits after the last key before it asks (UK140). */
export const PREVIEW_DELAY_MS = 300;

/** The reasons of a refused edit that have a text of their own (`edit.error.<reason>`); any other is `internal`. */
export const EDIT_ERRORS = Object.freeze([
  "internal",
  "invalid_input",
  "item_changed",
  "name_required",
  "malformed_otpauth",
  "too_large",
  "throttled",
  "not_found",
  "not_editable",
  "too_long",
  "shared_read_only",
  "not_available",
  "vault_locked",
  "not_in_trash",
  "undo_offline",
]);

/** The types of a new item the form makes (UK138), in the order of its type choice. */
export const NEW_TYPES = Object.freeze(/** @type {const} */ (["login", "note", "card"]));

/** The fields that go by their id alone unless the user changed them, in the order of the form. */
const CHANGEABLE = Object.freeze(/** @type {const} */ (["username", "email", "url", "notes"]));

/**
 * A card's fields the form shows (`card_*` in `item_save`), with their key in the form's values. The number and the
 * security code are write-only: they start empty and are sent only when typed, like the password.
 */
const CARD_SHOWN = Object.freeze(/** @type {const} */ ([["card_holder", "holder"], ["card_brand", "brand"], ["card_exp_month", "expMonth"], ["card_exp_year", "expYear"]]));
const CARD_SECRET = Object.freeze(/** @type {const} */ ([["card_number", "number"], ["card_code", "code"]]));

/**
 * @typedef {{ holder: string, brand: string, expMonth: string, expYear: string, number: string, code: string }} CardValues
 * @typedef {{
 *   name: string, username: string, email: string, url: string, notes: string | null,
 *   hasPassword: boolean, hasTotp: boolean, passkeySite: string | null,
 * }} FormStart what the item holds as the form shows it (`notes` is null when the form has no notes field)
 * @typedef {{
 *   name: string, username: string, email: string, password: string, totp: string, url: string, notes: string, card?: CardValues,
 * }} FormValues `card`: a card's fields (a card only)
 * @typedef {{
 *   mode: "edit" | "new", type: "login" | "note" | "card", editId: string | null, start: FormStart, values: FormValues, removeTotp: boolean,
 * }} FormState
 */

/** @param {unknown} v @returns {string} */
const text = (v) => (typeof v === "string" ? v : "");

/** A card with nothing in it. @returns {CardValues} */
export const emptyCard = () => ({ holder: "", brand: "", expMonth: "", expYear: "", number: "", code: "" });

/**
 * The state of a form that edits a login, from the answer of `item_edit_open`. The password and the one-time code fields
 * start empty.
 * @param {any} reply
 * @returns {FormState}
 */
export function stateOfEdit(reply) {
  const notes = typeof reply?.notes === "string" ? reply.notes : null;
  /** @type {FormStart} */
  const start = {
    name: text(reply?.name),
    username: text(reply?.username),
    email: text(reply?.email),
    url: text(reply?.url),
    notes,
    hasPassword: reply?.has_password === true,
    hasTotp: reply?.has_totp === true,
    passkeySite: typeof reply?.passkey_site === "string" && reply.passkey_site !== "" ? reply.passkey_site : null,
  };
  return {
    mode: "edit",
    type: "login",
    editId: text(reply?.edit_id),
    start,
    values: { name: start.name, username: start.username, email: start.email, password: "", totp: "", url: start.url, notes: notes ?? "" },
    removeTotp: false,
  };
}

/**
 * The state of a form that makes a new item, filled in with what the tab gave (`item_new_prefill`: a name and an address;
 * the address is a login's only). Nothing is stored yet, so nothing is "unchanged".
 * @param {{ name?: unknown, url?: unknown } | null} [prefill]
 * @param {"login" | "note" | "card"} [type]
 * @returns {FormState}
 */
export function stateOfNew(prefill = {}, type = "login") {
  const tab = prefill ?? {};
  return {
    mode: "new",
    type,
    editId: null,
    start: { name: "", username: "", email: "", url: "", notes: "", hasPassword: false, hasTotp: false, passkeySite: null },
    values: {
      name: text(tab.name), username: "", email: "", password: "", totp: "", url: type === "login" ? text(tab.url) : "", notes: "",
      ...(type === "card" ? { card: emptyCard() } : {}),
    },
    removeTotp: false,
  };
}

/**
 * The body of `item_save` for the form: the edit reference (when it edits), the type and the name, and only what the user
 * changed, of the fields of the item's type and no other. An empty password, one-time code, card number or security code
 * field is left out and keeps the stored one; "Remove code" sends `remove_totp` and no code. A new item carries no edit
 * or Undo reference.
 * @param {FormState} state
 * @returns {Record<string, unknown>}
 */
export function saveRequest(state) {
  /** @type {Record<string, unknown>} */
  const body = { type: state.type, name: state.values.name };
  if (state.mode === "edit") body.edit_id = state.editId;
  if (state.type === "note") {
    if (state.values.notes !== (state.start.notes ?? "")) body.notes = state.values.notes;
    return body;
  }
  if (state.type === "card") {
    const card = state.values.card ?? emptyCard();
    // The form makes cards and does not edit them yet: a new card starts with nothing, so a field goes up when it holds something.
    for (const [wire, key] of CARD_SHOWN) if (card[key] !== "") body[wire] = card[key];
    for (const [wire, key] of CARD_SECRET) if (card[key] !== "") body[wire] = card[key];
    return body;
  }
  for (const key of CHANGEABLE) {
    if (key === "notes" && state.start.notes === null) continue;
    if (state.values[key] !== state.start[key]) body[key] = state.values[key];
  }
  if (state.values.password !== "") body.password = state.values.password;
  if (state.removeTotp && state.start.hasTotp) body.remove_totp = true;
  else if (state.values.totp.trim() !== "") body.totp_secret = state.values.totp;
  return body;
}

/** Whether the form holds anything "Save" would change (for a new item: anything at all). @param {FormState} state */
export function isDirty(state) {
  if (state.values.name !== state.start.name) return true;
  return Object.keys(saveRequest(state)).some((key) => !["type", "name", "edit_id"].includes(key));
}

/** The i18n key of the text of a refused edit. @param {unknown} reason */
export const errorKey = (reason) => `edit.error.${typeof reason === "string" && EDIT_ERRORS.includes(reason) ? reason : "internal"}`;

/**
 * What the preview of a pasted one-time code shows, from the answer of `totp_preview` (null: the field is empty).
 * Every refusal is one text (`edit.totp.invalid`, UK140), except `throttled`, which the form asks again for.
 * @param {any} reply
 * @returns {{ kind: "empty" } | { kind: "throttled" } | { kind: "invalid" } | {
 *   kind: "code", code: string | null, issuer: string, label: string, digits: number, period: number, algorithm: string, ownHost: boolean,
 * }}
 */
export function previewOf(reply) {
  if (reply === null) return { kind: "empty" };
  if (reply?.ok !== true) return { kind: reply?.reason === "throttled" ? "throttled" : "invalid" };
  return {
    kind: "code",
    code: typeof reply.code === "string" && /^[0-9]{6,8}$/.test(reply.code) ? reply.code : null,
    issuer: text(reply.issuer),
    label: text(reply.label),
    digits: Number.isSafeInteger(reply.digits) ? reply.digits : 6,
    period: Number.isSafeInteger(reply.period) ? reply.period : 30,
    algorithm: text(reply.algorithm),
    ownHost: reply.own_host === true,
  };
}

/**
 * The preview of the one-time code field: it asks PREVIEW_DELAY_MS after the last key, and an answer to an older text
 * (or one that comes after `cancel`) is dropped. An empty field is answered at once with null, and nothing is asked.
 * @param {{
 *   preview: (text: string, name: string) => Promise<any>,
 *   onAnswer: (reply: any) => void,
 *   delay?: number,
 *   timers?: { setTimeout(fn: () => void, ms: number): unknown, clearTimeout(id: any): void },
 * }} options
 */
export function createPreviewer({ preview, onAnswer, delay = PREVIEW_DELAY_MS, timers = globalThis }) {
  /** @type {unknown} */
  let timer = null;
  /** Counts the texts: an answer to an older one is dropped. */
  let generation = 0;

  const cancel = () => {
    generation += 1;
    if (timer !== null) timers.clearTimeout(timer);
    timer = null;
  };

  return {
    /** The field holds `value` now; `name` is the item's name (the label of a bare secret). @param {string} value @param {string} name */
    typed(value, name) {
      cancel();
      const mine = generation;
      if (value.trim() === "") {
        onAnswer(null);
        return;
      }
      timer = timers.setTimeout(async () => {
        timer = null;
        /** @type {any} */
        let reply;
        try {
          reply = await preview(value, name);
        } catch (error) {
          reply = { ok: false, reason: /** @type {any} */ (error)?.code ?? "internal" };
        }
        if (mine === generation) onAnswer(reply);
      }, delay);
    },
    cancel,
  };
}
