// The draft rules of an item form: what a form that shows an item and holds the user's edits becomes in the core's own key
// names (`DraftDto`: `item_type`, `matching`, `keep_password_history`). One module for both clients: the web vault's edit
// form and the extension's popup build their drafts here (Spec: Fase 1 § 5.2, § 10 item 11).
//
// The rules:
//
// * A field the item has goes by its id alone, and the worker keeps its label, kind and value; a changed field gets its value;
//   a new field gets the label it is given in `labels` and its kind. A field the form shows (one that `item_view` gives a value
//   for: the user name, the e-mail, a card's holder, brand and expiry) is changed when the typed text differs from it, so a
//   cleared one is sent empty. A write-only field (the password, a card's number and security code) starts empty in a form: an
//   empty one keeps what is stored, and only a typed value is sent.
// * A new password on an item that is being changed sets `keep_password_history`: the core moves the old one into the item's
//   previous passwords (it does nothing when the item had none, or when the value is the same). No old value passes through here.
// * The one-time password is `totp: { uri }` or `remove_totp: true`, and the removal wins.
// * The first address is replaced (or removed when it is emptied) and the others are kept with their matching; a new address
//   gets host matching.
// * Notes are sent when the form has loaded them: a text replaces them, and an empty text removes the notes the item had.
// * `folders` only when the form gives them; without the key the item keeps its folders.
// * A key that the form leaves out is not in the form, and changes nothing.
//
// Nothing here reads a stored secret: `start` is what `item_view` showed, which has no value for a hidden field.

/**
 * The fields of a card: id and kind. The same ids, kinds and order as the importer's (import/map.mjs), checked by a test.
 * @type {ReadonlyArray<readonly [string, string]>}
 */
export const CARD_FIELDS = Object.freeze([
  Object.freeze(/** @type {const} */ (["cardholder_name", "text"])),
  Object.freeze(/** @type {const} */ (["brand", "text"])),
  Object.freeze(/** @type {const} */ (["number", "hidden"])),
  Object.freeze(/** @type {const} */ (["exp_month", "text"])),
  Object.freeze(/** @type {const} */ (["exp_year", "text"])),
  Object.freeze(/** @type {const} */ (["code", "hidden"])),
]);

/**
 * @typedef {{ id: string, label?: string, kind?: string, value?: string | null }} FieldView a field as `item_view` shows it
 * @typedef {{ url: string, matching?: string }} UrlView an address as `item_view` shows it
 * @typedef {{ id: string, label?: string, kind?: string, value?: string }} FieldDraft
 * @typedef {{
 *   item_type?: string, name: string, favorite: boolean, fields?: FieldDraft[],
 *   urls?: { url: string, matching: string }[], notes?: string, remove_notes?: boolean, folders?: string[],
 *   keep_password_history?: boolean, totp?: { uri: string }, remove_totp?: boolean, remove_passkey?: boolean,
 * }} Draft
 * @typedef {"cardholder_name" | "brand" | "number" | "exp_month" | "exp_year" | "code"} CardFieldId
 * @typedef {{
 *   isNew: boolean, type: string, loginRows?: boolean, fields: readonly FieldView[], urls: readonly UrlView[], hasNotes: boolean,
 * }} DraftStart what the form started from, as `item_view` showed it (no secret). `type` is the item's type (for a new item the
 *   one it is made as); `loginRows` says whether the form has the login inputs (user name, e-mail, password, address, one-time
 *   password), and is `type === "login"` when left out (the web vault also shows them for an item of another type that has a
 *   user name or a password)
 * @typedef {{
 *   name: string, favorite: boolean, username?: string, email?: string, password?: string, url?: string,
 *   totpUri?: string | null, removeTotp?: boolean, notes?: string | null, folders?: string[] | null,
 *   card?: Partial<Record<CardFieldId, string>>,
 * }} DraftForm what the form holds. A key that is left out is not in the form; `notes: null` = not loaded; `folders: null` = unchanged
 */

/**
 * The core's draft for what a form holds.
 * @param {DraftStart} start
 * @param {DraftForm} form
 * @param {Readonly<Record<string, string>>} labels the labels of new fields, by field id (`username`, `password`, `email`, and the
 *   ids of `CARD_FIELDS`); a field without one is labelled with its id
 * @returns {Draft}
 */
export function itemDraft(start, form, labels) {
  /** @type {Draft} */
  const draft = { name: form.name.trim(), favorite: form.favorite };
  if (start.isNew) draft.item_type = start.type;
  const loginRows = start.loginRows ?? start.type === "login";
  if (loginRows || form.card !== undefined) {
    /** @type {FieldDraft[]} */
    const fields = start.fields.map((f) => ({ id: String(f.id) })); // by id only: the worker keeps label, kind and value
    /** @param {string} id @param {string} kind @param {string} value */
    const set = (id, kind, value) => {
      const entry = fields.find((f) => f.id === id);
      if (entry) entry.value = value;
      else if (value !== "") fields.push({ id, label: labels[id] ?? id, kind, value });
    };
    /** A field the form shows: sent when the text differs from what was shown. @param {string} id @param {string} kind @param {string} typed */
    const shown = (id, kind, typed) => {
      const old = start.fields.find((f) => f.id === id);
      if (old ? typed !== (old.value ?? "") : typed !== "") set(id, kind, typed);
    };
    /** A write-only field: sent only when something is typed. @param {string} id @param {string} kind @param {string} typed */
    const writeOnly = (id, kind, typed) => {
      if (typed !== "") set(id, kind, typed);
    };
    if (loginRows) {
      if (form.username !== undefined) shown("username", "text", form.username);
      if (form.email !== undefined) shown("email", "email", form.email);
      if (form.password !== undefined && form.password !== "") {
        writeOnly("password", "password", form.password);
        if (!start.isNew) draft.keep_password_history = true;
      }
    }
    if (form.card !== undefined) {
      for (const [id, kind] of CARD_FIELDS) {
        const typed = form.card[/** @type {CardFieldId} */ (id)];
        if (typed === undefined) continue;
        if (kind === "hidden") writeOnly(id, kind, typed);
        else shown(id, kind, typed);
      }
    }
    if (fields.length > 0) draft.fields = fields;
    if (loginRows) {
      if (form.removeTotp === true) draft.remove_totp = true;
      else if (form.totpUri !== undefined && form.totpUri !== null) draft.totp = { uri: form.totpUri };
      if (form.url !== undefined) {
        const first = form.url.trim();
        const urls = [
          ...(first === "" ? [] : [{ url: first, matching: String(start.urls[0]?.matching ?? "host") }]),
          ...start.urls.slice(1).map((u) => ({ url: String(u.url), matching: String(u.matching ?? "host") })),
        ];
        if (!start.isNew || urls.length > 0) draft.urls = urls;
      }
    }
  }
  if (typeof form.notes === "string") {
    if (form.notes !== "") draft.notes = form.notes;
    else if (start.hasNotes) draft.remove_notes = true;
  }
  if (Array.isArray(form.folders)) draft.folders = form.folders;
  return draft;
}

/** @param {Draft} draft Empties what the draft holds, so no reference to a typed secret is left. */
export function scrubDraft(draft) {
  for (const field of draft.fields ?? []) if (typeof field.value === "string") field.value = "";
  if (typeof draft.notes === "string") draft.notes = "";
  if (Array.isArray(draft.folders)) draft.folders.length = 0;
  if (draft.totp) draft.totp.uri = "";
  draft.name = "";
}
