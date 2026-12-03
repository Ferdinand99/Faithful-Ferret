// The popup's edit form (the `edit` feature; design document, section 10.11, and the approved sketch "Edit"): Cancel and
// Save at the top, then Name, E-mail, User name, Password (show, generate, and the note about the history when the item
// has a password), the one-time code (hidden text, show, the facts, "Preview: 123 456", "Remove code" / "Keep" and the
// warning about the server's own host), Website and the login's notes, and "Move to trash" at the bottom.
//
// A note's form has its name and its text; a card's form has its name, the cardholder, the brand, the number, the expiry
// month and year, and the security code (design document, section 10.11, and the ruling that notes and cards are edited
// here too). The note's text, and the card's holder, brand and expiry are shown as stored; the card's number and security
// code start empty, like the password.
//
// The form never holds a stored secret. The password, the one-time code, the card number and the security code fields
// start empty with the hint that an empty field keeps what is stored; "show" shows only what the user typed or generated.
// None of them is ever a password field (`type=password`): Firefox's password manager takes any field that ever was one
// for a password and offers to save it into the browser when the form is sent, whatever its `autocomplete` says. They
// are text fields whose characters edit.css hides (`data-masked`, `-webkit-text-security`), with `autocomplete="off"` (so
// the browser's form history keeps nothing either), a text for screen readers that says whether the content is hidden,
// and no copy or cut while it is. "Generate" asks the background
// for a value with the generator's options (`generate`, UK143). The one-time code is checked by the background 300 ms
// after the last key (`totp_preview`), which answers its facts and code and never the secret; every refusal is one text.
// "Save" sends what changed (itemFormFlow.mjs) with the edit reference; Enter in a field saves, never deletes: the only
// submit button is Save, and "Move to trash" is a plain button that never has the focus when the form opens (UK139).
//
// A save that the background refused because the item changed elsewhere (`item_changed`) keeps nothing: the form is
// emptied and says so, with "Open again". The form is emptied too when it is saved, cancelled, deleted, and when the
// vault locks (the popup calls `wipe`).
//
// A new item (mode `new`, the approved sketch "New item", UK138) has the type choice at the top: Login, Note or Card.
// A login is filled in from the open tab (its name and address, with the line "Filled in from the open tab: <host>"; a
// tab without a web page fills nothing in and gets no line), and a password is generated with the generator's options
// as the form opens and shown; then Name, Website, "E-mail or user name" (saved as the user name) and Password, and
// "+ Add a one-time code", which opens the one-time code field. A note has a name and its text. A card has a name, the
// cardholder, the brand, the number and the security code (hidden as they are typed), and the expiry month and year. A
// switch of the type empties the fields of the old type, so nothing of it is ever sent; the name is every type's. A new
// item has nothing to delete, and its save carries no edit reference.
//
// Nothing typed here is kept outside the fields: it is never stored, logged or put in an attribute.

import { el, mount } from "../shared/dom.mjs";
import { FEATURES } from "../shared/features.mjs";
import { EDIT_LIMITS } from "../shared/protocol.mjs";
import { groupCode } from "./codeCard.mjs";
import { createGeneratorFlow, errorKey as generatorErrorKey } from "./generatorView.mjs";
import { EDIT_TYPES, NEW_TYPES, createPreviewer, errorKey, isDirty, previewOf, saveRequest, stateOfEdit, stateOfNew } from "./itemFormFlow.mjs";

/** @typedef {import("./page.mjs").Texts} Texts */
/** @typedef {import("./itemFormFlow.mjs").FormState} FormState */

/** What browsers and other password managers are asked to leave alone on a field that is not a sign-in (as the web vault does). */
const IGNORE = Object.freeze({ "data-1p-ignore": "true", "data-lpignore": "true", "data-bwignore": "true", "data-form-type": "other" });

/** Counts the forms, so the ids of one form never meet another's. */
let forms = 0;

/** An icon of the form, drawn by edit.css as a mask in the text colour. @param {string} name */
const icon = (name) => el("span", { class: `ff-ico ff-ico-${name}`, "aria-hidden": "true" });

/**
 * @param {{
 *   texts: Texts,
 *   ui: { request: import("./ui.mjs").Request },
 *   mode: "edit" | "new",
 *   start: any,
 *   options: { load(): Promise<any> },
 *   onSaved: (result: { pending: boolean, ref: string | null, name: string }) => void,
 *   onCancel: () => void,
 *   onDeleted: (result: { undoId: string, pending: boolean, hasPasskey: boolean, name: string }) => void,
 *   onReopen?: (() => void) | null,
 *   serverHost?: string,
 *   generate?: boolean,
 *   timers?: { setTimeout(fn: () => void, ms: number): unknown, clearTimeout(id: any): void },
 * }} deps `start`: the answer of `item_edit_open` (edit) or of `item_new_prefill` (new); `options`: the generator's
 *   options (generatorView.mjs `createOptionsStore`); `onReopen`: "Open again" after the item changed elsewhere;
 *   `serverHost`: the host of the signed-in server, for the warning about a code of the Ferret account itself;
 *   `generate`: an edited login gets a new generated password in its (empty) password field as the form opens ("Change
 *   password now" after a share was stopped); the stored password is never sent here
 * @returns {{ root: HTMLElement, wipe(): void, dirty(): boolean, focus(): void }}
 */
export function createItemForm({ texts, ui, mode, start, options, onSaved, onCancel, onDeleted, onReopen = null, serverHost = "", generate: generateAtOpen = false, timers = globalThis }) {
  if (!FEATURES.edit) throw new TypeError("itemForm: the edit feature is off");
  const t = texts.t;
  forms += 1;
  const idOf = (/** @type {string} */ name) => `ff-edit-${forms}-${name}`;
  // The form edits a login, a note or a card; any other type is edited in the web vault (the item's view says so).
  if (mode === "edit" && !EDIT_TYPES.includes(start?.type)) throw new TypeError("itemForm: only a login, a note or a card is edited here");
  /** @type {FormState} */
  const begin = mode === "edit" ? stateOfEdit(start) : stateOfNew(start ?? {});
  const has = begin.start;
  const isNew = mode === "new";
  /** The type of the item: the item's when it edits; the type choice's when it makes one. @type {"login" | "note" | "card"} */
  let type = begin.type;
  /** Whether the form has a card's fields: a new item (its type choice has a card) or an edited card. */
  const hasCard = isNew || type === "card";
  /** The host the open tab's values came from (a new item filled in from a web page), or null. */
  const tabHost = isNew && typeof start?.host === "string" && start.host !== "" && (begin.values.name !== "" || begin.values.url !== "") ? start.host : null;
  let removeTotp = false;
  let busy = false;
  /** Set once the form was emptied for good (saved, cancelled, deleted, changed elsewhere, locked): late answers do nothing. */
  let ended = false;
  const generator = createGeneratorFlow(ui.request);

  // ------------------------------------------------------------ the fields

  /**
   * A labelled field of the form.
   * @param {{ key: string, label: string, max: number, value?: string, type?: string, inputmode?: string, multiline?: boolean, ltr?: boolean, spell?: boolean }} o
   */
  function field({ key, label, max, value = "", type = "text", inputmode, multiline = false, ltr = false, spell = false }) {
    const input = /** @type {HTMLInputElement} */ (
      el(multiline ? "textarea" : "input", {
        id: idOf(key),
        class: multiline ? "ff-input ff-edit-notes" : "ff-input",
        type: multiline ? null : type,
        rows: multiline ? 4 : null,
        autocomplete: "off",
        inputmode: inputmode ?? null,
        maxlength: max,
        dir: ltr ? "ltr" : null,
        "data-role": `edit-${key}`,
      })
    );
    input.value = value;
    input.spellcheck = spell;
    const row = el("div", { class: "ff-field ff-edit-field", "data-role": `edit-field-${key}` }, el("label", { for: idOf(key), class: "ff-label" }, label), input);
    return { row, input };
  }

  /** A show button for a hidden field: one name, and `aria-pressed` says whether the text shows. @param {string} role @param {string} label @param {string} controls */
  const showButton = (role, label, controls) =>
    el("button", { type: "button", class: "ff-edit-icon", "data-role": role, "aria-pressed": "false", "aria-label": label, title: label, "aria-controls": controls }, icon("eye"));

  const name = field({ key: "name", label: t("edit.name"), max: EDIT_LIMITS.name, value: begin.values.name, spell: true });
  name.input.required = true;
  const email = field({ key: "email", label: t("edit.email"), max: EDIT_LIMITS.email, value: begin.values.email, type: "email", inputmode: "email", ltr: true });
  // A new login has one field for both, saved as the user name (UK138, as U2 saves a sign-in).
  const username = field({ key: "username", label: t(isNew ? "edit.email_or_username" : "edit.username"), max: EDIT_LIMITS.username, value: begin.values.username, ltr: true });

  /**
   * @typedef {{ input: HTMLInputElement, button: HTMLElement, state: HTMLElement }} Masked a field whose characters are
   *   hidden, its show button and the text that tells a screen reader whether they are
   */

  /**
   * A field whose characters are hidden as they are typed (the password, the one-time code, a card's number and security
   * code): empty at the start, with a show button that shows only what was typed or generated. It is a text field whose
   * characters edit.css hides, never a password field (see the top of this file), and a text that only screen readers
   * get says whether its content is hidden. A hidden value cannot be copied or cut out of it, as from a password field.
   * @param {{ key: string, max: number, show: string, placeholder?: string | null, inputmode?: string, hints?: Array<string | null> }} o
   *   `show`: the show button's name; `hints`: the ids of the hints read with the field
   * @returns {Masked}
   */
  function maskedField({ key, max, show, placeholder = null, inputmode, hints = [] }) {
    const stateId = idOf(`${key}-masked`);
    const input = /** @type {HTMLInputElement} */ (
      el("input", {
        id: idOf(key),
        class: "ff-input ff-edit-secret ff-edit-masked",
        type: "text",
        autocomplete: "off",
        inputmode: inputmode ?? null,
        maxlength: max,
        dir: "ltr",
        placeholder,
        "data-masked": "true",
        "aria-describedby": [stateId, ...hints].filter(Boolean).join(" "),
        "data-role": `edit-${key}`,
        ...IGNORE,
      })
    );
    input.spellcheck = false;
    const state = el("span", { class: "ff-sr", id: stateId, "data-role": `edit-${key}-masked` }, t("edit.masked.hidden"));
    const button = showButton(`edit-${key}-show`, show, idOf(key));
    const masked = { input, button, state };
    button.addEventListener("click", () => unmask(masked, input.getAttribute("data-masked") === "true"));
    for (const kind of ["copy", "cut"]) {
      input.addEventListener(kind, (/** @type {Event} */ event) => {
        if (input.getAttribute("data-masked") === "true") event.preventDefault();
      });
    }
    return masked;
  }

  // After a stop of a share ("Change password now"): what the new password is for. It stands at the top of the form, where
  // it is seen without scrolling, and the password field names it too.
  const afterStop = generateAtOpen && !isNew;
  const afterStopNote = afterStop
    ? el("p", { class: "ff-notice", role: "note", id: idOf("after-stop"), "data-role": "edit-generated-note" }, t("edit.password.after_stop"))
    : null;
  // The password: empty, whatever is stored (UK134).
  const passwordField = maskedField({
    key: "password",
    max: EDIT_LIMITS.password,
    show: t("edit.password.show"),
    placeholder: has.hasPassword ? t("edit.password.unchanged") : null,
    hints: [...(afterStop ? [idOf("after-stop")] : []), ...(has.hasPassword ? [...(afterStop ? [] : [idOf("password-unchanged")]), idOf("password-history")] : [])],
  });
  const password = passwordField.input;
  const generateLabel = t(has.hasPassword ? "edit.password.generate_new" : "edit.password.generate");
  const generate = el("button", { type: "button", class: "ff-edit-icon ff-edit-generate", "data-role": "edit-password-generate", "aria-label": generateLabel, title: generateLabel }, icon("generate"));
  const passwordRow = el(
    "div",
    { class: "ff-field ff-edit-field", "data-role": "edit-field-password" },
    el("label", { for: idOf("password"), class: "ff-label" }, t("edit.password")),
    el("div", { class: "ff-edit-line" }, password, passwordField.button, generate, passwordField.state),
    has.hasPassword && !afterStop ? el("p", { class: "ff-hint", id: idOf("password-unchanged"), "data-role": "edit-password-unchanged" }, t("edit.password.unchanged_hint")) : null,
    has.hasPassword ? el("p", { class: "ff-hint", id: idOf("password-history"), "data-role": "edit-password-history" }, t("edit.password.history")) : null,
  );

  // The one-time code: empty, whatever is stored; the text is hidden like a password.
  const totpField = maskedField({
    key: "totp",
    max: EDIT_LIMITS.totp,
    show: t("edit.totp.show"),
    placeholder: t("edit.totp.placeholder"),
    hints: [has.hasTotp ? idOf("totp-kept") : null, idOf("totp-info")],
  });
  const totp = totpField.input;
  const totpShow = totpField.button;
  const totpKept = has.hasTotp ? el("p", { class: "ff-hint", id: idOf("totp-kept"), "data-role": "edit-totp-kept" }, t("edit.totp.kept")) : null;
  const totpInfo = el("div", { class: "ff-edit-totp-info", id: idOf("totp-info"), "data-role": "edit-totp-info", "aria-live": "polite" });
  const remove = has.hasTotp ? el("button", { type: "button", class: "ff-edit-link ff-edit-bad", "data-role": "edit-totp-remove" }, t("edit.totp.remove")) : null;
  const keep = has.hasTotp ? el("button", { type: "button", class: "ff-edit-link", "data-role": "edit-totp-keep", hidden: true }, t("edit.totp.keep")) : null;
  const removed = has.hasTotp ? el("p", { class: "ff-hint", "data-role": "edit-totp-removed", hidden: true }, t("edit.totp.removed")) : null;
  const totpRow = el(
    "div",
    { class: "ff-field ff-edit-field", "data-role": "edit-field-totp" },
    el("label", { for: idOf("totp"), class: "ff-label" }, t("edit.totp")),
    el("div", { class: "ff-edit-line" }, totp, totpShow, totpField.state),
    totpKept,
    totpInfo,
    remove !== null ? el("div", { class: "ff-edit-totp-actions" }, removed, remove, keep) : null,
  );

  const url = field({ key: "url", label: t("edit.url"), max: EDIT_LIMITS.url, value: begin.values.url, inputmode: "url", ltr: true });
  // A login's notes when it edits one; a note's text (a new note's, or the stored text of a note that is edited). A new
  // login has no notes field, as in the sketch, and a card's form has none.
  const noteText = isNew || type === "note";
  const notes = has.notes !== null ? field({ key: "notes", label: t(noteText ? "edit.note_text" : "edit.notes"), max: EDIT_LIMITS.notes, value: begin.values.notes, multiline: true, spell: true }) : null;
  // A note's text is what the form is about: it gets the room of a page.
  if (notes !== null && noteText) {
    notes.input.setAttribute("rows", "10");
    notes.input.classList.add("ff-edit-note-text");
  }

  // ------------------------------------------------------------ the card; a new item: the type, the tab

  /**
   * A write-only field of a card (the number, the security code): empty at the start, whatever is stored; an edited card
   * that has one stored says that an empty field keeps it. Every card field has `autocomplete="off"`, so the browser's
   * own card list neither fills nor keeps them.
   * @param {string} key @param {string} label @param {string} show the show button's name @param {boolean} stored
   */
  function secretField(key, label, show, stored) {
    const unchanged = stored ? idOf(`${key}-unchanged`) : null;
    const masked = maskedField({ key, max: EDIT_LIMITS.card, show, inputmode: "numeric", placeholder: stored ? t("edit.card.unchanged") : null, hints: [unchanged] });
    const row = el(
      "div",
      { class: "ff-field ff-edit-field", "data-role": `edit-field-${key}` },
      el("label", { for: idOf(key), class: "ff-label" }, label),
      el("div", { class: "ff-edit-line" }, masked.input, masked.button, masked.state),
      unchanged !== null ? el("p", { class: "ff-hint", id: unchanged, "data-role": `edit-${key}-unchanged` }, t("edit.card.unchanged_hint")) : null,
    );
    return { row, ...masked };
  }

  const storedCard = begin.values.card;
  const cardHolder = hasCard ? field({ key: "card-holder", label: t("edit.card.holder"), max: EDIT_LIMITS.card, value: storedCard?.holder ?? "" }) : null;
  const cardBrand = hasCard ? field({ key: "card-brand", label: t("edit.card.brand"), max: EDIT_LIMITS.card, value: storedCard?.brand ?? "" }) : null;
  const cardNumber = hasCard ? secretField("card-number", t("edit.card.number"), t("edit.card.number.show"), has.hasCardNumber) : null;
  const cardMonth = hasCard ? field({ key: "card-exp-month", label: t("edit.card.exp_month"), max: EDIT_LIMITS.card, value: storedCard?.expMonth ?? "", inputmode: "numeric", ltr: true }) : null;
  const cardYear = hasCard ? field({ key: "card-exp-year", label: t("edit.card.exp_year"), max: EDIT_LIMITS.card, value: storedCard?.expYear ?? "", inputmode: "numeric", ltr: true }) : null;
  const cardCode = hasCard ? secretField("card-code", t("edit.card.code"), t("edit.card.code.show"), has.hasCardCode) : null;
  const cardInputs = /** @type {HTMLInputElement[]} */ ([cardHolder?.input, cardBrand?.input, cardNumber?.input, cardMonth?.input, cardYear?.input, cardCode?.input].filter((i) => i !== undefined));
  /** A card's rows in the order of the sketch (the expiry month and year side by side). */
  const cardRows = hasCard
    ? [cardHolder?.row ?? null, cardBrand?.row ?? null, cardNumber?.row ?? null, el("div", { class: "ff-edit-pair" }, cardMonth?.row ?? null, cardYear?.row ?? null), cardCode?.row ?? null]
    : [];

  // The type choice: one pressed button of three, a plain button each (never a submit).
  const typeButtons = isNew
    ? NEW_TYPES.map((kind) => el("button", { type: "button", class: "ff-edit-type", "data-role": `edit-type-${kind}`, "data-type": kind, "aria-pressed": String(kind === type) }, t(`edit.type.${kind}`)))
    : [];
  const typeChoice = isNew ? el("div", { class: "ff-edit-types", role: "group", "aria-label": t("edit.type"), "data-role": "edit-type" }, ...typeButtons) : null;
  const prefillNote = tabHost !== null ? el("p", { class: "ff-notice ff-edit-prefill", "data-role": "edit-prefill" }, t("edit.prefill", { host: tabHost })) : null;
  // "+ Add a one-time code": a new login's code field stays closed until it is asked for.
  const totpAdd = isNew ? el("button", { type: "button", class: "ff-edit-add", "data-role": "edit-totp-add" }, t("edit.totp.add")) : null;
  if (totpAdd !== null) totpRow.hidden = true;
  const loginPart = isNew ? el("div", { class: "ff-edit-part", "data-role": "edit-part-login" }, url.row, username.row, passwordRow, totpAdd, totpRow) : null;
  const notePart = isNew ? el("div", { class: "ff-edit-part", "data-role": "edit-part-note", hidden: true }, notes?.row ?? null) : null;
  const cardPart = isNew ? el("div", { class: "ff-edit-part", "data-role": "edit-part-card", hidden: true }, ...cardRows) : null;

  // ------------------------------------------------------------ the frame

  const title = mode === "edit" ? t("edit.title", { name: has.name === "" ? t("popup.item.unnamed") : has.name }) : t(`edit.new.title.${type}`);
  const cancel = el("button", { type: "button", class: "ff-edit-cancel", "data-role": "edit-cancel" }, t("edit.cancel"));
  const save = el("button", { type: "submit", class: "ff-button ff-primary ff-edit-save", "data-role": "edit-save" }, t("edit.save"));
  const heading = el("h2", { class: "ff-edit-title", id: idOf("title"), "data-role": "edit-title" }, title);
  const status = el("p", { class: "ff-status ff-edit-status", role: "status", "data-role": "edit-status" });
  const error = el("p", { class: "ff-error", role: "alert", "data-role": "edit-error", hidden: true });
  const passkeyNote = has.passkeySite !== null ? el("p", { class: "ff-notice", "data-role": "edit-passkey-note" }, t("edit.passkey_note", { host: has.passkeySite })) : null;
  const trash = mode === "edit" ? el("button", { type: "button", class: "ff-button ff-edit-trash", "data-role": "edit-trash" }, t("edit.trash")) : null;
  // The fields in the order of the sketch: "Edit" (a login: name, e-mail, user name, password, code, website, notes; a
  // note: name and text; a card: name, holder, brand, number, expiry, security code) or "New item" (the line about the
  // tab, the name, then the parts of the three types, of which one shows).
  /** @type {Array<HTMLElement | null>} */
  let fields;
  if (isNew) fields = [prefillNote, name.row, loginPart, notePart, cardPart];
  else if (type === "note") fields = [name.row, notes?.row ?? null];
  else if (type === "card") fields = [name.row, ...cardRows];
  else fields = [afterStopNote, passkeyNote, name.row, email.row, username.row, passwordRow, totpRow, url.row, notes?.row ?? null];
  const form = el(
    "form",
    { class: "ff-edit", "data-role": "edit-form", "aria-labelledby": idOf("title"), autocomplete: "off" },
    el("div", { class: "ff-edit-head" }, cancel, heading, save),
    typeChoice,
    el(
      "div",
      // Firefox gives a scrolling box a stop of its own in the Tab order; every field in it has one, and a field that gets
      // the focus is scrolled into sight, so the box itself is left out.
      { class: "ff-edit-body", "data-role": "edit-body", tabindex: "-1" },
      status,
      error,
      ...fields,
    ),
    trash !== null ? el("div", { class: "ff-edit-foot" }, trash) : null,
  );
  // The form's own checks of the browser (a required name, an e-mail's shape) would block Save with a bubble: the form
  // says it itself, and the background checks again.
  form.setAttribute("novalidate", "");

  // What shows after `item_changed`: nothing of the form, the reason, and "Open again".
  const changed = el("section", { class: "ff-edit-changed", "data-role": "edit-changed", hidden: true });
  const root = el("div", { class: "ff-edit-wrap", "data-role": "item-form", "data-feature": "edit" }, form, changed);

  // ------------------------------------------------------------ the state

  // What each field shows right after it was filled. The browser rewrites a value as it puts it in a field (a text area
  // turns CR LF and a lone CR into LF, a one-line field drops line breaks, an e-mail field trims spaces), so a field the
  // user never touched can differ from what is stored. Such a field counts as unchanged and goes up as stored: an
  // imported note's line ends or a name with a line break are never rewritten by a save that did not change them.
  // A card's shown fields (holder, brand, expiry) the same way.
  /** @type {Array<[string, HTMLInputElement | null, string]>} */
  const filled = [
    ["name", name.input, begin.values.name],
    ["email", email.input, begin.values.email],
    ["username", username.input, begin.values.username],
    ["url", url.input, begin.values.url],
    ["notes", notes?.input ?? null, begin.values.notes],
    ["holder", cardHolder?.input ?? null, storedCard?.holder ?? ""],
    ["brand", cardBrand?.input ?? null, storedCard?.brand ?? ""],
    ["expMonth", cardMonth?.input ?? null, storedCard?.expMonth ?? ""],
    ["expYear", cardYear?.input ?? null, storedCard?.expYear ?? ""],
  ];
  /** What each field showed at the start, and the value it was filled with. @type {Map<string, { input: HTMLInputElement, shown: string, stored: string }>} */
  const shownAtStart = new Map(filled.flatMap(([key, input, stored]) => (input === null ? [] : [[key, { input, shown: input.value, stored }]])));
  /**
   * The value of a field, or the one the form was filled with (the stored value, or the tab's for a new item) when the
   * field still shows what it showed at the start.
   * @param {string} key
   */
  const valueOf = (key) => {
    const at = shownAtStart.get(key);
    if (at === undefined) return "";
    return at.input.value === at.shown ? at.stored : at.input.value;
  };

  /** @returns {FormState} */
  const current = () => ({
    ...begin,
    type,
    values: {
      name: valueOf("name"),
      email: valueOf("email"),
      username: valueOf("username"),
      password: password.value,
      totp: removeTotp ? "" : totp.value,
      url: valueOf("url"),
      notes: valueOf("notes"),
      ...(type === "card"
        ? {
            card: {
              holder: valueOf("holder"),
              brand: valueOf("brand"),
              number: cardNumber?.input.value ?? "",
              expMonth: valueOf("expMonth"),
              expYear: valueOf("expYear"),
              code: cardCode?.input.value ?? "",
            },
          }
        : {}),
    },
    removeTotp,
  });

  /** @param {string | null} key */
  function showError(key) {
    error.textContent = key === null ? "" : t(key);
    error.hidden = key === null;
  }

  /**
   * Shows or hides what a masked field holds (it stays a text field), and says so to a screen reader.
   * @param {Masked} masked @param {boolean} on
   */
  function unmask(masked, on) {
    masked.input.setAttribute("data-masked", on ? "false" : "true");
    masked.button.setAttribute("aria-pressed", on ? "true" : "false");
    masked.state.textContent = t(on ? "edit.masked.shown" : "edit.masked.hidden");
  }
  /** Every masked field of the form. */
  const allMasked = /** @type {Masked[]} */ ([passwordField, totpField, cardNumber, cardCode].filter((m) => m !== null));

  // ------------------------------------------------------------ the one-time code

  /** @param {any} reply */
  function showPreview(reply) {
    if (ended) return;
    const shown = previewOf(reply);
    if (shown.kind === "throttled") {
      previewer.typed(totp.value, name.input.value);
      return;
    }
    totp.setAttribute("aria-invalid", shown.kind === "invalid" ? "true" : "false");
    if (shown.kind === "empty") {
      mount(totpInfo);
      return;
    }
    if (shown.kind === "invalid") {
      mount(totpInfo, el("p", { class: "ff-edit-invalid", "data-role": "edit-totp-invalid" }, t("edit.totp.invalid")));
      return;
    }
    const lines = [
      shown.code !== null
        ? el("p", { class: "ff-edit-preview", "data-role": "edit-totp-preview" }, t("edit.totp.preview", { code: groupCode(shown.code) }))
        : null,
      shown.issuer !== "" ? el("p", { class: "ff-hint", "data-role": "edit-totp-issuer" }, t("edit.totp.issuer", { issuer: shown.issuer })) : null,
      shown.label !== "" ? el("p", { class: "ff-hint", "data-role": "edit-totp-account" }, t("edit.totp.account", { label: shown.label })) : null,
      el("p", { class: "ff-hint", "data-role": "edit-totp-facts" }, t("edit.totp.facts", { digits: shown.digits, period: shown.period, algorithm: shown.algorithm })),
      shown.ownHost ? el("p", { class: "ff-notice ff-edit-warning", "data-role": "edit-totp-own-host" }, t("edit.totp.own_host", { host: serverHost })) : null,
    ];
    mount(totpInfo, ...lines.filter((line) => line !== null));
  }

  const previewer = createPreviewer({
    preview: (value, itemName) => ui.request("totp_preview", { totp_secret: value, name: itemName }),
    onAnswer: showPreview,
    timers,
  });
  totp.addEventListener("input", () => previewer.typed(totp.value, name.input.value));

  /** "Remove code" (on) or "Keep" (off): takes effect on save, with no question. @param {boolean} on */
  function markRemoved(on) {
    if (remove === null || keep === null || removed === null) return;
    removeTotp = on;
    previewer.cancel();
    totp.value = "";
    unmask(totpField, false);
    mount(totpInfo);
    if (on) totp.setAttribute("disabled", "");
    else totp.removeAttribute("disabled");
    if (totpKept !== null) totpKept.hidden = on;
    removed.hidden = !on;
    keep.hidden = !on;
    remove.hidden = on;
    (on ? keep : remove).focus();
  }
  remove?.addEventListener("click", () => markRemoved(true));
  keep?.addEventListener("click", () => markRemoved(false));

  // ------------------------------------------------------------ the password

  /** Counts the asks for a password: one that the type switch or the wipe left behind fills nothing in. */
  let generation = 0;
  /** Asks the core for a password with the generator's options, puts it in the field and shows it (UK143). */
  async function generatePassword() {
    if (busy || ended) return;
    generation += 1;
    const mine = generation;
    generate.setAttribute("disabled", "");
    showError(null);
    try {
      const made = await generator.generate(await options.load());
      if (ended || mine !== generation) return;
      if (made.ok) {
        password.value = made.generated.value;
        unmask(passwordField, true);
      } else {
        showError(generatorErrorKey(made.reason));
      }
    } catch {
      if (!ended && mine === generation) showError(generatorErrorKey("unknown"));
    } finally {
      // A save that started meanwhile keeps the button off until it is done.
      if (!busy && mine === generation) generate.removeAttribute("disabled");
    }
  }
  generate.addEventListener("click", () => void generatePassword());

  // ------------------------------------------------------------ a new item: the type and the one-time code

  totpAdd?.addEventListener("click", () => {
    if (ended || totpAdd === null) return;
    totpRow.hidden = false;
    totpAdd.hidden = true;
    totp.focus();
  });

  /** Empties the fields of a type, so nothing of it stays behind a switch. @param {"login" | "note" | "card"} kind */
  function emptyType(kind) {
    if (kind === "login") {
      // An ask for a password that is still on its way fills nothing in.
      generation += 1;
      generate.removeAttribute("disabled");
      previewer.cancel();
      for (const input of [url.input, username.input, password, totp]) input.value = "";
      unmask(passwordField, false);
      unmask(totpField, false);
      totp.removeAttribute("aria-invalid");
      mount(totpInfo);
      if (totpAdd !== null) {
        totpRow.hidden = true;
        totpAdd.hidden = false;
      }
    } else if (kind === "note") {
      if (notes !== null) notes.input.value = "";
    } else {
      for (const input of cardInputs) input.value = "";
      if (cardNumber !== null) unmask(cardNumber, false);
      if (cardCode !== null) unmask(cardCode, false);
    }
  }

  /** Shows the parts of the type that is chosen, and its title. */
  function showType() {
    for (const button of typeButtons) button.setAttribute("aria-pressed", String(button.getAttribute("data-type") === type));
    if (loginPart !== null) loginPart.hidden = type !== "login";
    if (notePart !== null) notePart.hidden = type !== "note";
    if (cardPart !== null) cardPart.hidden = type !== "card";
    // The line about the tab is about the login's values.
    if (prefillNote !== null) prefillNote.hidden = type !== "login";
    heading.textContent = t(`edit.new.title.${type}`);
  }

  /** The type choice: the old type's fields are emptied; a login gets the tab's address and a new password again. @param {"login" | "note" | "card"} next */
  function choose(next) {
    if (busy || ended || next === type) return;
    emptyType(type);
    type = next;
    showError(null);
    showType();
    if (next === "login") {
      url.input.value = begin.values.url;
      void generatePassword();
    }
  }
  for (const button of typeButtons) button.addEventListener("click", () => choose(/** @type {"login" | "note" | "card"} */ (button.getAttribute("data-type"))));

  // ------------------------------------------------------------ save, cancel, delete

  /** Empties every field and ends the preview; nothing typed stays in the form. */
  function wipe() {
    ended = true;
    generation += 1;
    previewer.cancel();
    for (const input of [name.input, email.input, username.input, password, totp, url.input, notes?.input, ...cardInputs]) if (input) input.value = "";
    for (const masked of allMasked) unmask(masked, false);
    mount(totpInfo);
    removeTotp = false;
    showError(null);
    status.textContent = "";
  }

  /** The item changed elsewhere: nothing is kept, and the form can be opened again. */
  function changedElsewhere() {
    wipe();
    form.hidden = true;
    const again = onReopen !== null ? el("button", { type: "button", class: "ff-button ff-primary", "data-role": "edit-open-again" }, t("edit.open_again")) : null;
    again?.addEventListener("click", () => onReopen?.());
    const close = el("button", { type: "button", class: "ff-button", "data-role": "edit-changed-cancel" }, t("edit.cancel"));
    close.addEventListener("click", () => onCancel());
    const head = el("h2", { class: "ff-edit-title", tabindex: "-1", "data-role": "edit-changed-title" }, t("edit.changed"));
    mount(changed, head, el("p", { "data-role": "edit-changed-body" }, t("edit.changed_body")), el("div", { class: "ff-actions" }, again, close));
    changed.hidden = false;
    head.focus();
  }

  /** @param {boolean} on */
  function setBusy(on) {
    busy = on;
    for (const button of [save, trash, generate, ...typeButtons]) {
      if (button === null) continue;
      if (on) button.setAttribute("disabled", "");
      else button.removeAttribute("disabled");
    }
    status.textContent = on ? t("edit.saving") : "";
  }

  /**
   * One request of the form; a refusal of the port becomes a reason. A port that failed before the reply came leaves the
   * outcome unknown (the writer may have saved), which is `unconfirmed`, not a refusal that says nothing was saved.
   * @param {string} type @param {Record<string, unknown>} body
   */
  async function ask(type, body) {
    try {
      return await ui.request(type, body);
    } catch (failure) {
      const code = /** @type {any} */ (failure)?.code;
      return { ok: false, reason: code === "disconnected" ? "unconfirmed" : code };
    }
  }

  async function submit() {
    if (busy || ended) return;
    const state = current();
    if (state.values.name.trim() === "") {
      showError("edit.error.name_required");
      name.input.focus();
      return;
    }
    showError(null);
    setBusy(true);
    const reply = await ask("item_save", saveRequest(state));
    setBusy(false);
    if (ended) return;
    if (reply?.ok === true) {
      const saved = state.values.name.trim();
      wipe();
      onSaved({ pending: reply.pending !== false, ref: typeof reply.ref === "string" ? reply.ref : null, name: saved });
      return;
    }
    if (reply?.reason === "item_changed") {
      changedElsewhere();
      return;
    }
    showError(errorKey(reply?.reason));
  }

  form.addEventListener("submit", (event) => {
    // Enter in a field saves, as the one submit button does; nothing is sent the way a page form sends.
    event.preventDefault();
    void submit();
  });
  cancel.addEventListener("click", () => {
    wipe();
    onCancel();
  });
  trash?.addEventListener("click", async () => {
    if (busy || ended || begin.editId === null) return;
    showError(null);
    setBusy(true);
    const reply = await ask("item_delete", { edit_id: begin.editId });
    setBusy(false);
    if (ended) return;
    if (reply?.ok === true && typeof reply.undo_id === "string") {
      wipe();
      onDeleted({ undoId: reply.undo_id, pending: reply.pending !== false, hasPasskey: reply.has_passkey === true, name: has.name });
      return;
    }
    if (reply?.reason === "item_changed") {
      changedElsewhere();
      return;
    }
    showError(errorKey(reply?.reason));
  });

  // A new login gets its password at once, as the sketch shows it (UK138); so does an edited login whose share was just
  // stopped ("Change password now", FE8): a new password, never the stored one.
  if (type === "login" && (isNew || generateAtOpen)) void generatePassword();

  return {
    root,
    wipe,
    dirty: () => !ended && isDirty(current()),
    focus: () => name.input.focus(),
  };
}
