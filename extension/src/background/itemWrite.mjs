// The writer of the popup's edit form (the `edit` feature; design document, section 10.11): what an item opened for
// editing shows, and the writes the user's form makes through the sync engine: a change, a new item, the move to the
// trash and its Undo.
//
// The sync (sync.mjs) makes one writer per unlock and hands it the sync engine, as it does for the offer writer; besides
// that writer and the passkey writer, this is the only module of the extension's own code that calls the engine's
// `create`, `update`, `remove` or `restoreFromTrash` (a test of the built package checks it). It keeps nothing between
// calls: the edit references (`edit_id`, `undo_id`) that say which item and revision a page may write are the caller's
// (editFlow.mjs).
//
// open     What the form shows of an item: its name, e-mail, user name and first address, a note's text and a login's
//          notes (read with `reveal_item_notes`, the one value this module reads out of the core), a card's holder,
//          brand and expiry, and marks for what is stored and never sent: a password, a one-time code, a passkey (with
//          its site), a card number and a security code. An item that cannot be written says why (`editReason`) and
//          shows nothing: one the gate refuses, an identity or another type (`web_only`), or one with a value the form
//          would show stored over the form's limits (`too_long`; a value is never clipped and written back).
// save     A change, made with the web vault's draft rules (shared/items/draft.mjs) from what the item is now, from
//          the revision the form was opened at: a newer revision or a tombstone this device already holds is
//          `item_changed`, and a change made elsewhere that it has not seen yet goes into the outbox with that old
//          revision and comes back from the server as a conflict (section 8.5). Without a target, a new login, note or
//          card. A one-time code is read with the web vault's rules (an `otpauth://` address, or a bare secret labelled
//          with the item's name) and checked with the core's parser before the draft is made. The draft is scrubbed
//          afterwards, also after a refusal.
// remove   The move to the trash: a tombstone in the outbox, from the revision the form was opened at.
// undo     Back from the trash, once the deletion is verified (section 8.4): the trash has an entry only once the
//          server's tombstone has been read back. While it has none, the sync is asked to run and the writer waits for
//          the engine's `changed` event of the item, at most UNDO_WAIT_MS, reading the trash once per event (never in a
//          loop of its own); then `undo_offline`. A signal ends the wait (the popup closes, the vault locks): nothing is
//          restored, and the item stays in the trash.
//
// `editableBy` is the one gate for every write of the form (a change, a deletion, an Undo): the rules of what may be
// written, and the place for the rule of shared items (an item someone else shared with the user is never written here).

import { CARD_FIELDS, itemDraft, scrubDraft } from "../shared/items/draft.mjs";
import { readInput, uriFromSecret } from "../shared/items/totpModel.mjs";
import { EDIT_LIMITS } from "../shared/protocol.mjs";
import { FIELD_LABELS, writable } from "./offerWrite.mjs";

/** How long an Undo waits for the deletion to be verified, in milliseconds. */
export const UNDO_WAIT_MS = 15_000;

/** The types the form edits and makes. */
export const EDIT_TYPES = Object.freeze(["login", "note", "card"]);

/** The codes of this module's errors. */
export const ITEM_WRITE_ERRORS = Object.freeze([
  "not_found", "not_editable", "shared_read_only", "item_changed", "name_required", "malformed_otpauth", "too_large",
  "undo_offline", "not_in_trash", "vault_locked", "invalid_input", "internal", "sharing_keys",
]);

/** The error of this module: a short code, one of ITEM_WRITE_ERRORS. */
export class ItemWriteError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(code);
    this.name = "ItemWriteError";
    this.code = code;
  }
}

const ITEM_ID = /^[0-9a-f]{32}$/;

/** The errors that mean the vault is gone (a lock, a failed worker, a stopped engine). */
const LOCKED = Object.freeze(["vault_locked", "worker_failed", "stopped", "locked"]);

/** The engine's refusals of a write to an item that cannot be written. */
const NOT_WRITABLE = Object.freeze(["read_only", "damaged", "quarantined", "blocked", "conflict", "missing_on_server"]);

/** The card fields the form shows, by id; the others (number, security code) are write-only. */
const SHOWN_CARD_FIELDS = Object.freeze(CARD_FIELDS.filter(([, kind]) => kind !== "hidden").map(([id]) => id));
const CARD_IDS = Object.freeze(CARD_FIELDS.map(([id]) => id));
const WRITE_ONLY_CARD_FIELDS = Object.freeze(CARD_FIELDS.filter(([, kind]) => kind === "hidden").map(([id]) => id));

/** The keys of a form, by type: what the form of that type has. */
const FORM_KEYS = Object.freeze({
  login: Object.freeze(["type", "name", "username", "email", "password", "url", "totpSecret", "removeTotp", "notes"]),
  note: Object.freeze(["type", "name", "notes"]),
  card: Object.freeze(["type", "name", "card"]),
});

/**
 * @typedef {import("./offerWrite.mjs").Summary & {
 *   favorite?: boolean, hasPasskey?: boolean, passkeySite?: string | null, shared?: unknown, deleted?: boolean,
 * }} Summary the part of the sync engine's item summary this module reads (`shared`: set by sharing for an item someone
 *   else shared with the user; `deleted`: what the gate is given for an item that is in the trash and has no summary)
 * @typedef {{ cardholder_name: string, brand: string, exp_month: string, exp_year: string }} CardFacts
 * @typedef {{
 *   rev: number, type: string, name: string, favorite: boolean, username: string, email: string, url: string,
 *   notes: string | null, card: CardFacts | null, hasPassword: boolean, hasTotp: boolean, hasCardNumber: boolean,
 *   hasCardCode: boolean, passkeySite: string | null, editable: boolean, editReason: string | null,
 * }} EditView what the form shows. `notes`: a note's text or a login's notes (null for a card, whose notes the form has
 *   not); `card`: a card's shown fields (null for another type)
 * @typedef {{
 *   type: string, name: string, username?: string, email?: string, password?: string, url?: string, totpSecret?: string,
 *   removeTotp?: boolean, notes?: string, card?: Partial<Record<string, string>>,
 * }} ItemForm what the user's form holds. A key left out is not in the form and changes nothing; a write-only value
 *   (`password`, `card.number`, `card.code`) that is empty keeps the stored one, as an empty `totpSecret` does (a card
 *   number or security code of only white space counts as empty)
 * @typedef {{
 *   list(): Summary[],
 *   open(id: string): Promise<{ handle: number, view: any, close(): Promise<void> }>,
 *   create(draft: object): Promise<string>,
 *   update(id: string, draft: object, expectedRev: number): Promise<void>,
 *   remove(id: string): Promise<void>,
 *   trash(): Promise<Array<{ id: string }>>,
 *   restoreFromTrash(id: string): Promise<void>,
 *   syncNow(): Promise<void>,
 *   on(event: "changed", fn: (payload: { ids?: string[] }) => void): () => void,
 * }} ItemEngine the part of the sync engine this module uses
 */

/** @param {unknown} error @returns {string} */
const codeOf = (error) => {
  const code = /** @type {{ code?: unknown }} */ (error)?.code;
  return typeof code === "string" ? code : "internal";
};

/** Whether an item is shared with the user by someone else (sharing sets `shared` on its summary). @param {Summary} s */
const isShared = (s) => s.shared !== undefined && s.shared !== null && s.shared !== false;

/**
 * The one gate for every write of the edit form: an item is written only when it can be written at all (not read-only,
 * damaged, quarantined, blocked, in conflict or missing on the server) and nobody else shared it with the user. An item
 * that is in the trash has no summary; the gate is then given the deletion (`{ id, deleted: true }`), which passes.
 * @param {Summary} summary
 */
export const editableBy = (summary) => !isShared(summary) && writable(summary);

/**
 * Why the form does not edit an item, from its summary: a reason of EDIT_REASONS, or null. (`too_long` needs the item's
 * values and comes from `open`.)
 * @param {Summary} s
 * @returns {string | null}
 */
export function editReasonOf(s) {
  if (isShared(s)) return "shared";
  if (s.readOnly === true) return "read_only";
  if (s.damaged === true) return "damaged";
  if (s.quarantined === true) return "quarantined";
  if (s.blocked === true) return "blocked";
  if (s.conflict === true) return "conflict";
  if (s.missingOnServer === true) return "missing";
  if (!EDIT_TYPES.includes(String(s.type))) return "web_only";
  return null;
}

/** The refusal of a write to an item the gate refuses. @param {Summary} s */
const refusalOf = (s) => new ItemWriteError(isShared(s) ? "shared_read_only" : "not_editable");

/** @param {unknown} s @param {number} max @returns {s is string} */
const isText = (s, max) => typeof s === "string" && s.length <= max;

/**
 * Checks a form and returns a plain copy of it. A key that its type's form does not have is refused, not dropped.
 * @param {unknown} form
 * @returns {ItemForm}
 */
function checkForm(form) {
  const f = /** @type {any} */ (form);
  if (f === null || typeof f !== "object" || Array.isArray(f) || !EDIT_TYPES.includes(f.type)) throw new ItemWriteError("invalid_input");
  const keys = /** @type {readonly string[]} */ (FORM_KEYS[/** @type {"login" | "note" | "card"} */ (f.type)]);
  if (Object.keys(f).some((key) => !keys.includes(key))) throw new ItemWriteError("invalid_input");
  const ok =
    isText(f.name, EDIT_LIMITS.name) &&
    (f.username === undefined || isText(f.username, EDIT_LIMITS.username)) &&
    (f.email === undefined || isText(f.email, EDIT_LIMITS.email)) &&
    (f.password === undefined || isText(f.password, EDIT_LIMITS.password)) &&
    (f.url === undefined || isText(f.url, EDIT_LIMITS.url)) &&
    (f.totpSecret === undefined || isText(f.totpSecret, EDIT_LIMITS.totp)) &&
    (f.removeTotp === undefined || typeof f.removeTotp === "boolean") &&
    (f.notes === undefined || isText(f.notes, EDIT_LIMITS.notes));
  if (!ok) throw new ItemWriteError("invalid_input");
  /** @type {ItemForm} */
  const out = { type: f.type, name: f.name };
  for (const key of ["username", "email", "password", "url", "totpSecret", "removeTotp", "notes"]) {
    if (f[key] !== undefined) /** @type {any} */ (out)[key] = f[key];
  }
  if (f.card !== undefined) {
    const c = f.card;
    if (c === null || typeof c !== "object" || Array.isArray(c)) throw new ItemWriteError("invalid_input");
    /** @type {Record<string, string>} */
    const card = {};
    for (const [key, value] of Object.entries(c)) {
      if (!CARD_IDS.includes(key) || !isText(value, EDIT_LIMITS.card)) throw new ItemWriteError("invalid_input");
      card[key] = value;
    }
    out.card = card;
  }
  if (out.name.trim() === "") throw new ItemWriteError("name_required");
  return out;
}

/** @param {unknown} target @returns {{ itemId: string, rev: number }} */
function checkTarget(target) {
  const t = /** @type {any} */ (target);
  if (t === null || typeof t !== "object" || typeof t.itemId !== "string" || !ITEM_ID.test(t.itemId) || !Number.isSafeInteger(t.rev) || t.rev < 1) {
    throw new ItemWriteError("invalid_input");
  }
  return { itemId: t.itemId, rev: t.rev };
}

/** @param {unknown} itemId @returns {string} */
function checkId(itemId) {
  if (typeof itemId !== "string" || !ITEM_ID.test(itemId)) throw new ItemWriteError("invalid_input");
  return itemId;
}

/**
 * The value of a field the form shows (a visible kind has its value in the view), or "".
 * @param {any} view @param {string} id
 */
const shownValue = (view, id) => {
  /** @type {any[]} */
  const fields = Array.isArray(view?.fields) ? view.fields : [];
  const value = fields.find((f) => f?.id === id)?.value;
  return typeof value === "string" ? value : "";
};

/** Whether the item has a field with this id (a hidden one has no value in the view, only its id). @param {any} view @param {string} id */
const hasField = (view, id) => (Array.isArray(view?.fields) ? view.fields : []).some((/** @type {any} */ f) => f?.id === id);

/** @param {Summary} s @param {string} reason @returns {EditView} */
const closed = (s, reason) => ({
  rev: s.rev, type: String(s.type ?? ""), name: "", favorite: false, username: "", email: "", url: "", notes: null, card: null,
  hasPassword: false, hasTotp: false, hasCardNumber: false, hasCardCode: false, passkeySite: null, editable: false, editReason: reason,
});

/**
 * The writer of one unlock.
 * @param {{
 *   engine: ItemEngine,
 *   liveClient: { vault: any },
 *   language: "en" | "nb" | string,
 *   now?: () => number,
 *   sleep?: ((ms: number) => Promise<void>) | null,
 *   shared?: { list(): any[] } | null,
 * }} options `liveClient`: the core client of the vault that is open (every call of it is refused after a lock);
 *   `shared`: the list of the items other accounts share with the user (the gate refuses each; null: none);
 *   `language`: the language of the labels of a new field (the web vault's); `now` and `sleep`: the clock and the wait
 *   of an Undo (tests pass their own; by default a timer that the end of the wait clears)
 */
export function createItemWriter({ engine, liveClient, language, now = Date.now, sleep = null, shared = null }) {
  const labels = language === "nb" ? FIELD_LABELS.nb : FIELD_LABELS.en;
  const vault = liveClient.vault;

  /**
   * The summary of an item: an own one, or one another account shares with the user (the feed marks it `shared`, so the
   * gate refuses it with `shared_read_only`; it is never opened or written here).
   * @param {string} id
   * @returns {Summary | undefined}
   */
  const summaryOf = (id) => {
    const own = engine.list().find((s) => s.id === id);
    if (own !== undefined) return own;
    const theirs = (shared?.list() ?? []).find((s) => s?.id === id || s?.itemId === id);
    return theirs === undefined ? undefined : { ...theirs, shared: theirs.shared ?? true };
  };

  /** Whether a write has not reached the server yet. An item the list does not show (yet) counts as pending too. @param {string} id */
  const pendingOf = (id) => summaryOf(id)?.pending !== false;

  /**
   * An error of the engine or the core, as one of this module's codes.
   * @param {unknown} error
   * @param {{ gone?: string }} [as] `gone`: the code for an item the engine no longer has
   * @returns {ItemWriteError}
   */
  function mapped(error, as = {}) {
    if (error instanceof ItemWriteError) return error;
    const code = codeOf(error);
    if (LOCKED.includes(code)) return new ItemWriteError("vault_locked");
    if (code === "not_found") return new ItemWriteError(as.gone ?? "not_found");
    if (code === "item_changed") return new ItemWriteError("item_changed");
    if (code === "shared_read_only") return new ItemWriteError("shared_read_only");
    if (NOT_WRITABLE.includes(code)) return new ItemWriteError("not_editable");
    if (["invalid_input", "malformed_otpauth", "too_large"].includes(code)) return new ItemWriteError(code);
    return new ItemWriteError("internal");
  }

  /** @param {string} id @param {{ gone?: string }} [as] */
  async function openItem(id, as) {
    try {
      return await engine.open(id);
    } catch (error) {
      throw mapped(error, as);
    }
  }

  /** @param {{ close(): Promise<void> }} opened */
  const closeQuietly = (opened) => Promise.resolve().then(() => opened.close()).catch(() => {});

  /**
   * The notes of an opened item, read out of the core: a note's text or a login's notes. "" when it has none.
   * @param {{ handle: number, view: any }} opened
   */
  async function notesOf(opened) {
    if (opened.view?.has_notes !== true) return "";
    try {
      const notes = await vault.reveal_item_notes(opened.handle);
      return typeof notes === "string" ? notes : "";
    } catch (error) {
      throw mapped(error);
    }
  }

  /**
   * Whether a value the form would show is stored over the form's limits.
   * @param {string} type @param {any} view @param {string | null} notes
   */
  function tooLong(type, view, notes) {
    const over = (/** @type {string} */ s, /** @type {number} */ max) => s.length > max;
    if (over(String(view?.name ?? ""), EDIT_LIMITS.name)) return true;
    if (notes !== null && over(notes, EDIT_LIMITS.notes)) return true;
    if (type === "login") {
      const first = Array.isArray(view?.urls) ? String(view.urls[0]?.url ?? "") : "";
      return over(shownValue(view, "username"), EDIT_LIMITS.username) || over(shownValue(view, "email"), EDIT_LIMITS.email) || over(first, EDIT_LIMITS.url);
    }
    if (type === "card") return SHOWN_CARD_FIELDS.some((id) => over(shownValue(view, id), EDIT_LIMITS.card));
    return false;
  }

  /**
   * What the form shows of an item.
   * @param {string} itemId
   * @returns {Promise<EditView>}
   */
  async function open(itemId) {
    const id = checkId(itemId);
    const summary = summaryOf(id);
    if (summary === undefined) throw new ItemWriteError("not_found");
    const reason = editReasonOf(summary);
    if (reason !== null) return closed(summary, reason);
    const opened = await openItem(id);
    try {
      const view = opened.view;
      if (view?.read_only === true) return closed(summary, "read_only");
      const type = String(view?.item_type ?? "");
      if (!EDIT_TYPES.includes(type)) return closed(summary, "web_only");
      // A card's form has no notes, so they are not read.
      const notes = type === "card" ? null : await notesOf(opened);
      if (tooLong(type, view, notes)) return closed(summary, "too_long");
      const login = type === "login";
      return {
        rev: summary.rev,
        type,
        name: String(view?.name ?? ""),
        favorite: view?.favorite === true,
        username: login ? shownValue(view, "username") : "",
        email: login ? shownValue(view, "email") : "",
        url: login && Array.isArray(view?.urls) ? String(view.urls[0]?.url ?? "") : "",
        notes,
        card: type === "card"
          ? { cardholder_name: shownValue(view, "cardholder_name"), brand: shownValue(view, "brand"), exp_month: shownValue(view, "exp_month"), exp_year: shownValue(view, "exp_year") }
          : null,
        hasPassword: login && hasField(view, "password"),
        hasTotp: login && view?.has_totp === true,
        hasCardNumber: type === "card" && hasField(view, "number"),
        hasCardCode: type === "card" && hasField(view, "code"),
        passkeySite: typeof view?.passkey?.rp_id === "string" ? view.passkey.rp_id : null,
        editable: true,
        editReason: null,
      };
    } finally {
      await closeQuietly(opened);
    }
  }

  /**
   * The address of the one-time code the form holds, checked by the core, or null when the code is left as it is (or
   * removed). Every refusal of the core is one code, `malformed_otpauth`.
   * @param {ItemForm} f
   * @returns {Promise<string | null>}
   */
  async function totpOf(f) {
    if (f.type !== "login" || f.removeTotp === true || f.totpSecret === undefined) return null;
    const read = readInput(f.totpSecret);
    if (read.kind === "empty") return null;
    const uri = read.kind === "secret" ? uriFromSecret(read.secret, f.name.trim()) : read.uri;
    try {
      await vault.totp_parse(uri);
    } catch (error) {
      if (LOCKED.includes(codeOf(error))) throw new ItemWriteError("vault_locked");
      throw new ItemWriteError("malformed_otpauth");
    }
    return uri;
  }

  /**
   * What the draft rules are given of the form.
   * @param {ItemForm} f @param {string | null} totpUri @param {string | undefined} notes the notes to send (undefined: unchanged)
   * @param {boolean} favorite the mark the item has
   * @returns {import("../shared/items/draft.mjs").DraftForm}
   */
  function draftForm(f, totpUri, notes, favorite) {
    /** @type {import("../shared/items/draft.mjs").DraftForm} */
    const form = { name: f.name, favorite };
    if (f.type === "login") {
      if (f.username !== undefined) form.username = f.username;
      if (f.email !== undefined) form.email = f.email;
      if (f.password !== undefined) form.password = f.password;
      if (f.url !== undefined) form.url = f.url;
      if (f.removeTotp === true) form.removeTotp = true;
      else if (totpUri !== null) form.totpUri = totpUri;
    }
    if (f.type === "card" && f.card !== undefined) {
      const card = { ...f.card };
      // A number or a security code of only white space is a slip, not a value: it keeps the stored one, as an empty one does.
      for (const id of WRITE_ONLY_CARD_FIELDS) if (typeof card[id] === "string" && card[id].trim() === "") delete card[id];
      form.card = /** @type {NonNullable<import("../shared/items/draft.mjs").DraftForm["card"]>} */ (card);
    }
    if (notes !== undefined) form.notes = notes;
    return form;
  }

  /**
   * A change of an item, or a new one (`target` null).
   * @param {{ itemId: string, rev: number } | null} target the item and the revision the form was opened at
   * @param {ItemForm} form
   * @returns {Promise<{ id: string, pending: boolean }>}
   */
  async function save(target, form) {
    const f = checkForm(form);
    /** @type {import("../shared/items/draft.mjs").Draft | null} */
    let draft = null;
    try {
      if (target === null) {
        const totpUri = await totpOf(f);
        draft = itemDraft({ isNew: true, type: f.type, fields: [], urls: [], hasNotes: false }, draftForm(f, totpUri, f.type === "card" ? undefined : f.notes, false), labels);
        const made = draft;
        const id = await Promise.resolve()
          .then(() => engine.create(made))
          .catch((error) => {
            throw mapped(error);
          });
        return { id, pending: pendingOf(id) };
      }
      const t = checkTarget(target);
      const summary = summaryOf(t.itemId);
      // Gone from the list since the form was opened: this device holds its tombstone.
      if (summary === undefined) throw new ItemWriteError("item_changed");
      if (!editableBy(summary)) throw refusalOf(summary);
      // Made from the revision the form was opened at, or not at all (the engine checks it again).
      if (summary.rev !== t.rev) throw new ItemWriteError("item_changed");
      if (summary.type !== f.type || editReasonOf(summary) !== null) throw new ItemWriteError(EDIT_TYPES.includes(String(summary.type)) ? "invalid_input" : "not_editable");
      const totpUri = await totpOf(f);
      const opened = await openItem(t.itemId, { gone: "item_changed" });
      try {
        const view = opened.view;
        if (view?.read_only === true) throw new ItemWriteError("not_editable");
        if (view?.item_type !== f.type) throw new ItemWriteError("invalid_input");
        // The same rule as `open`: an item with a value over the form's limits is not written from the form.
        const stored = f.type === "card" ? null : await notesOf(opened);
        if (tooLong(f.type, view, stored)) throw new ItemWriteError("not_editable");
        // Notes that did not change are not sent.
        let notes = f.type === "card" ? undefined : f.notes;
        if (notes !== undefined && notes === stored) notes = undefined;
        draft = itemDraft(
          {
            isNew: false,
            type: f.type,
            fields: Array.isArray(view?.fields) ? view.fields : [],
            urls: Array.isArray(view?.urls) ? view.urls : [],
            hasNotes: view?.has_notes === true,
          },
          draftForm(f, totpUri, notes, view?.favorite === true),
          labels,
        );
      } finally {
        await closeQuietly(opened);
      }
      try {
        await engine.update(t.itemId, draft, t.rev);
      } catch (error) {
        // A tombstone that came in since the check is a change made elsewhere.
        throw mapped(error, { gone: "item_changed" });
      }
      return { id: t.itemId, pending: pendingOf(t.itemId) };
    } finally {
      if (draft !== null) scrubDraft(draft);
    }
  }

  /**
   * The move to the trash.
   * @param {{ itemId: string, rev: number }} target the item and the revision the form was opened at
   * @returns {Promise<{ pending: boolean, hasPasskey: boolean }>}
   */
  async function remove(target) {
    const t = checkTarget(target);
    const summary = summaryOf(t.itemId);
    if (summary === undefined) throw new ItemWriteError("item_changed");
    if (!editableBy(summary)) throw refusalOf(summary);
    if (editReasonOf(summary) !== null) throw new ItemWriteError("not_editable");
    // A newer revision than the one the form showed is not deleted unseen.
    if (summary.rev !== t.rev) throw new ItemWriteError("item_changed");
    const hasPasskey = summary.hasPasskey === true || (typeof summary.passkeySite === "string" && summary.passkeySite !== "");
    try {
      await engine.remove(t.itemId);
    } catch (error) {
      throw mapped(error, { gone: "item_changed" });
    }
    // The tombstone waits in the outbox; the deletion counts once the server's tombstone is read back.
    return { pending: true, hasPasskey };
  }

  /**
   * Back from the trash, once the deletion is verified.
   * @param {string} itemId
   * @param {{ signal?: AbortSignal | null }} [options] `signal`: ends the wait (the popup closes, the vault locks)
   * @returns {Promise<void>}
   */
  async function undo(itemId, { signal = null } = {}) {
    const id = checkId(itemId);
    const ended = () => signal?.aborted === true;
    if (ended()) throw new ItemWriteError("vault_locked");
    // The one gate: an item in the trash has no summary, and the gate is given its deletion.
    const live = summaryOf(id);
    if (!editableBy(live ?? { id, rev: 0, name: "", username: "", urls: [], deleted: true })) throw refusalOf(/** @type {Summary} */ (live));
    if (live !== undefined && editReasonOf(live) !== null) throw new ItemWriteError("not_editable");

    const deadline = now() + UNDO_WAIT_MS;
    /** @type {(() => void) | null} */
    let wake = null;
    let seen = false;
    // Listening before the first look, so a change between the look and the wait is not missed.
    const off = engine.on("changed", (payload) => {
      if (!Array.isArray(payload?.ids) || !payload.ids.includes(id)) return;
      seen = true;
      wake?.();
    });
    const onEnd = () => wake?.();
    signal?.addEventListener("abort", onEnd);
    /** @type {ReturnType<typeof setTimeout> | null} */
    let timer = null;
    try {
      let asked = false;
      for (;;) {
        if (ended()) throw new ItemWriteError("vault_locked");
        seen = false;
        /** @type {Array<{ id: string }>} */
        let entries;
        try {
          entries = await engine.trash();
        } catch (error) {
          throw mapped(error);
        }
        if (ended()) throw new ItemWriteError("vault_locked");
        if (entries.some((e) => e?.id === id)) {
          try {
            await engine.restoreFromTrash(id);
            return;
          } catch (error) {
            const code = codeOf(error);
            // The entry went, or the server no longer shows the item as deleted (it was brought back elsewhere).
            if (code === "not_found" || code === "invalid_state") throw new ItemWriteError("not_in_trash");
            // The item may have been shared, so it goes back under a fresh item key, which needs the sharing keys: the engine
            // holds the restore and makes it once they are open.
            if (code === "sharing_keys") throw new ItemWriteError("sharing_keys");
            // A write of the item still waits to be sent: the next change of it is waited for.
            if (code !== "busy") throw mapped(error);
          }
        } else if (summaryOf(id) !== undefined) {
          // The item is there again (restored already, or its deletion was undone elsewhere): nothing is in the trash.
          throw new ItemWriteError("not_in_trash");
        } else if (!asked) {
          // The tombstone still waits in the outbox or has not been read back: the sync is asked to run now.
          asked = true;
          Promise.resolve().then(() => engine.syncNow()).catch(() => {});
        }
        const left = deadline - now();
        if (left <= 0) throw new ItemWriteError("undo_offline");
        if (seen) continue; // a change came while the trash was read
        await new Promise((resolve) => {
          wake = () => resolve(undefined);
          if (sleep !== null) sleep(left).then(() => resolve(undefined), () => resolve(undefined));
          else timer = setTimeout(() => resolve(undefined), left);
        });
        wake = null;
        if (timer !== null) clearTimeout(timer);
        timer = null;
      }
    } finally {
      wake = null;
      if (timer !== null) clearTimeout(timer);
      signal?.removeEventListener("abort", onEnd);
      off();
    }
  }

  return Object.freeze({ open, save, remove, undo });
}
