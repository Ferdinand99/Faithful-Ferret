// The operations of the popup's edit form (the `edit` feature; design document, section 10.11): the edit and Undo
// references, the preview of a one-time code that is not saved yet, and what a new login is filled in with from the tab.
//
// This module is part of the core host: only the entry (main.mjs) reaches it, through the generated `edit.gen.mjs`, and
// it hands the core host its operations (`ops`). The writes go through the writer of the open vault (itemWrite.mjs,
// `syncHost.itemWriter()`), which this module never keeps: it asks for it on every call.
//
// The references. A page never gets an item id or a revision. It gets:
//
//   edit_id   made by `item_edit_open` from a reference of the page's own session (`fill` or `copy`, fillFlow.mjs; to
//             edit is not to fill), bound to that session, the item and the revision the form was opened at, for
//             EDIT_ID_TTL_MS. `item_save` writes from that revision (a newer one is `item_changed`), and so does
//             `item_delete`. A save or a deletion takes the reference while it runs, so a second one with the same
//             reference is refused; it dies on success and on `item_changed`, and lives on after any other refusal (a
//             missing name, a refused code) so the form can be fixed and saved again.
//   undo_id   made by `item_delete` for the item that went to the trash, bound to the session, for UNDO_ID_TTL_MS, and
//             good for one Undo.
//
// A save without `edit_id` makes a new item and nothing else. Every reference dies with the lock (all of them) and with
// the page session (its own), and a reference of another session is not one: it is refused as if it did not exist,
// and is not used up. An Undo that waits for the server is ended by the same two events (the writer's `signal`).
//
// The preview (`totp_preview`): the text the user pasted is read with the web vault's rules (shared/items/totpModel.mjs),
// checked by the core (`totp_parse`), and the code is made in a throwaway item (shared/items/totpPreview.mjs) that is
// never listed, stored or sent. The answer carries the facts of the code, the code and the seconds it holds, and whether
// the issuer or the label names the signed-in server's host; never the secret or the address. Every refusal is one
// reason (`malformed_otpauth`), and a session gets at most PREVIEW_PER_SECOND previews a second (`throttled`).
//
// The prefill (`item_new_prefill`): the top frame of the tab as the browser lists it (`webNavigation`, the rules of
// `fillableFrames`), never an address from the popup. The core gives its origin and the host to show; only an `http`
// or `https` page fills anything in. What the tab shows is data: it becomes a name and an address in the form, and
// nothing is saved until the user saves.
//
// Nothing here is kept outside memory, and nothing the user typed is kept at all: a typed value lives in the call that
// hands it to the writer or the core.

import { canPreview, previewCode } from "../shared/items/totpPreview.mjs";
import { namesOwnHost, readInput, uriFromSecret } from "../shared/items/totpModel.mjs";
import { EDIT_LIMITS, EDIT_REASONS } from "../shared/protocol.mjs";
import { fillableFrames } from "./frames.mjs";

/** How long an edit reference lives, in milliseconds (15 minutes). */
export const EDIT_ID_TTL_MS = 900_000;
/** How long an Undo reference lives, in milliseconds (5 minutes). */
export const UNDO_ID_TTL_MS = 300_000;
/** The most previews of a one-time code one page session gets in a second. */
export const PREVIEW_PER_SECOND = 5;
/** The most edit references (and, apart, Undo references) one page session holds; the oldest goes first. */
export const MAX_IDS_PER_SESSION = 32;

/** The reference purposes that may open an item for editing (fillFlow.mjs). */
const OPEN_PURPOSES = Object.freeze(["fill", "copy"]);

/** The item types a page names; any other type is "other". */
const ITEM_TYPES = Object.freeze(["login", "note", "card", "identity", "other"]);

/** The errors that mean the vault is gone (a lock, a failed worker, a stopped engine). */
const LOCKED = Object.freeze(["vault_locked", "worker_failed", "stopped", "locked"]);

/** The one reason of every refused preview (UK140: one text). */
const NOT_A_CODE = "malformed_otpauth";

const ALGORITHMS = Object.freeze(["SHA1", "SHA256", "SHA512"]);

/** The most sessions whose ends are remembered (a call that was running when its session ended keeps nothing). */
const MAX_GONE = 64;

const SESSION = /^[0-9a-f]{32}$/;
const ITEM_ID = /^[0-9a-f]{32}$/;
const REF = /^[A-Za-z0-9_-]{1,64}$/;

/** The error of this module: a short code. */
export class EditError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(code);
    this.name = "EditError";
    this.code = code;
  }
}

/** @param {Uint8Array} bytes */
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

/** @param {unknown} error @returns {string} */
const codeOf = (error) => {
  const code = /** @type {{ code?: unknown }} */ (error)?.code;
  if (typeof code !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(code)) return "internal";
  return LOCKED.includes(code) ? "vault_locked" : code;
};

/** A string, or "" for anything else. @param {unknown} s @returns {string} */
const text = (s) => (typeof s === "string" ? s : "");

/**
 * A fact to read (an issuer, a label, a host), shortened to `max` UTF-16 units as the schema of the UI port counts them,
 * never in the middle of a character. Only for what is shown and never written back: a value of the form is never clipped.
 * @param {unknown} s @param {number} max @returns {string}
 */
const clip = (s, max) => {
  const t = text(s);
  if (t.length <= max) return t;
  const last = t.charCodeAt(max - 1);
  return t.slice(0, last >= 0xd800 && last <= 0xdbff ? max - 1 : max);
};

/** @param {unknown} n @param {number} min @param {number} max @returns {n is number} */
const between = (n, min, max) => typeof n === "number" && Number.isSafeInteger(n) && n >= min && n <= max;

/** @param {unknown} s @param {number} max @returns {s is string} */
const isText = (s, max) => typeof s === "string" && s.length <= max;

/**
 * @typedef {{ session: string, itemId: string, rev: number, type: string, expiresAt: number }} EditEntry
 * @typedef {{ session: string, itemId: string, expiresAt: number }} UndoEntry
 * @typedef {{
 *   open(itemId: string): Promise<any>,
 *   save(target: { itemId: string, rev: number } | null, form: any): Promise<{ id: string, pending: boolean }>,
 *   remove(target: { itemId: string, rev: number }): Promise<{ pending: boolean, hasPasskey: boolean }>,
 *   undo(itemId: string, options?: { signal?: AbortSignal | null }): Promise<void>,
 * }} ItemWriter the writer of the open vault (itemWrite.mjs)
 * @typedef {{
 *   get(session: unknown, ref: unknown): { purpose: string, itemId: string } | null,
 *   issue(session: string, purpose: "fill" | "copy", entry: { purpose: "fill" | "copy", itemId: string }): string,
 * }} Refs the references of the page sessions (fillFlow.mjs `createRefs`)
 */

/**
 * The edit operations of the core host. Call `attach` once the core host exists.
 *
 * @param {{
 *   refs: Refs,
 *   syncHost: { itemWriter(): ItemWriter | null },
 *   webNavigation: import("./frames.mjs").WebNavigation,
 *   serverHosts?: () => string[] | Promise<string[]>,
 *   random?: (bytes: Uint8Array) => Uint8Array,
 *   now?: () => number,
 * }} options `serverHosts`: the host names of the signed-in server (its `hostname`, and `host` with the port), for the
 *   preview's warning; `random` fills the bytes of a new reference
 */
export function createEditFlow({
  refs,
  syncHost,
  webNavigation,
  serverHosts = () => [],
  random = (bytes) => {
    globalThis.crypto.getRandomValues(/** @type {Uint8Array<ArrayBuffer>} */ (bytes));
    return bytes;
  },
  now = Date.now,
}) {
  /** @type {Map<string, EditEntry>} */
  const editIds = new Map();
  /** @type {Map<string, UndoEntry>} */
  const undoIds = new Map();
  /** The Undos that wait, by session: each one's signal ends it. @type {Map<string, Set<AbortController>>} */
  const undos = new Map();
  /** The times of each session's last previews. @type {Map<string, number[]>} */
  const previews = new Map();
  /** The sessions that ended lately (a call that was running then keeps nothing for them). @type {Set<string>} */
  const gone = new Set();
  /** Counts the locks: a call that started before one keeps nothing. */
  let epoch = 0;

  /** @param {unknown} session @returns {string} */
  const sessionOf = (session) => {
    if (typeof session !== "string" || !SESSION.test(session)) throw new EditError("invalid_input");
    return session;
  };

  /** Whether a call that started at `started` for `session` may still keep something for it. @param {string} session @param {number} started */
  const alive = (session, started) => epoch === started && !gone.has(session);

  /** @returns {ItemWriter} */
  const writer = () => {
    const w = syncHost.itemWriter();
    // An open vault whose sync did not start has no writer.
    if (w === null || w === undefined) throw new EditError("internal");
    return w;
  };

  /**
   * Keeps an entry under a new reference of its session; the session's oldest go when it holds too many.
   * @template {{ session: string, expiresAt: number }} T
   * @param {Map<string, T>} map @param {T} entry
   * @returns {string}
   */
  function keep(map, entry) {
    const t = now();
    for (const [id, e] of map) if (t >= e.expiresAt) map.delete(id);
    let id = hex(random(new Uint8Array(16)));
    while (map.has(id)) id = hex(random(new Uint8Array(16)));
    map.set(id, entry);
    const own = [...map].filter(([, e]) => e.session === entry.session);
    while (own.length > MAX_IDS_PER_SESSION) map.delete(/** @type {[string, T]} */ (own.shift())[0]);
    return id;
  }

  /**
   * Takes the entry of `id` if it is one of `session` and still lives. Another session's entry is left as it is.
   * @template {{ session: string, expiresAt: number }} T
   * @param {Map<string, T>} map @param {string} session @param {unknown} id
   * @returns {T | null}
   */
  function take(map, session, id) {
    if (typeof id !== "string" || !REF.test(id)) return null;
    const entry = map.get(id);
    if (entry === undefined || entry.session !== session) return null;
    map.delete(id);
    return now() < entry.expiresAt ? entry : null;
  }

  /** A refusal, as a reply. @param {unknown} error */
  const refused = (error) => ({ ok: false, reason: codeOf(error) });

  // ------------------------------------------------------------ open

  /**
   * "Edit" on an item the page holds a reference of: what the form shows, and an edit reference.
   * @param {{ session?: unknown, ref?: unknown }} args
   */
  async function editOpen({ session, ref }) {
    const own = sessionOf(session);
    const entry = refs.get(own, ref);
    if (entry === null || !OPEN_PURPOSES.includes(entry.purpose) || !ITEM_ID.test(entry.itemId)) return { ok: false, reason: "not_found" };
    const started = epoch;
    /** @type {any} */
    let view;
    try {
      view = await writer().open(entry.itemId);
    } catch (error) {
      return refused(error);
    }
    if (!alive(own, started)) return { ok: false, reason: "vault_locked" };
    const type = ITEM_TYPES.includes(view?.type) ? view.type : "other";
    if (view?.editable !== true) {
      const reason = EDIT_REASONS.includes(view?.editReason) ? view.editReason : "web_only";
      return { ok: true, type, editable: false, edit_reason: reason };
    }
    if (!between(view.rev, 1, Number.MAX_SAFE_INTEGER)) return { ok: false, reason: "internal" };
    // What the form shows, each with its limit. A value over it is never clipped: the form would send it back clipped,
    // and an untouched name would overwrite the stored one. The item is `too_long` instead (the writer says the same, and
    // this holds for whatever a writer gives), counted in UTF-16 units as the schema of the port counts them.
    /** @type {Array<[string, string, number]>} */
    const shown = [["name", text(view.name), EDIT_LIMITS.name]];
    if (type === "login") {
      shown.push(["username", text(view.username), EDIT_LIMITS.username], ["email", text(view.email), EDIT_LIMITS.email], ["url", text(view.url), EDIT_LIMITS.url]);
    }
    // A note's text and a login's notes (the writer read them for this click on "Edit"); a card has none in its form.
    if ((type === "login" || type === "note") && typeof view.notes === "string") shown.push(["notes", view.notes, EDIT_LIMITS.notes]);
    if (type === "card") {
      const card = view.card ?? {};
      shown.push(
        ["card_holder", text(card.cardholder_name), EDIT_LIMITS.card],
        ["card_brand", text(card.brand), EDIT_LIMITS.card],
        ["card_exp_month", text(card.exp_month), EDIT_LIMITS.card],
        ["card_exp_year", text(card.exp_year), EDIT_LIMITS.card],
      );
    }
    if (shown.some(([, value, max]) => value.length > max)) return { ok: true, type, editable: false, edit_reason: "too_long" };
    const editId = keep(editIds, { session: own, itemId: entry.itemId, rev: view.rev, type, expiresAt: now() + EDIT_ID_TTL_MS });
    /** @type {Record<string, unknown>} */
    const reply = { ok: true, edit_id: editId, type, editable: true };
    for (const [key, value] of shown) reply[key] = value;
    if (type === "login") {
      reply.has_password = view.hasPassword === true;
      reply.has_totp = view.hasTotp === true;
      if (isText(view.passkeySite, 300) && view.passkeySite !== "") reply.passkey_site = view.passkeySite;
    }
    if (type === "card") {
      reply.has_card_number = view.hasCardNumber === true;
      reply.has_card_code = view.hasCardCode === true;
    }
    return reply;
  }

  // ------------------------------------------------------------ save

  /** The message keys of a form and the writer's keys for them. */
  const FORM_KEYS = Object.freeze(/** @type {Array<[string, string]>} */ ([
    ["username", "username"], ["email", "email"], ["password", "password"], ["url", "url"],
    ["totp_secret", "totpSecret"], ["remove_totp", "removeTotp"], ["notes", "notes"],
  ]));
  const CARD_KEYS = Object.freeze(/** @type {Array<[string, string]>} */ ([
    ["card_holder", "cardholder_name"], ["card_brand", "brand"], ["card_number", "number"],
    ["card_exp_month", "exp_month"], ["card_exp_year", "exp_year"], ["card_code", "code"],
  ]));

  /**
   * The writer's form from a message: the keys the message has, and no other. A key the type's form does not have is
   * the writer's to refuse.
   * @param {Record<string, unknown>} args
   */
  function formOf(args) {
    /** @type {Record<string, unknown>} */
    const form = { type: args.type, name: args.name };
    for (const [wire, key] of FORM_KEYS) if (args[wire] !== undefined) form[key] = args[wire];
    /** @type {Record<string, unknown>} */
    const card = {};
    for (const [wire, key] of CARD_KEYS) if (args[wire] !== undefined) card[key] = args[wire];
    if (Object.keys(card).length > 0) form.card = card;
    return form;
  }

  /**
   * "Save" in the form: with `edit_id` a change of the item from the revision it was opened at, without one a new item.
   * @param {Record<string, unknown>} args
   */
  async function editSave(args) {
    const own = sessionOf(args.session);
    const form = formOf(args);
    /** @type {EditEntry | null} */
    let bound = null;
    if (args.edit_id !== undefined) {
      bound = take(editIds, own, args.edit_id);
      if (bound === null) return { ok: false, reason: "item_changed" };
      if (bound.type !== form.type) {
        editIds.set(/** @type {string} */ (args.edit_id), bound);
        return { ok: false, reason: "invalid_input" };
      }
    }
    const started = epoch;
    try {
      const saved = await writer().save(bound === null ? null : { itemId: bound.itemId, rev: bound.rev }, form);
      if (!alive(own, started)) return { ok: false, reason: "vault_locked" };
      /** @type {string | null} */
      let ref = null;
      try {
        // A reference to the saved item for this page (to show it); a full session of fill references makes none.
        if (typeof saved?.id === "string" && ITEM_ID.test(saved.id)) ref = refs.issue(own, "copy", { purpose: "copy", itemId: saved.id });
      } catch {
        ref = null;
      }
      return { ok: true, pending: saved?.pending !== false, ...(ref !== null ? { ref } : {}) };
    } catch (error) {
      const reason = codeOf(error);
      // The reference lives on unless the item changed (or the vault locked, or the page went, or its time is up).
      if (bound !== null && reason !== "item_changed" && alive(own, started) && now() < bound.expiresAt) {
        editIds.set(/** @type {string} */ (args.edit_id), bound);
      }
      return { ok: false, reason };
    }
  }

  // ------------------------------------------------------------ delete and Undo

  /** "Move to trash": the item of the edit reference, from the revision it was opened at. @param {Record<string, unknown>} args */
  async function editDelete(args) {
    const own = sessionOf(args.session);
    const bound = take(editIds, own, args.edit_id);
    if (bound === null) return { ok: false, reason: "item_changed" };
    const started = epoch;
    try {
      // The writer's move to the trash (itemWrite.mjs), the one way this module deletes.
      const itemWriter = writer();
      const removed = await itemWriter.remove({ itemId: bound.itemId, rev: bound.rev });
      if (!alive(own, started)) return { ok: false, reason: "vault_locked" };
      const undoId = keep(undoIds, { session: own, itemId: bound.itemId, expiresAt: now() + UNDO_ID_TTL_MS });
      return { ok: true, undo_id: undoId, pending: removed?.pending !== false, has_passkey: removed?.hasPasskey === true };
    } catch (error) {
      const reason = codeOf(error);
      if (reason !== "item_changed" && alive(own, started) && now() < bound.expiresAt) editIds.set(/** @type {string} */ (args.edit_id), bound);
      return { ok: false, reason };
    }
  }

  /** "Undo" after a deletion: once, while the page is open and the vault stays open. @param {Record<string, unknown>} args */
  async function editUndo(args) {
    const own = sessionOf(args.session);
    const bound = take(undoIds, own, args.undo_id);
    if (bound === null) return { ok: false, reason: "not_in_trash" };
    const controller = new AbortController();
    let mine = undos.get(own);
    if (mine === undefined) {
      mine = new Set();
      undos.set(own, mine);
    }
    mine.add(controller);
    try {
      await writer().undo(bound.itemId, { signal: controller.signal });
      return controller.signal.aborted ? { ok: false, reason: "vault_locked" } : { ok: true };
    } catch (error) {
      return refused(error);
    } finally {
      mine.delete(controller);
      if (mine.size === 0 && undos.get(own) === mine) undos.delete(own);
    }
  }

  // ------------------------------------------------------------ prefill

  /**
   * What a new login is filled in with from the tab: the top frame as the browser lists it, its origin and its host
   * from the core. Empty for a tab that shows no `http` or `https` page.
   * @param {Record<string, unknown>} args @param {any} client
   */
  async function prefill(args, client) {
    sessionOf(args.session);
    const tabId = args.tab_id;
    if (!between(tabId, 0, 2_147_483_647)) return { ok: false, reason: "invalid_input" };
    // The rules of `fillableFrames` for the top; no frame below it is wanted here.
    const core = {
      page_origin: (/** @type {string} */ url) => client.vault.page_origin(url),
      same_site: async () => false,
    };
    const frames = await fillableFrames(tabId, { webNavigation, core });
    const top = frames[0];
    if (top === undefined || top.frameId !== 0 || !/^https?:\/\/[^/]/.test(top.origin)) return { ok: true };
    /** @type {any} */
    let shown;
    try {
      shown = await client.vault.display_host(top.url);
    } catch (error) {
      if (codeOf(error) === "vault_locked") throw error;
      return { ok: true };
    }
    const unicode = shown?.unicode;
    if (!isText(unicode, 300) || unicode === "" || top.origin.length > EDIT_LIMITS.url) return { ok: true };
    const name = unicode.replace(/^www\./i, "");
    return { ok: true, name: clip(name === "" ? unicode : name, EDIT_LIMITS.name), url: top.origin, host: unicode };
  }

  // ------------------------------------------------------------ preview

  /** Whether `session` may have another preview now; counts it when it may. @param {string} session */
  function mayPreview(session) {
    const t = now();
    const recent = (previews.get(session) ?? []).filter((at) => at <= t && t - at < 1000);
    if (recent.length >= PREVIEW_PER_SECOND) {
      previews.set(session, recent);
      return false;
    }
    recent.push(t);
    previews.set(session, recent);
    return true;
  }

  /**
   * The preview of a pasted one-time code: its facts and its code, never the secret.
   * @param {Record<string, unknown>} args @param {any} client
   */
  async function preview(args, client) {
    const own = sessionOf(args.session);
    if (!mayPreview(own)) return { ok: false, reason: "throttled" };
    const no = { ok: false, reason: NOT_A_CODE };
    const name = args.name ?? "";
    if (!isText(args.totp_secret, EDIT_LIMITS.totp) || !isText(name, EDIT_LIMITS.name)) return no;
    const read = readInput(args.totp_secret);
    if (read.kind === "empty") return no;
    const uri = read.kind === "secret" ? uriFromSecret(read.secret, name.trim()) : read.uri;
    /** @type {any} */
    let info;
    try {
      info = await client.vault.totp_parse(uri);
    } catch (error) {
      if (codeOf(error) === "vault_locked") throw error;
      return no;
    }
    if (!between(info?.digits, 6, 8) || !between(info?.period, 1, 120) || !ALGORITHMS.includes(info?.algorithm)) return no;
    /** @type {Record<string, unknown>} */
    const reply = { ok: true, digits: info.digits, period: info.period, algorithm: info.algorithm };
    if (typeof info.issuer === "string" && info.issuer !== "") reply.issuer = clip(info.issuer, 512);
    if (typeof info.label === "string" && info.label !== "") reply.label = clip(info.label, 512);
    if (canPreview(client)) {
      try {
        const at = now();
        const made = await previewCode(client, uri, Math.floor(at / 1000), at);
        if (typeof made?.code === "string" && /^[0-9]{6,8}$/.test(made.code) && between(made.seconds_left, 0, 120)) {
          reply.code = made.code;
          reply.seconds_left = made.seconds_left;
        }
      } catch (error) {
        if (codeOf(error) === "vault_locked") throw error;
        // The facts stand; the preview line shows no code.
      }
    }
    /** @type {string[]} */
    let hosts = [];
    try {
      const named = await serverHosts();
      hosts = Array.isArray(named) ? named.filter((h) => typeof h === "string") : [];
    } catch {
      hosts = [];
    }
    reply.own_host = namesOwnHost(info, ...hosts);
    return reply;
  }

  /**
   * @param {(args: Record<string, unknown>, client: any) => unknown} run
   * @returns {import("./coreHost.mjs").CoreOp}
   */
  const op = (run) => ({ vault: true, worker: "vault", run: async (client, args) => run(/** @type {any} */ (args) ?? {}, client) });

  const ops = Object.freeze({
    item_edit_open: op((args) => editOpen(args)),
    item_save: op((args) => editSave(args)),
    item_new_prefill: op((args, client) => prefill(args, client)),
    item_delete: op((args) => editDelete(args)),
    item_undo: op((args) => editUndo(args)),
    totp_preview: op((args, client) => preview(args, client)),
  });

  /** Ends the Undos of `controllers`. @param {Iterable<AbortController>} controllers */
  const abortAll = (controllers) => {
    for (const controller of [...controllers]) controller.abort();
  };

  return {
    ops,

    /**
     * Joins the core host: every lock drops every edit and Undo reference, ends every Undo that waits, and forgets the
     * previews.
     * @param {{ onLocked(listener: () => void): unknown }} coreHost
     */
    attach(coreHost) {
      coreHost.onLocked(() => {
        epoch += 1;
        editIds.clear();
        undoIds.clear();
        for (const set of undos.values()) abortAll(set);
        undos.clear();
        previews.clear();
      });
    },

    /** The page session `session` has ended (its port is gone): its references and its Undo end with it. @param {string} session */
    endSession(session) {
      gone.add(session);
      while (gone.size > MAX_GONE) gone.delete(/** @type {string} */ (gone.values().next().value));
      for (const [id, e] of editIds) if (e.session === session) editIds.delete(id);
      for (const [id, e] of undoIds) if (e.session === session) undoIds.delete(id);
      const mine = undos.get(session);
      if (mine !== undefined) abortAll(mine);
      undos.delete(session);
      previews.delete(session);
    },
  };
}
