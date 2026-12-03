// Sharing from the extension's own pages (spec Fase 1 § 8.9 "The browser extension", § 2.4, § 10.1): confirm a contact's
// sharing code, share an own item with a confirmed contact, list the user's shares, stop a share and continue a paused one.
// The core host's operations of the types of shareManage.handler.mjs:
//
//   sharing_lookup      "Add contact": the account of an e-mail and the code of the keys the server shows for it
//   sharing_waiting     "Waiting for you": the people whose shares wait for a confirmation (no code yet: no candidate)
//   sharing_compare     "Confirm" on one of them: the comparison opens, with the code of the keys their shares are signed with
//   sharing_confirm     the comparison's answer: "match" confirms and uploads the book, "no_match" stores nothing
//   share_open          "Share" on an own item: the dialog's people and contacts
//   share_create        "Share" with one confirmed contact
//   share_outgoing      "You share"
//   share_stop_preview  what a stop would do, also whose share ends too
//   share_stop          "Stop sharing", once
//   share_resume        "Continue sharing" a paused share
//   sharing_overview    the Sharing page's contacts (with a reference each), the choices that wait for the sharing keys, the
//                       shares a re-key ended, and whether the server showed an older contact book (refused)
//   sharing_remove      "Remove" on a contact: also the way back when a person restored a backup and the server shows keys
//                       older than the book's (after a removal a new comparison of all 30 digits takes them)
//   sharing_dismiss     "Dismiss" on the note of a share a re-key ended
//   sharing_accept_restore  "Accept the restored state" on the Sharing page: the user accepts, for sharing, a restore of the
//                       server that the sync took by itself (nothing of the user's own vault was older)
//   sharing_rotate      "Replace my sharing keys": new keys, uploaded with this device's proof, and every shared item re-keyed
//                       under them (the sharer's side shared with the web vault); the e-mails of the shares that ended
//
// The trusted display (§ 2.4): every code a page shows is computed here, in this extension's own core, from the public keys
// the background read itself (`contact_candidate`); a page gets finished strings, never a key or a fingerprint. Nothing here
// trusts a page: it names a candidate, a contact, a dialog, a share or a stop only by a reference this module gave its page
// session (16 random bytes as hex, 15 minutes, a stop's 5), and every reference dies with a lock and with the session. The same
// person, share, contact or item gets the same reference in a session while it lives, each kind is kept apart and sized above
// the largest answer, so a list the page reads again never ends a reference that a dialog, a stop or a comparison holds. The
// core's candidates of a comparison (16 at most) are made only on the user's own step: a look-up, "Confirm" on a waiting person,
// and the check of the one person a share is made with; never by a list the page reads by itself or by the preview of a stop.
// Each of those steps asks the core afresh: a state or a candidate is never kept from an earlier answer of the server (keys the
// server rolls back to are then refused as `contact_key_older`, never shown as confirmed), and a confirmation ends every other
// comparison of that person.
//
// The engine is never handed here: the flows of sharing (`flows/{contacts,share}.mjs`, shared with the web vault) get the
// sync's `sharing()` env, whose guard says whether an item has a change waiting, opens it for reading and asks for a sync. A
// share, a stop, a re-key and a resume are one request each; a stop never waits for anyone (a remaining recipient whose key
// changed, or who is not confirmed, ends too, and is named), and it is refused with `sync_pending` while the item has a
// change waiting, a refused change or a conflict on this device. Every one of them is online only.
import { ApiError } from "../shared/api.mjs";
import { confirmContact, contactsOf, keyWarnings, LOOKUP_PATH, publicOf, removeContact } from "../shared/flows/contacts.mjs";
import { outgoingShares, resumeShare, shareItem, stopSharing } from "../shared/flows/share.mjs";
import { INBOX_PATH } from "../shared/sync/shared.mjs";
import { CONTACT_STATES, EDIT_REASONS } from "../shared/protocol.mjs";
import { encodeWire } from "../shared/wire.mjs";

/** How long a reference of sharing is good for, and a stop's. */
export const REF_TTL_MS = 15 * 60_000;
export const STOP_TTL_MS = 5 * 60_000;

/** The most page sessions that hold references (the oldest goes first). */
const MAX_SESSIONS = 8;

/**
 * The most references of each kind one page session holds. Each is above the largest answer that hands them out (1 000 shares
 * of `share_outgoing` and the 10 of a dialog; 100 contacts; 100 waiting people), and one answer never ends a reference it hands
 * out itself: a kind that is full drops its oldest reference that the call under way did not hand out.
 */
export const REF_CAPS = Object.freeze({ candidate: 64, sender: 128, contact: 128, dialog: 64, share: 1100, stop: 32, ended: 128 });

/** The core keeps at most 16 candidates of a comparison and drops them all at the 17th (the binding's `contact_candidate`). */
export const CORE_CANDIDATES = 16;
/** The most people "Waiting for you" lists. */
const MAX_SENDERS = 100;

/** The most people an item is shared with (the server's limit), contacts in the book, and shares listed. */
const MAX_RECIPIENTS = 10;
const MAX_CONTACTS = 100;
const MAX_OUTGOING = 1000;
/** The most held choices and ended shares the overview names. */
const MAX_NOTED = 100;

const SESSION = /^[0-9a-f]{32}$/;
const SHARING_CODE = /^[0-9]{5}( [0-9]{5}){5}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const EMAIL_MAX = 254;
const NAME_MAX = 256;

/** The reasons each answer may carry (a page has a text for each); any other code becomes `internal`. */
export const SHARE_REASONS = Object.freeze({
  sharing_lookup: ["not_found", "no_sharing_keys", "throttled", "offline", "user_keys_missing", "contact_key_older", "invalid_input", "internal", "sync_not_running"],
  sharing_waiting: ["offline", "user_keys_missing", "throttled", "internal", "sync_not_running"],
  sharing_compare: ["sender_gone", "contact_key_older", "offline", "user_keys_missing", "throttled", "internal", "sync_not_running"],
  sharing_confirm: ["candidate_gone", "contact_key_older", "contacts_full", "contacts_changed", "offline", "throttled", "internal", "sync_not_running"],
  share_open: ["shared_read_only", "not_shareable", "not_found", "offline", "user_keys_missing", "throttled", "internal", "sync_not_running"],
  share_create: [
    "contact_unverified", "contact_key_changed", "no_sharing_keys", "not_found", "key_changed", "quota_exceeded", "pair_quota_exceeded",
    "conflict", "item_changed",
    "dialog_gone", "offline", "throttled", "sync_pending", "record_full", "user_keys_missing", "keys_provisional", "shares_changed", "contacts_unreadable", "internal",
    "sync_not_running",
  ],
  share_outgoing: ["offline", "user_keys_missing", "throttled", "internal", "sync_not_running"],
  share_stop_preview: ["shares_changed", "offline", "user_keys_missing", "throttled", "internal", "sync_not_running"],
  share_stop: ["sync_pending", "shares_changed", "contacts_unreadable", "item_changed", "stop_gone", "offline", "user_keys_missing", "keys_provisional", "throttled", "internal", "sync_not_running"],
  share_resume: ["not_found", "key_changed", "contacts_unreadable", "sync_pending", "shares_changed", "offline", "user_keys_missing", "keys_provisional", "throttled", "internal", "sync_not_running"],
  sharing_overview: ["internal", "sync_not_running"],
  sharing_remove: ["contact_gone", "contacts_changed", "offline", "throttled", "internal", "sync_not_running"],
  sharing_dismiss: ["ended_gone", "internal", "sync_not_running"],
  sharing_accept_restore: ["offer_changed", "internal", "sync_not_running"],
  sharing_rotate: ["offline", "user_keys_missing", "keys_provisional", "throttled", "conflict", "internal", "sync_not_running"],
});

/**
 * The flows of sharing this module calls, shared with the web vault (`flows/contacts.mjs`, `flows/share.mjs`). A test may
 * give its own (the contact book's upload needs the browser's IndexedDB, which the unit tests do not have).
 */
export const SHARING_FLOWS = Object.freeze({ confirmContact, contactsOf, outgoingShares, removeContact, resumeShare, shareItem, stopSharing });

/** The operations of this module, by name. */
export const SHARE_OPS = Object.freeze(Object.keys(SHARE_REASONS));

/** The codes that say the vault is gone: they go on as errors (the handler answers `vault_locked`), never as a reason. */
const VAULT_GONE = Object.freeze(["vault_locked", "worker_failed", "kdf_out_of_memory", "locked", "stopped"]);

/** The error of this module: a short code. */
export class ShareFlowError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(code);
    this.name = "ShareFlowError";
    this.code = code;
  }
}

/**
 * What the sync gives this module for the vault that is open (`syncHost.sharing()`), or null while no feed runs.
 * @typedef {{
 *   api: any, client: any, store: any, scope: { serverUrl: string, accountId: string },
 *   guard: { pending(id: string): boolean, open(id: string): Promise<{ handle: number, view?: any, close(): Promise<void> }>, syncNow(): unknown },
 *   record: { save(): Promise<void>, reload?: () => Promise<void> },
 *   keys(): { code: string | null, offline: boolean, error: string | null },
 *   online(): boolean,
 *   active(): Uint8Array | null,
 *   health(): any,
 *   acceptRestore?: (epoch: number) => Promise<boolean>,
 *   received(): any[],
 *   own(): any[],
 *   refresh(): Promise<void>,
 *   maintain(): Promise<unknown>,
 *   outgoing(): import("../shared/flows/share.mjs").OutgoingShare[] | null,
 *   held?: () => string[],
 *   ended?: () => Array<{ shareId: string, itemId: string, email: string, why?: "unknown" }>,
 *   dismissEnded?: (shareId: string) => boolean,
 *   overfull?: () => number,
 *   rotate?: () => Promise<{ code: string, ended: Array<{ shareId: string, itemId: string, email: string }> }>,
 * }} SharingEnv `held`: the items whose "Keep mine" or restore the engine holds until the sharing keys open; `ended` and
 *   `dismissEnded`: the shares a re-key of the sharer's side ended, named until dismissed
 * @typedef {import("../shared/flows/contacts.mjs").KeyWarning} KeyWarning
 * @typedef {{ kind: "candidate", pending: any, accountId: string }
 *   | { kind: "sender", sharerId: string, email: string, keys: Record<string, any> }
 *   | { kind: "contact", accountId: string, email: string }
 *   | { kind: "dialog", itemId: string }
 *   | { kind: "share", shareId: string, itemId: string }
 *   | { kind: "stop", itemId: string, stop: string[], emails: Map<string, string> }
 *   | { kind: "ended", shareId: string }} RefValue
 */

/**
 * @param {{
 *   sharing: () => SharingEnv | null,
 *   refs: { get(session: unknown, ref: unknown): { purpose: string, itemId: string } | null, issue(session: string, purpose: "fill" | "copy", entry: any): string },
 *   editableBy?: ((summary: any) => boolean) | null,
 *   editReasonOf?: ((summary: any) => string | null) | null,
 *   now?: () => number,
 *   random?: (bytes: Uint8Array) => Uint8Array,
 *   flows?: typeof SHARING_FLOWS,
 * }} options `sharing` gives the env of the vault that is open; `refs` are the item references of the popup (fillFlow.mjs),
 *   which name the item a page shares, and in which the edit form is named after a stop; `editableBy` and `editReasonOf` are
 *   the edit form's one gate (itemWrite.mjs): an item it refuses is not shared (`not_shareable`, with its reason). Without the
 *   edit form (null) the gate is the write path's own (offerWrite.mjs `writable`), and no edit reference is given after a stop.
 */
export function createShareFlow({
  sharing,
  refs: itemRefs,
  editableBy = null,
  editReasonOf = null,
  now = Date.now,
  random = (bytes) => {
    globalThis.crypto.getRandomValues(/** @type {Uint8Array<ArrayBuffer>} */ (bytes));
    return bytes;
  },
  flows = SHARING_FLOWS,
}) {
  const {
    confirmContact: confirmIt, contactsOf: bookFlow, outgoingShares: outgoingOf, removeContact: removeIt, resumeShare: resumeIt, shareItem: shareIt, stopSharing: stopIt,
  } = flows;
  /**
   * The references of sharing, by page session: each with the unlock it was made in and the call that handed it out last, and an
   * index from (kind, what it names) to the reference, so the same target gets the same reference while it lives.
   * @typedef {{ value: RefValue, expires: number, epoch: number, call: number, key: string | null }} RefEntry
   * @type {Map<string, { refs: Map<string, RefEntry>, byKey: Map<string, string>, counts: Map<string, number> }>}
   */
  const sessions = new Map();
  /** Counts the calls: a reference handed out in the call under way is never dropped to make room. */
  let calls = 0;
  /** The accounts whose key this unlock found changed (a look-up, a waiting share): `changed` until confirmed again. @type {Set<string>} */
  const changed = new Set();
  /** The exact keys (account, generation, both public keys) the user confirmed in this unlock, by account. @type {Map<string, string>} */
  const confirmedKeys = new Map();
  /** The candidates the core holds now, as far as this module made them: at the 17th it drops them all. */
  let candidates = 0;
  /** Moves on with every lock: a call that started before one gives nothing out after it. */
  let epoch = 0;

  /** @param {Uint8Array} bytes */
  const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

  /** @param {unknown} session */
  const sessionOf = (session) => {
    if (typeof session !== "string" || !SESSION.test(session)) throw new ShareFlowError("invalid_input");
    return session;
  };

  /**
   * A reference for `session`: the one it holds for the same target (`key`, the kind and what it names) while that lives, with its
   * time renewed, or a new one. A kind that is full drops its oldest reference that this call did not hand out.
   * @param {string} session @param {RefValue} value @param {string | null} key @param {number} [ttl]
   */
  function issue(session, value, key, ttl = REF_TTL_MS) {
    let own = sessions.get(session);
    if (!own) {
      own = { refs: new Map(), byKey: new Map(), counts: new Map() };
      sessions.set(session, own);
      while (sessions.size > MAX_SESSIONS) sessions.delete(/** @type {string} */ (sessions.keys().next().value));
    }
    const indexKey = key === null ? null : `${value.kind} ${key}`;
    const known = indexKey === null ? undefined : own.byKey.get(indexKey);
    if (known !== undefined) {
      const entry = own.refs.get(known);
      if (entry && entry.expires > now() && entry.epoch === epoch) {
        own.refs.delete(known);
        own.refs.set(known, { ...entry, value, expires: now() + ttl, call: calls });
        return known;
      }
      dropRef(own, known);
    }
    const cap = REF_CAPS[value.kind];
    if ((own.counts.get(value.kind) ?? 0) >= cap) {
      for (const [ref, entry] of own.refs) {
        if (entry.value.kind === value.kind && entry.call !== calls) {
          dropRef(own, ref);
          break;
        }
      }
    }
    const ref = hex(random(new Uint8Array(16)));
    own.refs.set(ref, { value, expires: now() + ttl, epoch, call: calls, key: indexKey });
    own.counts.set(value.kind, (own.counts.get(value.kind) ?? 0) + 1);
    if (indexKey !== null) own.byKey.set(indexKey, ref);
    return ref;
  }

  /** @param {{ refs: Map<string, RefEntry>, byKey: Map<string, string>, counts: Map<string, number> }} own @param {string} ref */
  function dropRef(own, ref) {
    const entry = own.refs.get(ref);
    if (entry === undefined) return;
    own.refs.delete(ref);
    own.counts.set(entry.value.kind, Math.max(0, (own.counts.get(entry.value.kind) ?? 1) - 1));
    if (entry?.key && own.byKey.get(entry.key) === ref) own.byKey.delete(entry.key);
  }

  /**
   * What a reference names in `session`, if it is of `kind` and has not expired (an expired one is dropped).
   * @template {RefValue["kind"]} K
   * @param {string} session @param {unknown} ref @param {K} kind
   * @returns {Extract<RefValue, { kind: K }> | null}
   */
  function lookup(session, ref, kind) {
    if (typeof ref !== "string" || !HEX32.test(ref)) return null;
    const own = sessions.get(session);
    const entry = own?.refs.get(ref);
    if (!own || !entry) return null;
    // Expired, or made before a lock (a call that ran across a lock gives nothing out, and what it made is void too).
    if (entry.expires <= now() || entry.epoch !== epoch) {
      dropRef(own, ref);
      return null;
    }
    return entry.value.kind === kind ? /** @type {any} */ (entry.value) : null;
  }

  /** @param {string} session @param {unknown} ref */
  const forget = (session, ref) => {
    const own = sessions.get(session);
    if (own && typeof ref === "string") dropRef(own, ref);
  };

  /** The core is about to make a candidate: at the 17th it drops every earlier one, so the references to them go too. */
  function noteCandidate() {
    if (candidates >= CORE_CANDIDATES) {
      candidates = 0;
      for (const own of sessions.values()) for (const [ref, entry] of [...own.refs]) if (entry.value.kind === "candidate") dropRef(own, ref);
    }
    candidates += 1;
  }

  /** What names the exact public keys of an account (its generation and both public keys). @param {string} accountId @param {Record<string, any>} keys */
  const keysKey = (accountId, keys) => `${accountId} ${keys?.key_generation} ${keys?.sign_public} ${keys?.seal_public}`;

  /** The env of the vault that is open. @returns {SharingEnv} */
  const envOf = () => {
    const env = sharing();
    if (env === null) throw new ShareFlowError("sync_not_running");
    return env;
  };

  /** @param {unknown} error */
  const codeOf = (error) => {
    const code = /** @type {any} */ (error)?.code;
    return typeof code === "string" ? code : "internal";
  };

  /**
   * The reason of a refusal for one type: the server's answers as the page names them, the vault gone as an error.
   * @param {string} type @param {unknown} error @param {Record<string, string>} [map] codes this type names otherwise
   * @returns {{ ok: false, reason: string }}
   */
  function refusal(type, error, map = {}) {
    const code = codeOf(error);
    if (VAULT_GONE.includes(code)) throw error;
    let reason = code;
    if (error instanceof ApiError) {
      if (error.status === 0) reason = "offline";
      else if (error.status === 429) reason = "throttled";
      // A write against a revision the item no longer has (the server answers its current one).
      else if (error.status === 409 && error.body !== null && typeof error.body === "object" && "current_rev" in error.body) reason = "item_changed";
    }
    reason = map[reason] ?? reason;
    const allowed = /** @type {readonly string[]} */ (/** @type {any} */ (SHARE_REASONS)[type]);
    return { ok: false, reason: allowed.includes(reason) ? reason : "internal" };
  }

  /**
   * Runs one operation: the env, the keys and the network first where it needs them, then `work`, whose refusals become
   * the type's reasons. Nothing is given out after a lock that came meanwhile.
   * @template T
   * @param {string} type @param {{ keys?: boolean, online?: boolean, write?: boolean }} needs `write`: the operation seals, signs or
   *   re-keys, which waits while the keys came from the device's copy (`keys_provisional`), as the sharer's upkeep does
   * @param {(env: SharingEnv) => Promise<T>} work @param {Record<string, string>} [map]
   */
  async function run(type, needs, work, map) {
    calls += 1;
    const started = epoch;
    /** @type {SharingEnv} */
    let env;
    try {
      env = envOf();
    } catch (error) {
      return refusal(type, error);
    }
    if (needs.keys !== false) {
      const keys = env.keys();
      if (keys.code === null) return { ok: false, reason: "user_keys_missing" };
      if (needs.write === true && keys.offline === true) return { ok: false, reason: "keys_provisional" };
    }
    if (needs.online !== false && !env.online()) return { ok: false, reason: "offline" };
    try {
      const out = await work(env);
      if (epoch !== started) throw new ShareFlowError("vault_locked");
      return out;
    } catch (error) {
      if (epoch !== started) throw new ShareFlowError("vault_locked");
      return refusal(type, error, map);
    }
  }

  // ------------------------------------------------------------------- what the page is shown of people and items

  /** @param {unknown} text @param {number} max */
  const cut = (text, max) => {
    const chars = [...(typeof text === "string" ? text : "")];
    return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : chars.join("");
  };
  /** @param {unknown} email */
  const emailOk = (email) => typeof email === "string" && email !== "" && email.length <= EMAIL_MAX;

  /** The contacts of the open book (none while it is not open yet). @param {SharingEnv} env */
  async function bookOf(env) {
    try {
      return await bookFlow(env);
    } catch (error) {
      if (VAULT_GONE.includes(codeOf(error))) throw error;
      return [];
    }
  }

  /**
   * How a contact stands on this device (CONTACT_STATES).
   * @param {{ accountId: string, here: boolean, refused: boolean } | undefined} contact @param {SharingEnv} env
   */
  function stateOf(contact, env) {
    if (contact === undefined) return "unknown";
    if (contact.refused) return "refused";
    if (changed.has(contact.accountId) || keyChangedSharers(env).has(contact.accountId)) return "changed";
    return contact.here ? "here" : "elsewhere";
  }

  /** The sharers whose shares wait because their key changed (the feed found it). @param {SharingEnv} env @returns {Set<string>} */
  function keyChangedSharers(env) {
    const waiting = env.health()?.waiting;
    return new Set(Array.isArray(waiting) ? waiting.filter((w) => w?.state === "key_changed").map((w) => String(w.sharerId)) : []);
  }

  /** The own item `itemId` as the engine lists it, or undefined. @param {SharingEnv} env @param {string} itemId */
  const ownOf = (env, itemId) => env.own().find((s) => s?.id === itemId);

  /** Whether `itemId` names an item another account shares with the user (its share id or the sharer's item id). @param {SharingEnv} env @param {string} itemId */
  const receivedHas = (env, itemId) => env.own().every((s) => s?.id !== itemId) && env.received().some((s) => s?.id === itemId || s?.itemId === itemId);

  /** The gate of sharing: the edit form's, or the write path's own in a build without it. @param {any} summary */
  function gate(summary) {
    if (typeof editableBy === "function") return editableBy(summary) === true;
    const shared = summary.source === "shared" || (summary.shared ?? false) !== false;
    return !shared && summary.readOnly !== true && summary.damaged !== true && summary.quarantined !== true && summary.blocked !== true &&
      summary.conflict !== true && summary.missingOnServer !== true;
  }

  /**
   * The people an item is shared with now, each with a reference for this session.
   * @param {string} session @param {SharingEnv} env @param {string} itemId
   * @param {import("../shared/flows/share.mjs").OutgoingShare[]} list @param {any[]} book
   */
  function recipientsOf(session, env, itemId, list, book) {
    return list
      .filter((s) => s.itemId === itemId && emailOk(s.recipient.email))
      .slice(0, MAX_RECIPIENTS)
      .map((s) => ({
        share_ref: issue(session, { kind: "share", shareId: s.shareId, itemId }, s.shareId),
        email: s.recipient.email,
        state: stateOf(book.find((c) => c.accountId === s.recipient.accountId), env),
        paused: s.paused === true,
      }));
  }

  // ------------------------------------------------------------------- confirming a contact

  /**
   * A candidate for a comparison of exactly these keys, made by this extension's core from public keys the background read itself,
   * on the user's own step. Never one kept from an earlier answer: the core judges these keys against the book and the pins now.
   * @param {SharingEnv} env @param {string} accountId @param {Record<string, any>} keys @param {string} email
   */
  async function candidateOf(env, accountId, keys, email) {
    noteCandidate();
    const made = await env.client.vault.contact_candidate(publicOf(accountId, keys), email);
    const code = made?.code;
    if (typeof code !== "string" || !SHARING_CODE.test(code)) throw new ShareFlowError("internal");
    return { code, state: made.state, pending: { number: made.pending, code, email, accountId, keys } };
  }

  /** A confirmation of `accountId`: every other comparison of that person ends (in every page session). @param {string} accountId */
  function endComparisonsOf(accountId) {
    for (const own of sessions.values()) {
      for (const [ref, entry] of [...own.refs]) if (entry.value.kind === "candidate" && entry.value.accountId === accountId) dropRef(own, ref);
    }
  }

  /**
   * The account of exactly this e-mail and the keys the server shows for it (`POST /api/sharing/lookup`, the e-mail in the body).
   * @param {SharingEnv} env @param {string} email
   * @returns {Promise<{ accountId: string, email: string, keys: Record<string, any> }>}
   */
  async function lookupKeys(env, email) {
    const found = await env.api.post(LOOKUP_PATH, encodeWire("lookup_req", { email }), { shape: "lookup_res" });
    return { accountId: found.account_id, email: found.email, keys: found.keys };
  }

  /**
   * The answer of a comparison that opened: its candidate's reference, the e-mail, the code and the state against the book.
   * @param {string} session @param {SharingEnv} env @param {{ accountId: string, email: string }} who @param {any} made
   */
  async function comparisonOf(session, env, who, made) {
    if (!emailOk(who.email)) throw new ShareFlowError("internal");
    if (made.state === "changed") changed.add(who.accountId);
    const book = await bookOf(env);
    const contact = book.find((c) => c.accountId === who.accountId);
    return {
      ok: true,
      candidate_id: issue(session, { kind: "candidate", pending: made.pending, accountId: who.accountId }, null),
      email: who.email,
      sharing_code: made.code,
      state: made.state,
      here: made.state === "verified" && contact?.here === true,
    };
  }

  /** @param {any} args */
  function sharingLookup(args) {
    const session = sessionOf(args?.session);
    const email = typeof args?.email === "string" ? args.email.trim() : "";
    if (!emailOk(email)) return Promise.resolve({ ok: false, reason: "invalid_input" });
    return run("sharing_lookup", {}, async (env) => {
      const found = await lookupKeys(env, email);
      let candidate;
      try {
        candidate = await candidateOf(env, found.accountId, found.keys, found.email);
      } catch (error) {
        if (codeOf(error) !== "contact_key_older") throw error;
        // Older keys than this device confirmed: never offered for a comparison. The page may offer "Remove on this device" (the
        // way back after a restore of the person's account), with a reference to the person.
        const contactId = issue(session, { kind: "contact", accountId: found.accountId, email: found.email }, `${found.accountId} ${found.email}`);
        return { ok: false, reason: "contact_key_older", contact_id: contactId };
      }
      return comparisonOf(session, env, found, candidate);
    });
  }

  /**
   * "Waiting for you": who shares with the user and is not confirmed (or whose key changed), from the feed, with the keys their
   * shares are signed with as the inbox shows them. No candidate is made: "Confirm" on a person opens the comparison
   * (`sharing_compare`). A read the page makes again gives the same references.
   * @param {any} args
   */
  function sharingWaiting(args) {
    const session = sessionOf(args?.session);
    return run("sharing_waiting", {}, async (env) => {
      const waiting = env.health()?.waiting;
      /** @type {Map<string, { state: string, items: number }>} */
      const bySharer = new Map();
      for (const w of Array.isArray(waiting) ? waiting : []) {
        if (w?.state !== "unverified" && w?.state !== "key_changed") continue;
        const at = bySharer.get(w.sharerId) ?? { state: "unknown", items: 0 };
        at.items += 1;
        if (w.state === "key_changed") at.state = "changed";
        bySharer.set(w.sharerId, at);
      }
      if (bySharer.size === 0) return { ok: true, senders: [] };
      const inbox = await env.api.get(INBOX_PATH, { shape: "inbox_res" });
      /** @type {Map<string, any>} */
      const grants = new Map();
      for (const g of inbox?.shares ?? []) if (bySharer.has(g.sharer_id) && !grants.has(g.sharer_id)) grants.set(g.sharer_id, g);
      // A person the user confirmed in this unlock with exactly the keys their shares are signed with (and nothing says their key
      // changed since) waits for nothing: the feed's next round opens their shares.
      /** @type {any[]} */
      const senders = [];
      for (const [sharerId, at] of bySharer) {
        if (senders.length >= MAX_SENDERS) break;
        const g = grants.get(sharerId);
        if (!g || !emailOk(g.sharer_email) || !g.sharer_keys) continue;
        if (at.state !== "changed" && !changed.has(sharerId) && confirmedKeys.get(sharerId) === keysKey(sharerId, g.sharer_keys)) continue;
        if (at.state === "changed") changed.add(sharerId);
        senders.push({
          sender_ref: issue(session, { kind: "sender", sharerId, email: g.sharer_email, keys: g.sharer_keys }, keysKey(sharerId, g.sharer_keys)),
          email: g.sharer_email,
          state: at.state,
          items: Math.min(at.items, 1_000_000),
        });
      }
      return { ok: true, senders };
    });
  }

  /**
   * "Confirm" on a waiting person: the comparison opens, with the code of the keys their shares are signed with, computed in this
   * extension's core (the person's candidate).
   * @param {any} args
   */
  function sharingCompare(args) {
    const session = sessionOf(args?.session);
    return run("sharing_compare", {}, async (env) => {
      const sender = lookup(session, args?.sender_ref, "sender");
      if (sender === null) return { ok: false, reason: "sender_gone" };
      const who = { accountId: sender.sharerId, email: sender.email };
      return comparisonOf(session, env, who, await candidateOf(env, sender.sharerId, sender.keys, sender.email));
    });
  }

  /** @param {any} args */
  async function sharingConfirm(args) {
    const session = sessionOf(args?.session);
    const verdict = args?.verdict;
    if (verdict !== "match" && verdict !== "no_match") throw new ShareFlowError("invalid_input");
    const candidate = lookup(session, args?.candidate_id, "candidate");
    if (candidate === null) return { ok: false, reason: "candidate_gone" };
    // A reference is good for one answer, whatever it is.
    forget(session, args?.candidate_id);
    // "They don't match": nothing is stored, nothing is sent.
    if (verdict === "no_match") return { ok: true, added: false };
    return run("sharing_confirm", { keys: false }, async (env) => {
      await confirmIt({ ...env, active: env.active(), now }, candidate.pending);
      // Confirmed: any other comparison of that person (of keys the book no longer holds, or the same ones) ends with it.
      endComparisonsOf(candidate.accountId);
      confirmedKeys.set(candidate.accountId, keysKey(candidate.accountId, candidate.pending.keys));
      changed.delete(candidate.accountId);
      // The person's waiting shares open at once.
      await env.refresh().catch(() => {});
      return { ok: true, added: true };
    }, { invalid_handle: "candidate_gone", conflict: "contacts_changed" });
  }

  /**
   * The references of `kind` that name `accountId`, in every page session, end (the person was removed).
   * @param {"candidate" | "contact"} kind @param {string} accountId
   */
  function endRefsOf(kind, accountId) {
    for (const own of sessions.values()) {
      for (const [ref, entry] of [...own.refs]) if (entry.value.kind === kind && /** @type {any} */ (entry.value).accountId === accountId) dropRef(own, ref);
    }
  }

  // ------------------------------------------------------------------- the Sharing page: its own reads and "Remove"

  /**
   * "Accept the restored state" on the Sharing page: the user's own act, for a restore of the server the sync took by itself
   * (`health().restoreOffer`), for the epoch the page showed (`epoch`). The floors of shared items move to it, and the feed
   * reads again. An epoch that is not the one offered now accepts nothing (`offer_changed`): the page reads the overview
   * again and shows the newer one. Nothing else accepts it.
   * @param {any} args
   */
  function sharingAcceptRestore(args) {
    return run("sharing_accept_restore", { keys: false, online: false }, async (env) => {
      const done = typeof env.acceptRestore === "function" ? await env.acceptRestore(Number(args?.epoch)) : false;
      return done ? { ok: true } : { ok: false, reason: "offer_changed" };
    });
  }

  /**
   * The Sharing page's contacts with a reference each (the same one the share dialog gives the same person), the choices the
   * engine holds until the sharing keys open, the shares a re-key ended, and whether the feed's last round refused an older
   * contact book from the server (`contacts_older`: an attack warning; the newer book stays in use). It reads what this device
   * holds: no request.
   * @param {any} args
   */
  function sharingOverview(args) {
    const session = sessionOf(args?.session);
    return run("sharing_overview", { keys: false, online: false }, async (env) => {
      const book = await bookOf(env);
      const names = new Map(env.own().map((s) => [s?.id, s?.name]));
      const held = typeof env.held === "function" ? env.held() : [];
      const health = env.health() ?? {};
      /** A contact the page may name, with the reference "Remove" takes. @param {any} c */
      const named = (c) => ({ contact_id: issue(session, { kind: "contact", accountId: c.accountId, email: c.email }, `${c.accountId} ${c.email}`), email: c.email });
      const shown = book.filter((c) => emailOk(c.email));
      const ended = typeof env.ended === "function" ? env.ended() : [];
      return {
        ok: true,
        contacts: book
          .filter((c) => emailOk(c.email) && typeof c.code === "string" && SHARING_CODE.test(c.code))
          .slice(0, MAX_CONTACTS)
          .map((c) => ({
            contact_id: issue(session, { kind: "contact", accountId: c.accountId, email: c.email }, `${c.accountId} ${c.email}`),
            email: c.email,
            sharing_code: c.code,
            state: stateOf(c, env),
          })),
        held: held.slice(0, MAX_NOTED).map((id) => cut(names.get(id) ?? "", NAME_MAX)),
        ended: ended
          .filter((e) => emailOk(e?.email) && typeof e.shareId === "string")
          .slice(0, MAX_NOTED)
          .map((e) => ({
            ended_ref: issue(session, { kind: "ended", shareId: e.shareId }, e.shareId), item_name: cut(names.get(e.itemId) ?? "", NAME_MAX), email: e.email,
            ...(e.why === "unknown" ? { unknown: true } : {}),
          })),
        unlock: epoch % 1_000_000,
        book_older: env.health()?.bookCode === "contacts_older",
        // The book the server holds does not open here: never taken as an empty one, and said.
        book_unreadable: env.health()?.bookCode === "decrypt",
        // An item the server lists with more than 10 shares was left as it is.
        overfull: (env.overfull?.() ?? 0) > 0,
        // The sync took a restore of the server by itself: the page asks the user to accept it for sharing.
        ...(Number.isSafeInteger(health.restoreOffer) ? { restore_offer: health.restoreOffer } : {}),
        // The device's record of sharing is full: the people who use the most room on it, each with "Remove".
        record_full: health.recordFull === true,
        room_most: health.recordFull === true
          ? shown.filter((c) => (c.room ?? 0) > 0).sort((a, b) => (b.room ?? 0) - (a.room ?? 0)).slice(0, 3).map(named)
          : [],
        // The contacts whose room is spent on shares that are all still shared: their new shares wait.
        crowded: (Array.isArray(health.crowded) ? health.crowded : [])
          .map((/** @type {unknown} */ id) => shown.find((c) => c.accountId === id))
          .filter((/** @type {any} */ c) => c !== undefined)
          .slice(0, MAX_NOTED)
          .map(named),
      };
    });
  }

  /**
   * "Remove" on a contact: the book without the person, uploaded (`removeContact`, shared with the web vault). No share ends
   * by it: the person's shares wait for a new comparison, every comparison and reference of the person ends, and the feed
   * reads again. It is also the way back when the person restored the account from a backup and the server now shows keys
   * older than the book's: after the removal, a comparison of all 30 digits takes them like any keys.
   * @param {any} args
   */
  async function sharingRemove(args) {
    const session = sessionOf(args?.session);
    const contact = lookup(session, args?.contact_id, "contact");
    if (contact === null) return { ok: false, reason: "contact_gone" };
    return run("sharing_remove", { keys: false }, async (env) => {
      // Only the user's removal to make room lets the floors of the person's shares go.
      await removeIt(env, contact.accountId, { freeRoom: args?.free_room === true });
      endRefsOf("contact", contact.accountId);
      endRefsOf("candidate", contact.accountId);
      changed.delete(contact.accountId);
      confirmedKeys.delete(contact.accountId);
      await env.refresh().catch(() => {});
      return { ok: true };
    }, { invalid_input: "contact_gone", conflict: "contacts_changed" });
  }

  /**
   * "Replace my sharing keys" (the page asked first): the sharer's side makes new keys, uploads them with this device's proof and
   * re-keys every shared item under them, as the web vault does. Every contact then sees a key change and compares the new code;
   * the shares whose recipient could not be sealed to again end, and their e-mails are named. Written with keys the server
   * answered only.
   * @param {any} args
   */
  function sharingRotate(args) {
    sessionOf(args?.session);
    return run("sharing_rotate", { write: true }, async (env) => {
      if (typeof env.rotate !== "function") throw new ShareFlowError("internal");
      const { ended } = await env.rotate();
      // Comparisons and states of this unlock were made against the old own keys of nobody: they stay; the page reads again.
      const emails = [...new Set((ended ?? []).map((e) => e.email).filter(emailOk))].slice(0, MAX_NOTED);
      return { ok: true, ended: emails };
    }, { sharing_keys: "keys_provisional" });
  }

  /** "Dismiss" on the note of a share a re-key ended. @param {any} args */
  function sharingDismiss(args) {
    const session = sessionOf(args?.session);
    const ended = lookup(session, args?.ended_ref, "ended");
    if (ended === null) return Promise.resolve({ ok: false, reason: "ended_gone" });
    return run("sharing_dismiss", { keys: false, online: false }, async (env) => {
      forget(session, args?.ended_ref);
      env.dismissEnded?.(ended.shareId);
      return { ok: true };
    });
  }

  // ------------------------------------------------------------------- sharing an item

  /** @param {any} args */
  function shareOpen(args) {
    const session = sessionOf(args?.session);
    const entry = itemRefs.get(session, args?.ref);
    if (entry === null || !HEX32.test(entry.itemId)) return Promise.resolve({ ok: false, reason: "not_found" });
    const itemId = entry.itemId;
    // An item someone else shares with the user is never shared on (and it is not the user's own).
    const env0 = sharing();
    if (env0 !== null && receivedHas(env0, itemId)) return Promise.resolve({ ok: false, reason: "shared_read_only" });
    if (env0 !== null) {
      const summary = ownOf(env0, itemId);
      if (summary === undefined) return Promise.resolve({ ok: false, reason: "not_found" });
      if (!gate(summary)) {
        const why = typeof editReasonOf === "function" ? editReasonOf(summary) : null;
        return Promise.resolve({ ok: false, reason: "not_shareable", ...(typeof why === "string" && EDIT_REASONS.includes(why) ? { edit_reason: why } : {}) });
      }
    }
    return run("share_open", {}, async (env) => {
      const summary = ownOf(env, itemId);
      if (summary === undefined) throw new ShareFlowError("not_found");
      const list = await outgoingOf(env);
      const book = await bookOf(env);
      const sharedWith = new Set(list.filter((s) => s.itemId === itemId).map((s) => s.recipient.accountId));
      return {
        ok: true,
        dialog_id: issue(session, { kind: "dialog", itemId }, itemId),
        name: cut(summary.name, NAME_MAX),
        recipients: recipientsOf(session, env, itemId, list, book),
        contacts: book
          .filter((c) => emailOk(c.email) && !sharedWith.has(c.accountId))
          .slice(0, MAX_CONTACTS)
          .map((c) => ({ contact_id: issue(session, { kind: "contact", accountId: c.accountId, email: c.email }, `${c.accountId} ${c.email}`), email: c.email, state: stateOf(c, env) })),
      };
    });
  }

  /** @param {any} args */
  async function shareCreate(args) {
    const session = sessionOf(args?.session);
    const dialog = lookup(session, args?.dialog_id, "dialog");
    if (dialog === null) return { ok: false, reason: "dialog_gone" };
    const contact = lookup(session, args?.contact_id, "contact");
    if (contact === null) return { ok: false, reason: "dialog_gone" };
    return run("share_create", { write: true }, async (env) => {
      // Before any request: the book must hold the person confirmed, with no key this device found changed.
      const book = await bookOf(env);
      const inBook = book.find((c) => c.accountId === contact.accountId);
      const state = stateOf(inBook, env);
      if (state === "changed" || state === "refused") return { ok: false, reason: "contact_key_changed" };
      if (state === "unknown") return { ok: false, reason: "contact_unverified" };
      const summary = ownOf(env, dialog.itemId);
      if (summary === undefined || !gate(summary)) return { ok: false, reason: "not_found" };
      // The keys the server shows for the person now: exactly the confirmed ones, for exactly that account, or no share.
      const shown = await lookupKeys(env, contact.email);
      if (shown.accountId !== contact.accountId) return { ok: false, reason: "contact_unverified" };
      const found = await candidateOf(env, shown.accountId, shown.keys, shown.email);
      if (found.state === "changed") {
        changed.add(contact.accountId);
        return { ok: false, reason: "contact_key_changed" };
      }
      if (found.state !== "verified") return { ok: false, reason: "contact_unverified" };
      const opened = await env.guard.open(dialog.itemId);
      try {
        await shareIt(env, opened.handle, dialog.itemId, { accountId: shown.accountId, keys: found.pending.keys });
      } finally {
        await opened.close().catch(() => {});
      }
      void env.maintain();
      const list = await outgoingOf(env);
      return { ok: true, recipients: recipientsOf(session, env, dialog.itemId, list, await bookOf(env)) };
    }, { contact_key_older: "contact_key_changed" });
  }

  /** @param {any} args */
  function shareOutgoing(args) {
    const session = sessionOf(args?.session);
    return run("share_outgoing", {}, async (env) => {
      const list = await outgoingOf(env);
      const book = await bookOf(env);
      const names = new Map(env.own().map((s) => [s?.id, s?.name]));
      return {
        ok: true,
        shares: list
          .filter((s) => emailOk(s.recipient.email))
          .slice(0, MAX_OUTGOING)
          .map((s) => ({
            share_ref: issue(session, { kind: "share", shareId: s.shareId, itemId: s.itemId }, s.shareId),
            item_name: cut(names.get(s.itemId) ?? "", NAME_MAX),
            email: s.recipient.email,
            state: stateOf(book.find((c) => c.accountId === s.recipient.accountId), env),
            paused: s.paused === true,
          })),
      };
    });
  }

  // ------------------------------------------------------------------- stopping and continuing

  /** @param {any} args */
  function stopPreview(args) {
    const session = sessionOf(args?.session);
    const named = Array.isArray(args?.share_refs) ? args.share_refs : [];
    /** @type {Array<{ shareId: string, itemId: string }>} */
    const picked = [];
    for (const ref of named) {
      const share = lookup(session, ref, "share");
      if (share === null) return Promise.resolve({ ok: false, reason: "shares_changed" });
      if (!picked.some((p) => p.shareId === share.shareId)) picked.push(share);
    }
    if (picked.length === 0 || picked.length > MAX_RECIPIENTS || picked.some((p) => p.itemId !== picked[0].itemId)) {
      return Promise.resolve({ ok: false, reason: "shares_changed" });
    }
    const itemId = picked[0].itemId;
    return run("share_stop_preview", {}, async (env) => {
      const list = await outgoingOf(env);
      const ofItem = list.filter((s) => s.itemId === itemId);
      if (picked.some((p) => !ofItem.some((s) => s.shareId === p.shareId))) return { ok: false, reason: "shares_changed" };
      const stop = new Set(picked.map((p) => p.shareId));
      /** @type {Map<string, string>} */
      const emails = new Map(ofItem.map((s) => [s.shareId, s.recipient.email]));
      // The others that stay: one that cannot be sealed to again (their key changed, or they are not confirmed) ends too. Judged from
      // the book without making a candidate of the core: not in the book, refused by the pin, a key this unlock found changed, or
      // another generation than the book's. The stop's own answer (`ended`) is the core's word and names everyone it ended.
      const book = await bookOf(env);
      /** @type {Array<{ email: string, why: "key_changed" | "unverified" }>} */
      const alsoEnds = [];
      for (const s of ofItem) {
        if (stop.has(s.shareId) || s.paused || !emailOk(s.recipient.email)) continue;
        const contact = book.find((c) => c.accountId === s.recipient.accountId);
        /** @type {"key_changed" | "unverified" | null} */
        let why = null;
        if (contact === undefined || !s.recipient.keys) why = "unverified";
        else if (stateOf(contact, env) === "changed" || contact.refused || s.recipient.keys.key_generation !== contact.keyGeneration) why = "key_changed";
        if (why !== null) alsoEnds.push({ email: s.recipient.email, why });
      }
      const summary = ownOf(env, itemId);
      return {
        ok: true,
        stop_id: issue(session, { kind: "stop", itemId, stop: [...stop], emails }, null, STOP_TTL_MS),
        name: cut(summary?.name ?? "", NAME_MAX),
        stopping: [...stop].map((id) => emails.get(id)).filter(emailOk),
        also_ends: alsoEnds,
      };
    });
  }

  /** @param {any} args */
  async function shareStop(args) {
    const session = sessionOf(args?.session);
    const stop = lookup(session, args?.stop_id, "stop");
    if (stop === null) return { ok: false, reason: "stop_gone" };
    return run("share_stop", { write: true }, async (env) => {
      // A stop is made once: its reference goes as soon as it is sent (a refusal that only means "wait", offline or keys from
      // the device's copy, leaves it for the next click).
      forget(session, args?.stop_id);
      /** @type {string[]} */
      let ended = [];
      for (let tries = 0; ; tries += 1) {
        try {
          ({ ended } = await stopIt(env, stop.itemId, stop.stop));
          break;
        } catch (error) {
          // The item's shares changed between the list and the request (another device shared or stopped): once more.
          if (tries === 0 && error instanceof ApiError && error.code === "shares_changed") continue;
          throw error;
        }
      }
      void env.maintain();
      const all = [...stop.stop, ...ended];
      // Who ended: the people asked for, and the others the re-key could not seal to (named from the list read at the preview, or now).
      const list = ended.some((id) => !stop.emails.has(id)) ? await outgoingOf(env).catch(() => []) : [];
      const emailOfShare = (/** @type {string} */ id) => stop.emails.get(id) ?? list.find((s) => s.shareId === id)?.recipient.email;
      const summary = ownOf(env, stop.itemId);
      const offerChange = summary !== undefined && summary.type === "login";
      const editable = offerChange && typeof editableBy === "function" && gate(summary);
      return {
        ok: true,
        ended: [...new Set(all.map(emailOfShare).filter(emailOk))].slice(0, MAX_RECIPIENTS),
        offer_change: offerChange,
        ...(editable ? { edit_ref: itemRefs.issue(session, "copy", { purpose: "copy", itemId: stop.itemId }) } : {}),
      };
    }, { not_found: "shares_changed", conflict: "item_changed" });
  }

  /** @param {any} args */
  function shareResume(args) {
    const session = sessionOf(args?.session);
    const share = lookup(session, args?.share_ref, "share");
    if (share === null) return Promise.resolve({ ok: false, reason: "not_found" });
    return run("share_resume", { write: true }, async (env) => {
      await resumeIt(env, share.shareId);
      void env.maintain();
      return { ok: true };
    });
  }

  /**
   * The key warnings of an item, both ways, as the web vault's item view judges them (`keyWarnings` of flows/contacts.mjs, from
   * the book and without the core): an own item's people whose key changed (a look-up of this unlock, the feed's waiting shares,
   * or another generation than the book's), whose keys this device refuses, or who are no longer contacts (the next stop or new
   * share of the item ends their share); or the person who shares an item with the user, and whether the item shows its last
   * good copy because what the server shows now did not check out.
   * @param {SharingEnv} env
   * @param {{ received?: { sharerId: string, email: string, refused?: string } | null, recipients?: Array<{ accountId: string, email: string, keys?: Record<string, any> | null }> }} of
   * @returns {Promise<KeyWarning[]>}
   */
  async function warningsOf(env, { received = null, recipients = [] }) {
    if (received === null && recipients.length === 0) return [];
    if (received !== null && !emailOk(received.email)) return [];
    // A book that cannot be read (none open yet, or the server's did not open) is not an empty book: nothing is judged from it,
    // so no recipient is called "no longer a contact" for it. A vault that is gone goes on as an error.
    /** @type {any[] | null} */
    let book;
    try {
      book = await bookFlow(env);
    } catch (error) {
      if (VAULT_GONE.includes(codeOf(error))) throw error;
      book = null;
    }
    const changedNow = new Set([...changed, ...keyChangedSharers(env)]);
    return keyWarnings(book, { received, recipients: recipients.filter((p) => emailOk(p.email)), changed: changedNow }).slice(0, MAX_RECIPIENTS);
  }

  /**
   * The marks of the popup's item view: whether it may offer "Share", how many people the user shares it with now, and the key
   * warnings, both ways (`warningsOf`). Nothing while sharing does not run.
   * @param {string} itemId
   * @returns {Promise<{ shareable?: boolean, shared_out?: number, key_warnings?: KeyWarning[] }>}
   */
  async function marks(itemId) {
    const env = sharing();
    if (env === null || typeof itemId !== "string") return {};
    /** @param {KeyWarning[]} warn */
    const warned = (warn) => (warn.length > 0 ? { key_warnings: warn } : {});
    if (receivedHas(env, itemId)) {
      const shared = env.received().find((s) => s?.id === itemId || s?.itemId === itemId);
      const refused = shared?.shared?.refused;
      const received = typeof shared?.sharerId === "string"
        ? { sharerId: shared.sharerId, email: String(shared.shared?.by ?? ""), ...(typeof refused === "string" ? { refused } : {}) }
        : null;
      return { shareable: false, ...warned(received === null ? [] : await warningsOf(env, { received }).catch(() => [])) };
    }
    const summary = ownOf(env, itemId);
    if (summary === undefined) return { shareable: false };
    const list = env.outgoing();
    const mine = list === null ? null : list.filter((s) => s.itemId === itemId);
    const recipients = (mine ?? []).map((s) => ({ accountId: s.recipient.accountId, email: s.recipient.email, keys: s.recipient.keys ?? null }));
    return {
      shareable: gate(summary) && env.keys().code !== null,
      ...(mine !== null ? { shared_out: Math.min(mine.length, MAX_RECIPIENTS) } : {}),
      ...warned(await warningsOf(env, { recipients }).catch(() => [])),
    };
  }

  /** @type {Record<string, (args: any) => Promise<unknown>>} */
  const table = {
    sharing_lookup: sharingLookup,
    sharing_waiting: sharingWaiting,
    sharing_compare: sharingCompare,
    sharing_confirm: sharingConfirm,
    share_open: shareOpen,
    share_create: shareCreate,
    share_outgoing: shareOutgoing,
    share_stop_preview: stopPreview,
    share_stop: shareStop,
    share_resume: shareResume,
    sharing_overview: sharingOverview,
    sharing_remove: sharingRemove,
    sharing_dismiss: sharingDismiss,
    sharing_rotate: sharingRotate,
    sharing_accept_restore: sharingAcceptRestore,
  };
  const ops = Object.freeze(
    Object.fromEntries(
      SHARE_OPS.map((name) => [name, { vault: true, worker: /** @type {const} */ ("vault"), run: async (/** @type {any} */ _client, /** @type {any} */ args) => table[name](args) }]),
    ),
  );

  return {
    ops,
    marks,

    /**
     * Joins the core host: every lock ends every reference of sharing and what this unlock learned of changed keys.
     * @param {{ onLocked(listener: () => void): unknown }} lockEvents
     */
    attach(lockEvents) {
      lockEvents.onLocked(() => {
        epoch += 1;
        sessions.clear();
        changed.clear();
        confirmedKeys.clear();
        candidates = 0;
      });
    },

    /** The page session `session` has ended (its port is gone): its references end with it. @param {string} session */
    endSession(session) {
      sessions.delete(session);
    },

    /** How many page sessions hold references (for the tests). */
    sessionCount: () => sessions.size,
  };
}

/** The contact states the replies use (re-exported for the tests and the handler). */
export { CONTACT_STATES };
