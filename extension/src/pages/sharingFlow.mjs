// The steps of sharing on the extension's pages, with no DOM (spec Fase 1 § 8.9 "The browser extension"): the
// requests of the Sharing page and of the popup's share dialog, and the text of each answer. The pages show only what the
// background answers: finished codes, e-mails, states, item names and references. They never compute a code, never hold a
// key, an account id, a share id or an item id, and never send anything but an e-mail the user typed, a verdict and the
// references the background gave this page session.
//
// Every request gives an answer, never an error: a refusal of the port (the vault locked meanwhile, the background went
// away) is `{ ok: false, reason }` like a refusal of the background, so a page has one path for both.

/** Six groups of five digits, as the core makes a sharing code. */
const CODE = /^[0-9]{5}( [0-9]{5}){5}$/;

/** A simple check that the field holds an e-mail address; the server decides whether it is an account. @param {string} text */
export const looksLikeEmail = (text) => /^[^\s@]{1,64}@[^\s@]{1,253}$/.test(text) && text.length <= 254;

/**
 * The groups of a sharing code, or null for anything else.
 * @param {unknown} code
 * @returns {string[] | null}
 */
export function groupsOf(code) {
  return typeof code === "string" && CODE.test(code) ? code.split(" ") : null;
}

/** What a screen reader hears for a code: each digit alone, the groups apart. @param {string[]} groups */
export const spokenOf = (groups) => groups.map((group) => [...group].join(" ")).join(", ");

/**
 * The refusals with a text of their own under `sharing.error.` (each may name `{email}`); any other is `unknown`. The reasons that
 * mean "wait for the sharing keys" share one text.
 */
export const SHARE_ERRORS = Object.freeze([
  "not_found", "no_sharing_keys", "throttled", "offline", "contact_key_older", "invalid_email", "sender_gone", "candidate_gone",
  "contacts_full", "contacts_changed", "shared_read_only", "not_shareable", "contact_unverified", "contact_key_changed", "key_changed",
  "quota_exceeded", "pair_quota_exceeded", "contacts_unreadable", "conflict", "item_changed", "dialog_gone", "sync_pending", "record_full", "shares_changed", "stop_gone",
  "contact_gone", "ended_gone", "vault_locked",
]);

/** The reasons that mean the user keys are not open (yet), or came from this device's copy and wait for the server. */
const KEYS_WAIT = Object.freeze(["user_keys_missing", "keys_provisional", "sync_not_running"]);

/**
 * The text key of a refusal. A confirmation the core refuses because the keys are older than the book's (`contact_key_older`
 * from `sharing_confirm`) says what the user can do: remove the contact, then compare again, if the person restored a backup.
 * @param {unknown} reason @param {{ confirm?: boolean }} [options]
 */
export function errorKey(reason, { confirm = false } = {}) {
  if (typeof reason !== "string") return "sharing.error.unknown";
  if (KEYS_WAIT.includes(reason)) return "sharing.error.keys_wait";
  if (reason === "contact_key_older" && confirm) return "sharing.error.contact_key_older_confirm";
  return SHARE_ERRORS.includes(reason) ? `sharing.error.${reason}` : "sharing.error.unknown";
}

/**
 * The requests of sharing, each answering `{ ok: true, ... }` or `{ ok: false, reason }`.
 * @param {(type: string, body: Record<string, unknown>) => Promise<any>} request the page's UI port
 */
export function createSharingFlow(request) {
  /** @param {string} type @param {Record<string, unknown>} body */
  async function ask(type, body) {
    try {
      const reply = await request(type, body);
      if (reply?.ok === true) return reply;
      return {
        ok: false, reason: typeof reply?.reason === "string" ? reply.reason : "unknown",
        // A refusal of older keys names the person for "Remove on this device".
        ...(typeof reply?.contact_id === "string" ? { contact_id: reply.contact_id } : {}),
      };
    } catch (error) {
      const code = /** @type {any} */ (error)?.code;
      return { ok: false, reason: typeof code === "string" ? code : "unknown" };
    }
  }
  /** @param {boolean} automatic */
  const auto = (automatic) => (automatic ? { automatic: true } : {});
  return Object.freeze({
    /** The own code (and why there is none). */
    codes: () => ask("sharing_codes", {}),
    /** The contacts with references, the held choices and the ended shares. @param {{ automatic?: boolean }} [o] */
    overview: ({ automatic = false } = {}) => ask("sharing_overview", auto(automatic)),
    /** "Waiting for you". @param {{ automatic?: boolean }} [o] */
    waiting: ({ automatic = false } = {}) => ask("sharing_waiting", auto(automatic)),
    /** "You share". @param {{ automatic?: boolean }} [o] */
    outgoing: ({ automatic = false } = {}) => ask("share_outgoing", auto(automatic)),
    /** @param {string} email */
    lookup: (email) => ask("sharing_lookup", { email }),
    /** @param {string} senderRef */
    compare: (senderRef) => ask("sharing_compare", { sender_ref: senderRef }),
    /** @param {string} candidateId @param {"match" | "no_match"} verdict */
    confirm: (candidateId, verdict) => ask("sharing_confirm", { candidate_id: candidateId, verdict }),
    /** @param {string} contactId @param {boolean} [freeRoom] the user's removal to make room */
    removeContact: (contactId, freeRoom = false) => ask("sharing_remove", freeRoom ? { contact_id: contactId, free_room: true } : { contact_id: contactId }),
    /** @param {string} endedRef */
    dismiss: (endedRef) => ask("sharing_dismiss", { ended_ref: endedRef }),
    /** "Replace my sharing keys" (the page asks first). */
    rotate: () => ask("sharing_rotate", {}),
    /** "Accept the restored state": the user accepts, for sharing, the restore of the epoch the page showed. @param {number} epoch */
    acceptRestore: (epoch) => ask("sharing_accept_restore", { epoch }),
    /** The share dialog of an own item, by the popup's reference of it. @param {string} ref */
    open: (ref) => ask("share_open", { ref }),
    /** @param {string} dialogId @param {string} contactId */
    share: (dialogId, contactId) => ask("share_create", { dialog_id: dialogId, contact_id: contactId }),
    /** @param {string[]} shareRefs */
    preview: (shareRefs) => ask("share_stop_preview", { share_refs: shareRefs }),
    /** @param {string} stopId */
    stop: (stopId) => ask("share_stop", { stop_id: stopId }),
    /** @param {string} shareRef */
    resume: (shareRef) => ask("share_resume", { share_ref: shareRef }),
  });
}

/** @typedef {ReturnType<typeof createSharingFlow>} SharingFlow */
