// Sharing from the extension's own pages (spec Fase 1 § 8.9 "The browser extension", § 10.1), over the UI port: confirm a
// contact's sharing code, share an own item, list the user's shares, stop a share and continue a paused one. The work is
// the background's (shareFlow.mjs); this handler is where the rules of § 10.1 are held to:
//
//   - the sender is checked again, first: the message must come from a top-level page of this extension (the router checked
//     the port). A content script, a web page, an extension page that a web page frames and another extension are refused
//     with `not_available`, as if the types were not there. No content type reaches these operations;
//   - the page session comes from the router's context (`ctx.session`, new for every port), never from the message, and
//     every reference an answer carries is bound to it;
//   - the vault must be open: a locked one is refused (`vault_locked`) before this handler runs. Every type here moves the
//     lock's deadline, except a read the page made by itself (`automatic`).
//
// Up goes an e-mail the user typed, a verdict and references; down go finished codes, e-mails, states, counts, item names
// and references. No key, seal, signature, account id, share id or item id, in either direction.

import { isTopLevelExtensionPage } from "../../shared/origin.mjs";

/** The types of this handler. */
export const SHARE_TYPES = Object.freeze([
  "sharing_lookup", "sharing_waiting", "sharing_compare", "sharing_confirm", "share_open", "share_create", "share_outgoing", "share_stop_preview", "share_stop",
  "share_resume", "sharing_overview", "sharing_remove", "sharing_dismiss", "sharing_rotate",
  "sharing_accept_restore",
]);

/** What each type hands on of its request (the schema has checked it), besides the session. */
const REQUEST_KEYS = Object.freeze({
  sharing_lookup: Object.freeze(["email"]),
  sharing_waiting: Object.freeze([]),
  sharing_compare: Object.freeze(["sender_ref"]),
  sharing_confirm: Object.freeze(["candidate_id", "verdict"]),
  share_open: Object.freeze(["ref"]),
  share_create: Object.freeze(["dialog_id", "contact_id"]),
  share_outgoing: Object.freeze([]),
  share_stop_preview: Object.freeze(["share_refs"]),
  share_stop: Object.freeze(["stop_id"]),
  share_resume: Object.freeze(["share_ref"]),
  sharing_overview: Object.freeze([]),
  sharing_remove: Object.freeze(["contact_id", "free_room"]),
  sharing_dismiss: Object.freeze(["ended_ref"]),
  sharing_rotate: Object.freeze([]),
  sharing_accept_restore: Object.freeze(["epoch"]),
});

/** The session of a page's port: 16 bytes in lower-case hex (the router makes it). */
const SESSION = /^[0-9a-f]{32}$/;

const notAvailable = () => Object.assign(new Error("not_available"), { code: "not_available" });

/** @param {any} from @param {readonly string[]} keys */
function pick(from, keys) {
  /** @type {Record<string, unknown>} */
  const out = {};
  for (const key of keys) if (from?.[key] !== undefined) out[key] = from[key];
  return out;
}

/** @param {any} body @param {import("../router.mjs").HandlerContext} ctx */
async function handle(body, ctx) {
  // The sender, before anything else.
  if (ctx.channel !== "ui" || ctx.runtime === undefined || !isTopLevelExtensionPage(ctx.sender, ctx.runtime)) throw notAvailable();
  // The session is the port's, never the message's.
  const session = ctx.session;
  if (typeof session !== "string" || !SESSION.test(session)) throw notAvailable();
  const type = /** @type {keyof typeof REQUEST_KEYS} */ (ctx.type);
  if (!Object.hasOwn(REQUEST_KEYS, type) || typeof ctx.call !== "function") throw notAvailable();
  try {
    return await ctx.call(type, { ...pick(body, REQUEST_KEYS[type]), session });
  } catch (error) {
    const code = /** @type {any} */ (error)?.code;
    // The sync has not started yet (the vault was just opened): the page tries again in a moment.
    if (code === "sync_not_running") return { ok: false, reason: "sync_not_running" };
    throw error;
  }
}

export default {
  types: SHARE_TYPES,
  channel: /** @type {"ui"} */ ("ui"),
  handle,
};
