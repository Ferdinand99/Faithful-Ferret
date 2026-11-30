// The popup's edit form (the `edit` feature; design document, section 10.11), over the UI port:
//
//   item_edit_open    "Edit" on an item the page holds a reference of: what the form shows and an edit reference
//   item_save         "Save": a change of the item opened for editing, or a new item (no edit reference)
//   item_new_prefill  what a new login is filled in with from the tab (the background reads the tab itself)
//   item_delete       "Move to trash" on the item opened for editing
//   item_undo         "Undo" on the line after a deletion
//   totp_preview      the facts and the code of a pasted one-time code, never its secret
//
// Off in a build without the feature: every type is refused as `not_available` before anything else, as if this
// handler were not there.
//
// Nothing here is a write by itself. The write is the user's click in Ferret's own page, and this handler is where that
// is held to (GC 95):
//
//   - the sender is checked again, first: the message must come from a top-level page of this extension (the router
//     checked the port; a content script, a web page, an extension page that a web page frames and another extension
//     are all refused here as well). No content type reaches the edit operations;
//   - the page session comes from the router's context (`ctx.session`, new for every port) and from nowhere else: no
//     message carries a session;
//   - an item is named by a reference that this session got (editFlow.mjs): an edit reference for a change or a
//     deletion, an Undo reference for an Undo. A save without an edit reference can only make a new item.
//
// The answers carry names, marks and references; a note's text and a card's holder, brand and expiry only in the answer
// of `item_edit_open`; a stored password, one-time secret, card number or security code never.

import { FEATURES } from "../../shared/features.mjs";
import { isTopLevelExtensionPage } from "../../shared/origin.mjs";

/**
 * The reasons a page has a text for (`edit.error.<reason>`): the writer's codes (itemWrite.mjs ITEM_WRITE_ERRORS, which
 * a test keeps equal) and `throttled`. Every other code becomes `internal`.
 */
export const REASONS = Object.freeze([
  "not_found", "not_editable", "shared_read_only", "item_changed", "name_required", "malformed_otpauth", "too_large",
  "undo_offline", "not_in_trash", "vault_locked", "invalid_input", "internal", "throttled", "sharing_web_vault",
]);

/** @param {unknown} code @returns {string} */
export function reasonOf(code) {
  if (code === "locked" || code === "worker_failed" || code === "stopped") return "vault_locked";
  return typeof code === "string" && REASONS.includes(code) ? code : "internal";
}

/** The types of this handler. */
export const EDIT_TYPES = Object.freeze(["item_edit_open", "item_save", "item_new_prefill", "item_delete", "item_undo", "totp_preview"]);

/** What each type hands on of its request (the schema has checked them), besides the session. */
const REQUEST_KEYS = Object.freeze({
  item_edit_open: Object.freeze(["ref"]),
  item_save: Object.freeze([
    "edit_id", "type", "name", "username", "email", "password", "url", "totp_secret", "remove_totp", "notes",
    "card_holder", "card_brand", "card_number", "card_exp_month", "card_exp_year", "card_code",
  ]),
  item_new_prefill: Object.freeze(["tab_id"]),
  item_delete: Object.freeze(["edit_id"]),
  item_undo: Object.freeze(["undo_id"]),
  totp_preview: Object.freeze(["totp_secret", "name"]),
});

/** What each type's answer carries besides `ok`. */
const REPLY_KEYS = Object.freeze({
  item_edit_open: Object.freeze([
    "edit_id", "type", "name", "username", "email", "url", "notes", "card_holder", "card_brand", "card_exp_month", "card_exp_year",
    "has_password", "has_totp", "has_card_number", "has_card_code", "passkey_site", "editable", "edit_reason",
  ]),
  item_save: Object.freeze(["pending", "ref"]),
  item_new_prefill: Object.freeze(["name", "url", "host"]),
  item_delete: Object.freeze(["undo_id", "pending", "has_passkey"]),
  item_undo: Object.freeze([]),
  totp_preview: Object.freeze(["issuer", "label", "digits", "period", "algorithm", "code", "seconds_left", "own_host"]),
});

/** The session of a popup port: 16 bytes in lower-case hex (the router makes it). */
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
  if (!FEATURES.edit) throw notAvailable();
  // The sender, before anything else.
  if (ctx.channel !== "ui" || ctx.runtime === undefined || !isTopLevelExtensionPage(ctx.sender, ctx.runtime)) throw notAvailable();
  // The session is the port's, never the message's.
  const session = ctx.session;
  if (typeof session !== "string" || !SESSION.test(session)) throw notAvailable();
  const type = /** @type {keyof typeof REQUEST_KEYS} */ (ctx.type);
  if (!Object.hasOwn(REQUEST_KEYS, type) || typeof ctx.call !== "function") throw notAvailable();
  try {
    const reply = /** @type {any} */ (await ctx.call(type, { ...pick(body, REQUEST_KEYS[type]), session }));
    if (reply?.ok !== true) return { ok: false, reason: reasonOf(reply?.reason) };
    return { ok: true, ...pick(reply, REPLY_KEYS[type]) };
  } catch (error) {
    return { ok: false, reason: reasonOf(/** @type {any} */ (error)?.code) };
  }
}

export default {
  types: EDIT_TYPES,
  channel: /** @type {"ui"} */ ("ui"),
  handle,
};
