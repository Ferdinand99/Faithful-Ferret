// The message protocol of the extension. Plain ESM, no dependencies.
//
// Three directions, three tables of types. A receiver decodes with the table of
// its own channel only, so a type from another channel is "unknown_type":
//
// - UI_TYPES: an extension page to the background, over the port named
//   UI_PORT. The background answers on the same port with the same id.
// - CONTENT_TYPES: a content script to the background, over
//   runtime.sendMessage. A content script can never ask for a value. One type
//   carries a secret up: `form_capture`, what a person typed into a form they
//   submitted (SECRET_KEY_EXCEPTIONS).
// - PUSH_TYPES: the background to one content script, over tabs.sendMessage,
//   as the answer to a pending action in the extension's own UI. Only here does
//   a secret travel to a page, and it is one value for one field of one frame.
//
// CONTENT_TYPES and PUSH_TYPES, the envelope and the wire form of a page's passkey call live in contentProtocol.mjs, so
// the content scripts in pages are joined from that module alone and carry no table of the extension pages. This module
// re-exports them; extension pages and the background import everything from here.
//
// One more type is not in any table: `refused`, the background's answer when it
// could not answer a request (see REFUSAL_REASONS). It is a reply only, valid
// for every UI request and for no other channel; as a request it is an unknown
// type. What an answer means for the user (a wrong password, say) stays in the
// reply of its own type.
//
// Envelope: { v, id, type, body }, at most MAX_MESSAGE_BYTES, sent as a JSON
// string. Every body has a schema that refuses unknown keys, and every string
// and array in a schema has an upper bound. The origin of a sender is never
// read from a message (see origin.mjs).

import {
  array,
  boolean,
  integer,
  nullable,
  object,
  string,
  validate,
} from "./schema.mjs";
import {
  CONTENT_TYPES,
  ID,
  MAX_BYTES_BY_TYPE,
  MAX_MESSAGE_BYTES,
  PASSKEY_CREATE_OPTIONS,
  PASSKEY_ERRORS,
  PASSKEY_GET_OPTIONS,
  PASSKEY_LIMITS,
  PASSKEY_RESPONSE,
  PROTOCOL_VERSION,
  PUSH_TYPES,
  ProtocolError,
  REFUSAL_REASONS,
  REFUSAL_SCHEMA,
  REFUSED,
  b64uLength,
  createCodec,
  defineTypes,
  empty,
  origin,
  reason,
} from "./contentProtocol.mjs";

export {
  CONTENT_TYPES,
  MAX_BYTES_BY_TYPE,
  MAX_MESSAGE_BYTES,
  PASSKEY_CREATE_OPTIONS,
  PASSKEY_ERRORS,
  PASSKEY_GET_OPTIONS,
  PASSKEY_LIMITS,
  PASSKEY_RESPONSE,
  PROTOCOL_VERSION,
  PUSH_TYPES,
  ProtocolError,
  REFUSAL_REASONS,
  REFUSED,
  b64uLength,
};

export const UI_PORT = "ferret-ui";

/**
 * The choices of the setting "Lock after", in seconds: 15 seconds, 30 seconds,
 * 1 minute, 5 minutes, 15 minutes, 30 minutes, 1 hour, 4 hours, 8 hours and
 * 24 hours. There is no "never". The background keeps the setting and reads
 * anything else as DEFAULT_LOCK_SECONDS.
 */
export const LOCK_CHOICES = Object.freeze([15, 30, 60, 300, 900, 1800, 3600, 14_400, 28_800, 86_400]);
export const DEFAULT_LOCK_SECONDS = 900;

/**
 * Keys that no schema may carry, except where `SECRET_KEY_EXCEPTIONS` says so. `card_number` and `card_code` are a card's
 * number and security code as the user types them into Ferret's edit form (the `edit` feature).
 */
export const FORBIDDEN_KEYS = Object.freeze([
  "password",
  "current_password",
  "value",
  "secret",
  "totp_secret",
  "code",
  "vk",
  "pin",
  "prf_output",
  "card_number",
  "card_code",
  // Sharing (spec Fase 1 § 10.1, added 2026-11-29): the item key sealed to a recipient, the grant's signature, the user keys
  // sealed under VK and the two seeds of the user keys never travel in a message of the extension, in either direction.
  "ik_seal",
  "grant_sig",
  "keys_wrap",
  "seed_s",
  "seed_x",
]);

/**
 * The only places a forbidden key name is allowed: `fill_field` carries the one
 * value that is filled into a page; the reply of `generate` carries the password or passphrase the core has just made,
 * for the popup to show; `offer_reveal` answers with the password of one offer, to the popup session that was told of
 * it, on the click of "Show" (it is never in a list or a classification); and `form_capture` (content script to
 * background) carries what the person typed into the form they submitted, the password and, in a change form, the one
 * in use. Nothing is sent back. `item_code` answers with the current one-time code of one item, to the popup session
 * that holds the item's reference, for the popup to show it; the secret the code comes from never leaves the core.
 */
export const SECRET_KEY_EXCEPTIONS = Object.freeze({
  fill_field: Object.freeze(["value"]),
  generate: Object.freeze(["value"]),
  form_capture: Object.freeze(["password", "current_password"]),
  offer_reveal: Object.freeze(["value"]),
  item_code: Object.freeze(["code"]),
  // What the user types to open the vault with a PIN, and the PIN when one is set: a request from an extension page to
  // the background, never a reply. (The master password and the secret key of `pin_set` are `mp` and `sk`, as in `unlock`.)
  pin_set: Object.freeze(["pin"]),
  pin_unlock: Object.freeze(["pin"]),
  // The 32 bytes a passkey gave the unlock window, on their one way to the background (a request from the window, never a
  // reply). The window wipes its copy as soon as the message is sent.
  prf_unlock: Object.freeze(["prf_output"]),
  // The passkey chooser's verification step: the PIN or a passkey's 32 bytes, one way (a request only).
  passkey_verify: Object.freeze(["pin", "prf_output"]),
  // Ferret's edit form (the `edit` feature; design document, section 10.11): what the user typed or generated in it, up to
  // the background in `item_save` (a request only), and the pasted one-time code text up in `totp_preview` with the preview's
  // code down in its reply. The stored password, TOTP secret, card number and security code never go down: no reply has them.
  item_save: Object.freeze(["password", "totp_secret", "card_number", "card_code"]),
  totp_preview: Object.freeze(["totp_secret", "code"]),
});

/**
 * What the user types in an extension page: `sign_in` and `unlock` carry it to
 * the background, one way. No reply, content type or push type carries it.
 * A new device answers the secret key question with `sk`, `sk_bit: false` or
 * the sheet's `qr_text`; a device that holds the account's record answers it
 * from there. An unlock needs `sk` only when this device does not keep the
 * secret key (the user chose not to remember it).
 */
export const TYPED_CREDENTIAL_KEYS = Object.freeze({
  sign_in: Object.freeze(["mp", "sk", "qr_text"]),
  unlock: Object.freeze(["mp", "sk"]),
  // `pin_set` asks for the master password again (`mp`) and, when this device does not keep it, the secret key (`sk`).
  // `pin` is a forbidden name, so SECRET_KEY_EXCEPTIONS names exactly these two types for it (and no reply carries it:
  // the rule and the state in the reply of `unlock_policy` are `pin_state`).
  pin_set: Object.freeze(["mp", "sk", "pin"]),
  pin_unlock: Object.freeze(["pin"]),
  // Not typed, but it travels the same way: from the unlock window to the background, one way, in this one type.
  prf_unlock: Object.freeze(["prf_output"]),
  // The passkey chooser's verification step.
  passkey_verify: Object.freeze(["mp", "sk", "pin", "prf_output"]),
  // Ferret's edit form (the `edit` feature): a typed or generated password, a pasted one-time code, a card's number and
  // security code, from the popup to the background, one way.
  item_save: Object.freeze(["password", "totp_secret", "card_number", "card_code"]),
  totp_preview: Object.freeze(["totp_secret"]),
});

/**
 * Marks whose names look like a secret but carry none: a boolean or a host. The reply of `item_edit_open` says whether the
 * item has a password, a card number or a security code (never one of them) and the site of its passkey (a host, never the
 * passkey); the reply of `item_delete` says whether the item had a passkey. Each is allowed in exactly these replies to an
 * extension page, never in a request and never anywhere else.
 */
export const MARK_KEYS = Object.freeze({
  item_edit_open: Object.freeze(["has_password", "passkey_site", "has_card_number", "has_card_code"]),
  item_delete: Object.freeze(["has_passkey"]),
});

/**
 * The limits of Ferret's edit form, in characters (design document, section 10.11): what the user typed goes up within them,
 * and what the background sends down for editing too (an item with a stored value over them is not editable, `too_long`,
 * and is never clipped). `card` is each field of a card.
 */
export const EDIT_LIMITS = Object.freeze({ name: 512, email: 512, username: 512, password: 1024, url: 2048, totp: 2048, notes: 16_384, card: 64 });

/**
 * Why an item cannot be edited in the popup: it has a newer schema (`read_only`), is damaged, quarantined, blocked, in
 * conflict or missing on the server, is of a type the popup does not edit (`web_only`: an identity or another type), has a
 * stored value over EDIT_LIMITS (`too_long`), or someone else shared it with the user (`shared`, kept for sharing and
 * not used before it).
 */
export const EDIT_REASONS = Object.freeze(["read_only", "damaged", "quarantined", "blocked", "conflict", "missing", "web_only", "too_long", "shared"]);

/**
 * The reason of a refused fill when the frame of the form lies below a frame
 * whose document Ferret may not ask whether the form is shown (a frame of
 * another origin than the page, without its host permission). It differs from
 * `frame_hidden` ("hidden or covered") so the popup can say that Ferret could
 * not check, not that the frame is hidden.
 */
export const FRAME_UNCHECKED = "frame_unchecked";

const B64U = /^[A-Za-z0-9_-]+$/;

const ref = string({ min: 1, max: 64, pattern: ID });
const field = string({ max: 16, oneOf: ["username", "password", "totp"] });
const serverUrl = string({ min: 1, max: 300 });
const tabId = integer({ min: 0, max: 2_147_483_647 });
// Firefox numbers the frames below a tab from 17179869185 up (more than 2^32), so the bound is the largest safe integer.
const frameId = integer({ min: 0, max: Number.MAX_SAFE_INTEGER });

const okReply = object({ ok: boolean(), reason }, { optional: ["reason"] });
// A host name as the extension shows it (the core's `display_host`): the Unicode form, and the A-label next to it.
const host = string({ min: 1, max: 300 });
const displayHost = object({ a_label: host, unicode: host });
const email = string({ min: 1, max: 254 });
// The item types of the vault, as the core names them.
const itemType = string({ max: 16, oneOf: ["login", "note", "card", "identity", "other"] });
// One item as a page may see it: a name, a user name, marks, and a reference that is good only in the session of the
// page that got it. Never a password, a code or any other value of the item.
const handle = object(
  {
    ref,
    name: string({ max: 256 }),
    username: string({ max: 256 }),
    insecure: boolean(),
    favorite: boolean(),
    type: itemType,
    // The item has a web address that "Open the site" can open.
    site: boolean(),
    // The item holds a one-time code (a mark only: the row's copy menu offers the code; never the code itself).
    has_totp: boolean(),
    // The item has a one-time code and was filled in this tab a short while ago: the page may ask for the code next.
    next: boolean(),
    // A candidate of a page: the first frame it was matched in, and every frame it may be filled in (the top first).
    frame_id: frameId,
    frame_ids: array(frameId, { max: 4 }),
    // An item another account shares with the user: the e-mail of who shares it (from the contact book). Read only.
    shared_by: email,
  },
  { optional: ["username", "insecure", "favorite", "type", "site", "has_totp", "next", "frame_id", "frame_ids", "shared_by"] },
);
// A passkey the chooser or the popup lists for a sign-in: the item, its name, the passkey's user name and when it was made;
// `shared_by` for a passkey in an item another account shares with the user (the e-mail of who shares it, or "" when the
// contact book does not name them).
const pkCandidate = object(
  {
    item_id: string({ min: 32, max: 32, pattern: /^[0-9a-f]{32}$/ }),
    name: string({ max: 1024 }),
    user_name: string({ max: 1024 }),
    created: nullable(integer({ min: 0, max: 8_640_000_000_000_000 })),
    shared_by: string({ max: 254 }),
  },
  { optional: ["shared_by"] },
);
// A sharing code as the core makes it: six groups of five digits, single spaces between them.
const sharingCode = string({ min: 35, max: 35, pattern: /^[0-9]{5}( [0-9]{5}){5}$/ });
// ---------------------------------------------------------------- sharing (spec Fase 1 § 8.9 "The browser extension", § 10.1)

/**
 * A reference the background gives a page of the extension for sharing: a candidate of a comparison, a contact, a share
 * dialog, a share or a stop. 16 random bytes in lower-case hex, bound to the page session that got it, good for 15 minutes
 * (a stop's for 5), and void after a lock or when the session ends. A page never holds an account id, a share id or an item
 * id of sharing it could send back.
 */
export const SHARING_REF = /^[0-9a-f]{32}$/;
const sharingRef = string({ min: 32, max: 32, pattern: SHARING_REF });
/**
 * How a contact stands on this device: confirmed here (`here`), confirmed on another device (`elsewhere`: compare again here
 * to make it trusted), its key changed since it was confirmed (`changed`: compare all 30 digits again), the device's pin
 * refuses the book's keys (`refused`), or not a contact (`unknown`).
 */
export const CONTACT_STATES = Object.freeze(["here", "elsewhere", "changed", "refused", "unknown"]);
const contactState = string({ max: 16, oneOf: CONTACT_STATES });
/** What a look-up found: the same keys as the book (`verified`), other or newer keys (`changed`), or no contact yet (`unknown`). */
const lookupState = string({ max: 16, oneOf: ["unknown", "changed", "verified"] });
/** The name of an item as the share dialog and the list of shares show it. */
const sharedName = string({ max: 256 });

// A generation: a random name for a value that the background keeps for a while.
const generationId = string({ min: 1, max: 64, pattern: ID });
const count = integer({ min: 0, max: 1_000_000 });
// A restore epoch, as the sync protocol reads it (web/src/wire.mjs): any whole number up to 2^53 - 1.
const restoreEpoch = integer({ min: 0, max: Number.MAX_SAFE_INTEGER });
// One version of an item in conflict, as a page may see it.
const conflictSide = object(
  {
    deleted: boolean(),
    name: string({ max: 256 }),
    username: string({ max: 256 }),
    // When it was last changed, in milliseconds since 1970.
    modified: integer({ min: 0, max: 8_640_000_000_000_000 }),
    device: string({ max: 256 }),
  },
  { optional: ["name", "username", "modified", "device"] },
);

// An offer to save or update a password, as the popup may see it: a reference good only in the popup's session, the
// kind of form it came from, the host as the core shows it, the user name (editable on the card) and whether Ferret
// made the password. Never the password.
const offerId = string({ min: 32, max: 32, pattern: /^[0-9a-f]{32}$/ });
const itemId = string({ min: 32, max: 32, pattern: /^[0-9a-f]{32}$/ });
const revision = integer({ min: 1, max: 1_000_000_000 });
const offerMeta = object(
  {
    offer_id: offerId,
    kind: string({ max: 16, oneOf: ["login", "signup", "change", "reset"] }),
    host: displayHost,
    username: string({ max: 512 }),
    generated: boolean(),
    // The offer came from a private window ("Never" is then kept for this browser session only).
    incognito: boolean(),
  },
  { optional: ["username"] },
);
// What an offer means for the vault, from the core: save as new, update one item, choose among several, or nothing.
// Item ids, names, user names and hosts only; never a value of an item.
const classificationShape = {
  action: string({ max: 8, oneOf: ["save", "update", "choose", "none"] }),
  targets: array(object({ id: itemId, rev: revision, name: string({ max: 256 }), username: string({ max: 256 }), how: string({ max: 24 }) }), { max: 32 }),
  domain_only: array(object({ id: itemId, rev: revision, name: string({ max: 256 }), host: nullable(displayHost) }), { max: 32 }),
  reused: array(object({ name: string({ max: 256 }), host: nullable(displayHost) }), { max: 3 }),
  username_from: nullable(string({ max: 16, oneOf: ["typed", "page", "identifier", "fill"] })),
};
const classification = object(classificationShape);
// Which parts of a conflicting item differ between the two versions (the item's own fields by their labels). Names of
// what differs, never a value; a password or another hidden field is named only as "hidden".
const conflictDiff = object(
  { what: string({ max: 16, oneOf: ["name", "username", "urls", "folders", "favorite", "notes", "totp", "hidden", "field"] }), label: string({ max: 256 }) },
  { optional: ["label"] },
);

// ---------------------------------------------------------------- passkeys (the `passkeys` feature): what Ferret's own pages see

const pkText = string({ max: PASSKEY_LIMITS.text });

/**
 * The background's own name for a waiting request of a page: 16 random bytes as hex. It is what Ferret's chooser window has
 * in its address (`?r=`) and sends back; it is never the bridge's id, which the bridge of the page's frame chose and which
 * never leaves the background.
 */
const pkRequestRef = string({ min: 32, max: 32, pattern: /^[0-9a-f]{32}$/ });
/**
 * A waiting request as Ferret's chooser window may see it (the `passkeys` feature). `origin` is the calling frame's
 * origin as the browser gave it (never a value of the page); `rp_id` is the RP ID the page asked for, unchecked (null: the
 * origin's host): the checked one and the host to show come from the core (`passkey_site`). `rp_name`, `user_name` and
 * `user_display_name` are texts the page chose (create only; null for a get), raw: the window shows them only as the
 * site's, isolated and stripped of control characters. `credentials`: how many credentials the page listed
 * (`allowCredentials` of a get, `excludeCredentials` of a create). `expires_in`: milliseconds left (null: a conditional
 * request, which has no deadline). `foreign`: the page's top document found create or get changed by something else (text
 * only, never routing). `incognito`: the request comes from a private window.
 */
export const PASSKEY_REQUEST_VIEW = object({
  request_id: pkRequestRef,
  kind: string({ max: 8, oneOf: ["create", "get"] }),
  mediation: string({ max: 16, oneOf: ["optional", "required", "conditional"] }),
  origin: string({ min: 1, max: 300 }),
  rp_id: nullable(pkText),
  rp_name: nullable(pkText),
  user_name: nullable(pkText),
  user_display_name: nullable(pkText),
  user_verification: string({ max: 16, oneOf: ["required", "preferred", "discouraged"] }),
  credentials: integer({ min: 0, max: PASSKEY_LIMITS.list }),
  prf: boolean(),
  expires_in: nullable(integer({ min: 0, max: 600_000 })),
  foreign: boolean(),
  incognito: boolean(),
});
/** The site of a request as the core checked it (`passkey_site`): canonical forms (A-labels) and the forms for reading. */
/** The ways to verify for a passkey request, in the order the window offers them. */
const PK_WAYS = ["recent", "prf", "pin", "password"];
const pkWays = array(string({ max: 16, oneOf: PK_WAYS }), { max: 4 });
const pkSite = object({
  origin: string({ min: 1, max: 300 }),
  host_unicode: string({ min: 1, max: 300 }),
  rp_id: string({ min: 1, max: 300 }),
  rp_id_unicode: string({ min: 1, max: 300 }),
});

// ---------------------------------------------------------------- editing items (the `edit` feature): what the popup sees

// An edit reference and an Undo reference: a random name the background gives the popup session for one item, as a `ref`.
const editRef = ref;
const editReason = string({ max: 16, oneOf: EDIT_REASONS });
const editText = (/** @type {number} */ max) => string({ max });
// A value the user typed into a write-only field: never empty (an empty field is left out and keeps the stored one).
const typedSecret = (/** @type {number} */ max) => string({ min: 1, max });
const cardText = editText(EDIT_LIMITS.card);

/** Extension page to background. Each type has a request and a reply. */
export const UI_TYPES = defineTypes({
  state: {
    request: empty,
    reply: object(
      {
        state: string({ max: 16, oneOf: ["signed_out", "locked", "unlocked"] }),
        server: serverUrl,
        host,
        host_a_label: host,
        account: email,
        lock_at: integer({ min: 0, max: 8_640_000_000_000_000 }),
      },
      { optional: ["server", "host", "host_a_label", "account", "lock_at"] },
    ),
  },
  // The address a user typed on the sign-in page, checked and shown before anything is sent to it.
  server_check: {
    request: object({ server: serverUrl }),
    reply: object(
      { ok: boolean(), reason, server: serverUrl, host, host_a_label: host },
      { optional: ["reason", "server", "host", "host_a_label"] },
    ),
  },
  lock: { request: empty, reply: okReply },
  sign_in: {
    request: object(
      {
        server: serverUrl,
        email,
        mp: string({ min: 1, max: 1024 }),
        sk: string({ min: 1, max: 128 }),
        // The answer to "does this account have a secret key?" when no code is typed: only false (it has none)
        // means anything; "yes" is answered by `sk`, and true without `sk` leaves the question open.
        sk_bit: boolean(),
        // Whether this device keeps the secret key (sealed) after the sign-in; left out: it does.
        remember_sk: boolean(),
        qr_text: string({ min: 1, max: 2048 }),
      },
      { optional: ["sk", "sk_bit", "remember_sk", "qr_text"] },
    ),
    // Only the account's e-mail and the server: never anything the user typed.
    reply: object(
      { ok: boolean(), reason, account_email: email, server: serverUrl },
      { optional: ["reason", "account_email", "server"] },
    ),
  },
  unlock: {
    request: object({ mp: string({ min: 1, max: 1024 }), sk: string({ min: 1, max: 128 }) }, { optional: ["sk"] }),
    reply: okReply,
  },
  // "Never on this site", from Ferret's chooser window for a page's passkey request (the `passkeys` feature): the background keeps
  // the request's RP ID on the never list (in memory only for a private window) and hands the page's call to the browser. The
  // request is named by the id the window has in its address; the host is the background's, never the window's.
  passkey_never: {
    request: object({ request_id: pkRequestRef }),
    reply: okReply,
  },
  // The passkey provider's settings, from the settings page (the `passkeys` feature): `enable` follows the page's own request for the
  // permission for https pages (the background checks it again), `pending` marks that the switch is about to ask for it, `never_remove`
  // takes one RP ID off the "never" list and `never_clear` empties it, `recent_unlock` is "Count an unlock in the last 5 minutes as
  // verification". A request with none of them only reads. The reply is what is true now.
  passkey_settings: {
    request: object(
      { enable: boolean(), pending: boolean(), never_remove: host, never_clear: boolean(), recent_unlock: boolean() },
      { optional: ["enable", "pending", "never_remove", "never_clear", "recent_unlock"] },
    ),
    reply: object(
      {
        ok: boolean(),
        reason,
        on: boolean(),
        permission: boolean(),
        signed_in: boolean(),
        never: array(host, { max: 500 }),
        recent_unlock: boolean(),
      },
      { optional: ["reason"] },
    ),
  },
  // The PIN (design document, sections 7.2 and 7.6). `unlock_policy`: the administrator's rule as this device last saw
  // it, and what this device has of a PIN (whether one is set, where it is kept, the attempts left, the wait, whether
  // it works without the server now). It needs no key and works while the vault is locked. Nothing in it tells the
  // length or the kind of the PIN. The object is `pin_state` and not `pin`: `pin` is a forbidden name, and the only
  // two places that may carry it are the requests of `pin_set` and `pin_unlock`.
  unlock_policy: {
    request: empty,
    reply: object({
      pin_state: object(
        {
          allowed: boolean(),
          after_restart: boolean(),
          min_length: integer({ min: 4, max: 64 }),
          set: boolean(),
          location: string({ max: 8, oneOf: ["disk", "session"] }),
          failures_left: integer({ min: 0, max: 5 }),
          wait_ms: integer({ min: 0, max: 3_600_000 }),
          offline_ok: boolean(),
        },
        { optional: ["location"] },
      ),
      prf: object({ enabled: boolean() }),
    }),
  },
  // Sets (or changes) the PIN: needs the open vault, the network and the master password again (and the secret key
  // when this device does not keep it): `mp` and `sk` as in `unlock`. `acknowledged`: the user ticked "I understand"
  // under the warning (required for `disk`). The PIN, the password and the secret key go to the background and nowhere else.
  pin_set: {
    request: object(
      {
        mp: string({ min: 1, max: 1024 }),
        sk: string({ min: 1, max: 128 }),
        pin: string({ min: 1, max: 256 }),
        location: string({ max: 8, oneOf: ["disk", "session"] }),
        acknowledged: boolean(),
      },
      { optional: ["sk"] },
    ),
    reply: okReply,
  },
  // Opens the vault with the PIN. A wrong PIN says how many attempts are left and how long to wait for the next.
  pin_unlock: {
    request: object({ pin: string({ min: 1, max: 256 }) }),
    reply: object(
      {
        ok: boolean(),
        reason,
        account_email: email,
        server: serverUrl,
        left: integer({ min: 0, max: 5 }),
        wait_ms: integer({ min: 0, max: 3_600_000 }),
      },
      { optional: ["reason", "account_email", "server", "left", "wait_ms"] },
    ),
  },
  // Turns the PIN off: the record is deleted. It needs no password.
  pin_off: { request: empty, reply: okReply },
  // Unlocking with a passkey (design document, sections 7.2 and 7.3), only from the extension's own unlock window.
  // `prf_options`: what the window needs for its one WebAuthn call, read from the server now (never kept): the host the
  // passkeys belong to (the vault's exact host) and, for each passkey, its credential id and salt (base64url). It needs the
  // network and live tokens. `prf_unlock`: the credential that answered and the 32 bytes it gave for its salt (base64url);
  // the background opens the vault with them or says why not. Neither answer carries a key or a text of the core.
  prf_options: {
    request: empty,
    reply: object(
      {
        ok: boolean(),
        reason,
        rp_id: string({ min: 1, max: 253 }),
        credentials: array(object({ id: string({ min: 1, max: 1024, pattern: B64U }), salt: string({ min: 43, max: 43, pattern: B64U }) }), { max: 16 }),
      },
      { optional: ["reason", "rp_id", "credentials"] },
    ),
  },
  // `prf_window`: opens the unlock window (or brings the open one to the front); the popup asks for it, because a popup that
  // makes the call itself closes when the system's dialog takes the focus. It carries nothing and the answer says only whether
  // the window could be opened.
  prf_window: { request: empty, reply: okReply },
  prf_unlock: {
    request: object({ credential_id: string({ min: 1, max: 1024, pattern: B64U }), prf_output: string({ min: 43, max: 43, pattern: B64U }) }),
    reply: object({ ok: boolean(), reason, account_email: email, server: serverUrl }, { optional: ["reason", "account_email", "server"] }),
  },
  // Ferret's chooser window for a page's passkey request (the `passkeys` feature), only from that window
  // (`pages/passkey.html?r=<request_id>`). The first window session that asks for a request owns it; any other gets
  // `gone`, as for a request that has ended. `passkey_pending`: the request as the window may show it (works while the vault
  // is locked). `passkey_site`: the site as the core checked it (needs the open vault); an RP ID the page may not use ends
  // the request with SecurityError (`reason: "security_error"`). `passkey_cancel`: the user cancelled (the page gets
  // NotAllowedError, the same as for no match). `passkey_browser`: the browser answers instead, with the page's own options.
  passkey_pending: {
    request: object({ request_id: pkRequestRef }),
    reply: object({ ok: boolean(), reason, request: PASSKEY_REQUEST_VIEW }, { optional: ["reason", "request"] }),
  },
  passkey_site: {
    request: object({ request_id: pkRequestRef }),
    reply: object({ ok: boolean(), reason, site: pkSite }, { optional: ["reason", "site"] }),
  },
  passkey_cancel: { request: object({ request_id: pkRequestRef }), reply: okReply },
  passkey_browser: { request: object({ request_id: pkRequestRef }), reply: okReply },
  // What the vault has for a create request (the window's choices; needs the open vault): the items a new passkey can be added
  // to (`same_user`: its user name is the page's), the item that already holds a passkey for the same RP ID and user handle, and
  // the folders, each named by a reference good for this request only. Names are the vault's, as stored: the window cleans them.
  passkey_create_options: {
    request: object({ request_id: pkRequestRef }),
    reply: object(
      {
        ok: boolean(),
        reason,
        targets: array(object({ item_id: pkRequestRef, name: string({ max: 4096 }), user_name: string({ max: 4096 }), same_user: boolean() }), { max: 200 }),
        existing: nullable(object({ item_id: pkRequestRef, name: string({ max: 4096 }) })),
        folders: array(object({ id: pkRequestRef, name: string({ max: 4096 }) }), { max: 500 }),
        recent: boolean(),
        methods: pkWays,
      },
      { optional: ["reason", "targets", "existing", "folders", "recent", "methods"] },
    ),
  },
  // The person's choice in the window: for a create request a new item (`name`, `folder_id` from passkey_create_options) or an
  // item to add to (`item_id`); for a get request a passkey of the vault (`item_id`). Nothing about presence or verification: the
  // click in this window is the background's evidence of presence, and verification is its own mark for the request.
  // From Ferret's popup (a get only), for the tab's conditional request: `tab_id` with the `request_id` and `origin` the popup listed
  // (from the popup page only; the broker answers `gone` when the tab's request is another one now).
  passkey_choose: {
    request: object(
      {
        request_id: pkRequestRef,
        tab_id: tabId,
        kind: string({ max: 8, oneOf: ["create", "get"] }),
        mode: string({ max: 8, oneOf: ["new", "attach"] }),
        name: string({ min: 1, max: 800 }),
        folder_id: pkRequestRef,
        item_id: pkRequestRef,
        origin: string({ min: 1, max: 300 }),
      },
      { optional: ["request_id", "tab_id", "mode", "name", "folder_id", "item_id", "origin"] },
    ),
    reply: okReply,
  },
  // A get in the window: the passkeys the core says may answer, the ways to verify now (in order), whether the server answers.
  passkey_candidates: {
    request: object({ request_id: pkRequestRef }),
    reply: object(
      {
        ok: boolean(),
        reason,
        candidates: array(pkCandidate, { max: 200 }),
        recent: boolean(),
        methods: pkWays,
        online: boolean(),
      },
      { optional: ["reason", "candidates", "recent", "methods", "online"] },
    ),
  },
  // The verification step (request only, never a reply): of the chooser window of the request, or of Ferret's popup for the tab's
  // conditional request (`tab_id` with the `request_id` and `origin` it listed; the PIN or the master password only: a passkey needs
  // the window).
  passkey_verify: {
    request: object(
      {
        request_id: pkRequestRef,
        tab_id: tabId,
        method: string({ max: 16, oneOf: PK_WAYS }),
        pin: string({ min: 1, max: 256 }),
        mp: string({ min: 1, max: 1024 }),
        sk: string({ min: 1, max: 128 }),
        credential_id: string({ min: 1, max: 1024, pattern: B64U }),
        prf_output: string({ min: 43, max: 43, pattern: B64U }),
        origin: string({ min: 1, max: 300 }),
      },
      { optional: ["request_id", "tab_id", "pin", "mp", "sk", "credential_id", "prf_output", "origin"] },
    ),
    reply: object(
      { ok: boolean(), reason, left: integer({ min: 0, max: 5 }), wait_ms: integer({ min: 0, max: 3_600_000 }) },
      { optional: ["reason", "left", "wait_ms"] },
    ),
  },
  // Ferret's popup for the tab it is about (the `passkeys` feature; from the popup page only). `passkey_tab` works locked: a modal
  // request that waits without a window (the card: the calling frame's origin from the browser, and the kind), whether a conditional
  // request waits for the popup's list, `again`: a one-time pass of "use the browser" that waits for a click on the page (its kind), and the
  // foreign mark (text only). `passkey_tab_list` (open vault): the passkeys for the tab, `pick` for a conditional request (a button
  // each), `info` without one (no button), `none` when Ferret does not answer there; `host` is the RP ID as the core reads it.
  // `passkey_tab_open`: the popup's click opens Ferret's window for the waiting request (`waiting`) or for the conditional one
  // (`conditional`: Windows Hello, which the popup cannot ask for). The list goes to the popup and nowhere else.
  passkey_tab: {
    request: object({ tab_id: tabId }),
    reply: object(
      {
        ok: boolean(),
        reason,
        waiting: nullable(object({ origin: string({ min: 1, max: 300 }), kind: string({ max: 8, oneOf: ["create", "get"] }) })),
        conditional: boolean(),
        request: nullable(object({ request_id: pkRequestRef, origin: string({ min: 1, max: 300 }) })),
        again: nullable(string({ max: 8, oneOf: ["create", "get"] })),
        foreign: boolean(),
      },
      { optional: ["reason", "waiting", "conditional", "request", "again", "foreign"] },
    ),
  },
  passkey_tab_list: {
    request: object({ tab_id: tabId }),
    reply: object(
      {
        ok: boolean(),
        reason,
        mode: string({ max: 8, oneOf: ["none", "pick", "info"] }),
        request_id: pkRequestRef,
        origin: string({ min: 1, max: 300 }),
        host: string({ max: 300 }),
        candidates: array(pkCandidate, { max: 200 }),
        recent: boolean(),
        methods: pkWays,
        online: boolean(),
      },
      { optional: ["reason", "mode", "request_id", "origin", "host", "candidates", "recent", "methods", "online"] },
    ),
  },
  passkey_tab_open: {
    request: object({ tab_id: tabId, which: string({ max: 16, oneOf: ["waiting", "conditional"] }) }),
    reply: okReply,
  },
  // The items a tab is offered, each once, with a reference good for filling it in this popup session only (all of
  // the tab's fillable frames, or only the one `frame_id` names: the menu's frame). The host is the core's
  // `display_host` of the page, missing when the tab shows no web page; `insecure` marks a plain `http` page; `grant`
  // lists the frames of the same site that some item matches and that are offered nothing until their host
  // permission is granted. `automatic` (here and in `search`): a read the page made by itself (after the sync changed
  // something), not an action of the user, so it does not move the auto-lock's deadline. The lock is still checked.
  candidates: {
    request: object({ tab_id: tabId, frame_id: frameId, automatic: boolean() }, { optional: ["frame_id", "automatic"] }),
    reply: object(
      {
        handles: array(handle, { max: 100 }),
        host: displayHost,
        insecure: boolean(),
        grant: array(object({ origin, host: displayHost }), { max: 32 }),
      },
      { optional: ["host"] },
    ),
  },
  // The origin the grant tab was opened for, checked by the core: an `https` origin, its host and the permission.
  grant_check: {
    request: object({ origin }),
    reply: object(
      { ok: boolean(), reason, origin, host: displayHost, pattern: string({ min: 1, max: 320 }) },
      { optional: ["reason", "origin", "host", "pattern"] },
    ),
  },
  // A search finds anything in the vault. Its handles are for copying only: "Fill" takes a handle of `candidates`.
  // `favorites` keeps the favourites only and `type` one item type; `offset` pages through a long answer, and `total`
  // says how many items match in all.
  search: {
    request: object(
      { query: string({ max: 256 }), favorites: boolean(), type: itemType, offset: integer({ min: 0, max: 1_000_000 }), automatic: boolean() },
      { optional: ["favorites", "type", "offset", "automatic"] },
    ),
    reply: object({ handles: array(handle, { max: 100 }), total: integer({ min: 0, max: 1_000_000 }) }),
  },
  // "Fill" with a reference of `candidates`. Without `frame_id` the background fills the first of the reference's frames
  // that has a sign-in form; with it (the menu's frame) only that frame.
  // `only: "totp"` fills the one-time code field alone (the frame is the first one that has such a field).
  fill: {
    request: object({ ref, tab_id: tabId, frame_id: frameId, only: string({ max: 16, oneOf: ["totp"] }) }, { optional: ["frame_id", "only"] }),
    reply: okReply,
  },
  copy: {
    request: object({ ref, field }),
    reply: okReply,
  },
  // What the popup shows of one item: the name, the user name, the addresses and which values can be copied. A
  // password or a code is never part of it. `editable` (the `edit` feature; absent without it): the popup may offer
  // "Edit", and `edit_reason` says why not when it may not.
  item: {
    request: object({ ref }),
    reply: object(
      {
        ok: boolean(),
        reason,
        name: string({ max: 256 }),
        username: string({ max: 256 }),
        type: itemType,
        favorite: boolean(),
        urls: array(string({ max: 2048 }), { max: 16 }),
        copyable: array(field, { max: 3 }),
        editable: boolean(),
        edit_reason: editReason,
        // An item another account shares with the user: who shares it (the e-mail of the contact book).
        shared_by: email,
        // Sharing: the popup may offer "Share" (an own item the gate of the edit form lets through, with sharing running), and
        // how many people the user shares it with now ("Shared with N", from the outgoing list; never a `shared` mark).
        shareable: boolean(),
        shared_out: integer({ min: 0, max: 10 }),
        // A key that changed, both ways (spec Fase 1 § 8.9 "on the item"): on an own item, the people it is shared with whose key
        // changed, whose keys this device refuses, or who are no longer contacts (`unverified`); on an item shared with the
        // user, the person who shares it, and `kept` when the item shows its last good copy (what the server shows now did not
        // check out).
        key_warnings: array(object({ email, why: string({ max: 10, oneOf: ["changed", "refused", "unverified", "kept"] }) }), { max: 10 }),
      },
      { optional: ["reason", "name", "username", "type", "favorite", "urls", "copyable", "editable", "edit_reason", "shared_by", "shareable", "shared_out", "key_warnings"] },
    ),
  },
  // Editing in the popup (the `edit` feature; design document, section 10.11), from a top-level extension page only.
  // `item_edit_open`: Edit on an item the page holds a reference of (`fill` or `copy`); the answer is an `edit_id` for this
  // page session, bound to the item and the revision it was opened at, and what the form shows: the name, e-mail, user name
  // and first address, a note's text and a login's notes, a card's holder, brand and expiry, and marks for what is stored
  // and never sent (a password, a one-time code, a passkey and its site, a card number, a security code).
  item_edit_open: {
    request: object({ ref }),
    reply: object(
      {
        ok: boolean(),
        reason,
        edit_id: editRef,
        type: itemType,
        name: editText(EDIT_LIMITS.name),
        username: editText(EDIT_LIMITS.username),
        email: editText(EDIT_LIMITS.email),
        url: editText(EDIT_LIMITS.url),
        notes: editText(EDIT_LIMITS.notes),
        card_holder: cardText,
        card_brand: cardText,
        card_exp_month: cardText,
        card_exp_year: cardText,
        has_password: boolean(),
        has_totp: boolean(),
        has_card_number: boolean(),
        has_card_code: boolean(),
        passkey_site: host,
        editable: boolean(),
        edit_reason: editReason,
      },
      {
        optional: [
          "reason", "edit_id", "type", "name", "username", "email", "url", "notes", "card_holder", "card_brand", "card_exp_month", "card_exp_year",
          "has_password", "has_totp", "has_card_number", "has_card_code", "passkey_site", "editable", "edit_reason",
        ],
      },
    ),
  },
  // "Save" in the form: with `edit_id` the item opened for editing, without it a new item (a login, a note or a card). Only
  // what the form shows and the user changed is sent; an empty password, one-time code, card number or security code
  // field is left out and keeps the stored one. `remove_totp`: "Remove code". `ref`: a reference to the saved item for
  // this page session.
  item_save: {
    request: object(
      {
        edit_id: editRef,
        type: string({ max: 8, oneOf: ["login", "note", "card"] }),
        name: editText(EDIT_LIMITS.name),
        username: editText(EDIT_LIMITS.username),
        email: editText(EDIT_LIMITS.email),
        password: typedSecret(EDIT_LIMITS.password),
        url: editText(EDIT_LIMITS.url),
        totp_secret: typedSecret(EDIT_LIMITS.totp),
        remove_totp: boolean(),
        notes: editText(EDIT_LIMITS.notes),
        card_holder: cardText,
        card_brand: cardText,
        card_number: typedSecret(EDIT_LIMITS.card),
        card_exp_month: cardText,
        card_exp_year: cardText,
        card_code: typedSecret(EDIT_LIMITS.card),
      },
      {
        optional: [
          "edit_id", "username", "email", "password", "url", "totp_secret", "remove_totp", "notes",
          "card_holder", "card_brand", "card_number", "card_exp_month", "card_exp_year", "card_code",
        ],
      },
    ),
    reply: object({ ok: boolean(), reason, pending: boolean(), ref }, { optional: ["reason", "pending", "ref"] }),
  },
  // What a new login is filled in with from the tab the popup is about: the background reads the top frame's address
  // itself; the name is the host without `www.`, the address the origin (http and https only), `host` the host to show.
  item_new_prefill: {
    request: object({ tab_id: tabId }),
    reply: object(
      { ok: boolean(), reason, name: editText(EDIT_LIMITS.name), url: editText(EDIT_LIMITS.url), host },
      { optional: ["reason", "name", "url", "host"] },
    ),
  },
  // "Move to trash" in the form: the answer has an `undo_id` for this page session, and says whether the item had a passkey.
  item_delete: {
    request: object({ edit_id: editRef }),
    reply: object(
      { ok: boolean(), reason, undo_id: editRef, pending: boolean(), has_passkey: boolean() },
      { optional: ["reason", "undo_id", "pending", "has_passkey"] },
    ),
  },
  // "Undo" on the line after a deletion (`reason`: `undo_offline`, `not_in_trash`, `vault_locked`, …).
  item_undo: { request: object({ undo_id: editRef }), reply: okReply },
  // The preview of a pasted one-time code: the text and the item's name (the label of a bare secret) go up; the facts of
  // the code and the code itself come down, never the secret. `own_host`: the issuer or the label names the host of the
  // signed-in Ferret server.
  totp_preview: {
    request: object({ totp_secret: typedSecret(EDIT_LIMITS.totp), name: editText(EDIT_LIMITS.name) }),
    reply: object(
      {
        ok: boolean(),
        reason,
        issuer: string({ max: 512 }),
        label: string({ max: 512 }),
        digits: integer({ min: 6, max: 8 }),
        period: integer({ min: 1, max: 120 }),
        algorithm: string({ max: 8, oneOf: ["SHA1", "SHA256", "SHA512"] }),
        code: string({ min: 6, max: 8, pattern: /^[0-9]{6,8}$/ }),
        seconds_left: integer({ min: 0, max: 120 }),
        own_host: boolean(),
      },
      { optional: ["reason", "issuer", "label", "digits", "period", "algorithm", "code", "seconds_left", "own_host"] },
    ),
  },
  // The current one-time code of an item and the seconds it still holds, made in the core from the device's clock, for the
  // popup to show. `automatic`: the open popup asks again at the end of a period, which is not the user's activity.
  item_code: {
    request: object({ ref, automatic: boolean() }, { optional: ["automatic"] }),
    reply: object(
      { ok: boolean(), reason, code: string({ min: 6, max: 10, pattern: /^[0-9]{6,10}$/ }), seconds_left: integer({ min: 0, max: 3600 }) },
      { optional: ["reason", "code", "seconds_left"] },
    ),
  },
  // "Open the site": the background opens the item's first web address in a new tab.
  open_site: {
    request: object({ ref }),
    reply: okReply,
  },
  // What the sync shows in the popup: codes only (the state, a stop, the warnings, why the device's tokens ended), never
  // an item or a name.
  sync_state: {
    request: empty,
    reply: object(
      {
        running: boolean(),
        status: reason,
        live: string({ max: 16, oneOf: ["connecting", "live", "fallback", "offline", "unauthorized"] }),
        halted: reason,
        warnings: array(reason, { max: 16 }),
        ended: string({ max: 16, oneOf: ["token_reused"] }),
        // How many items have a change that waits to be sent, a change the server refused, or a conflict.
        pending: count,
        blocked: count,
        conflicts: count,
      },
      { optional: ["status", "halted", "ended", "pending", "blocked", "conflicts"] },
    ),
  },
  // "Try again" after a stop of the sync.
  sync_retry: { request: empty, reply: okReply },
  // The Sharing page of the settings (read only): the own sharing code, null while the user keys are not open
  // (`own_state` says why: `waiting` for them, `no_sharing_keys` when the account has none this device may open yet,
  // `user_keys_older` when the device's pin refuses what the server shows, `none` without sharing), and each contact's
  // e-mail, code and how it stands on this device (`here`: confirmed on this device; `elsewhere`: confirmed on another
  // device; `changed`: the key of a person who shares with the user changed, compare again; `refused`: the pin refuses the
  // book's keys). Codes and e-mails only, made by this extension's core: never a key.
  sharing_codes: {
    request: empty,
    reply: object(
      {
        ok: boolean(),
        reason,
        own: nullable(sharingCode),
        own_state: string({ max: 16, oneOf: ["open", "waiting", "no_sharing_keys", "user_keys_older", "none"] }),
        contacts: array(object({ email, sharing_code: sharingCode, state: string({ max: 16, oneOf: ["here", "elsewhere", "changed", "refused"] }) }), { max: 100 }),
      },
      { optional: ["reason", "own", "own_state", "contacts"] },
    ),
  },
  // ---------------------------------------------------------------- sharing (spec Fase 1 § 8.9 "The browser extension")
  // From a top-level page of the extension only, with the vault open. Up go an e-mail the user typed, a verdict and
  // references; down go finished codes, e-mails, states, counts, item names and references. Never a key, a seal, a
  // signature, an account id, a share id or an item id.
  //
  // "Add contact": the account of exactly this e-mail, and the code of the keys the server shows for it, as this
  // extension's core computes it. `candidate_id` names it for `sharing_confirm`; `here` says the book's keys were
  // confirmed on this device (a contact confirmed elsewhere is compared again here to be trusted here).
  sharing_lookup: {
    request: object({ email }),
    reply: object(
      { ok: boolean(), reason, candidate_id: sharingRef, email, sharing_code: sharingCode, state: lookupState, here: boolean(), contact_id: sharingRef },
      { optional: ["reason", "candidate_id", "email", "sharing_code", "state", "here", "contact_id"] },
    ),
  },
  // "Waiting for you": the people whose shares wait because they are not confirmed (or their key changed), and how many items
  // wait. No code yet: listing them makes nothing in the core. `sender_ref` names a person for `sharing_compare`.
  sharing_waiting: {
    request: object({ automatic: boolean() }, { optional: ["automatic"] }),
    reply: object(
      {
        ok: boolean(),
        reason,
        senders: array(object({ sender_ref: sharingRef, email, state: string({ max: 16, oneOf: ["unknown", "changed"] }), items: count }), { max: 100 }),
      },
      { optional: ["reason", "senders"] },
    ),
  },
  // "Confirm" on a waiting person: the comparison opens, with the code of the keys their shares are signed with (as
  // `sharing_lookup` answers for an e-mail).
  sharing_compare: {
    request: object({ sender_ref: sharingRef }),
    reply: object(
      { ok: boolean(), reason, candidate_id: sharingRef, email, sharing_code: sharingCode, state: lookupState, here: boolean() },
      { optional: ["reason", "candidate_id", "email", "sharing_code", "state", "here"] },
    ),
  },
  // The comparison's answer: "All 30 digits match" (`match`: confirmed and uploaded) or "They don't match" (`no_match`:
  // nothing is stored, and the candidate is gone). `added`: the contact is in the book now.
  sharing_confirm: {
    request: object({ candidate_id: sharingRef, verdict: string({ max: 8, oneOf: ["match", "no_match"] }) }),
    reply: object({ ok: boolean(), reason, added: boolean() }, { optional: ["reason", "added"] }),
  },
  // "Share" on an own item the page holds a reference of (`ref` of `item`, `fill` or a search): a dialog for it, with the
  // people it is shared with now (at most 10) and the contacts it can be shared with (at most 100).
  share_open: {
    request: object({ ref }),
    reply: object(
      {
        ok: boolean(),
        reason,
        edit_reason: editReason,
        dialog_id: sharingRef,
        name: sharedName,
        recipients: array(object({ share_ref: sharingRef, email, state: contactState, paused: boolean() }), { max: 10 }),
        contacts: array(object({ contact_id: sharingRef, email, state: contactState }), { max: 100 }),
      },
      { optional: ["reason", "edit_reason", "dialog_id", "name", "recipients", "contacts"] },
    ),
  },
  // "Share" in the dialog, with one confirmed contact. The answer lists the people the item is shared with now.
  share_create: {
    request: object({ dialog_id: sharingRef, contact_id: sharingRef }),
    reply: object(
      { ok: boolean(), reason, recipients: array(object({ share_ref: sharingRef, email, state: contactState, paused: boolean() }), { max: 10 }) },
      { optional: ["reason", "recipients"] },
    ),
  },
  // "You share": per item and person (at most 1 000), with "Stop sharing" and, for a paused share, "Continue sharing".
  share_outgoing: {
    request: object({ automatic: boolean() }, { optional: ["automatic"] }),
    reply: object(
      {
        ok: boolean(),
        reason,
        shares: array(object({ share_ref: sharingRef, item_name: sharedName, email, state: contactState, paused: boolean() }), { max: 1000 }),
      },
      { optional: ["reason", "shares"] },
    ),
  },
  // What "Stop sharing" would do, before the user says yes: the people it stops for, and the others whose share ends too
  // because their key changed or they are not confirmed (a stop never waits for them). `stop_id` names the stop.
  share_stop_preview: {
    request: object({ share_refs: array(sharingRef, { min: 1, max: 10 }) }),
    reply: object(
      {
        ok: boolean(),
        reason,
        stop_id: sharingRef,
        name: sharedName,
        stopping: array(email, { max: 10 }),
        also_ends: array(object({ email, why: string({ max: 16, oneOf: ["key_changed", "unverified"] }) }), { max: 10 }),
      },
      { optional: ["reason", "stop_id", "name", "stopping", "also_ends"] },
    ),
  },
  // "Stop sharing", once: `ended` names everyone whose share ended. `offer_change`: offer "Change password now" (the item
  // holds a password the people have seen); `edit_ref` then names the item for the edit form of this page session (absent
  // in a build without editing in the popup: the page links to the web vault instead).
  share_stop: {
    request: object({ stop_id: sharingRef }),
    reply: object(
      { ok: boolean(), reason, ended: array(email, { max: 10 }), offer_change: boolean(), edit_ref: ref },
      { optional: ["reason", "ended", "offer_change", "edit_ref"] },
    ),
  },
  // "Continue sharing" a share a restore paused (the item is re-keyed in the same request).
  share_resume: {
    request: object({ share_ref: sharingRef }),
    reply: okReply,
  },
  // What the Sharing page shows besides the codes: the contacts of the book with a reference each (for
  // "Remove"), their codes and states; the items whose "Keep mine" or restore waits for the sharing keys (by name; an item
  // no longer in the vault has none); and the shares a re-key of the sharer's side ended (a rotation, an accepted restore),
  // named until the user dismisses them. It reads what this device holds, and sends nothing.
  sharing_overview: {
    request: object({ automatic: boolean() }, { optional: ["automatic"] }),
    reply: object(
      {
        ok: boolean(),
        reason,
        contacts: array(object({ contact_id: sharingRef, email, sharing_code: sharingCode, state: contactState }), { max: 100 }),
        held: array(sharedName, { max: 100 }),
        ended: array(object({ ended_ref: sharingRef, item_name: sharedName, email, unknown: boolean() }, { optional: ["unknown"] }), { max: 100 }),
        // Which unlock this was read in: a page that drew from another one draws again (its references are void).
        unlock: count,
        // The server showed an older contact book than this device has seen: it was refused (an attack warning), and the newer
        // one stays in use.
        book_older: boolean(),
        // The book the server holds does not open on this device (never taken as an empty one).
        book_unreadable: boolean(),
        // An item the server lists with more than 10 shares was left as it is.
        overfull: boolean(),
        // The sync took a restore of the server by itself: the page asks the user to accept this epoch for sharing.
        restore_offer: restoreEpoch,
        // The device's record of sharing is full: the people who use the most room on it (each with "Remove").
        record_full: boolean(),
        room_most: array(object({ contact_id: sharingRef, email }), { max: 3 }),
        // The contacts whose room on this device is spent on shares that are all still shared: their new shares wait.
        crowded: array(object({ contact_id: sharingRef, email }), { max: 100 }),
      },
      { optional: ["reason", "contacts", "held", "ended", "unlock", "book_older", "book_unreadable", "overfull", "restore_offer", "record_full", "room_most", "crowded"] },
    ),
  },
  // "Remove" on a contact: the book without the person, uploaded (no share ends by it; their shares wait for a new
  // comparison). After a removal, keys of the person older than the ones the book held are compared like any others.
  sharing_remove: {
    // `free_room`: the user's removal to make room (the notes of a contact out of room and of a full record), which also lets
    // the floors of the person's shares go; an ordinary removal keeps them.
    request: object({ contact_id: sharingRef, free_room: boolean() }, { optional: ["free_room"] }),
    reply: okReply,
  },
  // "Dismiss" on the note of a share a re-key ended.
  sharing_dismiss: {
    request: object({ ended_ref: sharingRef }),
    reply: okReply,
  },
  // "Accept the restored state" on the Sharing page: the user accepts, for sharing, a restore of the server the sync took by
  // itself (nothing of the user's own vault was older), for the epoch the page showed; `offer_changed` when that is not the one
  // offered now (none, or a newer one: the page reads the overview again).
  sharing_accept_restore: {
    request: object({ epoch: restoreEpoch }),
    reply: okReply,
  },
  // "Replace my sharing keys" (asked first on the page): new keys, and every shared item re-keyed under them; `ended` names the
  // e-mails of the shares that could not be sealed to again.
  sharing_rotate: {
    request: empty,
    reply: object({ ok: boolean(), reason, ended: array(email, { max: 100 }) }, { optional: ["reason", "ended"] }),
  },
  // What accepting the older state of a restored server would do: how many of this device's newer changes would be sent,
  // how many items would become conflicts, and whether the server's unlock methods are older. Nothing is done.
  sync_older_preview: {
    request: empty,
    reply: object(
      { ok: boolean(), reason, reupload: count, conflicts: count, manifest_older: boolean() },
      { optional: ["reason", "reupload", "conflicts", "manifest_older"] },
    ),
  },
  // "Accept the older state", once the user has typed the word (`confirmed`). The counts of what was done; the items
  // that could not be opened are counted, never named.
  sync_accept_older: {
    request: object({ confirmed: boolean() }),
    reply: object(
      { ok: boolean(), reason, reuploaded: count, conflicts: count, manifest_older: boolean(), unreadable: count },
      { optional: ["reason", "reuploaded", "conflicts", "manifest_older", "unreadable"] },
    ),
  },
  // What "Forget this server" would lose, for its question: the changes not yet sent, and whether another address of the
  // server keeps the same account (then they and the saved items stay, for that address).
  forget_preview: {
    request: object({ server: serverUrl }),
    reply: object({ ok: boolean(), reason, pending: count, shared: boolean() }, { optional: ["reason", "pending", "shared"] }),
  },
  // "Forget this server": `server` is the one the page showed; another stored one is not forgotten. `expect_pending` is
  // the count of unsent changes the page's question named: when more wait now, nothing is forgotten (`changed`).
  forget_server: { request: object({ server: serverUrl, expect_pending: count }, { optional: ["expect_pending"] }), reply: okReply },
  // The items whose change waits to be sent, was refused (`reason`: the server's code), or is in conflict, conflicts
  // first, each with a reference good only in this page's session. Names and user names only.
  sync_items: {
    request: empty,
    reply: object({
      items: array(
        object(
          { ref, name: string({ max: 256 }), username: string({ max: 256 }), state: string({ max: 16, oneOf: ["conflict", "blocked", "pending"] }), reason },
          { optional: ["username", "reason"] },
        ),
        { max: 40 },
      ),
      total: count,
    }),
  },
  // The two versions of an item in conflict: for each, its name, user name, when and on which device it was changed, or
  // that it is a deletion. Never a password or another value of the item.
  item_conflict: {
    request: object({ ref }),
    reply: object(
      { ok: boolean(), reason, mine: conflictSide, theirs: conflictSide, differs: array(conflictDiff, { max: 40 }) },
      { optional: ["reason", "mine", "theirs", "differs"] },
    ),
  },
  // "Keep mine" or "Keep the server's", against the versions `item_conflict` showed this page last.
  item_resolve: {
    request: object({ ref, choice: string({ max: 8, oneOf: ["mine", "theirs"] }) }),
    reply: okReply,
  },
  // "Discard the draft" of an item whose change the server refused.
  item_discard: { request: object({ ref }), reply: okReply },
  // The offers to save or update a password that wait for a tab (the popup's own list; `tab_id` is the page the popup
  // is about), and `notice`: the reason a shortcut or menu click of the tab was refused, shown once.
  offer_list: {
    request: object({ tab_id: tabId, automatic: boolean() }, { optional: ["automatic"] }),
    reply: object({ ok: boolean(), reason, offers: array(offerMeta, { max: 4 }), notice: reason }, { optional: ["reason", "offers", "notice"] }),
  },
  // What an offer means for the vault now (the core decides: save, update, choose, none).
  offer_classify: {
    request: object({ offer_id: offerId }),
    reply: object({ ok: boolean(), reason, ...classificationShape }, { optional: ["reason", ...Object.keys(classificationShape)] }),
  },
  // The folders of the vault the save card offers.
  folder_names: { request: empty, reply: object({ ok: boolean(), reason, folders: array(string({ max: 256 }), { max: 500 }) }, { optional: ["reason", "folders"] }) },
  // "Save": a new item from the offer, with the name, user name and folder the user chose on the card. The password is
  // the one the background holds; it is never in the message.
  offer_save: {
    request: object({ offer_id: offerId, name: string({ max: 512 }), username: string({ max: 512 }), folder: string({ max: 256 }) }, { optional: ["username", "folder"] }),
    reply: object({ ok: boolean(), reason, pending: boolean(), classification }, { optional: ["reason", "pending", "classification"] }),
  },
  // "Update": the new password into one item (`id` and `rev` are those of the classification; `picked`: the user chose
  // an item that matches by domain only, from the list that names its host).
  offer_update: {
    request: object({ offer_id: offerId, id: itemId, rev: revision, picked: boolean() }, { optional: ["picked"] }),
    reply: object({ ok: boolean(), reason, pending: boolean(), classification }, { optional: ["reason", "pending", "classification"] }),
  },
  // "Not now", and "Never for this site".
  offer_dismiss: { request: object({ offer_id: offerId }), reply: okReply },
  offer_never: { request: object({ offer_id: offerId }), reply: okReply },
  // "Show" on the card's password: the value of one offer, to the popup session that was told of it.
  offer_reveal: {
    request: object({ offer_id: offerId }),
    reply: object({ ok: boolean(), reason, value: string({ max: 1024 }) }, { optional: ["reason", "value"] }),
  },
  // The generator (design document, section 10.2). `generate` asks the core for a new password or passphrase with the
  // options the popup keeps in its own storage, and answers the value with a random `generation_id` under which the
  // background keeps it until the vault locks or 15 minutes have passed (`expires_at`, milliseconds since 1970). With
  // `current` it shows the value the background still holds (the popup was closed and opened again) and makes nothing
  // new. The reply of `generate` is the only reply that carries a value; the popup never sends it back: "Fill" and
  // "Copy" name the `generation_id`.
  generate: {
    request: object(
      {
        current: boolean(),
        kind: string({ max: 16, oneOf: ["password", "passphrase"] }),
        length: integer({ min: 4, max: 128 }),
        lower: boolean(),
        upper: boolean(),
        digits: boolean(),
        symbols: boolean(),
        min_each: integer({ min: 0, max: 8 }),
        avoid_ambiguous: boolean(),
        words: integer({ min: 3, max: 20 }),
        separator: string({ max: 1, oneOf: ["-", ".", "_", " "] }),
        capitalize: boolean(),
        number: boolean(),
      },
      {
        optional: ["current", "kind", "length", "lower", "upper", "digits", "symbols", "min_each", "avoid_ambiguous", "words", "separator", "capitalize", "number"],
      },
    ),
    reply: object(
      {
        ok: boolean(),
        reason,
        generation_id: generationId,
        value: string({ max: 1024 }),
        kind: string({ max: 16, oneOf: ["password", "passphrase"] }),
        // The core's entropy estimate, in whole bits, for the strength line.
        bits: integer({ min: 0, max: 100_000 }),
        expires_at: integer({ min: 0, max: 8_640_000_000_000_000 }),
      },
      { optional: ["reason", "generation_id", "value", "kind", "bits", "expires_at"] },
    ),
  },
  // "Fill" with a generated value: the `generation_id`, the tab and (the menu's) frame, never the value. The background
  // fills the new and the confirm field of a sign-up, change or reset form of that tab, and never a password in use.
  // `length` is the length that was filled (a field's `maxlength` can make it shorter than the value the popup shows:
  // the popup asks `generate { current: true }` again); `offer`: the background now holds an offer to save it.
  fill_generated: {
    request: object({ generation_id: generationId, tab_id: tabId, frame_id: frameId }, { optional: ["frame_id"] }),
    reply: object({ ok: boolean(), reason, length: integer({ min: 0, max: 1024 }), offer: boolean() }, { optional: ["reason", "length", "offer"] }),
  },
  // "Copy" of a generated value: the background writes the clipboard itself and clears it 30 seconds later.
  generate_copy: { request: object({ generation_id: generationId }), reply: okReply },
  settings: {
    // The bounds are those of LOCK_CHOICES; the background accepts only the listed values.
    request: object(
      { lock_seconds: integer({ min: LOCK_CHOICES[0], max: LOCK_CHOICES[LOCK_CHOICES.length - 1] }) },
      { optional: ["lock_seconds"] },
    ),
    reply: object({ lock_seconds: integer({ min: LOCK_CHOICES[0], max: LOCK_CHOICES[LOCK_CHOICES.length - 1] }) }),
  },
  // "Offer to save passwords" and the never list, from the settings page. `enable` follows the page's own request for
  // the permission for https pages (the background checks it again); `never_remove` takes one host off the list and
  // `never_clear` empties it. `pending` marks that the switch is about to ask the browser for the permission (true) or that it
  // will not (false): only a grant that follows a mark switches the feature on (the permission is shared with the passkeys). A
  // request with none of them only reads. The reply is what is true now.
  capture_settings: {
    request: object(
      { enable: boolean(), never_remove: host, never_clear: boolean(), auto_open: boolean(), pending: boolean() },
      { optional: ["enable", "never_remove", "never_clear", "auto_open", "pending"] },
    ),
    reply: object(
      {
        ok: boolean(),
        reason,
        on: boolean(),
        permission: boolean(),
        never: array(host, { max: 500 }),
        // "Open the popup by itself" and what the browser has shown about it (`unknown` until it was tried).
        auto_open: boolean(),
        auto_open_state: string({ max: 8, oneOf: ["unknown", "works", "fails"] }),
      },
      { optional: ["reason", "auto_open", "auto_open_state"] },
    ),
  },
});

const codec = createCodec([UI_TYPES, CONTENT_TYPES, PUSH_TYPES], UI_TYPES);

/**
 * Build a message of any table. The body is checked against its schema, so a bug on the sending side fails at the sender.
 * @type {(type: string, body: unknown, opts?: { id?: string, reply?: boolean }) => string}
 */
export const encode = codec.encode;

/**
 * Check a received message. `allowed` is the table of the channel the message came in on (UI_TYPES, CONTENT_TYPES or
 * PUSH_TYPES). Nothing from the message is trusted until every check has passed. `refused` is a reply on UI_TYPES only.
 * @type {(raw: unknown, allowed: import("./contentProtocol.mjs").TypeTable, opts?: { reply?: boolean }) => { id: string, type: string, body: any }}
 */
export const decode = codec.decode;

/**
 * The refusal of the request `id`. A reason that is not in REFUSAL_REASONS is
 * sent as "internal_error".
 *
 * @param {string} id the request's id
 * @param {string} reason
 * @returns {string}
 */
export function encodeRefusal(id, reason) {
  if (!ID.test(id)) throw new ProtocolError("bad_shape", "id");
  const known = REFUSAL_REASONS.includes(reason) ? reason : "internal_error";
  return JSON.stringify({
    v: PROTOCOL_VERSION,
    id,
    type: REFUSED,
    body: validate(REFUSAL_SCHEMA, { reason: known }),
  });
}
