// The wire contract, from the web side: a strict JSON reader and a
// field-by-field description of every request and answer shape of the vault
// API. crates/ferret-server/tests/fixtures/wire/ holds the examples that the
// Rust tests and test/unit/wire.test.mjs read; both sides accept the same valid
// ones and refuse the same invalid ones with the same code, so the server and
// the vault cannot drift apart.
//
// The reader is stricter than `JSON.parse`: a repeated field is refused, and so
// is every number that is not a whole number from 0 to 2^53 - 1 written
// without a sign, fraction or exponent (the wire has no other numbers).
// Fields are refused when they are not in the shape: an unknown field is as
// wrong as a missing one. The messages of a `WireError` can quote the input
// (the JSON parser's message, a token, a field name): show or log `error.code`
// only.
//
// One exception, for answers only: a device client (the browser extension,
// released apart from the server) reads an answer with `unknown: "ignore"`.
// Then a field the shape does not name is dropped, at every depth, before the
// shape is checked, so the value it gets holds the known fields only; a
// repeated field, a missing field and a known field with a wrong value are
// refused as before. Requests are written strictly on every client. A server
// adds a field to an answer only when a client that ignores it stays right;
// a change that an older client must not ignore takes a new `Ferret-Protocol`
// value. A signal that ends or limits what a device may do (a revocation, a
// restore, a rekey, a required upgrade) is a status code, a required field or
// a new protocol value, never an optional answer field, and the server answers
// each client in the protocol value it sent, or refuses it. The web vault
// comes from its own server and keeps refusing unknown answer fields.
import { b64u, hex16, WireError } from "./b64.mjs";

export { WireError };

/** @type {(message: string, code?: string) => never} */
const refuse = (message, code = "bad_request") => {
  throw new WireError(message, code);
};

// ----------------------------------------------------------- JSON reader

const MAX_INT = Number.MAX_SAFE_INTEGER; // 2^53 - 1
const U32 = 2 ** 32 - 1;
const WHITE = new Set([" ", "\t", "\n", "\r"]);

/**
 * Reads JSON text strictly (see the top of this file).
 * @param {string} text
 * @returns {any}
 */
export function readJson(text) {
  if (typeof text !== "string") refuse("not text");
  try {
    JSON.parse(text); // the syntax
  } catch (error) {
    refuse(`not JSON: ${/** @type {Error} */ (error).message}`);
  }
  let at = 0;
  const skip = () => {
    while (WHITE.has(text[at])) at += 1;
  };
  const string = () => {
    const pattern = /"(?:[^"\\]|\\.)*"/y;
    pattern.lastIndex = at;
    const hit = /** @type {RegExpExecArray} */ (pattern.exec(text));
    at = pattern.lastIndex;
    return JSON.parse(hit[0]);
  };
  /** @returns {any} */
  const value = () => {
    skip();
    const c = text[at];
    if (c === "{") {
      at += 1;
      /** @type {Record<string, any>} */
      const out = Object.create(null);
      skip();
      if (text[at] === "}") {
        at += 1;
        return out;
      }
      for (;;) {
        skip();
        const key = string();
        if (Object.hasOwn(out, key)) refuse(`repeated field ${key}`);
        skip();
        at += 1; // ":"
        out[key] = value();
        skip();
        const next = text[at];
        at += 1;
        if (next === "}") return out;
      }
    }
    if (c === "[") {
      at += 1;
      /** @type {any[]} */
      const out = [];
      skip();
      if (text[at] === "]") {
        at += 1;
        return out;
      }
      for (;;) {
        out.push(value());
        skip();
        const next = text[at];
        at += 1;
        if (next === "]") return out;
      }
    }
    if (c === '"') return string();
    const pattern = /true|false|null|-?[0-9][0-9.eE+-]*/y;
    pattern.lastIndex = at;
    const token = /** @type {RegExpExecArray} */ (pattern.exec(text))[0];
    at = pattern.lastIndex;
    if (token === "true") return true;
    if (token === "false") return false;
    if (token === "null") return null;
    if (!/^(0|[1-9][0-9]*)$/.test(token) || Number(token) > MAX_INT) {
      refuse(`not a wire integer: ${token}`);
    }
    return Number(token);
  };
  return value();
}

// ----------------------------------------------------------------- rules

/** A field check refuses a value it does not accept. @typedef {(value: any) => void} Check */

/** `[field, check, optional]`, in the order the server writes them. @typedef {ReadonlyArray<readonly [string, Check, boolean?]>} Spec */

/** @type {Check} */
const b = (text) => void b64u.decode(text);
/**
 * @param {number} n
 * @param {string} [code]
 * @returns {Check}
 */
const bytes = (n, code = "bad_request") => (text) => {
  str(text); // a value that is not text is a plain bad request, as on the server
  const got = b64u.decode(text, code).length;
  if (got !== n) refuse(`expected ${n} bytes, got ${got}`, code);
};
const b32 = bytes(32);
/** @type {Check} */
const id = (text) => void hex16.decode(text);
/** @param {number} [max] @returns {Check} */
const int = (max = MAX_INT) => (n) => {
  if (!Number.isSafeInteger(n) || n < 0 || n > max) refuse("not a wire integer");
};
/** @type {Check} */
const str = (s) => {
  if (typeof s !== "string") refuse("not a string");
};
/** @type {Check} */
const bool = (v) => {
  if (typeof v !== "boolean") refuse("not a boolean");
};
/** @param {...string} words @returns {Check} */
const oneOf = (...words) => (v) => {
  if (!words.includes(v)) refuse(`not one of ${words}`);
};
/**
 * The shape a check reads its value with, for the checks of a nested object
 * (`nested`) or of a list of them (`list`): what lets a reader drop the fields
 * a shape does not name at every depth (`prune`).
 * @type {WeakMap<Check, { spec: Spec, many: boolean }>}
 */
const INNER = new WeakMap();
/**
 * @param {Check} check
 * @param {Spec} spec
 * @param {boolean} many
 * @returns {Check}
 */
const withInner = (check, spec, many) => {
  INNER.set(check, { spec, many });
  return check;
};
/** @param {Spec} spec @returns {Check} */
const list = (spec) =>
  withInner((v) => {
    if (!Array.isArray(v)) refuse("not a list");
    for (const item of v) shape(spec, item);
  }, spec, true);
/** @param {Spec} spec @returns {Check} */
const nested = (spec) => withInner((v) => shape(spec, v), spec, false);
const FORBIDDEN_IN_NAME = /[\p{Cc}؜​‎‏‪-‮⁠⁦-⁩﻿]/u;
/** @type {Check} */
const deviceName = (v) => {
  str(v);
  if ([...v].length > 64) refuse("device_name is longer than 64 characters");
  if (FORBIDDEN_IN_NAME.test(v)) refuse("device_name has a control or invisible character");
};
/** A device name that must be there: 1 to 64 characters, the rules of `deviceName`. @type {Check} */
const deviceNameRequired = (v) => {
  deviceName(v);
  if (v.length === 0) refuse("device_name is empty");
};
/** A device token: 43 characters of strict base64url that decode to 32 bytes. @type {Check} */
const token = (v) => {
  str(v);
  if (v.length !== TOKEN_CHARS) refuse("a token has 43 characters");
  if (b64u.decode(v).length !== 32) refuse("a token is 32 bytes");
};
/** @type {Check} */
const next = (v) => {
  str(v);
  const n = [...v].length;
  if (n < 1 || n > 512) refuse("next is empty or longer than 512 characters");
};
/** @type {Check} */
const methodType = (v) => {
  int(3)(v);
  if (v < 1) refuse("method_type is 1, 2 or 3");
};

/** @type {Spec} */
const wrap = [
  ["method_id", id],
  ["method_type", methodType],
  ["kek_generation", int()],
  ["wrap", b],
  ["credential_id", b, true],
  ["prf_salt", b32, true],
  // The AAGUID of a passkey method as 32 lower-case hex characters, for display only: the list gives it, a request never does.
  ["aaguid", id, true],
  // When a passkey method was added, in seconds since 1970, for display only (the server could say anything; nothing relies on it).
  ["created_at", int(), true],
];
/** @type {Spec} */
const sealedRow = [["rev", int()], ["envelope", b], ["tag", b32]];
/** @type {Spec} */
const checkpoint = [["seq", int()], ["digest", b32], ["mac", b32], ["entries", b]];
/** @type {Spec} */
const head = [["seq", int()], ["digest", b32], ["mac", b32]];
/** @type {Spec} */
const change = [
  ["id", id], ["rev", int()], ["seq", int()], ["deleted", bool],
  ["blob", b, true], ["tag", b32, true], ["tomb", bytes(40, "tombstone_invalid"), true],
];

/** A checkpoint upload: a checkpoint and the restore epoch it was built on (left out: no condition). @type {Spec} */
const checkpointPut = [...checkpoint, ["restore_epoch", int(), true]];
/** One frozen row of a restore: what the vault held for an item at the last restore bump. @type {Spec} */
const restoreRow = [["id", id], ["rev", int()], ["seq", int()], ["hash", b32, true]];

/** The most operations in one batch. */
export const MAX_BATCH_OPS = 100;

/** The largest body of a request that carries a proof, in bytes (Spec: Fase 1 § 4.6). */
export const MAX_SIGNED_BODY = 256 * 1024;
/** The length of a challenge nonce (`Ferret-Nonce`) in bytes. */
export const NONCE_LEN = 32;
/** The length of a proof (`Ferret-Proof`, an Ed25519 signature) in bytes. */
export const PROOF_LEN = 64;
/** The length of the wrap of a password: nonce 24, key 32, tag 16, commitment 32. */
export const PASSWORD_WRAP_LEN = 104;
/** The length of the wrap of a recovery key: nonce 24, key 32, tag 16. */
export const RECOVERY_WRAP_LEN = 72;
/** The words a session scope has on the wire. */
export const SESSION_SCOPES = Object.freeze(["full", "pending_2fa", "account_reset", "unverified"]);
/** The scope a redeemed sign-in code gives. */
export const REDEEM_SCOPE = "account_reset";
/** The seconds an access token of a device lives. */
export const ACCESS_TOKEN_SECS = 900;
/** The length of a device token: 32 bytes as base64url without padding. */
export const TOKEN_CHARS = 43;
/** The most devices with tokens one account may have. */
export const MAX_DEVICES = 20;
/** The most rows in a list of devices. */
export const MAX_DEVICE_LIST = 200;
/** The words a platform has on the wire. */
export const PLATFORMS = Object.freeze(["windows", "macos", "linux", "android", "ios", "chromeos", "other"]);

/** The answer with a device's tokens: `token_type` is `DPoP`, and nothing else. @type {Spec} */
const tokens = [
  ["access_token", token], ["refresh_token", token], ["token_type", oneOf("DPoP")], ["expires_in", int(U32)],
];
/** One row of the list of devices; a browser that never gave a name has `""`. @type {Spec} */
const deviceRow = [
  ["id", id], ["kind", oneOf("device", "web")], ["name", deviceName], ["platform", oneOf(...PLATFORMS), true],
  ["created_at", int()], ["last_seen", int()], ["current", bool],
];
/**
 * The list of devices: at most {@link MAX_DEVICE_LIST} rows, checked when it is read. An account with more
 * gets the first ones and, in `more`, how many were left out (see `checkStep`).
 * @type {Check}
 */
const deviceList = withInner((v) => {
  if (Array.isArray(v) && v.length > MAX_DEVICE_LIST) refuse("a list of devices has at most 200 rows");
  list(deviceRow)(v);
}, deviceRow, true);

/** The length of an invitation token: the kit's token, 43 characters of base62. */
export const INVITE_CHARS = 43;
/** The most events in one page of the account log. */
export const MAX_EVENTS_PAGE = 100;
/** The most characters of an administrator's e-mail in the account log and in the check of an invitation. */
const MAX_ACTOR_NAME = 254;

/** An invitation token: exactly 43 characters of base62 (0-9, A-Z, a-z). @type {Check} */
const inviteToken = (v) => {
  str(v);
  if (!/^[0-9A-Za-z]{43}$/.test(v)) refuse("an invitation token is 43 characters of base62");
};
/** An administrator's e-mail, or `""`: at most 254 characters (code points, as the server counts). @type {Check} */
const actorName = (v) => {
  str(v);
  if ([...v].length > MAX_ACTOR_NAME) refuse("a name has at most 254 characters");
};
/** The kind of an event: 1 to 64 characters of a-z and `_`; the set is open (a later kind is "another event"). @type {Check} */
const eventKind = (v) => {
  str(v);
  if (!/^[a-z_]{1,64}$/.test(v)) refuse("an event kind is 1 to 64 characters of a-z and _");
};
/** One event of the account log. @type {Spec} */
const accountEvent = [
  ["id", int()], ["at", int()], ["kind", eventKind],
  ["actor", oneOf("admin", "server_command", "server", "account")], ["actor_name", actorName],
];
/** A page of the account log: at most {@link MAX_EVENTS_PAGE} events, checked when it is read. @type {Check} */
const eventList = withInner((v) => {
  if (Array.isArray(v) && v.length > MAX_EVENTS_PAGE) refuse("a page of the account log has at most 100 events");
  list(accountEvent)(v);
}, accountEvent, true);

// ---------------------------------------------------------------- sharing
// The shapes of the sharing routes (Spec: Fase 1 § 8.9). The fields of the user keys refuse a wrong size, and a
// generation out of 1 to 2^32 - 1, with `user_keys_invalid`; a value of the wrong type is a plain bad request.

/** The length of the seal of an item key to a recipient: HPKE's enc 32, the key 32, tag 16. */
export const IK_SEAL_LEN = 80;
/** The length of the sealed seeds of the user keys: nonce 24, seeds 64, tag 16. */
export const KEYS_WRAP_LEN = 104;
/** The length of an Ed25519 signature (`self_sig`, `grant_sig`, `row_sig`). */
export const SIGNATURE_LEN = 64;
/** The length of the commitment to an item key (`ik_commit`). */
export const IK_COMMIT_LEN = 32;
/** The largest key generation; the smallest is 1. */
export const MAX_KEY_GENERATION = U32;
/** The most recipients of one item, and the most shares a stop names in `stop` and `reseal` together. */
export const MAX_RECIPIENTS_PER_ITEM = 10;
/** The most shares one account makes, and the most in its outgoing list. */
export const MAX_SHARES_OUT = 1_000;
/** The most shares one account receives, and the most in its inbox. */
export const MAX_SHARES_IN = 1_000;
/** The most items in the outgoing list (the item quota of an account). */
export const MAX_OUTGOING_ITEMS = 10_000;
/** The largest contact book the server stores, in bytes. */
export const MAX_CONTACTS_BLOB = 65_536;
/** The longest e-mail on the wire, in bytes. */
export const MAX_EMAIL_BYTES = 254;

const USER_KEYS_INVALID = "user_keys_invalid";
/** A key generation: a wire integer (else a plain bad request) of 1 to 2^32 - 1 (else `code`). @param {string} code @returns {Check} */
const generation = (code) => (v) => {
  int()(v);
  if (v < 1 || v > MAX_KEY_GENERATION) refuse("key_generation is 1 to 2^32 - 1", code);
};
/** The revision of a row: a wire integer of at least 1 (a row's first revision is 1). @type {Check} */
const revision = (v) => {
  int()(v);
  if (v < 1) refuse("a revision is at least 1");
};
/** An e-mail of 1 to 254 bytes (UTF-8, as the server counts). @type {Check} */
const email = (v) => {
  str(v);
  const n = new TextEncoder().encode(v).length;
  if (n < 1 || n > MAX_EMAIL_BYTES) refuse("an e-mail has 1 to 254 bytes");
};
/** A contact book: base64url of 1 to 65 536 bytes; a larger one is `too_large`. @type {Check} */
const contactsBlob = (v) => {
  str(v);
  const n = b64u.decode(v).length;
  if (n === 0) refuse("an empty contact book");
  if (n > MAX_CONTACTS_BLOB) refuse("a contact book has at most 65 536 bytes", "too_large");
};
/**
 * A list of at most `max` objects of `spec`, checked when it is read (each entry first, as the server does).
 * @param {Spec} spec
 * @param {number} max
 * @returns {Check}
 */
const capped = (spec, max) =>
  withInner((v) => {
    list(spec)(v);
    if (v.length > max) refuse(`a list has at most ${max} entries`);
  }, spec, true);
/** The ids of the shares a stop ends: at most 10. @type {Check} */
const shareIds = (v) => {
  if (!Array.isArray(v)) refuse("not a list");
  for (const item of v) str(item);
  if (v.length > MAX_RECIPIENTS_PER_ITEM) refuse("a stop names at most 10 shares");
  for (const item of v) id(item);
};
const signature = bytes(SIGNATURE_LEN);
/** The public part of the user keys: what every answer that names another account's keys carries. @type {Spec} */
const userKeys = [
  ["key_generation", generation(USER_KEYS_INVALID)], ["sign_public", bytes(32, USER_KEYS_INVALID)],
  ["seal_public", bytes(32, USER_KEYS_INVALID)], ["self_sig", bytes(SIGNATURE_LEN, USER_KEYS_INVALID)],
];
/** The caller's own user keys, with the sealed seeds; the body of `PUT /api/sharing/keys/self` too. @type {Spec} */
const ownKeys = [...userKeys, ["keys_wrap", bytes(KEYS_WRAP_LEN, USER_KEYS_INVALID)], ["vk_epoch", int()]];
/** One share of the outgoing list. @type {Spec} */
const outgoingShare = [
  ["share_id", id], ["item_id", id], ["recipient_id", id], ["recipient_email", email],
  ["key_generation", generation("bad_request")], ["recipient_keys", nested(userKeys)], ["paused", bool],
  ["created_at", int()],
];
/** One item of the outgoing list: shared now or before, with its newest signed revision. @type {Spec} */
const outgoingItem = [["item_id", id], ["signed_rev", revision], ["ik_commit", b32], ["rekey_due", bool]];
/** One share of the inbox. @type {Spec} */
const inboxShare = [
  ["share_id", id], ["sharer_id", id], ["sharer_vault_id", id], ["sharer_email", email],
  ["sharer_keys", nested(userKeys)], ["item_id", id], ["rev", revision], ["key_generation", generation("bad_request")],
  ["ik_seal", bytes(IK_SEAL_LEN)], ["grant_sig", signature], ["created_at", int()],
];
/** The write of a stop, a re-key or a resume: a live row under a new item key. @type {Spec} */
const stopWrite = [["base_rev", int()], ["blob", b], ["tag", b32], ["idem", id]];
/** A share that stays, sealed again. @type {Spec} */
const reseal = [
  ["share_id", id], ["key_generation", generation("bad_request")], ["ik_seal", bytes(IK_SEAL_LEN)],
  ["grant_sig", signature],
];

/** One operation of a batch: a put request with the item id in the body. @type {Spec} */
const batchOp = [
  ["id", id], ["base_rev", int()], ["blob", b, true], ["tag", b32, true], ["deleted", bool, true],
  ["tomb", bytes(40, "tombstone_invalid"), true], ["idem", id], ["resurrect", bool, true],
  ["restore_epoch", int(), true],
];
/** The result of one operation of a batch, in all four forms (see `checkStep`). @type {Spec} */
const batchResult = [
  ["status", int(65535)], ["rev", int(), true], ["seq", int(), true], ["replayed", bool, true],
  ["current_rev", int(), true], ["blob", b, true], ["tag", b32, true], ["deleted", bool, true],
  ["error", str, true], ["restore_epoch", int(), true],
];

/** One operation of a batch, and the window of an import it counts against (left out: not an import). @type {Spec} */
const batchReq = [["ops", list(batchOp)], ["import_window", id, true]];

/** The answer to a write of the password or the recovery key. @type {Spec} */
const putRes = [["kek_generation", int(U32)], ["seq", int()]];

/** @type {Readonly<Record<string, Spec>>} */
export const SHAPES = Object.freeze({
  sealed_row: sealedRow,
  wrap,
  checkpoint,
  checkpoint_head: head,
  register_start_req: [
    ["setup_token", str, true], ["email", str], ["request", bytes(32, "malformed_registration_request")],
  ],
  register_start_res: [
    ["registration_id", id], ["account_id", id], ["vault_id", id],
    ["response", bytes(64)], ["ksf_profile", int(255)],
  ],
  register_finish_req: [
    ["registration_id", id], ["device_id", id], ["device_name", deviceName, true],
    ["record", bytes(192, "malformed_registration_record")], ["ksf_profile", int(2 ** 32 - 1)], ["sk_bit", bool],
    ["wraps", list(wrap)], ["manifest", nested(sealedRow)], ["checkpoint", nested(checkpoint)],
    ["pk_a", b32], ["pk_r", b32],
  ],
  register_finish_res: [["account_id", id], ["vault_id", id]],
  login_start_req: [
    ["email", str], ["ke1", bytes(96, "malformed_ke1")], ["purpose", oneOf("login", "reauth"), true],
  ],
  login_start_res: [["login_id", id], ["ke2", bytes(320)], ["ksf_profile", int(255)], ["sk_hint", bool]],
  login_finish_req: [
    ["login_id", id], ["ke3", bytes(64, "malformed_ke3")], ["device_id", id], ["device_name", deviceName, true],
    ["purpose", oneOf("login", "reauth"), true],
  ],
  login_finish_res: [["account_id", id], ["vault_id", id], ["vk_epoch", int()]],
  handoff_req: [["purpose", oneOf("login", "reauth")], ["next", next], ["challenge", b32]],
  handoff_res: [["code", bytes(32)], ["expires_in", int()]],
  handoff_redeem_req: [["code", str]],
  handoff_redeem_res: [["next", str]],
  session_res: [
    ["account_id", id, true], ["email", str], ["scope", oneOf(...SESSION_SCOPES)],
    ["origin", oneOf("vault", "admin")], ["reauth_until", int(), true], ["admin", bool, true],
  ],
  methods_res: [["methods", list(wrap)], ["pk_a", b32], ["vk_epoch", int()], ["manifest", nested(sealedRow)]],
  change,
  changes_res: [
    ["changes", list(change)], ["latest_seq", int()], ["vk_epoch", int()], ["restore_epoch", int()],
    ["restore_seq", int()], ["checkpoint", nested(head), true], ["has_more", bool],
  ],
  put_item_req: [
    ["base_rev", int()], ["blob", b, true], ["tag", b32, true], ["deleted", bool, true],
    ["tomb", bytes(40, "tombstone_invalid"), true], ["idem", id], ["resurrect", bool, true],
    ["restore_epoch", int(), true],
  ],
  put_item_res: [["rev", int()], ["seq", int()], ["replayed", bool]],
  conflict_res: [["current_rev", int()], ["blob", b, true], ["tag", b32, true], ["deleted", bool]],
  error_res: [["error", str]],
  batch_req: batchReq,
  batch_req_import: batchReq,
  batch_res: [["results", list(batchResult)]],
  checkpoint_put_req: checkpointPut,
  checkpoint_put_res: [["seq", int()]],
  checkpoint_stale_res: [["error", oneOf("checkpoint_stale")], ["stored_seq", int()]],
  restore_epoch_changed_res: [["error", oneOf("restore_epoch_changed")], ["restore_epoch", int()]],
  items_res: [
    ["items", list(change)], ["as_of_seq", int()], ["vk_epoch", int()], ["restore_epoch", int()],
    ["restore_seq", int()], ["next_after", id, true], ["has_more", bool],
  ],
  restore_rows_res: [
    ["restore_epoch", int()], ["restore_seq", int()], ["rows", list(restoreRow)],
    ["next_after", id, true], ["has_more", bool],
  ],
  sync_event: [["seq", int()]],
  challenge_res: [["nonce", bytes(NONCE_LEN)], ["expires_in", int(U32)]],
  reregister_start_req: [["registration_request", bytes(32, "malformed_registration_request")]],
  reregister_start_res: [["registration_response", bytes(64)]],
  password_put_req: [
    ["registration_record", bytes(192, "malformed_registration_record")], ["ksf_profile", int(255)],
    ["wrap", bytes(PASSWORD_WRAP_LEN)], ["kek_generation", int(U32)], ["manifest", nested(sealedRow)],
  ],
  password_put_res: putRes,
  recovery_put_res: putRes, // the answer to the recovery write has the same shape
  recovery_put_req: [
    ["wrap", bytes(RECOVERY_WRAP_LEN)], ["kek_generation", int(U32)], ["pk_r", b32],
    ["manifest", nested(sealedRow)],
  ],
  recovery_res: [
    ["account_id", id], ["vault_id", id], ["vk_epoch", int()], ["ksf_profile", int(255)],
    ["wrap", nested(wrap)], ["manifest", nested(sealedRow)],
  ],
  recover_req: [
    ["registration_record", bytes(192, "malformed_registration_record")], ["ksf_profile", int(255)],
    ["pw_wrap", bytes(PASSWORD_WRAP_LEN)], ["rk_wrap", bytes(RECOVERY_WRAP_LEN)],
    ["pw_kek_generation", int(U32)], ["rk_kek_generation", int(U32)], ["pk_r_new", b32],
    ["manifest", nested(sealedRow)],
  ],
  recover_res: [["session_ended", bool], ["seq", int()]],
  redeem_req: [["email", str], ["code", str]],
  redeem_res: [["scope", oneOf(REDEEM_SCOPE)]],
  import_window_req: [["ops", int(U32)]],
  import_window_res: [["window_id", id], ["ops", int(U32)], ["expires_in", int(U32)]],
  // Devices and their tokens. A device client signs in with the body that has
  // `client: "device"` (the web vault's body has no `client`).
  login_finish_req_device: [
    ["login_id", id], ["ke3", bytes(64, "malformed_ke3")], ["client", oneOf("device")],
    ["device_name", deviceNameRequired], ["platform", oneOf(...PLATFORMS)],
  ],
  login_finish_res_device: [
    ["account_id", id], ["vault_id", id], ["vk_epoch", int()], ["device_id", id], ...tokens,
  ],
  token_refresh_req: [["refresh_token", token]],
  token_res: tokens,
  token_revoke_req: [["refresh_token", token]],
  devices_res: [["devices", deviceList], ["more", int(U32), true]],
  revoke_all_res: [["revoked", int(U32)]],
  // Several accounts. A later account registers with an invitation instead of the setup token (never both), and
  // checks the link before it chooses a master password; each account reads its own log.
  register_start_req_invite: [
    ["invite", inviteToken], ["email", str], ["request", bytes(32, "malformed_registration_request")],
  ],
  invite_check_req: [["invite", inviteToken]],
  invite_check_res: [["expires_at", int()], ["invited_by", actorName]],
  account_events_res: [["events", eventList], ["more", bool]],
  // Sharing (delivery 2). `keys` in an answer is the public part only; only `keys/self` has `keys_wrap`.
  user_keys_self_res: ownKeys,
  user_keys_put_req: ownKeys,
  lookup_req: [["email", email]],
  lookup_res: [["account_id", id], ["email", email], ["keys", nested(userKeys)]],
  contacts_res: [["rev", int()], ["blob", contactsBlob, true]],
  contacts_put_req: [["base_rev", int()], ["blob", contactsBlob]],
  contacts_put_res: [["rev", revision]],
  current_rev_res: [["current_rev", int()]],
  share_create_req: [
    ["share_id", id], ["item_id", id], ["recipient_id", id], ["key_generation", generation("bad_request")],
    ["ik_seal", bytes(IK_SEAL_LEN)], ["grant_sig", signature], ["rev", revision], ["ik_commit", b32],
    ["row_sig", signature],
  ],
  share_create_res: [["share_id", id]],
  outgoing_res: [["shares", capped(outgoingShare, MAX_SHARES_OUT)], ["items", capped(outgoingItem, MAX_OUTGOING_ITEMS)]],
  inbox_res: [["shares", capped(inboxShare, MAX_SHARES_IN)]],
  shared_row_res: [
    ["share_id", id], ["item_id", id], ["rev", revision], ["blob", b], ["tag", b32], ["ik_commit", b32],
    ["row_sig", signature],
  ],
  row_unsigned_res: [["error", oneOf("row_unsigned")], ["signed_rev", revision]],
  stop_req: [
    ["item_id", id], ["stop", shareIds], ["write", nested(stopWrite)], ["ik_commit", b32], ["row_sig", signature],
    ["reseal", capped(reseal, MAX_RECIPIENTS_PER_ITEM)],
  ],
  resume_req: [
    ["item_id", id], ["write", nested(stopWrite)], ["ik_commit", b32], ["row_sig", signature],
    ["reseal", capped(reseal, MAX_RECIPIENTS_PER_ITEM)],
  ],
  stop_res: [["rev", revision], ["seq", int()]],
  row_sig_req: [["item_id", id], ["rev", revision], ["ik_commit", b32], ["row_sig", signature]],
});

/**
 * Checks that `value` has only the fields of `spec` and that each is valid.
 * @param {Spec} spec
 * @param {any} value
 */
export function shape(spec, value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) refuse("not an object");
  const names = spec.map(([name]) => name);
  for (const key of Object.keys(value)) {
    if (!names.includes(key)) refuse(`unknown field ${key}`);
  }
  for (const [name, check, optional] of spec) {
    const present = name in value && !(optional && value[name] === null);
    if (!present) {
      if (!optional) refuse(`missing field ${name}`);
      continue;
    }
    check(value[name]);
  }
}

/** @param {string} kind @returns {Spec} */
function specOf(kind) {
  const spec = SHAPES[kind];
  if (!spec) throw new TypeError(`no wire shape named ${kind}`);
  return spec;
}

/**
 * Drops the fields of `value` that `spec` does not name, and those of the
 * objects inside it that a `nested` or `list` check reads, at every depth. A
 * value of the wrong type is left as it is, for the shape to refuse.
 * @param {Spec} spec
 * @param {any} value
 */
function prune(spec, value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return;
  const names = spec.map(([name]) => name);
  for (const key of Object.keys(value)) {
    if (!names.includes(key)) delete value[key];
  }
  for (const [name, check] of spec) {
    const inner = INNER.get(check);
    if (inner === undefined || !Object.hasOwn(value, name)) continue;
    const field = value[name];
    if (!inner.many) prune(inner.spec, field);
    else if (Array.isArray(field)) for (const item of field) prune(inner.spec, item);
  }
}

/**
 * Reads `text` as the shape `kind`: strict JSON, then the shape.
 *
 * `unknown: "ignore"` is for the answers a device client reads (see the top of
 * this file): the fields the shape does not name are dropped first, at every
 * depth. The JSON is read as strictly as ever (a repeated field is refused), and
 * so is every field the shape names.
 * @param {string} kind a key of {@link SHAPES}
 * @param {string} text
 * @param {{ unknown?: "refuse" | "ignore" }} [options]
 * @returns {any}
 */
export function readWire(kind, text, { unknown = "refuse" } = {}) {
  if (unknown !== "refuse" && unknown !== "ignore") throw new TypeError('unknown fields are "refuse"d or "ignore"d');
  const spec = specOf(kind);
  const value = readJson(text);
  if (unknown === "ignore") prune(spec, value);
  shape(spec, value);
  return value;
}

/**
 * A hand-over code: 43 characters of strict base64url that decode to 32 bytes.
 * @param {unknown} code
 */
export function handoffCode(code) {
  str(code);
  if (/** @type {string} */ (code).length !== 43) refuse("a hand-over code has 43 characters", "handoff_invalid");
  if (b64u.decode(code, "handoff_invalid").length !== 32) refuse("not 32 bytes", "handoff_invalid");
}

/**
 * Whether a field of a value is there: a field that is left out and one that
 * is `null` are the same.
 * @param {any} value
 * @param {string} key
 */
const present = (value, key) => value[key] !== undefined && value[key] !== null;

/**
 * An operation of a batch has one form: a live row (blob and tag, with
 * `deleted` false or left out and no tomb), or a tombstone (`deleted` true and
 * tomb, with no blob and no tag). Only a live row may ask to bring an item
 * back.
 * @param {any} op
 */
function checkBatchOp(op) {
  const live = present(op, "blob") && present(op, "tag") && !present(op, "tomb") && op.deleted !== true;
  const gone = !present(op, "blob") && !present(op, "tag") && present(op, "tomb") && op.deleted === true;
  if (!live && !gone) refuse("a batch operation is a live row or a tombstone, never both");
  if (gone && op.resurrect === true) refuse("only a live row asks to bring an item back");
}

/**
 * The HTTP status of every error code, as the server's status table has it
 * (`error_statuses.json` pins this copy; a test fails when they differ). A
 * refused batch result carries a code and the status of that code.
 * @type {Readonly<Record<string, number>>}
 */
export const ERROR_STATUS = Object.freeze({
  unauthorized: 401, denied: 401, forbidden: 403, insecure_transport: 400, handoff_invalid: 400,
  manifest_not_writable: 403, malformed_registration_request: 400, malformed_registration_record: 400,
  malformed_ke1: 400, malformed_ke3: 400, malformed_login_id: 400, malformed_nonce: 400, malformed_proof: 400,
  malformed_login_name: 400, malformed_recovery_key: 400, registration_closed: 409, throttled: 429,
  profile_rejected: 422, unsupported_envelope: 422, tombstone_invalid: 422, too_large: 413, quota_exceeded: 413,
  idem_reuse: 422, conflict: 409, protocol_header_missing: 400, forbidden_origin: 403, not_found: 404,
  bad_request: 400, internal: 500, gone: 410, busy: 503, checkpoint_stale: 409, checkpoint_invalid: 422,
  restore_epoch_changed: 409, reauth_required: 403, second_factor_required: 403, write_conflict: 409,
  import_window_open: 409, import_window_invalid: 409,
  dpop_invalid: 401, token_expired: 401, token_reused: 401, device_revoked: 401,
  invite_invalid: 403, email_taken: 409,
  no_sharing_keys: 409, key_changed: 409, shares_changed: 409, row_unsigned: 409,
  grant_invalid: 422, row_sig_invalid: 422, user_keys_invalid: 422, pair_quota_exceeded: 413,
});

/**
 * A result of a batch has one form and carries no field of another: stored
 * (200 with rev, seq and replayed), a conflict (409 with current_rev and
 * deleted, and blob and tag when the row is live), refused (an error code
 * with the status of that code; 409 is the conflict form, so a code with that
 * status is never a refusal) or "restore epoch changed" (409 with the code
 * `restore_epoch_changed` and the vault's `restore_epoch`). A revision starts
 * at 1.
 * @param {any} result
 */
function checkBatchResult(result) {
  const stored = ["rev", "seq", "replayed"].some((key) => present(result, key));
  const conflict = ["current_rev", "deleted", "blob", "tag"].some((key) => present(result, key));
  const refused = present(result, "error");
  const epoch = present(result, "restore_epoch");
  const bad = () => refuse("a batch result is stored, a conflict, refused or restore_epoch_changed, with the fields and status of its form");
  if (Number(stored) + Number(conflict) + Number(refused) !== 1) bad();
  if (epoch) {
    // The one form with a restore_epoch: 409, the code, and nothing else.
    if (!(refused && !stored && !conflict && result.error === "restore_epoch_changed" && result.status === 409)) bad();
    return;
  }
  if (refused && result.error === "restore_epoch_changed") bad();
  if (stored) {
    if (!(present(result, "rev") && present(result, "seq") && present(result, "replayed") && result.status === 200)) bad();
    if (result.rev < 1) bad();
  } else if (conflict) {
    if (!present(result, "current_rev") || !present(result, "deleted") || result.status !== 409) bad();
    if (!conflictRowIsValid(result)) bad();
  } else if (!Object.hasOwn(ERROR_STATUS, result.error) || result.status === 409 || result.status !== ERROR_STATUS[result.error]) {
    bad();
  }
}

/**
 * Whether the row that a conflict answer describes is one a server can hold: a
 * live row (a current_rev of at least 1, with blob and tag), a tombstone (a
 * current_rev of at least 1, neither), or a row that is not there (current_rev 0
 * and not deleted: neither).
 * @param {any} value
 */
function conflictRowIsValid(value) {
  const rows = present(value, "blob") && present(value, "tag");
  const neither = !present(value, "blob") && !present(value, "tag");
  if (value.deleted) return value.current_rev >= 1 && neither;
  return value.current_rev === 0 ? neither : rows;
}

/**
 * The shares a stop, a re-key or a resume names: at most {@link MAX_RECIPIENTS_PER_ITEM} in `stop` and `reseal`
 * together, each once. Whether they are exactly the item's active shares is the server's to check.
 * @param {string[]} stop
 * @param {{ share_id: string }[]} resealed
 */
function checkShares(stop, resealed) {
  const ids = [...stop, ...resealed.map((r) => r.share_id)];
  if (ids.length > MAX_RECIPIENTS_PER_ITEM || new Set(ids).size !== ids.length) {
    refuse("stop and reseal name at most 10 shares together, each once");
  }
}

/**
 * The checks that come with a shape once it is read: a hand-over code, the two
 * forms of an item write (a live row, or a tombstone, never both), the two
 * forms of a conflict answer, the recovery wrap of a recovery answer, and for a
 * batch the number of operations and the form of each operation and result.
 * @param {string} kind
 * @param {any} value
 */
export function checkStep(kind, value) {
  if (kind === "handoff_redeem_req") handoffCode(value.code);
  if (kind === "recovery_res") {
    // The wrap that comes back is the recovery method, with a recovery-sized wrap and no passkey field.
    if (
      value.wrap.method_type !== 2 || b64u.decode(value.wrap.wrap).length !== RECOVERY_WRAP_LEN
      || present(value.wrap, "credential_id") || present(value.wrap, "prf_salt")
      || present(value.wrap, "aaguid") || present(value.wrap, "created_at")
    ) {
      refuse("the wrap of a recovery answer is the recovery method with 72 bytes and no passkey field");
    }
  }
  if (kind === "batch_req" || kind === "batch_req_import") {
    if (value.ops.length < 1 || value.ops.length > MAX_BATCH_OPS) refuse("a batch has 1 to 100 operations");
    for (const op of value.ops) checkBatchOp(op);
  }
  if (kind === "batch_res") {
    if (value.results.length < 1 || value.results.length > MAX_BATCH_OPS) refuse("a batch answer has 1 to 100 results");
    for (const result of value.results) checkBatchResult(result);
  }
  if (kind === "devices_res") {
    // A device with tokens has a name and a platform, a browser has no platform;
    // `more` (rows left out) is only on a full list, and at least 1.
    for (const row of value.devices) {
      const ok = row.kind === "device" ? row.name !== "" && present(row, "platform") : !present(row, "platform");
      if (!ok) refuse("a device with tokens has a name and a platform, a browser has no platform");
    }
    if (present(value, "more") && (value.more < 1 || value.devices.length !== MAX_DEVICE_LIST)) {
      refuse("more is at least 1 and only on a full list");
    }
  }
  if (kind === "items_res" || kind === "restore_rows_res") {
    // `next_after` is there exactly when more rows follow.
    const next = value.next_after !== undefined && value.next_after !== null;
    if (next !== value.has_more) refuse("next_after is there exactly when has_more is true");
  }
  if (kind === "conflict_res") {
    // The current row of an item: a live row has its blob and tag, a deleted
    // one, or a row that is not there (current_rev 0), neither.
    if (!conflictRowIsValid(value)) {
      refuse("a conflict answer is a live row (blob and tag), a deleted one or an absent one (neither)");
    }
  }
  if (kind === "contacts_res" && (value.rev === 0) !== !present(value, "blob")) {
    refuse("a contact book is there exactly when rev is not 0");
  }
  if (kind === "stop_req") checkShares(value.stop, value.reseal);
  if (kind === "resume_req") {
    if (value.reseal.length === 0) refuse("a resume reseals the resumed share");
    checkShares([], value.reseal);
  }
  if (kind !== "put_item_req") return;
  const has = (/** @type {string} */ key) => value[key] !== undefined && value[key] !== null;
  const live = has("blob") && has("tag") && !has("tomb") && value.deleted !== true;
  const gone = !has("blob") && !has("tag") && has("tomb") && value.deleted === true;
  if (!live && !gone) refuse("a put request is a live row or a tombstone, never both");
  if (gone && value.resurrect === true) refuse("only a live row asks to bring an item back");
}

/**
 * The same as {@link encodeWire}, as the bytes to send (and to keep in the
 * outbox, whose entries hold the exact bytes of the request).
 * @param {string} kind
 * @param {any} value
 * @returns {Uint8Array}
 */
export function encodeWireBytes(kind, value) {
  return new TextEncoder().encode(encodeWire(kind, value));
}

/**
 * The text of a request body: the shape and its extra checks are applied, and
 * the result is the exact string to send. Keep it for a retry: a write sent
 * again must carry the same bytes under the same `idem`.
 * @param {string} kind a key of {@link SHAPES}
 * @param {any} value fields as the wire has them (ids as hex, bytes as base64url)
 * @returns {string}
 */
export function encodeWire(kind, value) {
  shape(specOf(kind), value);
  checkStep(kind, value);
  return JSON.stringify(value);
}
