// The message protocol between the page and the two workers, and the code that
// answers it. It has no dependency on a worker API: `createDispatcher` takes
// the loaded WASM module and returns a function from a request to a reply, so
// the workers are a few lines and the Node tests run the real thing.
//
// Request: { id, target: "vault" | "job", method, args }
// Reply:   { id, ok: true, value } | { id, ok: false, code }
//
// The vault worker is long-lived and holds the Vault and the UnlockJob. The job
// worker is short-lived and answers one call: `argon2_export_key`, the slow
// step of an export or an import file, or `argon2_pin_key`, the Argon2id of a
// new PIN (its 32-byte result goes on to `wrap_pin_key` in the vault worker). A reply never carries anything but
// values and a code: no message text of an error ever leaves the worker.
//
// Import port: a `MessagePort` that the page hands the vault worker with the
// message `{ id, target: "vault", method: IMPORT_PORT, args: [] }` and the port
// in the transfer list (`client.importPort()` does this). The page passes the
// other end on to an import worker, which sends
// `{ id, method: "encrypt_item", args: [itemId, 1, draft, NO_EXISTING, nowMs] }`
// and gets `{ id, ok: true, value: { rev, envelope, tag } }` or
// `{ id, ok: false, code }`. The one other message is the import of a passkey
// of another program into a new login:
// `{ id, method: "passkey_import", args: [itemId, 1, draft, passkey, nowMs] }`
// (the reply is `{ item: { rev, envelope, tag }, rp_id, notes }`; the key and
// the seeds of `passkey` are wiped here when the call ends). Nothing else goes
// through it: no other method, no other revision, no existing item, no passkey
// in a draft, so the port can seal new items and do nothing more. It belongs to the vault that was open when it came: when
// that vault is locked or replaced, the port is closed, after a last message
// `{ closed: true }`. Ending the vault worker (`client.lock()`) closes it too.

/** Methods of the UnlockJob (sign in, registration, account flows). */
export const JOB_METHODS = new Set([
  "login_start",
  "login_finish",
  "unlock_password",
  "confirm_password",
  "unlock_recovery",
  "unlock_prf",
  "pin_unlock",
  "register_start",
  "register_finish",
  "create_account",
  "change_password",
  "recover",
  "recover_sign",
  "recover_done",
  "rekey",
  "reauth_grant",
  "clear",
]);

/** Job methods that take the Vault as their first argument. */
export const NEEDS_VAULT = new Set(["change_password", "rekey", "reauth_grant"]);

/** Job methods whose result holds a `vault`: the worker keeps it. */
export const MAKES_VAULT = new Set([
  "unlock_password",
  "unlock_recovery",
  "unlock_prf",
  "pin_unlock",
  "create_account",
  "recover",
]);

/** Functions of the module that need no state. */
export const STATELESS = new Set([
  "setup_qr_build",
  "setup_qr_parse",
  "check_master_password",
  "check_code",
  "totp_parse",
  "import_header",
  "ferret_aaguid",
  "prf_salt_new",
  "sync_memory_new",
  "sync_memory_prune",
  "page_origin",
  "same_site",
  "display_host",
  "generate_password",
  "generate_passphrase",
]);

/**
 * The AAGUID that Ferret writes into every passkey it makes
 * (`dc704a44-b994-410c-a689-ed8d71a84ac3`). A test compares it with
 * `ferret_aaguid()` of the build. Pass the AAGUID of a new registration to
 * `wrap_prf`, which refuses Ferret's own.
 */
export const FERRET_AAGUID = Object.freeze([
  0xdc, 0x70, 0x4a, 0x44, 0xb9, 0x94, 0x41, 0x0c, 0xa6, 0x89, 0xed, 0x8d, 0x71, 0xa8, 0x4a, 0xc3,
]);

/**
 * The value of `existing` in `passkey_create` that says "no passkeys are
 * stored". An empty array is refused instead: "none" has to be a decision.
 */
export const NO_EXISTING = "no_existing";

/**
 * The value of `stored_credential_ids` in `wrap_prf` that says "the vault has
 * no passkey items". An empty array is refused instead, as for `existing`.
 */
export const NO_STORED_PASSKEYS = "no_stored_passkeys";

/** The method name of the message that hands the vault worker an import port. */
export const IMPORT_PORT = "import_port";

/** The length of an item id. */
const ITEM_ID_LENGTH = 16;

/**
 * The call for one request that came over an import port, or `invalid_input`.
 * The request must be exactly
 * `{ id, method: "encrypt_item", args: [itemId, 1, draft, NO_EXISTING, nowMs] }`
 * or
 * `{ id, method: "passkey_import", args: [itemId, 1, draft, passkey, nowMs] }`:
 * a new item (16 bytes, not the manifest id of zeros) at revision 1 and a draft
 * object without a passkey, then `NO_EXISTING` where an existing item would be
 * named, or the passkey of another program, a plain object that has only the
 * fields of `IMPORT_PASSKEY_FIELDS`. The time is checked with the other
 * arguments of the method.
 * @returns {{ method: string, args: any[] }}
 */
export function importCall(request) {
  const bad = () => new FerretError("invalid_input");
  if (request === null || typeof request !== "object") throw bad();
  const method = request.method;
  if ((method !== "encrypt_item" && method !== "passkey_import") || !Array.isArray(request.args) || request.args.length !== 5) throw bad();
  const [itemId, rev, draft, third, nowMs] = request.args;
  if (!(itemId instanceof Uint8Array) || itemId.length !== ITEM_ID_LENGTH || itemId.every((b) => b === 0)) {
    throw bad();
  }
  if (rev !== 1) throw bad();
  if (draft === null || typeof draft !== "object" || Array.isArray(draft) || ArrayBuffer.isView(draft)) throw bad();
  if (Object.hasOwn(draft, "passkey") && draft.passkey !== undefined && draft.passkey !== null) throw bad();
  assertWellFormed(draft);
  if (method === "encrypt_item") {
    if (third !== NO_EXISTING) throw bad();
    const args = [itemId, 1, draft, undefined, nowMs];
    assertArgTypes("encrypt_item", args);
    return { method, args };
  }
  assertImportPasskey(third);
  const args = [itemId, 1, draft, third, nowMs];
  assertArgTypes("passkey_import", args);
  return { method, args };
}

/** The arguments of `encrypt_item` for a request over an import port (see {@link importCall}). */
export function importArgs(request) {
  if (request?.method !== "encrypt_item") throw new FerretError("invalid_input");
  return importCall(request).args;
}

/**
 * The fields of the `passkey` argument of `passkey_import`, by the type they must have: `bytes` a
 * `Uint8Array`, `text` a well-formed string, `number` a finite number. `IMPORT_PASSKEY_REQUIRED` must be there; of
 * the key exactly one form is given, and the two seeds come together or not at all.
 */
export const IMPORT_PASSKEY_FIELDS = Object.freeze({
  cred_id: "bytes",
  rp_id: "text",
  user_handle: "bytes",
  user_name: "text",
  rp_name: "text",
  user_display_name: "text",
  created: "number",
  counter: "number",
  key_pkcs8: "bytes",
  key_jwk: "text",
  prf_seed_uv: "bytes",
  prf_seed_nouv: "bytes",
});

const IMPORT_PASSKEY_REQUIRED = ["cred_id", "rp_id", "user_handle", "user_name", "created"];

/** The byte arguments of an import `passkey` that are wiped when the call ends. */
const IMPORT_PASSKEY_SECRET = ["key_pkcs8", "prf_seed_uv", "prf_seed_nouv"];

/** Throws `invalid_input` unless `passkey` is the plain object `passkey_import` takes. */
function assertImportPasskey(passkey) {
  const bad = () => new FerretError("invalid_input");
  if (passkey === null || typeof passkey !== "object" || Array.isArray(passkey) || ArrayBuffer.isView(passkey)) throw bad();
  const proto = Object.getPrototypeOf(passkey);
  if (proto !== Object.prototype && proto !== null) throw bad();
  for (const key of Object.keys(passkey)) {
    if (!Object.hasOwn(IMPORT_PASSKEY_FIELDS, key)) throw bad();
  }
  for (const key of IMPORT_PASSKEY_REQUIRED) {
    if (passkey[key] === undefined) throw bad();
  }
  for (const [key, kind] of Object.entries(IMPORT_PASSKEY_FIELDS)) {
    const v = passkey[key];
    if (v === undefined) continue;
    const ok = kind === "bytes" ? v instanceof Uint8Array : kind === "text" ? typeof v === "string" && isWellFormed(v) : typeof v === "number" && Number.isFinite(v);
    if (!ok) throw bad();
  }
  const forms = (passkey.key_pkcs8 === undefined ? 0 : 1) + (passkey.key_jwk === undefined ? 0 : 1);
  if (forms !== 1) throw bad();
  if ((passkey.prf_seed_uv === undefined) !== (passkey.prf_seed_nouv === undefined)) throw bad();
}

/** Wipes the key and the seeds of an import `passkey` that this side owns. */
function wipeImportPasskey(passkey) {
  if (passkey === null || typeof passkey !== "object") return;
  for (const key of IMPORT_PASSKEY_SECRET) {
    if (passkey[key] instanceof Uint8Array) passkey[key].fill(0);
  }
}

/** The functions of the job worker: the slow Argon2id steps, one call per worker. */
export const JOB_WORKER_FUNCTIONS = new Set(["argon2_export_key", "argon2_pin_key"]);

/**
 * Which arguments of a call are secrets: a `Uint8Array` there is wiped on the
 * sending side after it has been copied for the worker, and by the worker
 * after the call.
 */
export const SECRET_ARGS = {
  login_start: [0],
  register_start: [0],
  pin_unlock: [0],
  unlock_prf: [2],
  wrap_pin: [0],
  wrap_pin_key: [0],
  argon2_pin_key: [0],
  wrap_prf: [2],
  export_begin: [3],
  export_finish: [0],
  import_open: [1],
  argon2_export_key: [0, 4],
  check_master_password: [0],
  reveal_plain_export: [3],
};

/**
 * The arguments that must be a `Uint8Array` when they reach the worker: the
 * secrets above (passwords have been encoded from text by then) and the
 * 32-byte keys. The second item says whether the argument may be left out
 * (`undefined` or `null`); the third whether an all-zero array is refused.
 *
 * All-zero is refused for a key because an array that is all zero is what a
 * secret array looks like after it has been wiped: the client wipes the
 * arrays it is given, so a call that is repeated with the same variable would
 * otherwise go through with a key of zeros (a PRF wrap the server could open,
 * an export under a known key). That call fails with `input_all_zero`, the
 * code that the core gives for the same input, so the two layers agree. A
 * value that is not a `Uint8Array` at all is `invalid_input`, the JavaScript
 * side's code for a wrong type.
 */
export const BYTES_ARGS = {
  login_start: [[0, false, false]],
  register_start: [[0, false, false]],
  pin_unlock: [[0, false, false]],
  unlock_prf: [[2, false, true]],
  wrap_pin: [[0, false, false]],
  // The 32 bytes of KEK_pin: never all zero (a key that was wiped).
  wrap_pin_key: [[0, false, true]],
  argon2_pin_key: [[0, false, false]],
  wrap_prf: [[2, false, true]],
  export_begin: [[3, true, true]],
  export_finish: [[0, false, true]],
  import_open: [[1, false, true]],
  argon2_export_key: [[0, false, false], [4, true, false]],
  check_master_password: [[0, false, false]],
  reveal_plain_export: [[3, true, true]],
  // The rollback memory is public data (item ids and revision numbers), so it
  // is typed but neither wiped nor refused when it looks empty.
  verify_checkpoint: [[3, false, false]],
  accept_rows: [[2, false, false]],
  verify_tombstone: [[0, false, false], [2, false, false]],
  // The id of the copy: public, typed so that nothing but bytes reaches Rust.
  copy_item: [[1, false, false]],
  rekey: [[2, false, false]],
  sync_memory_prune: [[0, false, false]],
  // The AAGUID of a new passkey method: display data, typed. All zero is a
  // valid value (an authenticator that reports none), so it is not refused.
  manifest_add_method: [[2, false, false]],
  // Sharing: a sealed record (or none), a sealed contact book (or none), an
  // account id, the shares active in the inbox (or none), a share id, a row's `ik_commit` (or none) and the shares a
  // re-key keeps without a new grant (or none). All public or sealed, typed
  // so that nothing but bytes reaches Rust.
  sharing_record_open: [[0, true, false]],
  contacts_open: [[1, true, false]],
  contacts_rebase: [[1, false, false]],
  contact_confirm: [[2, true, false]],
  contacts_seal: [[0, true, false]],
  contact_remove: [[0, false, false]],
  share_seal: [[2, false, false], [3, true, false]],
  row_sign: [[1, true, false]],
  rekey_item: [[3, true, false], [4, true, false]],
};

/** Arguments that are master or export password text: a string is encoded. */
export const TEXT_ARGS = {
  login_start: [0],
  register_start: [0],
  pin_unlock: [0],
  argon2_export_key: [0, 4],
  check_master_password: [0],
  wrap_pin: [0],
  argon2_pin_key: [0],
};

/**
 * The arguments that the Rust side takes as `u32` (handles, indexes, profile
 * numbers). `wasm-bindgen` coerces a JavaScript value before Rust sees it
 * (`4294967297` becomes `1`, `1.9` becomes `1`, `"3"` becomes `3`), so they are
 * checked here: a number that is a whole number from 0 to 2^32 - 1. The second
 * item says whether the argument may be left out (`undefined` or `null`).
 */
export const U32_ARGS = {
  close_item: [[0, false]],
  item_view: [[0, false]],
  reveal_item_field: [[0, false], [1, false]],
  reveal_password_history: [[0, false], [1, false]],
  item_field_equals: [[0, false]],
  reveal_item_notes: [[0, false]],
  reveal_totp_secret: [[0, false]],
  totp_code: [[0, false]],
  encrypt_item: [[3, true]],
  copy_item: [[0, false]],
  passkey_create: [[8, true]],
  passkey_create_confirm: [[0, false]],
  passkey_create_abort: [[0, false]],
  passkey_get: [[0, false]],
  import_view: [[0, false]],
  import_seal: [[0, false]],
  login_finish: [[1, false]],
  register_finish: [[1, false]],
  setup_qr_build: [[2, false]],
  // Sharing: item handles, numbers of opened shares and of contacts waiting
  // for a confirmation.
  contact_confirm: [[0, false]],
  contacts_floor: [[0, false]],
  share_seal: [[0, false]],
  row_sign: [[0, false]],
  rekey_item: [[0, false], [5, true]],
  open_shared_item: [[0, false]],
  share_close: [[0, false]],
  sharing_record_seal_floor: [[0, false]],
  sharing_floor_commit: [[0, false]],
};

/** Throws `invalid_input` unless the `u32` arguments of a call are whole numbers in range. */
export function assertU32Args(method, args) {
  for (const [index, optional] of argsOf(U32_ARGS, method)) {
    const v = args[index];
    if (optional && (v === undefined || v === null)) continue;
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 0xffffffff) {
      throw new FerretError("invalid_input");
    }
  }
}

/**
 * The arguments that the Rust side takes as a `String` and that are public
 * text (a device name, page addresses). The second item says whether the
 * argument may be left out (`undefined` or `null`). `wasm-bindgen` would not
 * check the type of a value that is not a string.
 */
export const STRING_ARGS = {
  copy_item: [[3, true]],
  // Page addresses (public text): `wasm-bindgen` would not check the type.
  match_page: [[0, false]],
  page_origin: [[0, false]],
  same_site: [[0, false], [1, false]],
  display_host: [[0, false]],
  // The field id is public; the candidate is the value to compare (a secret
  // the caller already holds), which must be a string without a lone
  // surrogate (see WELL_FORMED_ARGS).
  item_field_equals: [[1, false], [2, false]],
  items_with_field_value: [[1, false], [2, false]],
  // The name of a new passkey method (see WELL_FORMED_ARGS).
  manifest_add_method: [[3, false]],
  // The RP ID of a request, or none (the host of the origin).
  passkey_site: [[1, true]],
  // The e-mail a lookup gave, stored in the contact book (see WELL_FORMED_ARGS).
  contact_candidate: [[1, false]],
};

/**
 * The arguments that the Rust side takes as a `bool` and that decide what the
 * user is told or what leaves the vault: the BE and BS flags of a new passkey
 * method, `sk_bit` of the setup QR, and `include_passkeys` of the plain export
 * (it puts the private keys of passkeys in the file). `wasm-bindgen` turns any
 * truthy value into `true` (the string `"false"` as well), so they must be
 * booleans here.
 */
export const BOOL_ARGS = {
  manifest_add_method: [4, 5],
  reveal_plain_export: [2],
  // `sk_bit` says whether the account has a secret key: the setup QR of the emergency sheet carries it.
  setup_qr_build: [3],
  // `after_restore` lets a re-key put an item below the revision the sharing record holds.
  rekey_item: [2],
  // `free_room`: the user's removal to make room, which also lets the floors of the person's shares go.
  contact_remove: [1],
};

/** Throws `invalid_input` unless the boolean arguments of a call are booleans. */
export function assertBoolArgs(method, args) {
  for (const index of argsOf(BOOL_ARGS, method)) {
    if (typeof args[index] !== "boolean") throw new FerretError("invalid_input");
  }
}

/** Throws `invalid_input` unless the text arguments of a call are strings (or left out where allowed). */
export function assertStringArgs(method, args) {
  for (const [index, optional] of argsOf(STRING_ARGS, method)) {
    const v = args[index];
    if (optional && (v === undefined || v === null)) continue;
    if (typeof v !== "string") throw new FerretError("invalid_input");
  }
}

/**
 * Text arguments that are compared byte for byte in the core: a string with a
 * lone surrogate is `invalid_input`. `wasm-bindgen` would turn the surrogate
 * into U+FFFD without a word, and a candidate that is changed on the way in
 * could equal a stored value that it is not.
 */
export const WELL_FORMED_ARGS = {
  item_field_equals: [2],
  items_with_field_value: [2],
  // A lone surrogate in the name would become U+FFFD without a word.
  manifest_add_method: [3],
  // The e-mail of a contact, stored in the book as it is.
  contact_candidate: [1],
};

/** Throws `invalid_input` for a lone surrogate in a text argument of `WELL_FORMED_ARGS`. */
export function assertWellFormedArgs(method, args) {
  for (const index of argsOf(WELL_FORMED_ARGS, method)) {
    const v = args[index];
    if (typeof v !== "string" || !isWellFormed(v)) throw new FerretError("invalid_input");
  }
}

/**
 * The arguments that the Rust side takes as a list of `u32` (item handles).
 * `wasm-bindgen` copies a list into a `Uint32Array`, which turns `4294967297`
 * into `1` and `"3"` into `3`, so the list is checked here: an array (or a
 * `Uint32Array`) of whole numbers from 0 to 2^32 - 1, at most `MAX_LIST` long.
 */
export const U32_LIST_ARGS = {
  match_page: [1],
  items_with_field_value: [0],
};

/** The most handles one call may list (the most items a vault keeps open). */
export const MAX_LIST = 4096;

/** Throws `invalid_input` unless the list arguments of a call are lists of `u32`. */
export function assertU32ListArgs(method, args) {
  for (const index of argsOf(U32_LIST_ARGS, method)) {
    const v = args[index];
    if (!(Array.isArray(v) || v instanceof Uint32Array) || v.length > MAX_LIST) {
      throw new FerretError("invalid_input");
    }
    for (let i = 0; i < v.length; i++) {
      const n = v[i];
      if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 0xffffffff) {
        throw new FerretError("invalid_input");
      }
    }
  }
}

/** The length of every key in `BYTES_ARGS`. */
const KEY_LENGTH = 32;

/** The largest integer a JavaScript number holds exactly (2^53). */
const MAX_SAFE = 9_007_199_254_740_992;
/** Plausible ceilings of a time: seconds and milliseconds since 1970 (year ~3300). */
const MAX_SECONDS = 4e10;
const MAX_MILLIS = 4e13;

/**
 * The arguments that the Rust side takes as `f64` (revisions, sequence
 * numbers, times). `wasm-bindgen` coerces a JavaScript value first: `null`,
 * `""` and `false` become 0 and `"5"` becomes 5, so they are checked here.
 * The second item is the kind:
 *
 * * `"u64"`: a whole number from 0 to 2^53 (a revision, a sequence number, a
 *   generation);
 * * `"seconds"`: a finite number from 0 to 4e10, unix seconds (a fraction is
 *   allowed; it is dropped);
 * * `"millis"`: a finite number from 0 to 4e13, unix milliseconds.
 *
 * A time in the wrong unit (`Date.now()` where seconds are meant) is above the
 * ceiling and is `invalid_input`.
 */
export const F64_ARGS = {
  open_item: [[1, "u64"]],
  encrypt_item: [[1, "u64"], [4, "millis"]],
  copy_item: [[2, "millis"]],
  make_tombstone: [[1, "u64"]],
  verify_tombstone: [[1, "u64"]],
  make_checkpoint: [[0, "u64"]],
  verify_checkpoint: [[2, "u64"]],
  accept_older_state: [[2, "u64"]],
  accept_rows: [[1, "u64"]],
  totp_code: [[1, "seconds"]],
  wrap_prf: [[4, "u64"]],
  passkey_create: [[1, "u64"], [7, "millis"]],
  passkey_import: [[1, "u64"], [4, "millis"]],
  reveal_plain_export: [[4, "millis"]],
  reauth_grant: [[1, "millis"]],
  export_begin: [[1, "millis"]],
  import_seal: [[2, "u64"]],
  // Sharing: the accepted restore epoch, book revisions, a confirmation time
  // and a revision of a shared item.
  sharing_record_open: [[1, "u64"]],
  contacts_open: [[0, "u64"]],
  contacts_rebase: [[0, "u64"]],
  contact_confirm: [[1, "millis"]],
  contacts_floor: [[1, "u64"]],
  contacts_commit: [[0, "u64"]],
  sharing_record_seal_floor: [[1, "u64"]],
  sharing_floor_commit: [[1, "u64"]],
};

/** Throws `invalid_input` unless the `f64` arguments of a call are numbers of their kind. */
export function assertF64Args(method, args) {
  for (const [index, kind] of argsOf(F64_ARGS, method)) {
    const v = args[index];
    const ok =
      typeof v === "number" &&
      Number.isFinite(v) &&
      v >= 0 &&
      (kind === "u64"
        ? Number.isInteger(v) && v <= MAX_SAFE
        : v <= (kind === "seconds" ? MAX_SECONDS : MAX_MILLIS));
    if (!ok) throw new FerretError("invalid_input");
  }
}

/**
 * Throws `invalid_input` unless the byte arguments of a call (`BYTES_ARGS`) are
 * `Uint8Array`s and the keys among them are not all zero (`input_all_zero`,
 * the code that the core gives for the same input).
 */
export function assertBytesArgs(method, args) {
  for (const [index, optional, rejectZero] of argsOf(BYTES_ARGS, method)) {
    const v = args[index];
    if (optional && (v === undefined || v === null)) continue;
    if (!(v instanceof Uint8Array)) throw new FerretError("invalid_input");
    // A key is 32 bytes. Another length keeps the code the core gives for it
    // (`input_too_short`, `input_too_long`): the length is checked first, the
    // zeros only in an array of the right length.
    if (rejectZero && v.length === KEY_LENGTH && v.every((b) => b === 0)) throw new FerretError("input_all_zero");
  }
}

/** All the type checks of the arguments of one call. */
export function assertArgTypes(method, args) {
  assertBytesArgs(method, args);
  assertU32Args(method, args);
  assertF64Args(method, args);
  assertStringArgs(method, args);
  assertBoolArgs(method, args);
  assertWellFormedArgs(method, args);
  assertU32ListArgs(method, args);
}

/**
 * The entry of a table for a method name, or nothing. A plain lookup would
 * find `constructor` and `toString` on the prototype of the table.
 */
export function argsOf(table, method) {
  return typeof method === "string" && Object.hasOwn(table, method) ? table[method] : [];
}

/** An error with a stable code and no data. */
export class FerretError extends Error {
  constructor(code) {
    super(code);
    this.name = "FerretError";
    this.code = code;
  }
}

/** Whether a string has no lone surrogate. */
export function isWellFormed(s) {
  if (typeof s.isWellFormed === "function") return s.isWellFormed();
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/**
 * Encodes password text as UTF-8. A string with a lone surrogate is
 * `invalid_input`: `TextEncoder` would turn it into U+FFFD without a word, and
 * a password that is changed on the way in cannot be typed again.
 */
export function encodeSecretText(text) {
  if (typeof text !== "string" || !isWellFormed(text)) {
    throw new FerretError("invalid_input");
  }
  return new TextEncoder().encode(text);
}

/** Throws `invalid_input` for a lone surrogate in any string of `value`. */
export function assertWellFormed(value, depth = 0) {
  if (typeof value === "string") {
    if (!isWellFormed(value)) throw new FerretError("invalid_input");
  } else if (value !== null && typeof value === "object" && depth < 8) {
    if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return;
    for (const v of Array.isArray(value) ? value : Object.values(value)) {
      assertWellFormed(v, depth + 1);
    }
  }
}

/** The `ArrayBuffer`s of every `Uint8Array` in a reply, to be transferred. */
export function transferables(value, out = new Set(), depth = 0) {
  if (value instanceof Uint8Array) {
    // Only a buffer the array owns entirely can be handed over.
    if (value.byteOffset === 0 && value.byteLength === value.buffer.byteLength) {
      out.add(value.buffer);
    }
  } else if (value !== null && typeof value === "object" && depth < 8) {
    for (const v of Array.isArray(value) ? value : Object.values(value)) {
      transferables(v, out, depth + 1);
    }
  }
  return [...out];
}

/**
 * The code of a failure. A `TypeError` is a call with a wrong argument that
 * `wasm-bindgen` refused (an `undefined` where a string is needed, a wrong
 * object): that is `invalid_input`, and the session goes on. Anything else
 * without a code (a trap or abort in WASM, a `RangeError` of a heap that could
 * not grow, a value that is not an `Error`) is `internal`, which ends the
 * worker.
 */
function codeOf(e) {
  if (e && typeof e.code === "string" && /^[a-z0-9_]{1,64}$/.test(e.code)) return e.code;
  return e instanceof TypeError ? "invalid_input" : "internal";
}

function wipeSecretArgs(method, args) {
  for (const i of argsOf(SECRET_ARGS, method)) {
    if (args[i] instanceof Uint8Array) args[i].fill(0);
  }
}

function requireVault(vault) {
  if (!vault) throw new FerretError("vault_locked");
  return vault;
}

/**
 * The dispatcher of the vault worker.
 *
 * @param wasm the module (`import * as wasm from "../pkg-web/ferret_core_wasm.js"`
 *             after `init()`, or `require("../pkg-node/...")`)
 */
export function createDispatcher(wasm) {
  let vault = null;
  const job = new wasm.UnlockJob();
  // The import ports of the vault that is open now.
  const importPorts = new Set();
  const vaultMethods = new Set(
    Object.getOwnPropertyNames(wasm.Vault.prototype).filter(
      (n) =>
        n !== "constructor" &&
        n !== "free" &&
        !n.startsWith("__") &&
        typeof wasm.Vault.prototype[n] === "function",
    ),
  );

  const closeImportPorts = () => {
    for (const port of importPorts) closePort(port);
    importPorts.clear();
  };

  const dropVault = () => {
    closeImportPorts();
    if (vault) {
      vault.lock();
      vault.free();
      vault = null;
    }
  };

  // One request over an import port: `encrypt_item` or `passkey_import` of a new item, nothing else.
  function importDispatch(request) {
    const id = request?.id;
    try {
      const { method, args } = importCall(request);
      const value = requireVault(vault)[method](...args);
      return { reply: { id, ok: true, value }, transfer: transferables(value) };
    } catch (e) {
      return { reply: { id, ok: false, code: codeOf(e) }, transfer: [] };
    } finally {
      // The key and the seeds that came over the port are wiped whatever the call returned (a refused request too).
      if (request?.method === "passkey_import" && Array.isArray(request.args)) wipeImportPasskey(request.args[3]);
    }
  }

  function attachImportPort(port) {
    importPorts.add(port);
    port.onmessage = (event) => {
      if (!importPorts.has(port)) return;
      const { reply, transfer } = importDispatch(event.data);
      port.postMessage(reply, transfer);
    };
    // The other side closed it (where the platform says so).
    port.addEventListener?.("close", () => importPorts.delete(port));
    port.start?.();
  }

  function call(method, args) {
    if (method === "lock") {
      dropVault();
      job.clear();
      return null;
    }
    if (STATELESS.has(method)) return wasm[method](...args);
    if (JOB_METHODS.has(method)) {
      const full = NEEDS_VAULT.has(method) ? [requireVault(vault), ...args] : args;
      const result = job[method](...full);
      if (MAKES_VAULT.has(method)) {
        dropVault();
        vault = result.vault;
        delete result.vault;
      }
      return result;
    }
    if (vaultMethods.has(method)) {
      return requireVault(vault)[method](...args);
    }
    throw new FerretError("invalid_input");
  }

  /**
   * Answers one request of the page. `ports` are the ports that came with it
   * (`event.ports` in the worker): only the import port message takes one, and
   * any other port is closed at once.
   */
  return function dispatch(request, ports = []) {
    const id = request?.id;
    const args = Array.isArray(request?.args) ? request.args : [];
    const given = Array.isArray(ports) ? [...ports] : [];
    try {
      if (request?.target !== "vault" || typeof request.method !== "string") {
        throw new FerretError("invalid_input");
      }
      if (request.method === IMPORT_PORT) {
        if (given.length !== 1 || args.length !== 0) throw new FerretError("invalid_input");
        // A port for no vault is refused (and closed below).
        requireVault(vault);
        attachImportPort(given.pop());
        return { reply: { id, ok: true, value: null }, transfer: [] };
      }
      assertArgTypes(request.method, args);
      const value = call(request.method, args);
      return { reply: { id, ok: true, value }, transfer: transferables(value) };
    } catch (e) {
      return { reply: { id, ok: false, code: codeOf(e) }, transfer: [] };
    } finally {
      for (const port of given) closePort(port);
      wipeSecretArgs(request?.method, args);
    }
  };
}

/** Closes a port of the vault worker, after a last message that says so. */
function closePort(port) {
  try {
    port.onmessage = null;
    port.postMessage({ closed: true });
  } catch {
    // A port that cannot take the message is closed all the same.
  }
  try {
    port.close();
  } catch {
    // Already closed.
  }
}

/** The dispatcher of the job worker: `argon2_export_key` and nothing else. */
export function createJobDispatcher(wasm) {
  return function dispatch(request) {
    const id = request?.id;
    const args = Array.isArray(request?.args) ? request.args : [];
    try {
      if (
        request?.target !== "job" ||
        typeof request.method !== "string" ||
        !JOB_WORKER_FUNCTIONS.has(request.method)
      ) {
        throw new FerretError("invalid_input");
      }
      assertBytesArgs(request.method, args);
      const value = wasm[request.method](...args);
      return { reply: { id, ok: true, value }, transfer: transferables(value) };
    } catch (e) {
      return { reply: { id, ok: false, code: codeOf(e) }, transfer: [] };
    } finally {
      wipeSecretArgs(request?.method, args);
    }
  };
}
