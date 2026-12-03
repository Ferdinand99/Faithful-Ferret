// Helpers for the tests of sharing: a small model of the server's sharing routes, an API client over it that reads
// every answer with the wire shapes (as the real one does), and a fake of the crypto client's sharing calls that
// keeps the binding's rules (a pin that is never lowered, a book floor, confirmed contacts only, a row signed by
// the sharer and under the item key of the grant, the floor of a shared item). Nothing here is real cryptography:
// keys are hashes of names, and a "seal" is a mask anyone could take off. Every value is a test value.
import { createHash, randomBytes } from "node:crypto";
import { ApiError } from "../../src/api.mjs";
import { b64u, hex16 } from "../../src/b64.mjs";
import { checkStep, readWire } from "../../src/wire.mjs";

export const SERVER = "https://vault.example";
const enc = new TextEncoder();
const dec = new TextDecoder();

/** @param {...(string | Uint8Array)} parts */
const sha = (...parts) => new Uint8Array(createHash("sha256").update(Buffer.concat(parts.map((p) => (typeof p === "string" ? Buffer.from(p) : Buffer.from(p))))).digest());
const sig64 = (/** @type {(string | Uint8Array)[]} */ ...parts) => new Uint8Array([...sha("a", ...parts), ...sha("b", ...parts)]);
const eq = (/** @type {Uint8Array} */ a, /** @type {Uint8Array} */ b) => a.length === b.length && a.every((x, i) => x === b[i]);
const hex = (/** @type {Uint8Array} */ b) => Buffer.from(b).toString("hex");

/** A refusal with a code, as the crypto client gives one. */
export class CoreError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(code);
    this.name = "FerretError";
    this.code = code;
  }
}
const fail = (/** @type {string} */ code) => {
  throw new CoreError(code);
};

/** A fresh 16-byte id as hex. */
export const newId = () => randomBytes(16).toString("hex");

/** The public keys of an account at a generation, in the wire form. `salt` makes other keys at the same generation. */
export function keysOf(accountId, generation = 1, salt = "") {
  return {
    key_generation: generation,
    sign_public: b64u.encode(sha("sign", accountId, String(generation), salt)),
    seal_public: b64u.encode(sha("seal", accountId, String(generation), salt)),
    self_sig: b64u.encode(sig64("self", accountId, String(generation), salt)),
  };
}

/** The 30-digit code of public keys (wire form). @param {string} accountId @param {Record<string, any>} keys */
export function codeOf(accountId, keys) {
  const fp = sha("fp", accountId, keys.sign_public, keys.seal_public);
  const groups = [];
  for (let i = 0; i < 6; i += 1) groups.push(String(((fp[i * 2] << 8) | fp[i * 2 + 1]) % 100000).padStart(5, "0"));
  return groups.join(" ");
}

const commitOf = (/** @type {Uint8Array} */ ik) => sha("commit", ik);

// ------------------------------------------------------------------ the server

/**
 * The sharing routes of one server, for several accounts. Rows of the sharer's vault are kept here too (the
 * tests write them as the engine would).
 */
export class SharingServer {
  constructor() {
    /** @type {Map<string, { email: string, vaultId: string, keys: Record<string, any> | null, keysWrap: string | null, book: { rev: number, blob?: string }, items: Map<string, { rev: number, blob: string | null, tag: string | null }> }>} */
    this.accounts = new Map();
    /** @type {Map<string, any>} */
    this.shares = new Map();
    /** The newest signed revision of each shared item: `<sharer>.<item>` -> `{ rev, ik_commit, row_sig }`. @type {Map<string, any>} */
    this.sigs = new Map();
    /** @type {Set<string>} */
    this.rekeyDue = new Set();
    /** Every request: `[account, method, path]`. @type {string[][]} */
    this.log = [];
    this.offline = false;
    this.seq = 1;
    /** One refusal to answer the next request of a route (`"POST /api/sharing/stop"`) with, before anything is done. @type {{ route: string, status: number, error: string } | null} */
    this.refuseNext = null;
  }

  /** @param {string} email @param {string} [id] @returns {string} the account id */
  addAccount(email, id = newId()) {
    this.accounts.set(id, { email, vaultId: newId(), keys: null, keysWrap: null, book: { rev: 0 }, items: new Map() });
    return id;
  }

  /** @param {string} id */
  account(id) {
    const a = this.accounts.get(id);
    if (!a) throw new Error(`no account ${id}`);
    return a;
  }

  /** The sharer's vault gets a row (an ordinary write, as the engine makes it). */
  writeRow(accountId, itemId, row) {
    this.account(accountId).items.set(itemId, { rev: row.rev, blob: row.blob, tag: row.tag });
  }

  /** @param {string} who @param {string} method @param {string} path @param {any} body @returns {{ status: number, body?: any }} */
  handle(who, method, path, body) {
    this.log.push([who, method, path]);
    const me = this.account(who);
    const route = `${method} ${path.replace(/[0-9a-f]{32}/g, ":id")}`;
    if (this.refuseNext !== null && this.refuseNext.route === route) {
      const { status, error } = this.refuseNext;
      this.refuseNext = null;
      return { status, body: { error } };
    }
    const ids = path.match(/[0-9a-f]{32}/g) ?? [];
    const notFound = { status: 404, body: { error: "not_found" } };
    switch (route) {
      case "GET /api/sharing/keys/self":
        return me.keys === null ? notFound : { status: 200, body: { ...me.keys, keys_wrap: me.keysWrap, vk_epoch: 1 } };
      case "POST /api/auth/challenge":
        return { status: 200, body: { nonce: b64u.encode(randomBytes(32)), expires_in: 300 } };
      case "PUT /api/sharing/keys/self": {
        const { keys_wrap: wrap, vk_epoch: _epoch, ...keys } = body;
        if (me.keys !== null && keys.key_generation <= me.keys.key_generation) return { status: 409, body: { error: "conflict" } };
        const first = me.keys === null;
        me.keys = keys;
        me.keysWrap = wrap;
        return { status: first ? 201 : 200 };
      }
      case "GET /api/sharing/contacts":
        return { status: 200, body: me.book.rev === 0 ? { rev: 0 } : { rev: me.book.rev, blob: me.book.blob } };
      case "PUT /api/sharing/contacts":
        if (body.base_rev !== me.book.rev) return { status: 409, body: { current_rev: me.book.rev } };
        me.book = { rev: body.base_rev + 1, blob: body.blob };
        return { status: 200, body: { rev: me.book.rev } };
      case "POST /api/sharing/lookup": {
        const found = [...this.accounts].find(([id, a]) => a.email === body.email && id !== who);
        if (!found) return notFound;
        if (found[1].keys === null) return { status: 409, body: { error: "no_sharing_keys" } };
        return { status: 200, body: { account_id: found[0], email: found[1].email, keys: found[1].keys } };
      }
      case "GET /api/sharing/inbox":
        return {
          status: 200,
          body: {
            shares: [...this.shares.values()]
              .filter((s) => s.recipient === who && !s.paused && this.accounts.get(s.sharer)?.items.get(s.item)?.blob)
              .map((s) => {
                const sharer = this.account(s.sharer);
                return {
                  share_id: s.id, sharer_id: s.sharer, sharer_vault_id: sharer.vaultId, sharer_email: sharer.email, sharer_keys: sharer.keys,
                  item_id: s.item, rev: this.sigs.get(`${s.sharer}.${s.item}`).rev, key_generation: s.key_generation,
                  ik_seal: s.ik_seal, grant_sig: s.grant_sig, created_at: 1_800_000_000,
                };
              }),
          },
        };
      case "GET /api/sharing/rows/:id": {
        const s = this.shares.get(ids[0]);
        if (!s || s.recipient !== who || s.paused) return notFound;
        const row = this.account(s.sharer).items.get(s.item);
        if (!row?.blob) return notFound;
        const sig = this.sigs.get(`${s.sharer}.${s.item}`);
        if (row.rev > sig.rev) return { status: 409, body: { error: "row_unsigned", signed_rev: sig.rev } };
        return { status: 200, body: { share_id: s.id, item_id: s.item, rev: row.rev, blob: row.blob, tag: row.tag, ik_commit: sig.ik_commit, row_sig: sig.row_sig } };
      }
      case "GET /api/sharing/outgoing": {
        const mine = [...this.shares.values()].filter((s) => s.sharer === who);
        const items = [...this.sigs].filter(([k]) => k.startsWith(`${who}.`)).map(([k, sig]) => {
          const item = k.slice(33);
          return { item_id: item, signed_rev: sig.rev, ik_commit: sig.ik_commit, rekey_due: this.rekeyDue.has(k) };
        });
        return {
          status: 200,
          body: {
            shares: mine.map((s) => ({
              share_id: s.id, item_id: s.item, recipient_id: s.recipient, recipient_email: this.account(s.recipient).email,
              key_generation: s.key_generation, recipient_keys: this.account(s.recipient).keys, paused: s.paused, created_at: 1_800_000_000,
            })),
            items,
          },
        };
      }
      case "POST /api/sharing/shares": {
        const row = me.items.get(body.item_id);
        if (!row?.blob) return notFound;
        if (row.rev !== body.rev) return { status: 409, body: { current_rev: row.rev } };
        const recipient = this.accounts.get(body.recipient_id);
        if (!recipient?.keys) return notFound;
        if (recipient.keys.key_generation !== body.key_generation) return { status: 409, body: { error: "key_changed" } };
        if ([...this.shares.values()].some((s) => s.sharer === who && s.item === body.item_id && s.recipient === body.recipient_id)) {
          return { status: 409, body: { error: "conflict" } };
        }
        this.shares.set(body.share_id, {
          id: body.share_id, sharer: who, item: body.item_id, recipient: body.recipient_id, key_generation: body.key_generation,
          ik_seal: body.ik_seal, grant_sig: body.grant_sig, paused: false,
        });
        this.sigs.set(`${who}.${body.item_id}`, { rev: body.rev, ik_commit: body.ik_commit, row_sig: body.row_sig });
        return { status: 201, body: { share_id: body.share_id } };
      }
      case "PUT /api/sharing/row-sig": {
        const row = me.items.get(body.item_id);
        if (!row?.blob || !this.sigs.has(`${who}.${body.item_id}`)) return notFound;
        if (row.rev !== body.rev) return { status: 409, body: { current_rev: row.rev } };
        this.sigs.set(`${who}.${body.item_id}`, { rev: body.rev, ik_commit: body.ik_commit, row_sig: body.row_sig });
        return { status: 200 };
      }
      case "POST /api/sharing/stop":
      case "POST /api/sharing/shares/:id/resume": {
        const resume = route.endsWith("resume");
        const item = body.item_id;
        const ofItem = [...this.shares.values()].filter((s) => s.sharer === who && s.item === item);
        const stop = resume ? [] : body.stop;
        const reseal = body.reseal.map((/** @type {any} */ r) => r.share_id);
        const resumed = resume ? this.shares.get(ids[0]) : null;
        if (resume && (!resumed || resumed.sharer !== who || !resumed.paused)) return notFound;
        const active = ofItem.filter((s) => !s.paused || s === resumed).map((s) => s.id);
        const named = [...stop, ...reseal];
        const exact = named.every((id) => ofItem.some((s) => s.id === id)) && new Set(named).size === named.length
          && reseal.every((id) => active.includes(id)) && active.filter((id) => !stop.includes(id)).every((id) => reseal.includes(id));
        if (!exact) return { status: 409, body: { error: "shares_changed" } };
        const row = me.items.get(item);
        if (!row?.blob || body.write.base_rev !== row.rev) {
          return { status: 409, body: row?.blob ? { current_rev: row.rev, blob: row.blob, tag: row.tag, deleted: false } : { current_rev: row?.rev ?? 0, deleted: row !== undefined } };
        }
        for (const id of stop) this.shares.delete(id);
        for (const r of body.reseal) Object.assign(this.shares.get(r.share_id), { ik_seal: r.ik_seal, grant_sig: r.grant_sig, key_generation: r.key_generation });
        if (resumed) resumed.paused = false;
        me.items.set(item, { rev: row.rev + 1, blob: body.write.blob, tag: body.write.tag });
        this.sigs.set(`${who}.${item}`, { rev: row.rev + 1, ik_commit: body.ik_commit, row_sig: body.row_sig });
        this.rekeyDue.delete(`${who}.${item}`);
        this.seq += 1;
        return { status: 200, body: { rev: row.rev + 1, seq: this.seq } };
      }
      default:
        throw new Error(`no route ${route}`);
    }
  }

  /** A restore: every share is paused (the server's sweep). */
  pauseAll() {
    for (const s of this.shares.values()) s.paused = true;
  }
}

/**
 * An API client for one account over the model: the request shapes are checked by the callers (`encodeWire`), the
 * answers are read with the wire shapes, and the errors look like the real client's.
 * @param {SharingServer} server @param {string} who
 */
export function sharingApi(server, who) {
  const answer = async (/** @type {string} */ method, /** @type {string} */ path, /** @type {any} */ body, /** @type {any} */ options = {}) => {
    await new Promise((resolve) => setImmediate(resolve)); // a request takes a turn, so two tabs can race
    if (server.offline) throw new ApiError(0, "network");
    const parsed = body === undefined ? undefined : JSON.parse(typeof body === "string" ? body : dec.decode(body));
    const { status, body: out } = server.handle(who, method, path, parsed);
    if (status >= 200 && status < 300) {
      if (out === undefined) {
        if (options.empty === true && (status === 200 || status === 201)) return null;
        throw new ApiError(status, "bad_response");
      }
      return options.shape ? readWire(options.shape, JSON.stringify(out)) : out;
    }
    if (typeof out?.error === "string") throw new ApiError(status, out.error, null, out);
    if (status === 409 && out && "current_rev" in out) {
      try {
        const row = readWire("conflict_res", JSON.stringify(out));
        checkStep("conflict_res", row);
        throw new ApiError(status, "conflict", null, row);
      } catch (error) {
        if (error instanceof ApiError) throw error;
        throw new ApiError(status, "bad_response");
      }
    }
    throw new ApiError(status, "bad_response");
  };
  return {
    get: (/** @type {string} */ path, /** @type {any} */ options) => answer("GET", path, undefined, options),
    post: (/** @type {string} */ path, /** @type {any} */ body, /** @type {any} */ options) => answer("POST", path, body, options),
    put: (/** @type {string} */ path, /** @type {any} */ body, /** @type {any} */ options) => answer("PUT", path, body, options),
    sendSigned: (/** @type {string} */ method, /** @type {string} */ path, /** @type {Uint8Array} */ bytes, /** @type {any} */ _proof, /** @type {any} */ options) => answer(method, path, bytes, options),
  };
}

// ------------------------------------------------------------------ the crypto client

/**
 * The sharing calls of the crypto client for one account (and vault). Own items are opened with `openOwn`.
 * @param {{ accountId: string, server?: SharingServer }} options
 */
export function fakeSharingClient({ accountId }) {
  /** @type {any} */
  let record = null;
  let epoch = 0;
  /** @type {any} */
  let keys = null;
  /** @type {any} */
  let waitingKeys = null;
  /** @type {any} */
  let book = null;
  /** @type {any} */
  let pendingBook = null;
  /** @type {Map<number, any>} */
  const candidates = new Map();
  /** @type {Map<number, any>} */
  const opened = new Map();
  /** Item handles: own items (`ik`) and shared ones (`share`). @type {Map<number, any>} */
  const handles = new Map();
  /** The own items of the vault: id -> { rev, ik, body }. @type {Map<string, any>} */
  const own = new Map();
  let next = 1;
  const state = { recordTooLarge: false, maxFloors: Infinity, floorBudget: 300, sealedRecords: 0, /** @type {any[]} */ rekeys: [] };

  const recordBytes = () => enc.encode(`REC${JSON.stringify(record)}`);
  const bookBlob = (/** @type {any} */ b, /** @type {number} */ rev) => enc.encode(`BOOK${rev}:${JSON.stringify(b)}`);
  const parseBook = (/** @type {Uint8Array} */ blob, /** @type {number} */ rev) => {
    const text = dec.decode(blob);
    const head = `BOOK${rev}:`;
    if (!text.startsWith(head)) fail("decrypt");
    return JSON.parse(text.slice(head.length));
  };
  const needRecord = () => record ?? fail("invalid_state");
  /**
   * The record's floor of an opened share's item rises, within the sharer's budget (`state.floorBudget`): at the budget the
   * oldest floor of the sharer's ended shares (not in `active`, sharer ‖ item, 32 bytes each) makes room; with none,
   * `contacts_full`.
   */
  const raiseFloor = (/** @type {any} */ s, /** @type {number} */ rev, /** @type {Uint8Array} */ active) => {
    if (!(active instanceof Uint8Array) || active.length % 32 !== 0) fail("invalid_input");
    const r = needRecord();
    const key = `${s.sharer}.${s.item}`;
    const listed = new Set(Array.from({ length: active.length / 32 }, (_, n) => `${hex16.encode(active.subarray(32 * n, 32 * n + 16))}.${hex16.encode(active.subarray(32 * n + 16, 32 * n + 32))}`));
    const mine = Object.keys(r.floors).filter((k) => k.startsWith(`${s.sharer}.`));
    if (!(key in r.floors) && mine.length >= state.floorBudget) {
      const ended = mine.find((k) => !listed.has(k));
      if (ended === undefined) fail("contacts_full");
      delete r.floors[/** @type {string} */ (ended)];
    }
    noteFloor(key, rev);
  };
  /** The record's floor of a sharer's item rises, for good (a floor of an older epoch is replaced, and older ones go). */
  const noteFloor = (/** @type {string} */ key, /** @type {number} */ rev) => {
    const r = needRecord();
    for (const [k, f] of Object.entries(r.floors)) if (/** @type {any} */ (f).epoch < epoch) delete r.floors[k];
    const was = r.floors[key];
    if (!was || was.epoch === epoch) r.floors[key] = { rev: Math.max(was?.rev ?? 0, rev), epoch };
  };
  const stage = (/** @type {any} */ b, /** @type {any} */ confirmed = null) => {
    const rev = book.rev + 1;
    pendingBook = { rev, book: b, confirmed };
    return { rev, blob: bookBlob(b, rev) };
  };
  const pinRefuses = (/** @type {any} */ pin, /** @type {any} */ shown) =>
    shown.key_generation < pin.key_generation || (shown.key_generation === pin.key_generation && (shown.sign_public !== pin.sign_public || shown.seal_public !== pin.seal_public));
  /** The state of keys (wire) for an account in the book. */
  const stateOf = (/** @type {string} */ account, /** @type {any} */ shown) => {
    const pin = needRecord().contactPins[account];
    if (pin && pinRefuses(pin, shown)) fail("contact_key_older");
    const c = book?.contacts[account];
    if (!c) return "unknown";
    if (shown.key_generation < c.keys.key_generation) fail("contact_key_older");
    return shown.key_generation === c.keys.key_generation && shown.sign_public === c.keys.sign_public && shown.seal_public === c.keys.seal_public ? "verified" : "changed";
  };
  const wireKeysOf = (/** @type {any} */ p) => ({
    key_generation: p.key_generation, sign_public: b64u.encode(p.sign_public), seal_public: b64u.encode(p.seal_public), self_sig: b64u.encode(p.self_sig),
  });
  const mySeal = () => b64u.decode(keys.seal_public);
  const mask = (/** @type {Uint8Array} */ sealPublic) => sha("mask", sealPublic);
  const sealTo = (/** @type {string} */ recipient, /** @type {Uint8Array} */ sealPublic, /** @type {Uint8Array} */ ik) => {
    const m = mask(sealPublic);
    return new Uint8Array([...hex16.decode(recipient), ...ik.map((b, i) => b ^ m[i]), ...new Uint8Array(32)]);
  };
  const grantSig = (/** @type {string} */ signPublic, /** @type {string} */ shareId, /** @type {Uint8Array} */ ikSeal) => sig64("grant", signPublic, shareId, ikSeal);
  const rowSig = (/** @type {string} */ signPublic, /** @type {string} */ item, /** @type {number} */ rev, /** @type {Uint8Array} */ commit, /** @type {Uint8Array} */ envelope) =>
    sig64("row", signPublic, item, String(rev), commit, envelope);
  const envelopeOf = (/** @type {string} */ item, /** @type {number} */ rev, /** @type {Uint8Array} */ ik, /** @type {any} */ body) =>
    enc.encode(JSON.stringify({ item, rev, commit: hex(commitOf(ik)), body }));
  const noteItem = (/** @type {string} */ item, /** @type {number} */ rev, /** @type {Uint8Array} */ commit) => {
    const r = needRecord();
    const at = r.items[item];
    if (!at || rev > at.rev) r.items[item] = { rev, commit: hex(commit), epoch };
  };
  const ownHandle = (/** @type {number} */ h) => {
    const it = handles.get(h);
    if (!it) fail("invalid_handle");
    if (it.share !== undefined) fail("shared_read_only");
    return it;
  };

  const vault = {
    sharing_record_open(/** @type {Uint8Array | null} */ stored, /** @type {number} */ restoreEpoch) {
      if (stored === null) record = { bookFloor: null, ownPin: null, items: {}, contactPins: {}, floors: {} };
      else {
        const text = dec.decode(stored);
        if (!text.startsWith("REC")) fail("decrypt");
        record = { floors: {}, ...JSON.parse(text.slice(3)) };
      }
      epoch = restoreEpoch;
      return { items: Object.keys(record.items).map((id) => ({ item_id: hex16.decode(id) })) };
    },
    sharing_record_seal() {
      needRecord();
      if (state.recordTooLarge) fail("too_large");
      state.sealedRecords += 1;
      return recordBytes();
    },
    user_keys_action(/** @type {any} */ shown) {
      const pin = needRecord().ownPin;
      const rotate = (/** @type {number} */ g) => ({ action: "rotate_forward", key_generation: g });
      if (pin === null) return shown === null ? { action: "create", key_generation: 1 } : { action: "open", key_generation: null };
      const later = epoch > pin.epoch;
      if (shown === null) return later ? rotate(pin.key_generation + 1) : fail("user_keys_older");
      const s = wireKeysOf(shown);
      if (pinRefuses(pin, s)) return later ? rotate(Math.max(pin.key_generation, s.key_generation) + 1) : fail("user_keys_older");
      return { action: "open", key_generation: null };
    },
    user_keys_open(/** @type {any} */ shown) {
      const s = wireKeysOf(shown);
      const pin = needRecord().ownPin;
      if (pin && pinRefuses(pin, s)) fail("user_keys_older");
      keys = s;
      record.ownPin = { ...s, epoch };
      return { code: codeOf(accountId, s) };
    },
    user_keys_new(/** @type {any} */ shown) {
      const action = vault.user_keys_action(shown);
      if (action.action === "open") fail("invalid_state");
      waitingKeys = keysOf(accountId, action.key_generation, randomBytes(8).toString("hex"));
      return {
        key_generation: waitingKeys.key_generation, sign_public: b64u.decode(waitingKeys.sign_public), seal_public: b64u.decode(waitingKeys.seal_public),
        self_sig: b64u.decode(waitingKeys.self_sig), keys_wrap: new Uint8Array(104).fill(7), vk_epoch: 1,
      };
    },
    user_keys_rotate() {
      if (keys === null) fail("user_keys_missing");
      waitingKeys = keysOf(accountId, Math.max(keys.key_generation, record.ownPin?.key_generation ?? 0) + 1, randomBytes(8).toString("hex"));
      return {
        key_generation: waitingKeys.key_generation, sign_public: b64u.decode(waitingKeys.sign_public), seal_public: b64u.decode(waitingKeys.seal_public),
        self_sig: b64u.decode(waitingKeys.self_sig), keys_wrap: new Uint8Array(104).fill(7), vk_epoch: 1,
      };
    },
    user_keys_commit() {
      if (waitingKeys === null) fail("invalid_input");
      keys = waitingKeys;
      waitingKeys = null;
      record.ownPin = { ...keys, epoch };
      return { code: codeOf(accountId, keys) };
    },
    contacts_open(/** @type {number} */ rev, /** @type {Uint8Array | null} */ blob) {
      const r = needRecord();
      const f = r.bookFloor;
      if (f && epoch <= f.epoch && rev < f.rev) fail("contacts_older");
      if (blob === null && rev !== 0) fail("invalid_input");
      const b = blob === null ? { contacts: {}, floors: {}, floorsEpoch: epoch, shares: {} } : parseBook(blob, rev);
      if (blob !== null) r.bookFloor = f && epoch <= f.epoch ? { rev: Math.max(f.rev, rev), epoch: f.epoch } : { rev, epoch };
      for (const [account, c] of Object.entries(b.contacts)) {
        const pin = r.contactPins[account];
        if (!pin || (!pinRefuses(pin, /** @type {any} */ (c).keys) && /** @type {any} */ (c).keys.key_generation > pin.key_generation)) r.contactPins[account] = /** @type {any} */ (c).keys;
      }
      book = { rev, shares: {}, ...b };
      pendingBook = null;
    },
    contacts_list() {
      needRecord();
      if (!book) fail("invalid_state");
      return Object.entries(book.contacts).map(([account, c]) => {
        const pin = record.contactPins[account];
        return {
          account_id: hex16.decode(account), email: /** @type {any} */ (c).email, key_generation: /** @type {any} */ (c).keys.key_generation,
          verified_at: /** @type {any} */ (c).at, code: codeOf(account, /** @type {any} */ (c).keys), here: true, refused: pin ? pinRefuses(pin, /** @type {any} */ (c).keys) : false,
          floors: Object.keys(record.floors ?? {}).filter((k) => k.startsWith(`${account}.`)).length,
          own_shares: Object.values(book.shares ?? {}).filter((e) => /** @type {any} */ (e).recipient === account).length,
        };
      });
    },
    contact_candidate(/** @type {any} */ pub, /** @type {string} */ email) {
      const account = hex16.encode(pub.account_id);
      const k = wireKeysOf(pub);
      const st = stateOf(account, k);
      const n = next++;
      candidates.set(n, { account, keys: k, email });
      return { code: codeOf(account, k), state: st, pending: n };
    },
    contact_confirm(/** @type {number} */ n, /** @type {number} */ now, /** @type {any} */ active) {
      if (active !== null && active !== undefined && (!(active instanceof Uint8Array) || active.length % 32 !== 0)) fail("invalid_input");
      const c = candidates.get(n);
      if (!c) fail("invalid_handle");
      if (!book) fail("invalid_state");
      const b = structuredClone({ contacts: book.contacts, floors: book.floors, floorsEpoch: book.floorsEpoch, shares: book.shares ?? {} });
      b.contacts[c.account] = { email: c.email, keys: c.keys, at: now };
      candidates.delete(n);
      return stage(b, c.keys);
    },
    contact_remove(/** @type {Uint8Array} */ account) {
      const id = hex16.encode(account);
      if (!book?.contacts[id]) {
        // Not in the book, but pinned here: forgotten on this device only.
        if (!needRecord().contactPins[id]) fail("invalid_input");
        delete record.contactPins[id];
        return null;
      }
      const b = structuredClone({ contacts: book.contacts, floors: book.floors, floorsEpoch: book.floorsEpoch, shares: book.shares ?? {} });
      delete b.contacts[id];
      // The person's floors and the user's own shares with the person go with them.
      for (const key of Object.keys(b.floors)) if (key.startsWith(`${id}.`)) delete b.floors[key];
      for (const [sid, e] of Object.entries(b.shares)) if (/** @type {any} */ (e).recipient === id) delete b.shares[sid];
      const up = stage(b);
      /** @type {any} */ (pendingBook).removed = id;
      return up;
    },
    contacts_floor(/** @type {number} */ share, /** @type {number} */ rev) {
      const s = opened.get(share);
      if (!s) fail("invalid_handle");
      const key = `${s.sharer}.${s.item}`;
      if (book.floorsEpoch > epoch) return null;
      const floors = book.floorsEpoch === epoch ? book.floors : {};
      if ((floors[key] ?? 0) >= rev) return null;
      if (!(key in floors) && Object.keys(floors).length >= state.maxFloors) fail("contacts_full");
      return stage({ contacts: book.contacts, floors: { ...floors, [key]: rev }, floorsEpoch: epoch, shares: book.shares ?? {} });
    },
    contacts_seal(/** @type {Uint8Array | null | undefined} */ keep = null) {
      const b = structuredClone({ contacts: book.contacts, floors: book.floors, floorsEpoch: book.floorsEpoch, shares: book.shares ?? {} });
      if (keep !== null && keep !== undefined) {
        const ids = new Set(Array.from({ length: Math.floor(keep.length / 16) }, (_, n) => hex16.encode(keep.subarray(16 * n, 16 * n + 16))));
        let dropped = false;
        for (const [id, e] of Object.entries(b.shares)) {
          if (ids.has(id) || ids.has(/** @type {any} */ (e).item)) continue;
          delete b.shares[id];
          dropped = true;
        }
        if (!dropped) return null;
      }
      return stage(b);
    },
    contacts_rebase(/** @type {number} */ rev, /** @type {Uint8Array} */ blob) {
      if (!book) fail("invalid_state");
      if (rev <= book.rev) fail("invalid_input");
      return stage(parseBook(blob, rev));
    },
    contacts_commit(/** @type {number} */ rev) {
      if (pendingBook?.rev !== rev) fail("invalid_input");
      const f = record.bookFloor;
      record.bookFloor = f && epoch <= f.epoch ? { rev: Math.max(f.rev, rev), epoch: f.epoch } : { rev, epoch };
      if (pendingBook.confirmed) {
        const account = Object.entries(pendingBook.book.contacts).find(([, c]) => /** @type {any} */ (c).keys === pendingBook.confirmed)?.[0];
        if (account) record.contactPins[account] = pendingBook.confirmed;
      }
      const removed = /** @type {any} */ (pendingBook).removed;
      if (typeof removed === "string") {
        // The record forgets the person: the pin, and the floors it kept for the person's shares.
        delete record.contactPins[removed];
        for (const key of Object.keys(record.floors ?? {})) if (key.startsWith(`${removed}.`)) delete record.floors[key];
      }
      book = { rev, ...pendingBook.book };
      pendingBook = null;
    },
    contacts_rollback() {
      pendingBook = null;
    },
    share_seal(/** @type {number} */ h, /** @type {any} */ recipient, /** @type {Uint8Array} */ shareId, /** @type {Uint8Array | null} */ serverCommit = null) {
      const it = ownHandle(h);
      if (keys === null) fail("user_keys_missing");
      if (!book) fail("invalid_state");
      const known = record.items[it.item]?.commit ?? (serverCommit ? hex(serverCommit) : null);
      const commit = commitOf(it.ik);
      if (known !== null && known !== hex(commit)) fail("shared_row_invalid");
      const account = hex16.encode(recipient.account_id);
      const rk = wireKeysOf(recipient);
      const st = stateOf(account, rk);
      if (st === "unknown") fail("contact_unverified");
      if (st === "changed") fail("contact_key_changed");
      const sid = hex16.encode(shareId);
      const seal = sealTo(account, recipient.seal_public, it.ik);
      const b = structuredClone({ contacts: book.contacts, floors: book.floors, floorsEpoch: book.floorsEpoch, shares: book.shares ?? {} });
      for (const [id, e] of Object.entries(b.shares)) if (/** @type {any} */ (e).item === it.item && /** @type {any} */ (e).recipient === account) delete b.shares[id];
      b.shares[sid] = { item: it.item, recipient: account, gen: rk.key_generation, commit: hex(commit), prev: hex(commit) };
      noteItem(it.item, it.rev, commit);
      return {
        ik_seal: seal, grant_sig: grantSig(keys.sign_public, sid, seal), rev: it.rev, ik_commit: commit, row_sig: rowSig(keys.sign_public, it.item, it.rev, commit, it.envelope),
        book: stage(b),
      };
    },
    row_sign(/** @type {number} */ h, /** @type {Uint8Array | null} */ serverCommit) {
      const it = ownHandle(h);
      if (keys === null) fail("user_keys_missing");
      const known = record.items[it.item]?.commit ?? (serverCommit ? hex(serverCommit) : null);
      const commit = commitOf(it.ik);
      if (known !== null && known !== hex(commit)) fail("shared_row_invalid");
      noteItem(it.item, it.rev, commit);
      return { rev: it.rev, ik_commit: commit, row_sig: rowSig(keys.sign_public, it.item, it.rev, commit, it.envelope) };
    },
    rekey_item(
      /** @type {number} */ h, /** @type {any[]} */ remaining, /** @type {boolean} */ afterRestore, /** @type {Uint8Array | null | undefined} */ drop = null,
      /** @type {Uint8Array | null | undefined} */ resumed = null, /** @type {number | null | undefined} */ server = null,
    ) {
      const it = ownHandle(h);
      if (keys === null) fail("user_keys_missing");
      if (typeof afterRestore !== "boolean") fail("invalid_input");
      // The item key of the server's row this device holds (a version kept over it).
      const from = server === null || server === undefined ? null : hex(commitOf(ownHandle(server).ik));
      if ((remaining.length > 0 || (drop !== null && drop !== undefined) || from !== null) && !book) fail("invalid_state");
      if (remaining.length > 10) fail("malformed_entries");
      // The item key the book's entries must name: always the open row's own.
      const current = hex(commitOf(it.ik));
      const resumedId = resumed ? hex16.encode(resumed) : null;
      if (afterRestore) {
        const at = record.items[it.item];
        if (at && at.epoch >= epoch && at.restored) fail("invalid_state");
      }
      const ik = new Uint8Array(randomBytes(32));
      const rev = it.rev + 1;
      const envelope = envelopeOf(it.item, rev, ik, it.body);
      const commit = commitOf(ik);
      const reseal = [];
      const ended = [];
      const unknown = [];
      for (const r of remaining) {
        const account = hex16.encode(r.recipient.account_id);
        const rk = wireKeysOf(r.recipient);
        // Only a share the book holds as the user's own (same item and recipient, this generation or newer) is sealed to.
        const entry = book?.shares?.[hex16.encode(r.share_id)];
        const forKey = resumedId === hex16.encode(r.share_id) || entry?.commit === current || entry?.prev === current;
        if (!entry || entry.item !== it.item || entry.recipient !== account || rk.key_generation < entry.gen || !forKey) {
          unknown.push(r.share_id);
          continue;
        }
        let st;
        try {
          st = stateOf(account, rk);
        } catch {
          st = "older";
        }
        if (st !== "verified") {
          ended.push(r.share_id);
          continue;
        }
        const seal = sealTo(account, r.recipient.seal_public, ik);
        reseal.push({ share_id: r.share_id, recipient_id: r.recipient.account_id, key_generation: rk.key_generation, ik_seal: seal, grant_sig: grantSig(keys.sign_public, hex16.encode(r.share_id), seal) });
      }
      Object.assign(it, { rev, ik, envelope });
      own.set(it.item, { rev, ik, body: it.body, envelope });
      const r = needRecord();
      r.items[it.item] = { rev, commit: hex(commit), epoch, restored: afterRestore || r.items[it.item]?.restored === true };
      /** @type {any} */
      let staged = null;
      if (book && ((drop !== null && drop !== undefined) || from !== null)) {
        drop ??= new Uint8Array(0);
        const gone = new Set(Array.from({ length: Math.floor(drop.length / 16) }, (_, n) => hex16.encode(drop.subarray(16 * n, 16 * n + 16))));
        for (const x of [...ended, ...unknown]) gone.add(hex16.encode(x));
        const b = structuredClone({ contacts: book.contacts, floors: book.floors, floorsEpoch: book.floorsEpoch, shares: book.shares ?? {} });
        let changed = false;
        for (const [id, e] of Object.entries(b.shares)) {
          const entry = /** @type {any} */ (e);
          if (entry.item !== it.item) continue;
          if (gone.has(id) || gone.has(entry.item)) {
            delete b.shares[id];
            changed = true;
            continue;
          }
          // A resealed entry moves to the new key, with the row's (the server's) as the one before; every other entry stays.
          const g = reseal.find((x) => hex16.encode(x.share_id) === id);
          if (g) {
            entry.gen = Math.max(entry.gen, g.key_generation);
            entry.prev = current;
            entry.commit = hex(commit);
            changed = true;
          }
        }
        // A version kept over the server's row: the entries that name that row's key move to the fresh key.
        if (from !== null) {
          for (const e of Object.values(b.shares)) {
            const entry = /** @type {any} */ (e);
            if (entry.item !== it.item || (entry.commit !== from && entry.prev !== from)) continue;
            entry.prev = from;
            entry.commit = hex(commit);
            changed = true;
          }
        }
        if (changed) staged = stage(b);
      }
      state.rekeys.push({ item: it.item, unknown: unknown.map((u) => hex16.encode(u)), drop: drop === null || drop === undefined ? null : drop.length / 16 });
      return { item: { rev, envelope, tag: new Uint8Array(32).fill(rev & 255) }, ik_commit: commit, row_sig: rowSig(keys.sign_public, it.item, rev, commit, envelope), reseal, ended, unknown, book: staged };
    },
    share_open(/** @type {any} */ grant, /** @type {any} */ sharer) {
      if (keys === null) fail("user_keys_missing");
      // The seal is to the recipient's keys of the grant's generation: other keys do not open it.
      if (grant.key_generation !== keys.key_generation) fail("decrypt");
      const account = hex16.encode(sharer.account_id);
      const st = stateOf(account, wireKeysOf(sharer));
      if (st === "unknown") fail("share_unverified");
      if (st === "changed") fail("share_key_changed");
      const pinned = book.contacts[account].keys;
      const sid = hex16.encode(grant.share_id);
      if (!eq(grant.grant_sig, grantSig(pinned.sign_public, sid, grant.ik_seal))) fail("decrypt");
      if (hex16.encode(grant.ik_seal.slice(0, 16)) !== accountId) fail("decrypt");
      const m = mask(mySeal());
      const ik = grant.ik_seal.slice(16, 48).map((/** @type {number} */ b, /** @type {number} */ i) => b ^ m[i]);
      const n = next++;
      opened.set(n, { sharer: account, item: hex16.encode(grant.item_id), ik, sign: pinned.sign_public });
      return n;
    },
    open_shared_item(/** @type {number} */ share, /** @type {any} */ row, /** @type {number | null} */ deviceFloor) {
      const s = opened.get(share);
      if (!s) fail("invalid_handle");
      if (row.row_sig === null) fail("shared_row_unsigned");
      if (!eq(row.row_sig, rowSig(s.sign, s.item, row.rev, row.ik_commit, row.envelope))) fail("shared_row_invalid");
      if (!eq(row.ik_commit, commitOf(s.ik))) fail("shared_row_invalid");
      const key = `${s.sharer}.${s.item}`;
      const r = needRecord();
      const bookFloor = book && epoch <= book.floorsEpoch ? (book.floors[key] ?? 0) : 0;
      const kept = r.floors[key];
      const recordFloor = kept && kept.epoch >= epoch ? kept.rev : 0;
      if (row.rev < Math.max(bookFloor, recordFloor, deviceFloor ?? 0)) fail("shared_rev_lower");
      const env = JSON.parse(dec.decode(row.envelope));
      if (env.commit !== hex(commitOf(s.ik)) || env.rev !== row.rev || env.item !== s.item) fail("decrypt");
      const h = next++;
      handles.set(h, { share, view: { ...env.body, shared: true, read_only: true } });
      return h;
    },
    item_view(/** @type {number} */ h) {
      const it = handles.get(h);
      if (!it) fail("invalid_handle");
      return it.share !== undefined ? it.view : { ...it.body, read_only: false };
    },
    close_item(/** @type {number} */ h) {
      handles.delete(h);
    },
    sharing_record_seal_floor(/** @type {number} */ share, /** @type {number} */ rev, /** @type {Uint8Array} */ active) {
      const s = opened.get(share);
      if (!s) fail("invalid_handle");
      const saved = record;
      record = structuredClone(record);
      try {
        raiseFloor(s, rev, active);
        return vault.sharing_record_seal();
      } finally {
        record = saved; // the record itself is not changed
      }
    },
    sharing_floor_commit(/** @type {number} */ share, /** @type {number} */ rev, /** @type {Uint8Array} */ active) {
      const s = opened.get(share);
      if (!s) fail("invalid_handle");
      const next = structuredClone(record);
      const saved = record;
      record = next;
      try {
        raiseFloor(s, rev, active);
      } catch (error) {
        record = saved;
        throw error;
      }
    },
    share_close(/** @type {number} */ share) {
      if (!opened.delete(share)) fail("invalid_handle");
      for (const [h, it] of handles) if (it.share === share) handles.delete(h);
    },
    auth_sign() {
      return new Uint8Array(64).fill(9);
    },
  };

  return {
    vault,
    state,
    /** A lock, as the binding's: the record, the keys, the book, the opened shares and every handle go. */
    lock() {
      record = null;
      keys = null;
      waitingKeys = null;
      book = null;
      pendingBook = null;
      candidates.clear();
      opened.clear();
      handles.clear();
    },
    /** The open handles (own and shared), for the leak checks. */
    handles,
    opened,
    /** The record as the fake holds it. */
    record: () => record,
    /**
     * A new own item, or the next revision of one (an edit keeps the item key): the row to put on the server.
     * @param {string} item @param {any} body
     */
    write(item, body) {
      const at = own.get(item);
      const ik = at?.ik ?? new Uint8Array(randomBytes(32));
      const rev = (at?.rev ?? 0) + 1;
      const envelope = envelopeOf(item, rev, ik, body);
      own.set(item, { rev, ik, body, envelope });
      return { rev, blob: b64u.encode(envelope), tag: b64u.encode(new Uint8Array(32).fill(rev & 255)) };
    },
    /** The next revision of an own item under another item key (an older client's "Keep mine" with an old version). @param {string} item */
    writeUnderOldKey(item) {
      const at = own.get(item);
      const ik = new Uint8Array(randomBytes(32));
      const rev = at.rev + 1;
      const envelope = envelopeOf(item, rev, ik, at.body);
      own.set(item, { rev, ik, body: at.body, envelope });
      return { rev, blob: b64u.encode(envelope), tag: b64u.encode(new Uint8Array(32).fill(rev & 255)) };
    },
    /** Opens an own item at its current revision. @param {string} item */
    openOwn(item) {
      const at = own.get(item);
      if (!at) fail("not_found");
      const h = next++;
      handles.set(h, { item, rev: at.rev, ik: at.ik, body: at.body, envelope: at.envelope });
      return h;
    },
    /** The own shares the open book holds: share id -> `{ item, recipient, gen }`. */
    bookShares: () => book?.shares ?? {},
    own,
  };
}

/** The own items of a fake client as the engine lists them, and a guard over them. @param {ReturnType<typeof fakeSharingClient>} client */
export function fakeOwn(client, { pending = new Set() } = {}) {
  let syncs = 0;
  const own = {
    list: () => [...client.own].map(([id, at]) => ({ id, rev: at.rev, name: at.body.name, pending: pending.has(id), conflict: false, blocked: false })),
    open: async (/** @type {string} */ id) => {
      const handle = client.openOwn(id);
      return { handle, view: client.vault.item_view(handle), close: async () => client.vault.close_item(handle) };
    },
  };
  const guard = { pending: (/** @type {string} */ id) => pending.has(id), open: own.open, syncNow: () => { syncs += 1; } };
  return { own, guard, pending, syncs: () => syncs };
}

/** A store service over a fresh fake IndexedDB, with what the feed reads. @param {any} db the `freshStore()` of idbHelpers */
export function storeService(db, { restoreEpoch = 0 } = {}) {
  const service = {
    restoreEpoch,
    open: async () => db.store,
    loadSyncState: async () => ({ restoreEpoch: service.restoreEpoch }),
  };
  return service;
}

/**
 * Two accounts that confirmed each other's codes: Ada shares, Bea receives. Each has a fake client with keys
 * opened, and a book on the server with the other confirmed.
 */
export async function twoAccounts() {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const bea = server.addAccount("bea@example.test");
  const clients = { [ada]: fakeSharingClient({ accountId: ada }), [bea]: fakeSharingClient({ accountId: bea }) };
  for (const who of [ada, bea]) {
    const c = clients[who].vault;
    c.sharing_record_open(null, 0);
    c.user_keys_new(null);
    c.user_keys_commit();
  }
  // The server holds the keys each made.
  for (const who of [ada, bea]) {
    const pin = clients[who].record().ownPin;
    server.account(who).keys = { key_generation: pin.key_generation, sign_public: pin.sign_public, seal_public: pin.seal_public, self_sig: pin.self_sig };
    server.account(who).keysWrap = b64u.encode(new Uint8Array(104).fill(7));
  }
  for (const [me, other, email] of [[ada, bea, "bea@example.test"], [bea, ada, "ada@example.test"]]) {
    const c = clients[me].vault;
    c.contacts_open(0, null);
    const candidate = c.contact_candidate({ account_id: hex16.decode(other), ...bytesOf(server.account(other).keys) }, email);
    const up = c.contact_confirm(candidate.pending, 1_700_000_000_000, null);
    server.account(me).book = { rev: up.rev, blob: b64u.encode(up.blob) };
    c.contacts_commit(up.rev);
  }
  return { server, ada, bea, clients };
}

/** Public keys (wire) as bytes for the binding. @param {Record<string, any>} k */
export function bytesOf(k) {
  return { key_generation: k.key_generation, sign_public: b64u.decode(k.sign_public), seal_public: b64u.decode(k.seal_public), self_sig: b64u.decode(k.self_sig) };
}
