// A world for the tests of sharing from the extension's pages (shareFlow, shareManage): the share flow of the built package
// over a fake of the sync's env of sharing, with a small model of the server's sharing routes and a fake of the core's
// sharing calls that keeps the rules the flow relies on (a candidate's state against the book, a share sealed only to the
// keys of the candidate, a re-key that cannot seal to a recipient whose key changed). Nothing here is real cryptography:
// codes are made from the names of the keys. Not a test file (the runner picks up *.test.mjs only).
import { createHash } from "node:crypto";
import { pkg } from "./sessionHelpers.mjs";

export const SESSION = "5e".repeat(16);
export const OTHER_SESSION = "6f".repeat(16);
export const ME = "a0".repeat(16);
export const KARI = "a1".repeat(16);
export const PER = "a2".repeat(16);
export const OLA = "a3".repeat(16);
export const ADA = "a5".repeat(16);
export const ITEM = "b1".repeat(16);
export const ITEM2 = "b2".repeat(16);
export const RECEIVED = "c1".repeat(16);
export const OWN_CODE = "11111 22222 33333 44444 55555 66666";
/** The item's password: a canary that no reply may carry. */
export const PASSWORD = "Canary-PASSWORD-of-the-item-7";

const b64 = (/** @type {string} */ text) => Buffer.from(createHash("sha256").update(text).digest()).toString("base64url");

/** The public keys of an account at a generation (wire form). @param {string} accountId @param {number} generation @param {string} [salt] */
export const keysOf = (accountId, generation = 1, salt = "") => ({
  key_generation: generation, sign_public: b64(`sign ${accountId} ${generation} ${salt}`), seal_public: b64(`seal ${accountId} ${generation} ${salt}`),
  self_sig: Buffer.concat([createHash("sha256").update(`self ${accountId} ${generation} ${salt}`).digest(), createHash("sha256").update(`self2 ${accountId}`).digest()]).toString("base64url"),
});

/** The 30-digit code of public keys, as the fake core makes it. @param {string} accountId @param {Record<string, any>} keys */
export function codeOf(accountId, keys) {
  const digest = createHash("sha256").update(`${accountId} ${keys.sign_public} ${keys.seal_public}`).digest();
  const groups = [];
  for (let i = 0; i < 6; i += 1) groups.push(String(digest.readUInt32BE(i * 4) % 100_000).padStart(5, "0"));
  return groups.join(" ");
}

const hexOf = (/** @type {Uint8Array} */ b) => Buffer.from(b).toString("hex");

/**
 * A store of one object store per name in memory, with what the shared store's `run` uses of IndexedDB (a transaction that
 * completes once the work is done; `get` and `put` requests that answer on the next turn). Enough for the meta record the
 * flow reads and writes when it reads the contact book.
 */
function memoryStore() {
  /** @type {Map<string, Map<string, any>>} */
  const data = new Map();
  /** @param {any} result */
  const request = (result) => {
    /** @type {any} */
    const r = { result };
    setTimeout(() => r.onsuccess?.(), 0);
    return r;
  };
  const db = {
    transaction: (/** @type {string[]} */ names) => {
      /** @type {any} */
      const tx = {
        objectStore: (/** @type {string} */ name) => {
          if (!data.has(name)) data.set(name, new Map());
          const rows = /** @type {Map<string, any>} */ (data.get(name));
          return {
            get: (/** @type {any} */ key) => request(structuredClone(rows.get(JSON.stringify(key)))),
            put: (/** @type {any} */ value) => {
              rows.set(JSON.stringify([value.serverUrl, value.accountId, value.shareId]), structuredClone(value));
              return request(undefined);
            },
          };
        },
        abort: () => setTimeout(() => tx.onabort?.(), 0),
      };
      void names;
      // The transaction completes after the work's requests have answered.
      setTimeout(() => setTimeout(() => setTimeout(() => tx.oncomplete?.(), 0), 0), 0);
      return tx;
    },
  };
  return { db };
}
const bytesOf = (/** @type {string} */ h) => Uint8Array.from(Buffer.from(h, "hex"));
const b64uOf = (/** @type {string} */ s) => Uint8Array.from(Buffer.from(s, "base64url"));

/**
 * The world: the server's accounts, book and shares, the core, the env and the flow.
 * @param {{ flows?: Record<string, any>, online?: boolean, keys?: boolean, editable?: (summary: any) => boolean }} [o]
 */
export async function shareWorld({ flows: overrides = {}, online = true, keys = true, editable } = {}) {
  const { load } = await pkg();
  const [{ createShareFlow, SHARING_FLOWS }, { ApiError }, gate] = await Promise.all([
    load("background/shareFlow.mjs"), load("shared/api.mjs"), load("background/edit.gen.mjs"),
  ]);
  /** The server: accounts by e-mail, the shares of the user, and the items' signatures. */
  const server = {
    accounts: new Map([
      ["kari@example.test", { id: KARI, keys: keysOf(KARI, 1) }],
      ["per@example.test", { id: PER, keys: keysOf(PER, 1) }],
      ["ola@example.test", { id: OLA, keys: keysOf(OLA, 1) }],
      ["ada@example.test", { id: ADA, keys: keysOf(ADA, 1) }],
    ]),
    /** @type {any[]} */
    shares: [],
    /** @type {any[]} */
    inbox: [],
    /** Every request: [method, path, body]. @type {any[]} */
    log: [],
    offline: false,
    /** The next requests to these paths answer with this error once: path -> [status, code, body?]. @type {Map<string, any[][]>} */
    fail: new Map(),
    rev: 3,
  };
  const refuse = (/** @type {string} */ path) => {
    const next = server.fail.get(path)?.shift();
    if (next) throw new ApiError(next[0], next[1], null, next[2] ?? { error: next[1] });
  };
  /** @param {string} method @param {string} path @param {any} body */
  const handle = (method, path, body) => {
    const parsed = typeof body === "string" ? JSON.parse(body) : body;
    server.log.push([method, path, parsed]);
    if (server.offline) throw new ApiError(0, "network");
    refuse(path);
    if (method === "GET" && path === "/api/sharing/outgoing") {
      const items = [...new Set(server.shares.map((s) => s.item_id))].map((id) => ({ item_id: id, signed_rev: server.rev, ik_commit: "A".repeat(43), rekey_due: false }));
      return { shares: server.shares.map((s) => ({ ...s, recipient_keys: [...server.accounts.values()].find((a) => a.id === s.recipient_id)?.keys })), items };
    }
    if (method === "GET" && path === "/api/sharing/inbox") return { shares: server.inbox };
    // The contact book: the fake core holds it; the server has none of its own (revision 0).
    if (method === "GET" && path === "/api/sharing/contacts") return { rev: 0 };
    if (method === "POST" && path === "/api/sharing/lookup") {
      const found = server.accounts.get(parsed.email);
      if (!found) throw new ApiError(404, "not_found", null, { error: "not_found" });
      return { account_id: found.id, email: parsed.email, keys: found.keys };
    }
    if (method === "POST" && path === "/api/sharing/shares") {
      const recipient = [...server.accounts.entries()].find(([, a]) => a.id === parsed.recipient_id);
      if (server.shares.some((s) => s.item_id === parsed.item_id && s.recipient_id === parsed.recipient_id)) throw new ApiError(409, "conflict", null, { error: "conflict" });
      server.shares.push({
        share_id: parsed.share_id, item_id: parsed.item_id, recipient_id: parsed.recipient_id, recipient_email: recipient?.[0] ?? "",
        key_generation: parsed.key_generation, paused: false, created_at: 1,
      });
      return { share_id: parsed.share_id };
    }
    if (method === "POST" && path === "/api/sharing/stop") {
      // The server's rule: every stopped share is the item's, and `reseal` is exactly the item's other active shares.
      const ofItem = server.shares.filter((s) => s.item_id === parsed.item_id);
      const active = ofItem.filter((s) => !s.paused).map((s) => s.share_id);
      const stopOk = parsed.stop.every((/** @type {string} */ id) => ofItem.some((s) => s.share_id === id));
      const resealed = parsed.reseal.map((/** @type {any} */ r) => r.share_id).sort();
      const others = active.filter((id) => !parsed.stop.includes(id)).sort();
      if (!stopOk || JSON.stringify(resealed) !== JSON.stringify(others)) throw new ApiError(409, "shares_changed", null, { error: "shares_changed" });
      server.shares = server.shares.filter((s) => !parsed.stop.includes(s.share_id));
      server.rev += 1;
      return { rev: server.rev };
    }
    const resume = /^\/api\/sharing\/shares\/([0-9a-f]{32})\/resume$/.exec(path);
    if (method === "POST" && resume) {
      const share = server.shares.find((s) => s.share_id === resume[1]);
      if (!share?.paused) throw new ApiError(404, "not_found", null, { error: "not_found" });
      share.paused = false;
      return { rev: (server.rev += 1) };
    }
    throw new ApiError(404, "not_found", null, { error: "not_found" });
  };
  const api = {
    get: async (/** @type {string} */ path) => handle("GET", path, null),
    post: async (/** @type {string} */ path, /** @type {any} */ body) => handle("POST", path, body),
    put: async (/** @type {string} */ path, /** @type {any} */ body) => handle("PUT", path, body),
  };

  /** The core: the book (account id -> contact), candidates, and every call. */
  const core = {
    /** @type {Map<string, { email: string, keys: Record<string, any>, here: boolean, refused?: boolean }>} */
    book: new Map([["a1".repeat(16), { email: "kari@example.test", keys: keysOf(KARI, 1), here: true }]]),
    /** @type {Map<number, any>} */
    candidates: new Map(),
    next: 1,
    /** @type {any[]} */
    calls: [],
  };
  const same = (/** @type {any} */ a, /** @type {any} */ b) => a.key_generation === b.key_generation && a.sign_public === b.sign_public && a.seal_public === b.seal_public;
  /** @param {any} pub the binding's form */
  const wireOf = (pub) => ({ key_generation: pub.key_generation, sign_public: Buffer.from(pub.sign_public).toString("base64url"), seal_public: Buffer.from(pub.seal_public).toString("base64url") });
  const stateIn = (/** @type {string} */ id, /** @type {any} */ wire) => {
    const c = core.book.get(id);
    if (!c) return "unknown";
    if (wire.key_generation < c.keys.key_generation) throw Object.assign(new Error("contact_key_older"), { code: "contact_key_older" });
    return same(c.keys, wire) ? "verified" : "changed";
  };
  const vault = {
    contact_candidate: (/** @type {any} */ pub, /** @type {string} */ email) => {
      const id = hexOf(pub.account_id);
      const wire = wireOf(pub);
      core.calls.push(["contact_candidate", id]);
      const state = stateIn(id, wire);
      if (core.candidates.size >= 16) core.candidates.clear();
      const pending = core.next++;
      core.candidates.set(pending, { id, email, wire });
      return { code: codeOf(id, wire), state, pending };
    },
    // The book is the fake's own (`book`): opening the server's (revision 0) leaves it as it is.
    contacts_open: () => undefined,
    contacts_list: () =>
      [...core.book.entries()].map(([id, c]) => ({
        account_id: bytesOf(id), email: c.email, key_generation: c.keys.key_generation, verified_at: 1, code: codeOf(id, c.keys), here: c.here, refused: c.refused === true,
        floors: /** @type {any} */ (c).floors ?? 0, own_shares: 0,
      })),
    share_seal: (/** @type {number} */ handle, /** @type {any} */ pub, /** @type {Uint8Array} */ shareId) => {
      core.calls.push(["share_seal", handle, hexOf(pub.account_id), hexOf(shareId)]);
      return {
        item_id: bytesOf(ITEM), recipient_id: pub.account_id, key_generation: pub.key_generation, ik_seal: new Uint8Array(80), grant_sig: new Uint8Array(64),
        rev: server.rev, ik_commit: new Uint8Array(32), row_sig: new Uint8Array(64),
      };
    },
    sharing_record_seal: () => new Uint8Array(8),
    rekey_item: (/** @type {number} */ handle, /** @type {any[]} */ remaining) => {
      core.calls.push(["rekey_item", handle, remaining.map((r) => hexOf(r.share_id))]);
      const ended = remaining.filter((r) => {
        try {
          return stateIn(hexOf(r.recipient.account_id), wireOf(r.recipient)) !== "verified";
        } catch {
          return true;
        }
      });
      return {
        item: { rev: server.rev + 1, envelope: new Uint8Array([7, 7, 7]), tag: new Uint8Array(32).fill(8) }, ik_commit: new Uint8Array(32), row_sig: new Uint8Array(64),
        reseal: remaining.filter((r) => !ended.includes(r)).map((r) => ({ share_id: r.share_id, key_generation: r.recipient.key_generation, ik_seal: new Uint8Array(80), grant_sig: new Uint8Array(64) })),
        ended: ended.map((r) => r.share_id),
      };
    },
  };
  const client = { vault: new Proxy(vault, { get: (t, k) => (/** @type {any} */ (t))[k] ?? (() => { throw Object.assign(new Error("no such call"), { code: "invalid_input" }); }) }) };

  /** The own items (the engine's list) and the received ones (the feed's). */
  const own = [
    { id: ITEM, rev: 3, type: "login", name: "Netflix", username: "family", urls: [], pending: false, blocked: false, conflict: false, readOnly: false, damaged: false, quarantined: false, missingOnServer: false },
    { id: ITEM2, rev: 2, type: "login", name: "Bank", username: "me", urls: [], pending: false, blocked: false, conflict: false, readOnly: false, damaged: true, quarantined: false, missingOnServer: false },
  ];
  const received = [{ id: "d1".repeat(16), itemId: RECEIVED, sharerId: ADA, name: "From Ada", type: "login", source: "shared", shared: { by: "ada@example.test", verified: true }, readOnly: true }];
  /** Items with a change waiting on this device. @type {Set<string>} */
  const pending = new Set();
  const state = { running: true, keys: keys ? { code: OWN_CODE, offline: false, error: null } : { code: null, offline: false, error: "network" }, online, waiting: /** @type {any[]} */ ([]), refreshes: 0, maintains: 0, syncs: 0, saves: 0, outgoing: /** @type {any} */ (null),
    /** The items whose Keep-mine or restore waits for the sharing keys (the engine's held choices). @type {string[]} */
    held: /** @type {string[]} */ ([]),
    /** The shares a re-key of the sharer's side ended (the shared module's `ended()`). @type {Array<{ shareId: string, itemId: string, email: string }>} */
    ended: /** @type {Array<{ shareId: string, itemId: string, email: string }>} */ ([]) };
  /** The handles the guard opened, and closed. */
  const opened = { open: 0, closed: 0 };
  const db = memoryStore();
  const env = {
    api, client, store: { open: async () => db }, scope: { serverUrl: "https://vault.example", accountId: ME },
    guard: {
      pending: (/** @type {string} */ id) => pending.has(id),
      open: async (/** @type {string} */ id) => {
        if (!own.some((i) => i.id === id)) throw Object.assign(new Error("not_found"), { code: "not_found" });
        opened.open += 1;
        return { handle: 41, view: { name: "Netflix", fields: [{ id: "password", kind: "password", value: null }] }, close: async () => void (opened.closed += 1) };
      },
      syncNow: () => void (state.syncs += 1),
    },
    record: { save: async () => void (state.saves += 1) },
    keys: () => ({ ...state.keys }),
    online: () => state.online,
    active: () => new Uint8Array(0),
    health: () => ({
      offline: !state.online, waiting: state.waiting, refused: [], bookCode: /** @type {any} */ (state).bookCode ?? null, restoreOffer: /** @type {any} */ (state).restoreOffer ?? null,
      recordFull: /** @type {any} */ (state).recordFull === true, crowded: /** @type {any} */ (state).crowded ?? [],
    }),
    // The user's accept of a restore the sync took by itself (the feed's): what it was called with is kept.
    acceptRestore: async (/** @type {number} */ epoch) => {
      const offered = /** @type {any} */ (state).restoreOffer ?? null;
      if (offered === null || epoch !== offered) return false;
      /** @type {any} */ (state).accepted = offered;
      /** @type {any} */ (state).restoreOffer = null;
      return true;
    },
    overfull: () => /** @type {any} */ (state).overfull ?? 0,
    received: () => received,
    own: () => own,
    refresh: async () => void (state.refreshes += 1),
    maintain: async () => void (state.maintains += 1),
    outgoing: () => state.outgoing,
    held: () => [...state.held],
    ended: () => state.ended.map((e) => ({ ...e })),
    dismissEnded: (/** @type {string} */ shareId) => {
      const before = state.ended.length;
      state.ended = state.ended.filter((e) => e.shareId !== shareId);
      return state.ended.length !== before;
    },
    /** "Replace my sharing keys" (the shared sharer side's `rotate`): counted; `rotateEnded` names the shares it ended. */
    rotate: async () => {
      /** @type {any} */ (state).rotations = (/** @type {any} */ (state).rotations ?? 0) + 1;
      const fail = /** @type {any} */ (state).rotateFails;
      if (fail) throw fail;
      return { code: OWN_CODE, ended: /** @type {any} */ (state).rotateEnded ?? [] };
    },
  };
  /** The flow's view of the fill flow's item references: one per item, in this session. */
  const itemRefs = new Map([["h1", { purpose: "copy", itemId: ITEM }], ["h2", { purpose: "copy", itemId: ITEM2 }], ["h3", { purpose: "copy", itemId: RECEIVED }]]);
  /** @type {any[]} */
  const issued = [];
  const refs = {
    get: (/** @type {unknown} */ session, /** @type {unknown} */ ref) => (session === SESSION ? itemRefs.get(/** @type {string} */ (ref)) ?? null : null),
    issue: (/** @type {string} */ session, /** @type {string} */ purpose, /** @type {any} */ entry) => {
      issued.push([session, purpose, entry]);
      return "e1";
    },
  };
  /** The confirmations the flow asked for (the shared flow uploads the book; its rules are tested in the web vault). @type {any[]} */
  const confirmed = [];
  const confirmContact = async (/** @type {any} */ given, /** @type {any} */ pendingContact) => {
    confirmed.push({ env: given, pending: pendingContact });
    const next = server.fail.get("confirm")?.shift();
    if (next) throw next[0] === "core" ? Object.assign(new Error(next[1]), { code: next[1] }) : new ApiError(next[0], next[1]);
    // The core's rule: the book never takes a lower generation over the one it holds.
    const held = core.book.get(pendingContact.accountId);
    if (held && pendingContact.keys.key_generation < held.keys.key_generation) throw Object.assign(new Error("contact_key_older"), { code: "contact_key_older" });
    core.book.set(pendingContact.accountId, { email: pendingContact.email, keys: pendingContact.keys, here: true });
    return [];
  };
  /** The removals the flow asked for (the shared flow uploads the book without the contact). @type {any[]} */
  const removed = [];
  const removeContact = async (/** @type {any} */ given, /** @type {string} */ accountId, /** @type {any} */ options = {}) => {
    removed.push({ env: given, accountId, freeRoom: options?.freeRoom === true });
    const next = server.fail.get("remove")?.shift();
    if (next) throw next[0] === "core" ? Object.assign(new Error(next[1]), { code: next[1] }) : new ApiError(next[0], next[1]);
    if (!core.book.has(accountId)) throw Object.assign(new Error("invalid_input"), { code: "invalid_input" });
    core.book.delete(accountId);
    return [];
  };
  const clock = { now: 1_790_000_000_000 };
  const lockListeners = /** @type {Array<() => void>} */ ([]);
  const flow = createShareFlow({
    sharing: () => (state.running === false ? null : env),
    refs,
    editableBy: editable ?? gate.editableBy,
    editReasonOf: gate.editReasonOf,
    now: () => clock.now,
    flows: { ...SHARING_FLOWS, confirmContact, removeContact, ...overrides },
  });
  flow.attach({ onLocked: (/** @type {() => void} */ fn) => void lockListeners.push(fn) });
  /** Calls an op of the flow as the core host would, in `session`. @param {string} op @param {any} [args] @param {string} [session] */
  const call = (op, args = {}, session = SESSION) => flow.ops[op].run({}, { ...args, session });
  const lock = () => {
    for (const fn of lockListeners) fn();
  };
  return { flow, call, server, core, env, state, own, received, pending, opened, issued, confirmed, removed, clock, lock, ApiError, b64uOf };
}
