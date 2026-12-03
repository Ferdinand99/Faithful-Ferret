// Fakes for the tests of sharing in the extension (sharedItems, sharingView): a fake of the shared feed (`sync/shared.mjs`)
// that keeps a "store" across unlocks and a server inbox, and records the order of its calls; the own user keys as the
// server shows them; and the core's answers for the keys and the contact book. The feed itself is the web vault's and is
// tested there (web/test/unit/sharedFeed.test.mjs); here only what the background does with it. Not a test file (the
// runner picks up *.test.mjs only).
import { Buffer } from "node:buffer";

export const SHARER = "ada@example.test";
export const SHARE = "5a".repeat(16);
export const SHARED_ITEM = "5b".repeat(16);
export const OTHER_SHARE = "5d".repeat(16);
export const OWN_CODE = "11111 22222 33333 44444 55555 66666";
export const ADA_CODE = "12345 67890 12345 67890 12345 67890";
export const BEA_CODE = "99999 88888 77777 66666 55555 44444";

/** @param {number} n @param {number} fill */
const b64u = (n, fill) => Buffer.alloc(n, fill).toString("base64url");

/** The own user keys as `GET /api/sharing/keys/self` shows them (public keys, a signature, the seeds sealed under VK). */
export const KEYS_SELF = Object.freeze({
  key_generation: 1, sign_public: b64u(32, 1), seal_public: b64u(32, 2), self_sig: b64u(64, 3), keys_wrap: b64u(104, 4), vk_epoch: 1,
});

/**
 * A shared item as the feed lists it.
 * @param {string} shareId @param {{ name?: string, itemId?: string, by?: string, username?: string, urls?: string[] }} [o]
 */
export function sharedSummary(shareId, { name = "Netflix", itemId = SHARED_ITEM, by = SHARER, username = "family", urls = ["https://netflix.example/"] } = {}) {
  return {
    id: shareId, itemId, sharerId: "ad".repeat(16), rev: 1, type: "login", name, favorite: false, urls, username, hasTotp: true,
    passkeySite: null, hasPasskey: false, modified: 0, pending: false, damaged: false, quarantined: false, missingOnServer: false,
    blocked: false, blockedReason: null, conflict: false, readOnly: true, folders: [], shared: { by, verified: true }, source: "shared",
  };
}

/**
 * The fake of the feed. `kept` is what the store `shared` holds across unlocks (share id to summary), `server.inbox` what the
 * server lists, `calls` the order of the calls of every feed made (with the opening of the keys, which the core fake adds).
 */
export function fakeFeeds() {
  /** @type {Map<string, any>} */
  const kept = new Map();
  const server = { inbox: /** @type {Map<string, any>} */ (new Map()), offline: false };
  /** @type {string[]} */
  const calls = [];
  /** @type {any[]} */
  const made = [];
  /** @param {any} options */
  const create = (options) => {
    let running = false;
    /** The shares of this run: open once the keys are (`reopen`) or a round brought them. @type {Map<string, { summary: any, open: boolean }>} */
    const entries = new Map();
    /** @type {Set<() => void>} */
    const listeners = new Set();
    const changed = () => {
      for (const fn of [...listeners]) fn();
    };
    const feed = {
      options,
      async start() {
        calls.push("start");
        running = true;
        for (const [id, summary] of kept) entries.set(id, { summary, open: false });
      },
      /** How each reopen was asked for (`{ fresh }`: the keys were just read from the server). @type {any[]} */
      reopens: [],
      async reopen(/** @type {any} */ how) {
        calls.push("reopen");
        feed.reopens.push(how ?? {});
        for (const entry of entries.values()) entry.open = true;
        changed();
      },
      async refresh() {
        calls.push("refresh");
        if (!running) return;
        if (!server.offline) {
          for (const id of [...entries.keys()]) {
            if (!server.inbox.has(id)) {
              entries.delete(id);
              kept.delete(id);
            }
          }
          for (const [id, summary] of server.inbox) {
            kept.set(id, summary);
            entries.set(id, { summary, open: true });
          }
        }
        changed();
      },
      stop() {
        calls.push("stop");
        running = false;
        entries.clear();
        listeners.clear();
      },
      list: () => [...entries.values()].filter((e) => e.open).map((e) => ({ ...e.summary })),
      /** @param {string} id */
      async open(id) {
        const entry = entries.get(id);
        if (!entry?.open) throw Object.assign(new Error("not_found"), { code: "not_found" });
        return { handle: 900, view: { item_type: "login", name: entry.summary.name, fields: [], urls: [], shared: true, read_only: true }, close: async () => {} };
      },
      health: () => ({ offline: server.offline }),
      /** @param {() => void} fn */
      onChange(fn) {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
      async saveRecord() {},
      running: () => running,
    };
    made.push(feed);
    return feed;
  };
  return { create, made, kept, server, calls };
}

/**
 * The core's answers for the user keys and the contact book, as `coreClient` methods. `calls` (of the feeds) gets `keys` when
 * the keys open.
 * @param {string[]} calls @param {{ action?: string, contacts?: any[] }} [o]
 */
export function sharingCore(calls, { action = "open", contacts } = {}) {
  return {
    user_keys_action: () => ({ action, key_generation: null }),
    user_keys_open: () => {
      calls.push("keys");
      return { code: OWN_CODE };
    },
    contacts_list: () =>
      contacts ?? [
        { account_id: new Uint8Array(16).fill(0xad), email: SHARER, key_generation: 1, verified_at: 1, code: ADA_CODE, here: false, refused: false },
        { account_id: new Uint8Array(16).fill(0xbe), email: "bea@example.test", key_generation: 2, verified_at: 2, code: BEA_CODE, here: false, refused: true },
      ],
  };
}
