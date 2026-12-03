// What the screens read about sharing, from the sync service: the items other accounts share with the user (the
// feed, `sync/shared.mjs`), the user's own shares as the sharer's side last read them, and a way to hear when either
// changed. Nothing here writes, and nothing holds a secret: the feed's summaries, e-mails and counts only.
//
// `withShared(engine, source)` is the engine as the list, the item view and the frame read it: its list holds the
// shared items after the own ones (each own item the user shares carries `sharedOut`, how many people), its `open`
// routes a shared id to the feed, and its "changed" event also comes when the feed or the shares changed. Every other
// call goes to the engine, which refuses a write to an id that is not its own; the views offer none for a shared item.
//
// `sharingData` is what the Sharing page reads and does, over the flows of sharing (`flows/contacts.mjs`,
// `flows/share.mjs`) and the sync service's `sharing()`.
import { confirmContact, contactsOf, keyWarnings, loadContacts, lookupContact, publicOf, removeContact } from "../flows/contacts.mjs";
import { outgoingShares, resumeShare, shareItem, stopSharing } from "../flows/share.mjs";

/**
 * @typedef {object} SharedSource
 * @property {() => boolean} available whether the feed runs (the vault's client knows sharing, and the engine runs)
 * @property {() => any[]} list the shared items (`SharedSummary` of `sync/shared.mjs`)
 * @property {(id: string) => Promise<any>} open opens a shared item for a screen
 * @property {() => import("../flows/share.mjs").OutgoingShare[] | null} outgoing the user's shares (null before they were read)
 * @property {() => Map<string, import("../flows/share.mjs").OutgoingShare[]>} byItem the user's shares by item id
 * @property {() => number} paused how many of the user's shares a restore paused
 * @property {() => any} health what the feed knows about its state (`health()` of the feed), or null
 * @property {(fn: () => void) => () => void} on calls `fn` when any of it changed; answers the function that stops it
 */

/**
 * @param {any} sync the sync service (`sharedFeed`, `onFeed`, `outgoing`, `onSharing`); one without them shares nothing
 * @returns {SharedSource}
 */
export function sharedSourceOf(sync) {
  const feed = () => (typeof sync?.sharedFeed === "function" ? sync.sharedFeed() : null);
  const outgoing = () => (typeof sync?.outgoing === "function" ? sync.outgoing() : null);
  return {
    available: () => feed() !== null,
    list: () => feed()?.list() ?? [],
    open: (id) => {
      const now = feed();
      if (now === null) return Promise.reject(Object.assign(new Error("not_found"), { code: "not_found" }));
      return now.open(id);
    },
    outgoing,
    byItem() {
      /** @type {Map<string, import("../flows/share.mjs").OutgoingShare[]>} */
      const out = new Map();
      for (const share of outgoing() ?? []) out.set(share.itemId, [...(out.get(share.itemId) ?? []), share]);
      return out;
    },
    paused: () => (outgoing() ?? []).filter((/** @type {import("../flows/share.mjs").OutgoingShare} */ share) => share.paused).length,
    health: () => feed()?.health() ?? null,
    on(fn) {
      let offChange = feed()?.onChange(fn) ?? (() => {});
      const offFeed = typeof sync?.onFeed === "function"
        ? sync.onFeed((/** @type {any} */ next) => {
          offChange();
          offChange = next?.onChange(fn) ?? (() => {});
          fn();
        })
        : () => {};
      const offSharing = typeof sync?.onSharing === "function" ? sync.onSharing(fn) : () => {};
      return () => {
        offChange();
        offFeed();
        offSharing();
      };
    },
  };
}

/**
 * The engine as the screens read it, with the shared items in its list (see the top of this file).
 * @param {any} engine
 * @param {SharedSource} source
 * @returns {any}
 */
export function withShared(engine, source) {
  /** The ids of shared items the last "changed" event named, so that one that left is named once more. @type {Set<string>} */
  let named = new Set();
  const own = () => (typeof engine.list === "function" ? engine.list() : []);
  const extra = {
    list() {
      const mine = own();
      const ids = new Set(mine.map((/** @type {any} */ item) => item.id));
      const counts = source.byItem();
      const marked = counts.size === 0 ? mine : mine.map((/** @type {any} */ item) => {
        const n = counts.get(item.id)?.length ?? 0;
        return n > 0 ? { ...item, sharedOut: n } : item;
      });
      return [...marked, ...source.list().filter((item) => !ids.has(item.id))];
    },
    /** @param {string} id */
    open(id) {
      if (own().some((/** @type {any} */ item) => item.id === id)) return engine.open(id);
      if (source.list().some((item) => item.id === id)) return source.open(id);
      return engine.open(id);
    },
    /** @param {string} event @param {(payload: any) => void} fn */
    on(event, fn) {
      const offEngine = typeof engine.on === "function" ? engine.on(event, fn) : () => {};
      if (event !== "changed") return offEngine;
      const offShared = source.on(() => {
        // The shared items that are there now, those that were there before, and the own items the user shares (their count).
        const now = new Set([...source.list().map((item) => item.id), ...source.byItem().keys()]);
        const ids = [...new Set([...named, ...now])];
        named = now;
        fn({ ids, shared: true });
      });
      return () => {
        offEngine();
        offShared();
      };
    },
  };
  // The engine may be frozen: the proxy stands over an object of its own and reads the engine for everything but the three above.
  return new Proxy(Object.create(null), {
    get(_target, key) {
      if (Object.hasOwn(extra, key)) return /** @type {any} */ (extra)[key];
      const value = engine[key];
      return typeof value === "function" ? value.bind(engine) : value;
    },
    has: (_target, key) => Object.hasOwn(extra, key) || key in engine,
  });
}

/**
 * Whether the page can reach the server now, as far as the engine knows (its last request reached the server or not).
 * `navigator.onLine` is not asked: some browsers say false on a machine whose network they do not manage, and a request
 * that cannot reach the server fails with `network` anyway.
 * @param {any} engine
 */
export function onlineNow(engine) {
  return typeof engine?.status !== "function" || engine.status() !== "offline";
}

/**
 * The e-mails of the shares `ids` in an outgoing list (an id the list does not name is left out).
 * @param {import("../flows/share.mjs").OutgoingShare[]} list @param {string[]} ids
 */
const emailsOf = (list, ids) => ids.map((id) => list.find((share) => share.shareId === id)?.recipient.email).filter((email) => typeof email === "string");

/**
 * How much one visit of the Sharing page may spend on the states of the contacts. The server allows 20 look-ups a minute
 * per account, shared with the extension, and the user's own look-ups need most of them. The core keeps at most 16
 * candidates for a comparison and drops them all at the 17th, so the check stays well below that (a look-up makes a
 * candidate too).
 */
export const MAX_STATE_LOOKUPS = 5;
export const MAX_STATE_CANDIDATES = 8;

/**
 * What the Sharing page reads and does, over the sync service's sharing (`sync.sharing()`) and the feed.
 * @param {{ sync: any, engine: any, source?: import("../views/sharedSource.mjs").SharedSource }} vault
 * @returns {import("../views/sharing.mjs").SharingData | null} null while the vault runs without sharing
 */
export function sharingData({ sync, engine, source = sharedSourceOf(sync) }) {
  const env = () => (typeof sync?.sharing === "function" ? sync.sharing() : null);
  if (env() === null) return null;
  const need = () => {
    const now = env();
    if (now === null) throw Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
    return now;
  };
  /** A write of sharing needs keys the server answered: keys from this device's copy wait for it (as in the extension). */
  const writer = () => {
    const now = need();
    if (now.keys?.code === null || now.keys?.offline === true) throw Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
    return now;
  };
  /** @param {string} id */
  const nameOf = (id) => {
    const item = engine.list().find((/** @type {any} */ i) => i.id === id);
    return item === undefined ? null : String(item.name ?? "");
  };
  return {
    own: () => {
      const now = env();
      return now === null ? { code: null, error: null } : { code: now.keys.code, error: now.keys.error, ...(now.keys.offline === true ? { provisional: true } : {}) };
    },
    contacts: async () => {
      const now = need();
      try {
        return (await loadContacts(now)).contacts;
      } catch {
        // Offline, or the server's book was refused: the book this device has open.
        try {
          return await contactsOf(now);
        } catch {
          return [];
        }
      }
    },
    lookup: (email) => lookupContact(need(), email),
    confirm: (pending) => confirmContact(need(), pending),
    remove: (accountId, options) => removeContact(need(), accountId, options),
    waiting: () => source.health()?.waiting ?? [],
    outgoing: () => outgoingShares(need()),
    outgoingNow: () => source.outgoing(),
    itemName: nameOf,
    stop: async (itemId, shareIds) => {
      const now = writer();
      const before = await outgoingShares(now);
      const { ended } = await stopSharing(now, itemId, shareIds);
      void now.maintain();
      return { ended: emailsOf(before, ended) };
    },
    resume: async (shareId) => {
      const now = writer();
      const before = await outgoingShares(now);
      const { ended } = await resumeShare(now, shareId);
      void now.maintain();
      return { ended: emailsOf(before, ended) };
    },
    rotate: async () => {
      const { code, ended } = await need().rotate();
      return { code, ended: (ended ?? []).map((/** @type {any} */ e) => e.email) };
    },
    dismissEnded: (shareId) => env()?.dismissEnded(shareId),
    contactStates: async (contacts, outgoing = null, { stop = () => false } = {}) => {
      const now = need();
      /** @type {Map<string, "verified" | "changed" | "refused">} */
      const states = new Map();
      // What is known without a request: the feed found a sharer's key changed or older, and the outgoing list carries the keys
      // the server shows now for each recipient. The core compares those with the book and the device's pins.
      for (const w of source.health()?.waiting ?? []) {
        if (w.state === "key_changed") states.set(w.sharerId, "changed");
        else if (w.state === "key_older") states.set(w.sharerId, "refused");
      }
      /** @type {Map<string, { email: string, keys: Record<string, any> }>} */
      const shown = new Map();
      for (const share of outgoing ?? source.outgoing() ?? []) {
        if (share.recipient.keys) shown.set(share.recipient.accountId, { email: share.recipient.email, keys: share.recipient.keys });
      }
      let lookups = 0;
      let candidates = 0;
      for (const contact of contacts) {
        // A comparison the user opened meanwhile keeps its candidate: the check stops.
        if (stop() || candidates >= MAX_STATE_CANDIDATES) break;
        if (states.has(contact.accountId) || contact.refused) continue;
        const known = shown.get(contact.accountId);
        if (!known && lookups >= MAX_STATE_LOOKUPS) continue;
        candidates += 1;
        try {
          let state;
          if (known) {
            state = (await now.client.vault.contact_candidate(publicOf(contact.accountId, known.keys), known.email)).state;
          } else {
            lookups += 1;
            state = (await lookupContact(now, contact.email)).state;
          }
          if (state === "changed" || state === "verified") states.set(contact.accountId, state);
        } catch (error) {
          const code = /** @type {any} */ (error)?.code;
          const status = /** @type {any} */ (error)?.status;
          if (code === "contact_key_older") states.set(contact.accountId, "refused");
          else if (status === 429 || status === 0) break; // throttled or offline: the check ends here, and says nothing
        }
      }
      return states;
    },
    // A held choice is a "Keep mine" or a restore from the trash: its item may not be in the list (a deleted one has no name here).
    held: () => (env()?.held() ?? []).map((/** @type {string} */ id) => nameOf(id) ?? ""),
    health: () => {
      const health = source.health();
      const sharers = [...new Set(source.list().map((item) => String(item.shared?.by ?? "")).filter((email) => email !== ""))];
      return {
        restored: health?.restored === true ? sharers : [],
        bookCode: health?.bookCode ?? null,
        recordUnreadable: health?.recordUnreadable === true,
        recordFull: health?.recordFull === true,
        refused: Array.isArray(health?.refused) ? health.refused.length : 0,
        offline: health?.offline === true,
        overfull: env()?.overfull ?? 0,
        // The sync took a restore of the server by itself (nothing of the user's own vault was lower): the page asks the user.
        restoreOffer: Number.isSafeInteger(health?.restoreOffer) ? health.restoreOffer : null,
        // The contacts (account ids) whose room on this device is spent on shares that are all still shared.
        crowded: Array.isArray(health?.crowded) ? health.crowded.map(String) : [],
        ended: (env()?.ended ?? []).map((/** @type {any} */ e) => ({ shareId: e.shareId, email: e.email, name: nameOf(e.itemId), ...(e.why === "unknown" ? { why: "unknown" } : {}) })),
      };
    },
    online: () => onlineNow(engine),
    refresh: () => Promise.resolve(sync.sharedFeed?.()?.refresh()),
    acceptRestore: (epoch) => Promise.resolve(sync.sharedFeed?.()?.acceptRestore?.(epoch) ?? false),
    on: (fn) => source.on(fn),
  };
}

/**
 * What the view of an own item needs for sharing ("Share", the people it is shared with, "Stop sharing").
 * @param {{ sync: any, engine: any, source: SharedSource }} vault `engine` is the sync engine (the item is opened there to be sealed)
 * @returns {import("./item.mjs").ItemSharing}
 */
export function itemSharing({ sync, engine, source }) {
  const env = () => (typeof sync?.sharing === "function" ? sync.sharing() : null);
  const need = () => {
    const now = env();
    if (now === null || now.keys.code === null) throw Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
    return now;
  };
  /** A write of sharing needs keys the server answered: keys from this device's copy wait for it (as in the extension). */
  const writer = () => {
    const now = need();
    if (now.keys.offline === true) throw Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
    return now;
  };
  return {
    available: () => source.available() && typeof env()?.keys.code === "string",
    online: () => onlineNow(engine),
    own: () => env()?.keys.code ?? null,
    recipients: (itemId) => source.byItem().get(itemId) ?? [],
    warnings: async (itemId, entry) => {
      const now = env();
      if (now === null) return [];
      // A book that cannot be read (none open yet, or the server's did not open) is not an empty book: nothing is judged from it.
      const book = await contactsOf(now).catch(() => null);
      // The sharers whose shares wait because their key changed (the feed found it at its last round).
      const changed = new Set((source.health()?.waiting ?? []).filter((/** @type {any} */ w) => w.state === "key_changed").map((/** @type {any} */ w) => String(w.sharerId)));
      const shared = /** @type {any} */ (entry)?.shared;
      if (shared !== null && typeof shared === "object" && typeof shared.by === "string") {
        return keyWarnings(book, { received: { sharerId: String(/** @type {any} */ (entry).sharerId ?? ""), email: shared.by, ...(typeof shared.refused === "string" ? { refused: shared.refused } : {}) }, changed });
      }
      const recipients = (source.byItem().get(itemId) ?? []).map((s) => ({ accountId: s.recipient.accountId, email: s.recipient.email, keys: s.recipient.keys ?? null }));
      return keyWarnings(book, { recipients, changed });
    },
    lookup: (email) => lookupContact(need(), email),
    confirm: (pending) => confirmContact(need(), pending),
    share: async (itemId, recipient) => {
      const now = writer();
      const opened = await engine.open(itemId);
      try {
        await shareItem(now, opened.handle, itemId, recipient);
      } finally {
        await opened.close();
      }
      // The sharer's side reads the outgoing list again: the item's page then lists the person.
      await now.maintain();
    },
    stop: async (itemId, shareIds) => {
      const now = writer();
      const before = await outgoingShares(now);
      const { ended } = await stopSharing(now, itemId, shareIds);
      void now.maintain();
      return { ended: emailsOf(before, ended) };
    },
  };
}
