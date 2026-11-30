// The sync engine as a service. A screen starts it once the vault is unlocked
// (`start(scope)`) and the lock stops it (`stop()`), which drops the decrypted
// item index and every open handle. There is at most one engine at a time, and
// at most one in all the tabs of a browser: the tab that holds the owner lock
// (`sync/owner.mjs`) runs it. A tab that does not get the lock is on standby: it
// has no engine, `standby()` says so, and `takeOver()` ("Use here") moves the engine
// to it. The tab that held the engine is on standby from then on.
//
// A tab on standby that is unlocked stands in the queue of the lock. When the owner locks, signs out or
// closes, the first tab in the queue gets the lock and starts the engine, but only when the tab is visible
// (a hidden tab lets the lock go on and asks again when it becomes visible).
//
// A form with edits that are not saved (the edit screen) tells the service with `trackUnsaved`. The owner
// answers "yes" to a tab that asks (`askOwner`), and a tab that goes on standby keeps such a form on screen,
// read-only (`freezeUnsaved`), until the user takes the vault back, locks, or leaves. Nothing of the form is
// stored: it lives in the page and nowhere else.
//
// Parts that follow the engine (the live-update client, the warning banner) do
// not poll `current()`: they register with `onEngine`, which hands them each
// engine once it has started and `null` once it has stopped.
//
// Items other accounts share with this one come through a feed of their own (`sync/shared.mjs`), which runs beside the
// engine in the same tab and stops with it: it is started once the engine runs, the device's user keys are then made
// or opened (`flows/userKeys.mjs`, so after every unlock), and it is stopped when the engine is retired (a lock,
// standby, another account's session). `items()` lists the own items and the shared ones together (`mergedItems`);
// `sharing()` gives the flows of sharing what they take: the bound API client, the crypto client, the store, the
// account, a guard over the engine (never the engine) and the device's sharing record. After each change of the vault
// the sharer's side is kept up (`maintainShares`: sign a newer row, or re-key).
//
// The engine's requests are bound to the account it runs for (`flows/sessionBound.mjs`): when the session of the
// browser profile turns out to be another account's (another tab signed in as it), the engine is stopped at once,
// with its outbox kept, and `onSessionOther` tells the page, which locks the tab.
import { sessionBoundApi } from "../flows/sessionBound.mjs";
import { deviceNameFor } from "../sync/deviceName.mjs";
import { hex16 } from "../b64.mjs";
import { serverKey } from "../store/idb.mjs";
import { createSyncEngine, SyncError } from "../sync/engine.mjs";
import { memoryStore, unavailableMemory } from "../sync/memory.mjs";
import { createOwner, ownerName } from "../sync/owner.mjs";
import { ensureUserKeys, rotateUserKeys } from "../flows/userKeys.mjs";
import { afterRestoreDone, afterRestoreItems, maintainShares } from "../flows/share.mjs";
import { createSharedFeed, mergedItems } from "../sync/shared.mjs";

/** How long after a change of the vault the sharer's side is looked at (changes that come together share one look). */
const MAINTAIN_DELAY_MS = 1_500;

/**
 * The sync memory of an account. Where the browser has no Web Locks the engine
 * is still made, with a memory that fails, and halts with `unsupported`.
 * @param {{ store: any, client: any, serverUrl: string, accountId: string, locks: any }} options
 */
function memoryFor({ store, client, serverUrl, accountId, locks }) {
  try {
    return memoryStore({ store, serverUrl, accountId, locks, newMemory: () => client.vault.sync_memory_new() });
  } catch (error) {
    if (error instanceof SyncError) return unavailableMemory(error);
    throw error;
  }
}

/** How long a tab waits before it stands in the queue of the lock again after the browser refused the request. */
const REQUEUE_MS = 5000;

/** @type {import("../app.mjs").ServiceDef} */
export default {
  name: "sync",
  deps: ["api", "store", "client"],
  // `serverUrl`, `locks`, `nav`, `win`, `doc`, `makeChannel`, `timers` and `tabId` are for tests: in the browser they are the page's own.
  // `createFeed` too: the shared feed (`sync/shared.mjs`), which a test may wrap to see what the service gives it.
  create: ({
    api, store, client,
    serverUrl = globalThis.location?.origin,
    locks = /** @type {any} */ (globalThis).navigator?.locks,
    nav = /** @type {any} */ (globalThis).navigator,
    win = /** @type {any} */ (globalThis).window ?? null,
    doc = /** @type {any} */ (globalThis).document ?? null,
    makeChannel = /** @type {((name: string) => any) | undefined} */ (undefined),
    timers = /** @type {any} */ (undefined),
    tabId = /** @type {string | undefined} */ (undefined),
    createFeed = createSharedFeed,
  }) => {
    /** @type {ReturnType<typeof createSyncEngine> | null} */
    let engine = null;
    /** The engine the listeners were last told about, so each one is announced once and ended once. @type {ReturnType<typeof createSyncEngine> | null} */
    let announced = null;
    /** @type {Set<(engine: ReturnType<typeof createSyncEngine> | null) => void>} */
    const listeners = new Set();
    /** @param {ReturnType<typeof createSyncEngine> | null} next */
    const announce = (next) => {
      announced = next;
      for (const listener of [...listeners]) {
        try {
          listener(next);
        } catch {
          // A listener that throws must not stop the engine or the other listeners.
        }
      }
    };
    /** Ends the announced engine, if there is one. */
    const retire = () => {
      stopShared();
      if (announced !== null) announce(null);
    };

    // ---- the feed of shared items, beside the engine
    /**
     * What runs beside the engine for sharing, or null. `keys` is the own code once the user keys are open (or the code of
     * why they are not); `keysTimer` the next try to open them, `keysWait` how long the one after it waits; `sharedIds` the
     * items the outgoing list named the last time it was read (null before that); `lastError` the code of the last failure
     * of the sharer's side.
     * @type {{
     *   engine: any, feed: ReturnType<typeof createSharedFeed>, env: any,
     *   keys: { code: string | null, error: string | null, offline?: boolean, generation?: number | null }, keysRunning: Promise<void> | null, keysTimer: any, keysWait: number,
     *   freshFor: number, keysRead: boolean,
     *   keysRetryAfter: number | null, keysNotBefore: number,
     *   sharedIds: Set<string> | null, lastError: string | null,
     *   outgoing: import("../flows/share.mjs").OutgoingShare[] | null, rekeyAll: boolean, again: boolean,
     *   ended: EndedShare[],
     *   off: () => void, offFeed: () => void, timer: any, running: Promise<EndedShare[]> | null,
     * } | null}
     */
    let sharing = null;
    /**
     * A share that a re-key of the sharer's side ended because its recipient could no longer be sealed to (her key changed,
     * or she is no longer confirmed): the Sharing page names it until the user dismisses it.
     * @typedef {{ shareId: string, itemId: string, email: string }} EndedShare
     */
    /** At most this many ended shares are kept to be named. */
    const MAX_ENDED = 100;
    /** Who is told when the outgoing list, the own keys or the sharer's side changed (the pages of sharing, the pause banner). @type {Set<() => void>} */
    const sharingListeners = new Set();
    const announceSharing = () => {
      for (const listener of [...sharingListeners]) {
        try {
          listener();
        } catch {
          // A listener that throws must not stop the others.
        }
      }
    };
    /** @type {Set<(feed: ReturnType<typeof createSharedFeed> | null) => void>} */
    const feedListeners = new Set();
    /** @param {ReturnType<typeof createSharedFeed> | null} next */
    const announceFeed = (next) => {
      for (const listener of [...feedListeners]) {
        try {
          listener(next);
        } catch {
          // A listener that throws must not stop the feed or the others.
        }
      }
    };
    const clock = () => timers ?? globalThis;

    function stopShared() {
      const old = sharing;
      sharing = null;
      if (old === null) return;
      old.off();
      old.offFeed();
      if (old.timer !== null) clock().clearTimeout(old.timer);
      if (old.keysTimer !== null) clock().clearTimeout(old.keysTimer);
      old.feed.stop();
      announceFeed(null);
      announceSharing();
    }

    /** @param {unknown} error */
    const codeOfError = (error) => /** @type {any} */ (error)?.code ?? "internal";

    /**
     * The sharer's side after a change: sign a newer row, or re-key (see `flows/share.mjs`). A call while a run is going makes
     * one more run after it (the running one may have read the outgoing list before the change that asked for it); the promise
     * of the running one covers that run too. Answers the shares that the runs ended (their recipient could no longer be sealed
     * to), which are also kept on `one.ended` for the Sharing page.
     * @param {NonNullable<typeof sharing>} one
     * @returns {Promise<EndedShare[]>}
     */
    async function maintain(one) {
      // Keys opened from the device's copy were never checked with the server: nothing is signed or re-keyed with them.
      if (sharing !== one || one.keys.code === null || one.keys.offline === true) return [];
      if (one.running !== null) {
        one.again = true;
        return one.running;
      }
      one.running = (async () => {
        /** @type {EndedShare[]} */
        const endedNow = [];
        try {
          do {
            one.again = false;
            try {
              const info = one.feed.recordInfo();
              const restoreItems = await afterRestoreItems(one.env, info);
              if (sharing !== one) return endedNow;
              const rekeyAll = one.rekeyAll;
              const done = await maintainShares({ ...one.env, own: { list: () => one.engine.list() }, afterRestore: restoreItems, rekeyAll });
              one.sharedIds = new Set([...done.items, ...info.items.map((i) => hex16.encode(i.item_id))]);
              // The list was read before the re-keys: a share they ended is gone, and named.
              const gone = new Set(done.ended);
              for (const share of done.shares) {
                if (!gone.has(share.shareId)) continue;
                endedNow.push({ shareId: share.shareId, itemId: share.itemId, email: share.recipient.email });
              }
              one.outgoing = done.shares.filter((share) => !gone.has(share.shareId));
              if (endedNow.length > 0) {
                const known = new Set(one.ended.map((e) => e.shareId));
                one.ended = [...one.ended, ...endedNow.filter((e) => !known.has(e.shareId))].slice(-MAX_ENDED);
              }
              // After a rotation every shared item is re-keyed under the new keys; one with a change waiting is done at a later run.
              if (rekeyAll && done.skipped.length === 0) one.rekeyAll = false;
              if (restoreItems.length > 0 && !done.skipped.some((id) => restoreItems.includes(id))) await afterRestoreDone(one.env, info.restoreEpoch);
              one.lastError = null;
            } catch (error) {
              // Offline, or the server refused: the next change or round tries again. The code is kept for the Sharing page.
              one.lastError = codeOfError(error);
            }
          } while (one.again && sharing === one);
          return endedNow;
        } finally {
          one.running = null;
          one.again = false;
          if (sharing === one) announceSharing();
        }
      })();
      return one.running;
    }

    /** The first wait before the user keys are tried again, and the longest. */
    const KEYS_FIRST_MS = 5_000;
    const KEYS_LONGEST_MS = 300_000;
    /** The time on the clock of the timers (a test's fake clock), or the wall clock. */
    const nowMs = () => (typeof /** @type {any} */ (timers)?.now === "function" ? /** @type {any} */ (timers).now() : Date.now());

    /**
     * Makes or opens the user keys (after every unlock), and tries again with a growing wait while that fails for want of
     * the server. Keys the device's pin refuses (`user_keys_older`) are never tried again: nothing is made over them.
     * Once they are open the sharer's side runs, and the choices the engine held for them are made. Keys opened from the
     * device's copy without a network (`offline`) stay provisional: they open the kept shares, but the sharer's side, the
     * held choices and a rotation wait until a round of the feed reaches the server, which reads them again.
     * `fresh`: open keys are read again from the server all the same (a grant is sealed to a newer generation: another device
     * rotated them).
     * @param {NonNullable<typeof sharing>} one
     * @param {{ fresh?: boolean }} [how]
     * @returns {Promise<void>}
     */
    function openKeys(one, { fresh = false } = {}) {
      if (sharing !== one || (one.keys.code !== null && one.keys.offline !== true && !fresh) || one.keys.error === "user_keys_older") return Promise.resolve();
      if (one.keysRunning !== null) return one.keysRunning;
      if (nowMs() < one.keysNotBefore) return Promise.resolve(); // the server asked for a wait (429 with Retry-After): the timer tries
      if (one.keysTimer !== null) {
        clock().clearTimeout(one.keysTimer);
        one.keysTimer = null;
      }
      one.keysRunning = (async () => {
        one.keysRetryAfter = null;
        const before = one.keys;
        try {
          const got = await ensureUserKeys(one.env);
          one.keys = { code: got.code, error: null, offline: got.offline, generation: Number.isSafeInteger(got.keyGeneration) ? got.keyGeneration : null };
          one.keysRead = got.offline !== true;
        } catch (error) {
          one.keysRead = false;
          // Open keys (provisional, or read again for a newer grant) stay while the server cannot be reached; any other answer ends them.
          const keep = before.code !== null && /** @type {any} */ (error)?.status === 0;
          one.keys = keep ? before : { code: null, error: codeOfError(error) };
          const after = /** @type {any} */ (error)?.status === 429 ? /** @type {any} */ (error)?.retryAfter : null;
          one.keysRetryAfter = Number.isSafeInteger(after) && after > 0 ? after : null;
        } finally {
          one.keysRunning = null;
        }
        if (sharing !== one) return;
        announceSharing();
        if (one.keys.code !== null) {
          one.keysWait = KEYS_FIRST_MS;
          // The shares the device kept open now (also without a network: the keys may come from the kept copy). Keys the
          // server answered just now are fresh: a grant that waited for a newer generation and still does not open is refused then.
          await one.feed.reopen({ fresh: one.keysRead }).catch(() => {});
          // Keys from the copy: the first round of the feed that reaches the server reads them again (onChange below).
          if (one.keys.offline === true) return;
          await maintain(one);
          if (sharing === one && typeof one.engine.retryHeld === "function") await one.engine.retryHeld().catch(() => {});
          return;
        }
        if (one.keys.error === "user_keys_older") return;
        // A wait the server asked for (`Retry-After` of a 429) holds, also against a round of the feed; the longest is ours.
        const asked = one.keysRetryAfter === null ? 0 : Math.min(KEYS_LONGEST_MS, one.keysRetryAfter * 1000);
        const wait = Math.max(one.keysWait, asked);
        one.keysNotBefore = asked > 0 ? nowMs() + asked : 0;
        one.keysWait = Math.min(KEYS_LONGEST_MS, one.keysWait * 2);
        one.keysTimer = clock().setTimeout(() => {
          one.keysTimer = null;
          void openKeys(one);
        }, wait);
      })();
      return one.keysRunning;
    }

    /**
     * A grant sealed to a newer generation of the own keys than the open one: the keys are read again from the server, and the
     * waiting share opens with them (or, when the server's keys are no newer, is refused as a grant that does not open). The
     * generation a server claims is taken at most one above the open one, so a made-up generation cannot use up the read for a
     * real rotation later; a read that fails is tried again at the next grant that asks.
     * @param {NonNullable<typeof sharing>} one @param {number} generation
     */
    function newerKeys(one, generation) {
      if (sharing !== one || !Number.isSafeInteger(generation) || one.keys.code === null) return;
      const open = one.keys.generation ?? 0;
      const wanted = Math.min(generation, open + 1);
      if (wanted <= open || wanted <= one.freshFor) return;
      one.freshFor = wanted;
      void openKeys(one, { fresh: true })
        .then(() => {
          if (sharing !== one) return undefined;
          // Read: the next newer claim asks again only above what the server showed; not read: the next one tries again.
          one.freshFor = one.keysRead ? (one.keys.generation ?? 0) : 0;
          return one.keys.code !== null ? one.feed.refresh() : undefined;
        })
        .catch(() => {});
    }

    /**
     * "Replace my sharing keys": new keys at the next generation, then every item the user shares is re-keyed under them
     * (the sharer's side with `rekeyAll`, again at later runs until none was left out). Answers the new own code.
     * @param {NonNullable<typeof sharing>} one
     * @returns {Promise<{ code: string, ended: EndedShare[] }>} `ended`: the shares the re-keys ended (their recipient's key changed)
     */
    async function rotate(one) {
      if (sharing !== one || one.keys.code === null || one.keys.offline === true) throw new SyncError("sharing_keys");
      if (one.running !== null) await one.running.catch(() => {});
      const { code, keyGeneration } = await rotateUserKeys(one.env);
      if (sharing !== one) return { code, ended: [] };
      one.keys = { code, error: null, offline: false, generation: Number.isSafeInteger(keyGeneration) ? keyGeneration : null };
      one.rekeyAll = true;
      announceSharing();
      const ended = await maintain(one);
      return { code, ended };
    }

    /**
     * The engine's seam to sharing (`FreshKey` in `sync/engine.mjs`): a kept version of an item the user shares, or shared,
     * is sealed under a fresh item key. Which items: every resurrection (the outgoing list names no deleted item, and a
     * deletion ends the shares, so a deleted item that was shared from another device is not in it), and otherwise those the
     * outgoing list or the device's record named. While that list is not known (not read yet in this session, or its last
     * read failed) every item counts as shared: the keys must be open in any case, and a fresh key costs an item that was
     * never shared nothing but an entry in the record.
     * @param {() => any} engineOf the engine this seam belongs to
     */
    function freshKeyFor(engineOf) {
      const mine = () => (sharing !== null && sharing.engine === engineOf() ? sharing : null);
      return {
        /** @param {string} id @param {{ resurrect?: boolean }} [why] */
        needed: async (id, why = {}) => {
          const one = mine();
          return why.resurrect === true || one === null || one.sharedIds === null || one.lastError !== null || one.sharedIds.has(id);
        },
        /** @param {string} id @param {number} rev @param {number} handle */
        seal: async (id, rev, handle) => {
          const one = mine();
          if (one === null || one.keys.code === null || one.keys.offline === true) throw new SyncError("sharing_keys");
          const itemId = hex16.decode(id);
          // At revision 1 (an item written again after its tombstone was purged) there is no revision below to re-key from: the
          // version keeps the key of the queued write, which this seam made fresh when that write brought the item back.
          if (rev < 2) return client.vault.encrypt_item(itemId, rev, {}, handle, Date.now());
          // The version at the revision below, under its old key, in memory only: the re-key seals it again at `rev`.
          const step = await client.vault.encrypt_item(itemId, rev - 1, {}, handle, Date.now());
          const below = await client.vault.open_item(itemId, rev - 1, step.envelope, step.tag);
          try {
            const made = await client.vault.rekey_item(below, [], false);
            await one.feed.saveRecord();
            return { envelope: made.item.envelope, tag: made.item.tag };
          } finally {
            await Promise.resolve(client.vault.close_item(below)).catch(() => {});
          }
        },
      };
    }

    /**
     * Starts the feed of shared items for an engine that has just started, then makes or opens the user keys.
     * @param {ReturnType<typeof createSyncEngine>} made
     * @param {import("../store/cache.mjs").Scope} scope
     * @param {any} boundApi
     */
    function startShared(made, scope, boundApi) {
      stopShared();
      // A crypto client without the sharing calls (an older WASM package) runs the vault without the feed.
      if (typeof client?.vault?.sharing_record_open !== "function") return;
      /** @type {string} */
      let server;
      try {
        server = serverKey(serverUrl);
      } catch {
        return;
      }
      const where = { serverUrl: server, accountId: scope.accountId };
      const feedTimers = timers
        ? { set: (/** @type {() => void} */ fn, /** @type {number} */ ms) => timers.setTimeout(fn, ms), clear: (/** @type {any} */ h) => timers.clearTimeout(h) }
        : undefined;
      /** The sharing of this start, once it is made (the feed's callbacks come after that). @type {{ one: NonNullable<typeof sharing> | null }} */
      const made0 = { one: null };
      const feed = createFeed({
        api: boundApi, client, store, scope: { ...where, vaultId: scope.vaultId, vkEpoch: scope.vkEpoch },
        ...(feedTimers ? { timers: feedTimers } : {}), ...(win ? { win } : {}),
        // A grant sealed to a newer generation of the own keys than the open one waits for them, as in the extension, and the
        // keys are read again (never a false "does not verify" row after another device rotated them).
        ownGeneration: () => made0.one?.keys.generation ?? null,
        onNewerKeys: (/** @type {number} */ generation) => {
          if (made0.one !== null) newerKeys(made0.one, generation);
        },
      });
      const guard = {
        /** @param {string} id */
        pending: (id) => {
          const item = made.list().find((i) => i.id === id);
          return item !== undefined && (item.pending || item.conflict || item.blocked);
        },
        /** @param {string} id */
        open: (id) => made.open(id),
        syncNow: () => made.syncNow(),
      };
      const env = { api: boundApi, client, store, scope: where, guard, record: { save: feed.saveRecord, reload: feed.reloadRecord } };
      /** @type {NonNullable<typeof sharing>} */
      const one = {
        engine: made, feed, env, keys: { code: null, error: null }, keysRunning: null, keysTimer: null, keysWait: KEYS_FIRST_MS, freshFor: 0, keysRead: false,
        keysRetryAfter: null, keysNotBefore: 0,
        sharedIds: null, lastError: null, outgoing: null, rekeyAll: false, again: false, ended: [], off: () => {}, offFeed: () => {}, timer: null, running: null,
      };
      sharing = one;
      made0.one = one;
      if (typeof made.on === "function") {
        one.off = made.on("changed", () => {
          if (sharing !== one || one.timer !== null) return;
          one.timer = clock().setTimeout(() => {
            one.timer = null;
            void maintain(one);
          }, MAINTAIN_DELAY_MS);
        });
      }
      // A round of the feed that reached the server is the moment to try the keys again (without waiting for the timer).
      one.offFeed = feed.onChange(() => {
        if (sharing === one && (one.keys.code === null || one.keys.offline === true) && !feed.health().offline) void openKeys(one);
      });
      void (async () => {
        try {
          await feed.start();
          if (sharing !== one) return;
          announceFeed(feed);
          await openKeys(one);
          if (sharing !== one) return;
          await feed.refresh();
        } catch {
          // The feed reports its own state (`health()`); the vault works without it.
        }
      })();
    }
    const running = () => {
      if (!engine) throw new Error("the sync engine is not running");
      return engine;
    };
    /** The session check of each engine (see `flows/sessionBound.mjs`). @type {WeakMap<object, () => Promise<void>>} */
    const confirms = new WeakMap();
    /** @type {Set<() => void>} */
    const otherListeners = new Set();

    // ---- the owner lock (one engine per browser)
    /** The owner lock of the open account, or null when the page has none to ask for. @type {ReturnType<typeof createOwner> | null} */
    let owner = null;
    /** The account the lock is for. @type {string | null} */
    let ownedAccount = null;
    /** The scope of the vault this tab has open: the engine runs for it, or the tab is on standby for it. @type {import("../store/cache.mjs").Scope | null} */
    let openScope = null;
    /** Set while this tab is on standby: the scope an engine will be started for when the user takes over. @type {import("../store/cache.mjs").Scope | null} */
    let standbyScope = null;
    /** @type {Set<(standby: boolean) => void>} */
    const standbyListeners = new Set();
    /** Moves on with each start and stop, so that an answer that comes late is seen to be late. */
    let generation = 0;
    /** The lock of the last owner has been let go when this settles. @type {Promise<void>} */
    let freed = Promise.resolve();
    /** @type {Promise<ReturnType<typeof createSyncEngine> | null> | null} */
    let taking = null;
    /** Set while this tab stands in the queue of the lock. @type {object | null} */
    let waiting = null;

    /** @typedef {import("../views/edit.mjs").UnsavedForm} UnsavedForm */
    /** @type {Set<UnsavedForm>} */
    const unsavedForms = new Set();
    /** Forms kept on screen, read-only, after the vault moved to another tab. @type {UnsavedForm[]} */
    let frozen = [];

    /** Whether a form holds edits that are not saved. A form that cannot tell counts as having some. */
    const hasUnsaved = () => {
      for (const form of [...unsavedForms]) {
        try {
          if (form.dirty()) return true;
        } catch {
          return true;
        }
      }
      return false;
    };

    /** Whether the tab is in view; a page without a document is taken as in view. */
    const visible = () => doc?.visibilityState !== "hidden";

    /** @param {boolean} on */
    const announceStandby = (on) => {
      for (const listener of [...standbyListeners]) {
        try {
          listener(on);
        } catch {
          // A listener that throws must not stop the others.
        }
      }
    };

    /** Makes the owner lock for an account, or null when the address of the server cannot be told. @param {string} accountId */
    function newOwner(accountId) {
      /** @type {string} */
      let server;
      try {
        server = serverKey(serverUrl);
      } catch {
        return null; // the memory of the engine cannot be made either: the engine halts by itself
      }
      /** @type {ReturnType<typeof createOwner> | null} */
      let made = null;
      made = createOwner({
        locks, server, accountId, timers, tabId,
        makeChannel: makeChannel ? () => makeChannel(ownerName(server, accountId)) : undefined,
        onYield: () => toStandby(made),
        onLost: () => toStandby(made),
        onFreed: () => scheduleWait(),
        hasUnsaved,
      });
      return made;
    }

    /**
     * Stands in the queue of the lock, when this tab is on standby and in view. The tab that is granted the lock starts the
     * engine, if it is still on standby and in view; otherwise it lets the lock go on (and asks again when it is in view).
     */
    function scheduleWait() {
      const made = owner;
      if (made === null || standbyScope === null || waiting !== null || !visible()) return;
      const token = {};
      waiting = token;
      const mine = generation;
      void (async () => {
        /** @type {"granted" | "cancelled"} */
        let result = "cancelled";
        try {
          result = await made.wait();
        } catch {
          result = "cancelled";
        }
        const refused = waiting === token; // still ours: nobody gave the place up on purpose
        if (waiting === token) waiting = null;
        if (result !== "granted") {
          // A lock request that was refused: try again in a while, if the tab is still on standby and in view.
          if (refused && mine === generation && owner === made) {
            const later = timers ?? globalThis;
            later.setTimeout(() => {
              if (mine === generation) scheduleWait();
            }, REQUEUE_MS);
          }
          return;
        }
        const scope = standbyScope;
        if (mine !== generation || owner !== made || scope === null || taking !== null || !visible()) {
          // Stale, or the tab is out of view: the lock goes on to the next tab. A tab that is on standby keeps its lock object.
          freed = made.release();
          return;
        }
        try {
          await runHere(scope, mine);
        } catch {
          // An engine that cannot start: the tab is off standby, and the page asks again (see `begin`)
        }
      })();
    }

    /**
     * The engine moves to this tab: standby ends, and the listeners are told once the engine runs (or has failed to start).
     * @param {import("../store/cache.mjs").Scope} scope
     * @param {number} mine the generation of the start that asked
     */
    async function runHere(scope, mine) {
      standbyScope = null;
      engine?.stop(); // never a second engine in this tab
      engine = null;
      try {
        return await begin(scope, mine);
      } finally {
        announceStandby(false);
      }
    }

    /** Lets go of the owner lock. */
    function releaseOwner() {
      if (owner === null) return;
      freed = owner.release();
      owner = null;
      ownedAccount = null;
    }

    /**
     * The engine is stopped and the tab shows the notice: another tab asked for the vault (or took it), or this page goes away.
     * What is queued is stored; the next owner reads it.
     * @param {ReturnType<typeof createOwner> | null} made the lock that is given up; a stale one is ignored
     */
    function toStandby(made) {
      if (made === null || owner !== made || openScope === null || standbyScope !== null) return;
      engine?.stop();
      engine = null;
      retire();
      standbyScope = openScope;
      announceStandby(true);
    }

    /**
     * Makes and starts the engine for a scope this tab has the owner lock for.
     * @param {import("../store/cache.mjs").Scope} scope
     * @param {number} mine the generation of the start that asked
     */
    async function begin(scope, mine) {
      /** @type {ReturnType<typeof createSyncEngine> | null} */
      let made = null;
      const bound = sessionBoundApi(api, scope.accountId, () => sessionOther(made));
      made = createSyncEngine({
        api: bound.api, client, store, scope,
        memory: memoryFor({ store, client, serverUrl, accountId: scope.accountId, locks }),
        deviceName: () => deviceNameFor(store, nav),
        ...(typeof client?.vault?.sharing_record_open === "function" ? { freshKey: freshKeyFor(() => made) } : {}),
      });
      confirms.set(made, bound.confirm);
      engine = made;
      try {
        await made.start();
      } catch (error) {
        made.stop();
        if (engine === made) engine = null;
        if (mine === generation && standbyScope === null) {
          // An engine that cannot start does not keep the vault from another tab; the next try asks for the lock again.
          releaseOwner();
          openScope = null;
        }
        throw error;
      }
      // A stop (or another start, or a hand-over) that came while this one was starting has replaced the engine: it is not announced.
      if (engine !== made) return null;
      announce(made);
      startShared(made, scope, bound.api);
      return made;
    }

    /**
     * The session of the profile is another account's: the engine that found it is stopped (what waits in the outbox stays
     * stored), the lock of the vault is let go, and the page is told, once per engine.
     * @param {ReturnType<typeof createSyncEngine> | null} made
     */
    function sessionOther(made) {
      if (made === null) return;
      made.stop();
      if (engine !== made) return; // an engine that was replaced already: nothing more to end
      close();
      for (const listener of [...otherListeners]) {
        try {
          listener();
        } catch {
          // A listener that throws must not stop the others.
        }
      }
    }

    /** The starts in a row. @type {Promise<unknown>} */
    let chain = Promise.resolve();

    /**
     * Asks for the owner lock (unless this tab holds it already for the account) and starts the engine, or goes on standby.
     * @param {import("../store/cache.mjs").Scope} scope
     * @param {number} mine the generation of the start that asked
     * @returns {Promise<ReturnType<typeof createSyncEngine> | null>}
     */
    async function launch(scope, mine) {
      if (mine !== generation) return null; // stopped, or started again, while this one waited
      const keep = owner !== null && ownedAccount === scope.accountId && owner.isOwner() && standbyScope === null;
      if (!keep) {
        releaseOwner();
        await freed;
        if (mine !== generation) return null;
        const made = newOwner(scope.accountId);
        if (made !== null) {
          owner = made;
          ownedAccount = scope.accountId;
          openScope = scope;
          const role = await made.acquire();
          if (mine !== generation) {
            // Stopped, started again, or the page went away while the lock was asked for: the lock is let go. A tab that is on
            // standby keeps its lock object, for "Use here".
            if (owner === made) {
              if (standbyScope !== null) freed = made.release();
              else releaseOwner();
            }
            return null;
          }
          if (role === "standby") {
            standbyScope = scope;
            announceStandby(true);
            scheduleWait();
            return null;
          }
        }
      }
      openScope = scope;
      return begin(scope, mine);
    }

    /** Stops the engine, lets go of the lock and forgets the open vault. */
    function close() {
      generation += 1;
      engine?.stop();
      engine = null;
      retire();
      releaseOwner();
      openScope = null;
      taking = null;
      waiting = null;
      frozen = []; // what is on screen is wiped by the lock; nothing of it is kept here
      if (standbyScope !== null) {
        standbyScope = null;
        announceStandby(false);
      }
    }

    // A page that goes away (or goes into the back/forward cache) lets go of the vault: the engine stops, and when the page
    // comes back it is on standby, with a button that asks for the vault again.
    win?.addEventListener?.("pagehide", () => {
      if (owner === null || openScope === null) return;
      generation += 1; // a start that is still asking for the lock does not go on to run an engine in a tab that shows the notice
      waiting = null;
      toStandby(owner);
      freed = owner.release(); // the owner stays: a page that comes back asks for the lock again with "Use here"
    });
    // A tab that comes into view stands in the queue of the lock (it left it when it was granted the lock out of view).
    // A tab that goes out of view leaves the queue, so that a background tab that the browser has frozen cannot sit at the head of it.
    doc?.addEventListener?.("visibilitychange", () => {
      if (visible()) {
        scheduleWait();
      } else if (waiting !== null && standbyScope !== null) {
        waiting = null;
        owner?.leaveQueue();
      }
    });

    return {
      /**
       * Starts an engine for the unlocked vault and returns it. An engine that
       * is already running is stopped first. When another tab of this browser
       * runs the engine for the account, none is started here: the tab is on
       * standby (`standby()`) and the answer is null.
       * @param {import("../store/cache.mjs").Scope} scope
       * @returns {Promise<ReturnType<typeof createSyncEngine> | null>}
       */
      start(scope) {
        generation += 1;
        const mine = generation;
        engine?.stop();
        engine = null; // a listener that asks `current()` while it is told about the end sees none
        retire();
        if (standbyScope !== null) {
          standbyScope = null;
          announceStandby(false);
        }
        taking = null;
        // One start at a time: a start that comes while another is asking for the lock waits for it.
        const run = chain.then(() => launch(scope, mine));
        chain = run.then(() => {}, () => {});
        return run;
      },
      /** Whether this tab is on standby: another tab of the browser holds the vault. */
      standby: () => standbyScope !== null,
      /**
       * Calls `listener(true)` when this tab goes on standby (another tab took the vault) and `listener(false)` when it is
       * off standby again (taken back, locked). Returns the function that removes the listener.
       * @param {(standby: boolean) => void} listener
       * @returns {() => void}
       */
      onStandby(listener) {
        standbyListeners.add(listener);
        return () => void standbyListeners.delete(listener);
      },
      /**
       * "Use here": the tab on standby asks the tab that runs the engine to stop and let go, takes the lock (by force
       * after about three seconds without an answer) and starts the engine here. Answers the engine, or null when the
       * vault was locked meanwhile. Rejects with `invalid_state` when the tab is not on standby, and with
       * `owner_unavailable` when the lock could not be taken.
       * @returns {Promise<ReturnType<typeof createSyncEngine> | null>}
       */
      takeOver() {
        if (taking !== null) return taking;
        const scope = standbyScope;
        const made = owner;
        if (scope === null || made === null) return Promise.reject(new SyncError("invalid_state"));
        const mine = generation;
        waiting = null; // the owner's queue place is given up by `takeOver`
        const run = (async () => {
          try {
            await made.takeOver();
          } catch (error) {
            if (mine === generation && owner === made) scheduleWait(); // still on standby: back into the queue
            throw error;
          }
          if (mine !== generation || owner !== made) {
            void made.release(); // the vault was locked meanwhile: the lock goes with it
            return null;
          }
          return runHere(scope, mine);
        })();
        taking = run;
        const clear = () => {
          if (taking === run) taking = null;
        };
        run.then(clear, clear);
        return run;
      },
      /**
       * "Use here", step one: asks the tab that holds the vault whether it has changes that are not saved, and waits about a
       * second for the answer. "clear" and "free" (nobody holds the lock) go on to `takeOver()`; "unsaved" and "no_answer" are
       * a warning for the user to decide on. Rejects with `invalid_state` when the tab is not on standby.
       * @returns {Promise<"free" | "clear" | "unsaved" | "no_answer">}
       */
      askOwner() {
        const made = owner;
        if (standbyScope === null || made === null) return Promise.reject(new SyncError("invalid_state"));
        return made.askUnsaved();
      },
      /**
       * A form with edits that are not saved registers here (see the top of the file). Returns the function that removes it.
       * @param {UnsavedForm} form
       * @returns {() => void}
       */
      trackUnsaved(form) {
        unsavedForms.add(form);
        return () => void unsavedForms.delete(form);
      },
      /** Whether a form on screen holds edits that are not saved. */
      hasUnsaved,
      /**
       * The vault moved to another tab: every form with edits that are not saved is made read-only and kept (its content
       * stays on screen). Answers whether there was one.
       * @returns {boolean}
       */
      freezeUnsaved() {
        /** @type {UnsavedForm[]} */
        const kept = [];
        for (const form of [...unsavedForms]) {
          let dirty = true;
          try {
            dirty = form.dirty();
          } catch {
            dirty = true;
          }
          if (!dirty) continue;
          try {
            form.freeze();
          } catch {
            // Not frozen: it is still kept as it is
          }
          unsavedForms.delete(form);
          kept.push(form);
        }
        // A second frame of the same tab asks again for the same event: the forms that are kept stay kept.
        frozen = [...frozen.filter((form) => !kept.includes(form) && /** @type {any} */ (form.root).isConnected !== false), ...kept];
        return frozen.length > 0;
      },
      /**
       * Takes back the frozen form of a screen, when this tab has it and it is still on the page (the user took the vault back).
       * @param {string} key
       * @returns {UnsavedForm | null}
       */
      takeFrozen(key) {
        const at = frozen.findIndex((form) => (form.keys ?? [form.key]).includes(key) && /** @type {any} */ (form.root).isConnected !== false);
        if (at < 0) return null;
        const [form] = frozen.splice(at, 1);
        return form;
      },
      /**
       * Calls `listener` with each engine after it has started, and with null
       * after it has stopped. It is not called for an engine that is running
       * already (see `current()`), nor for a start that failed. A listener that
       * throws is ignored. Returns the function that removes the listener.
       * @param {(engine: ReturnType<typeof createSyncEngine> | null) => void} listener
       * @returns {() => void}
       */
      onEngine(listener) {
        listeners.add(listener);
        return () => void listeners.delete(listener);
      },
      /** The running engine, or null (locked, or not started yet). */
      current: () => engine,
      /** The feed of shared items that runs beside the engine, or null. */
      sharedFeed: () => sharing?.feed ?? null,
      /**
       * Calls `listener` with the feed once it has opened what the store holds, and with null once it has stopped.
       * Returns the function that removes the listener.
       * @param {(feed: ReturnType<typeof createSharedFeed> | null) => void} listener
       * @returns {() => void}
       */
      onFeed(listener) {
        feedListeners.add(listener);
        return () => void feedListeners.delete(listener);
      },
      /**
       * The own items and the shared ones together (own first): `{ list, open }`, the engine's reading part only. Null
       * while no engine runs.
       */
      items() {
        if (engine === null) return null;
        const made = engine;
        const own = { list: () => made.list(), open: (/** @type {string} */ id) => made.open(id) };
        const feed = sharing?.engine === made ? sharing.feed : null;
        return feed === null ? own : mergedItems(own, feed);
      },
      /**
       * What the flows of sharing take (`flows/{contacts,share,userKeys}.mjs`): the bound API client, the crypto client,
       * the store, the account, the guard over the engine and the device's record; `active` names the shares active in
       * the inbox now (null before the first round), `keys` the own code (or the code of why there is none), `lastError`
       * the code of the last failure of the sharer's side (null when its last run went well), and `maintain()` runs it now.
       * Null while no feed runs.
       */
      sharing() {
        const one = sharing;
        if (one === null) return null;
        return {
          ...one.env, active: one.feed.activeShares(), keys: { ...one.keys }, lastError: one.lastError, maintain: () => maintain(one),
          rotate: () => rotate(one),
          held: () => (typeof one.engine.heldChoices === "function" ? one.engine.heldChoices() : []),
          // The shares a re-key of the sharer's side ended (a rotation, an accepted restore, `rekey_due`): named until dismissed.
          ended: one.ended.map((e) => ({ ...e })),
          /** @param {string} shareId */
          dismissEnded: (shareId) => {
            const before = one.ended.length;
            one.ended = one.ended.filter((e) => e.shareId !== shareId);
            if (one.ended.length !== before) announceSharing();
          },
        };
      },
      /**
       * The user's shares as the sharer's side last read them (`OutgoingShare` of `flows/share.mjs`), or null before that (or
       * while no feed runs). Read again after each change of the vault, and after a stop, a resume or a rotation.
       * @returns {import("../flows/share.mjs").OutgoingShare[] | null}
       */
      outgoing() {
        return sharing?.outgoing ?? null;
      },
      /**
       * Calls `listener` when the outgoing list, the own keys or the state of the sharer's side may have changed. Returns the
       * function that removes it.
       * @param {() => void} listener
       * @returns {() => void}
       */
      onSharing(listener) {
        sharingListeners.add(listener);
        return () => void sharingListeners.delete(listener);
      },
      /**
       * Checks that the session of the browser profile is still the account an engine runs for (the live channel asks
       * after each connection). Rejects with `401 session_other_account` (and stops the engine) when it is another
       * account's; an engine that is no longer running has nothing to check.
       * @param {ReturnType<typeof createSyncEngine> | null} [which] the engine to check for (the running one when left out)
       * @returns {Promise<void>}
       */
      confirmSession(which = engine) {
        const confirm = which === null ? undefined : confirms.get(which);
        return confirm === undefined ? Promise.resolve() : confirm();
      },
      /**
       * Calls `listener` when an engine has been stopped because the session of the browser profile is another
       * account's (another tab signed in as it). The page locks the tab. Returns the function that removes the listener.
       * @param {() => void} listener
       * @returns {() => void}
       */
      onSessionOther(listener) {
        otherListeners.add(listener);
        return () => void otherListeners.delete(listener);
      },
      /** Drops the refused write of a blocked item (see the engine's `discard`). @param {string} id */
      discard: (id) => running().discard(id),
      /** Gives up an item that a full listing did not show, after the user has confirmed it. @param {string} id */
      discardMissing: (id) => running().discardMissing(id),
      /** Stops the engine and forgets it, and lets go of the owner lock. Safe to call when none runs. */
      stop: close,
    };
  },
};
