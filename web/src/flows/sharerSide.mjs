// The sharer's side of a client that runs the sync engine (spec Fase 1 § 4.4 "Re-key", § 8.9 "Writes of the sharer", "The
// browser extension"), one module for the web vault and the browser extension (extension/shared.json), so that a fix to
// either is a fix to both:
//
//   maintain()        after a change of the vault and once the user keys are open: the outgoing list is read and a newer row
//                     of a shared item is signed, or the item re-keyed (`maintainShares` of flows/share.mjs), once per restore
//                     epoch for the items of the device's record, and for every item after a rotation (`setRekeyAll`)
//   newerKeys(g)      a grant sealed to a newer generation of the own keys than the open one: the keys are read again (the
//                     client's `openKeys({ fresh: true })`), and the feed reads its inbox again
//   needed / seal     the engine's seam for a kept version of an item (`FreshKey` of sync/engine.mjs, through `freshKeySeam`):
//                     an item that is, or may have been, shared goes up under a fresh item key, never the one it had
//
// Nothing here is signed or re-keyed with keys the server has not answered (keys opened from the device's copy): the seam
// refuses with `sharing_keys`, the engine holds the choice, and the client makes it once the keys are read from the server.
//
// The client gives what is its own: whether this side is still the running one (`alive`), the state of the user keys
// (`keys()`: the code, whether it came from the copy, the generation, and whether the last read reached the server), how to
// read them again (`openKeys`), the feed (`recordInfo`, `saveRecord`, `refresh`), the env of the flows of sharing (`env()`:
// the API client, the crypto client, the store, the account, the guard over the engine and the device's record) and the own
// items (`own()`, the engine's list).
import { hex16 } from "../b64.mjs";
import { afterRestoreDone, afterRestoreItems, maintainShares } from "./share.mjs";

/** At most this many shares a re-key ended are kept, to be named on the Sharing page. */
export const MAX_ENDED = 100;

/**
 * A share that a re-key of the sharer's side ended because its recipient could no longer be sealed to (her key changed, or
 * she is no longer confirmed): named until the user dismisses it.
 * @typedef {{ shareId: string, itemId: string, email: string }} EndedShare
 * @typedef {{ code: string | null, offline: boolean, generation: number | null, read: boolean }} KeyState
 */

/** The refusal of the seam while the user keys are not open from the server: the engine holds the choice. */
const keysNotOpen = () => Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });

/** @param {unknown} error */
const codeOf = (error) => /** @type {any} */ (error)?.code ?? "internal";

/**
 * @param {{
 *   alive: () => boolean,
 *   keys: () => KeyState,
 *   openKeys: (how: { fresh: boolean }) => Promise<void>,
 *   feed: { recordInfo?: () => { items: Array<{ item_id: Uint8Array }>, restoreEpoch: number }, saveRecord(): Promise<void>, refresh(): Promise<void> },
 *   env: () => any,
 *   own: () => any[],
 *   onSettled?: () => void,
 *   now?: () => number,
 * }} options `onSettled` is told after each run of the upkeep (the pages of sharing read the outgoing list again)
 */
export function createSharerSide({ alive, keys, openKeys, feed, env, own, onSettled = () => {}, now = Date.now }) {
  const state = {
    /** The items the outgoing list or the device's record named when the list was read last (null before that). @type {Set<string> | null} */
    sharedIds: /** @type {Set<string> | null} */ (null),
    /** The code of the last failure of the upkeep (null when its last run went well). @type {string | null} */
    lastError: /** @type {string | null} */ (null),
    /** The outgoing list as the upkeep read it last. @type {import("./share.mjs").OutgoingShare[] | null} */
    outgoing: /** @type {import("./share.mjs").OutgoingShare[] | null} */ (null),
    rekeyAll: false,
    again: false,
    /** @type {Promise<EndedShare[]> | null} */
    running: /** @type {Promise<EndedShare[]> | null} */ (null),
    /** @type {EndedShare[]} */
    ended: /** @type {EndedShare[]} */ ([]),
    /** The generation a fresh read of the keys was started for (a later claim reads again only above it). */
    freshFor: 0,
  };

  /** Keys the server answered are open. */
  const keysFresh = () => {
    const k = keys();
    return k.code !== null && k.offline !== true;
  };

  /**
   * The upkeep after a change: sign a newer row, or re-key. A call while a run goes makes one more run after it; the promise of
   * the running one covers that run too. Answers the shares the runs ended.
   * @returns {Promise<EndedShare[]>}
   */
  function maintain() {
    if (!alive() || !keysFresh()) return Promise.resolve([]);
    if (state.running !== null) {
      state.again = true;
      return state.running;
    }
    state.running = (async () => {
      /** @type {EndedShare[]} */
      const endedNow = [];
      try {
        do {
          state.again = false;
          try {
            const info = feed.recordInfo?.() ?? { items: [], restoreEpoch: 0 };
            const flows = env();
            const restoreItems = await afterRestoreItems(flows, info);
            if (!alive()) return endedNow;
            const rekeyAll = state.rekeyAll;
            const done = await maintainShares({ ...flows, own: { list: () => own() }, afterRestore: restoreItems, rekeyAll });
            state.sharedIds = new Set([...done.items, ...info.items.map((i) => hex16.encode(i.item_id))]);
            // The list was read before the re-keys: a share they ended is gone, and named.
            const gone = new Set(done.ended);
            const now0 = [];
            for (const share of done.shares) {
              if (gone.has(share.shareId)) now0.push({ shareId: share.shareId, itemId: share.itemId, email: share.recipient.email });
            }
            endedNow.push(...now0);
            state.outgoing = done.shares.filter((share) => !gone.has(share.shareId));
            if (now0.length > 0) {
              const known = new Set(state.ended.map((e) => e.shareId));
              state.ended = [...state.ended, ...now0.filter((e) => !known.has(e.shareId))].slice(-MAX_ENDED);
            }
            // After a rotation every shared item is re-keyed under the new keys; one with a change waiting is done at a later run.
            if (rekeyAll && done.skipped.length === 0) state.rekeyAll = false;
            if (restoreItems.length > 0 && !done.skipped.some((id) => restoreItems.includes(id))) await afterRestoreDone(flows, info.restoreEpoch);
            state.lastError = null;
          } catch (error) {
            // Offline, or the server refused: the next change or round tries again. The code is kept for the Sharing page.
            state.lastError = codeOf(error);
          }
        } while (state.again && alive());
        return endedNow;
      } finally {
        state.running = null;
        state.again = false;
        if (alive()) onSettled();
      }
    })();
    return state.running;
  }

  /**
   * A grant sealed to a newer generation of the own keys than the open one: the keys are read again from the server, and the
   * waiting share opens with them (or, when the server's keys are no newer, the feed refuses it as a grant that does not open).
   * The generation a server claims is taken at most one above the open one, so a made-up generation cannot use up the read for
   * a real rotation later; a read that fails is tried again at the next claim.
   * @param {number} generation
   */
  function newerKeys(generation) {
    const k = keys();
    if (!alive() || !Number.isSafeInteger(generation) || k.code === null) return;
    const open = k.generation ?? 0;
    const wanted = Math.min(generation, open + 1);
    if (wanted <= open || wanted <= state.freshFor) return;
    state.freshFor = wanted;
    void openKeys({ fresh: true })
      .then(() => {
        if (!alive()) return undefined;
        // Read: a later claim asks again only above what the server showed. Not read: the next claim tries again.
        const after = keys();
        state.freshFor = after.read ? (after.generation ?? 0) : 0;
        return after.code !== null ? feed.refresh() : undefined;
      })
      .catch(() => {});
  }

  /**
   * Whether a kept version of `id` must go up under a fresh item key: every resurrection (the outgoing list names no deleted
   * item, and a deletion ends the shares, so a deleted item that was shared from another device is not in it), and otherwise
   * an item the outgoing list or the device's record named. While that list is not known (not read yet, or its last read
   * failed) every item counts as shared.
   * @param {string} id @param {{ resurrect?: boolean }} [why]
   */
  async function needed(id, why = {}) {
    return why.resurrect === true || state.sharedIds === null || state.lastError !== null || state.sharedIds.has(id);
  }

  /**
   * The version of `handle` as the row at `rev` under a fresh item key: the version at the revision below, under its old key,
   * in memory only, re-keyed to `rev`. Refused with `sharing_keys` while keys the server answered are not open.
   * @param {string} id @param {number} rev @param {number} handle
   */
  async function seal(id, rev, handle) {
    if (!alive() || !keysFresh()) throw keysNotOpen();
    const vault = env().client.vault;
    const itemId = hex16.decode(id);
    // At revision 1 (an item written again after its tombstone was purged) there is no revision below to re-key from: the
    // version keeps the key of the queued write, which this seam made fresh when that write brought the item back.
    if (rev < 2) return vault.encrypt_item(itemId, rev, {}, handle, now());
    const step = await vault.encrypt_item(itemId, rev - 1, {}, handle, now());
    const below = await vault.open_item(itemId, rev - 1, step.envelope, step.tag);
    try {
      const made = await vault.rekey_item(below, [], false);
      await feed.saveRecord();
      return { envelope: made.item.envelope, tag: made.item.tag };
    } finally {
      await Promise.resolve(vault.close_item(below)).catch(() => {});
    }
  }

  return {
    maintain,
    newerKeys,
    needed,
    seal,
    /** Every shared item is re-keyed at the next runs of the upkeep (after a rotation of the user keys). */
    setRekeyAll() {
      state.rekeyAll = true;
    },
    /** Whether the upkeep runs now (a rotation waits for it). */
    running: () => state.running,
    outgoing: () => state.outgoing,
    lastError: () => state.lastError,
    ended: () => state.ended.map((e) => ({ ...e })),
    /** @param {string} shareId @returns {boolean} whether one was dismissed */
    dismissEnded(shareId) {
      const before = state.ended.length;
      state.ended = state.ended.filter((e) => e.shareId !== shareId);
      return state.ended.length !== before;
    },
  };
}

/**
 * The engine's seam to sharing (`FreshKey` of sync/engine.mjs) over the sharer's side of the run that is current (`sideOf`):
 * made before the side exists (the engine starts first), and closed: without a side every item counts as shared and the seal
 * refuses with `sharing_keys`, so the engine holds the choice and never writes a kept version under its old item key.
 * @param {() => ReturnType<typeof createSharerSide> | null} sideOf
 */
export function freshKeySeam(sideOf) {
  return {
    /** @param {string} id @param {{ resurrect?: boolean }} [why] */
    needed: async (id, why = {}) => {
      const side = sideOf();
      return side === null ? true : side.needed(id, why);
    },
    /** @param {string} id @param {number} rev @param {number} handle */
    seal: async (id, rev, handle) => {
      const side = sideOf();
      if (side === null) throw keysNotOpen();
      return side.seal(id, rev, handle);
    },
  };
}
