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
//                     every kept version goes up under a fresh item key, never the one it had (the server's lists never decide
//                     it), and a version that brings a deleted item back takes the item's shares out of the contact book
//   rotate()          "Replace my sharing keys": new keys at the next generation, uploaded (the server marks every shared item
//                     `rekey_due`, so a rotation that is cut off is finished by any device later), then every shared item is
//                     re-keyed under them; the shares that could not be sealed to again are named
//   keysCheck()       the user keys are read again from the server at a reconnect and at most every ten minutes while the vault
//                     is open (another device may have rotated them), and at once when the server refuses a signature under
//                     the account's current keys (`422 grant_invalid` / `row_sig_invalid`)
//
// Nothing here is signed or re-keyed with keys the server has not answered (keys opened from the device's copy): the seam
// refuses with `sharing_keys`, the engine holds the choice, and the client makes it once the keys are read from the server.
//
// The client gives what is its own: whether this side is still the running one (`alive`), the state of the user keys
// (`keys()`: the code, whether it came from the copy, the generation, and whether the last read reached the server), how to
// read them again (`openKeys`), the feed (`recordInfo`, `saveRecord`, `refresh`), the env of the flows of sharing (`env()`:
// the API client, the crypto client, the store, the account, the guard over the engine and the device's record) and the own
// items (`own()`, the engine's list).
import { ApiError } from "../api.mjs";
import { hex16 } from "../b64.mjs";
import { bookTurn, loadContacts, putBook } from "./contacts.mjs";
import { afterRestoreDone, afterRestoreItems, maintainShares } from "./share.mjs";
import { rotateUserKeys } from "./userKeys.mjs";

/** At most this many shares a re-key ended are kept, to be named on the Sharing page. */
export const MAX_ENDED = 100;

/** The user keys are read again from the server at most this often while the vault is open. */
export const KEYS_RECHECK_MS = 10 * 60_000;

/** The refusals of a signature the server checks under the account's current keys: another device rotated them. */
const KEYS_MOVED = Object.freeze(["grant_invalid", "row_sig_invalid"]);

/**
 * A share that a re-key of the sharer's side ended: its recipient could no longer be sealed to (their key changed, or they are
 * no longer confirmed), or (`why: "unknown"`) the server listed it but the user never made it (the contact book does not hold
 * it). Named until the user dismisses it.
 * @typedef {{ shareId: string, itemId: string, email: string, why?: "unknown" }} EndedShare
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
 *   onRotated?: (got: { code: string, offline: boolean, keyGeneration: number }) => void,
 *   now?: () => number,
 * }} options `onSettled` is told after each run of the upkeep (the pages of sharing read the outgoing list again); `onRotated` is
 *   given the new keys of a rotation (the client keeps them as its open keys)
 */
export function createSharerSide({ alive, keys, openKeys, feed, env, own, onSettled = () => {}, onRotated = () => {}, now = Date.now }) {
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
    /** When the keys were last read again from the server by `keysCheck` (the unlock read them). */
    keysReadAt: now(),
    /** The items the server listed with more than 10 shares at the last run (left as they were). @type {string[]} */
    overfull: /** @type {string[]} */ ([]),
  };

  /** @param {EndedShare[]} list */
  function remember(list) {
    if (list.length === 0) return;
    const known = new Set(state.ended.map((e) => e.shareId));
    state.ended = [...state.ended, ...list.filter((e) => !known.has(e.shareId))].slice(-MAX_ENDED);
  }

  /**
   * Shares the server listed that the user never made: ended, never sealed to, and named on the Sharing page.
   * @param {import("./share.mjs").OutgoingShare[]} shares
   */
  function noteUnknown(shares) {
    remember(shares.map((s) => ({ shareId: s.shareId, itemId: s.itemId, email: s.recipient.email, why: /** @type {const} */ ("unknown") })));
  }

  /** Reads the user keys again from the server (another device may have rotated them). */
  async function keysAgain() {
    state.keysReadAt = now();
    await openKeys({ fresh: true }).catch(() => {});
  }

  /**
   * The user keys are read again at a reconnect, and otherwise at most every `KEYS_RECHECK_MS` (the feed's rounds call this).
   * @param {{ reconnected?: boolean }} [how]
   */
  function keysCheck({ reconnected = false } = {}) {
    if (!alive() || !keysFresh()) return;
    if (!reconnected && now() - state.keysReadAt < KEYS_RECHECK_MS) return;
    void keysAgain();
  }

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
      let keysReread = false;
      try {
        do {
          state.again = false;
          try {
            const info = feed.recordInfo?.() ?? { items: [], restoreEpoch: 0 };
            const flows = env();
            const restoreItems = await afterRestoreItems(flows, info);
            if (!alive()) return endedNow;
            const rekeyAll = state.rekeyAll;
            /** @type {EndedShare[]} */
            const unknownNow = [];
            const done = await maintainShares({
              ...flows, own: { list: () => own() }, afterRestore: restoreItems, rekeyAll,
              noteUnknown: (/** @type {import("./share.mjs").OutgoingShare[]} */ list) => {
                for (const s of list) unknownNow.push({ shareId: s.shareId, itemId: s.itemId, email: s.recipient.email, why: "unknown" });
              },
            });
            state.sharedIds = new Set([...done.items, ...info.items.map((i) => hex16.encode(i.item_id))]);
            // The list was read before the re-keys: a share they ended is gone, and named.
            const gone = new Set([...done.ended, ...done.unknown]);
            const now0 = [];
            for (const share of done.shares) {
              if (done.ended.includes(share.shareId)) now0.push({ shareId: share.shareId, itemId: share.itemId, email: share.recipient.email });
            }
            now0.push(...unknownNow);
            endedNow.push(...now0);
            state.outgoing = done.shares.filter((share) => !gone.has(share.shareId));
            state.overfull = done.overfull ?? [];
            remember(now0);
            // After a rotation every shared item is re-keyed under the new keys; one with a change waiting is done at a later run.
            if (rekeyAll && done.skipped.length === 0) state.rekeyAll = false;
            if (restoreItems.length > 0 && !done.skipped.some((id) => restoreItems.includes(id))) await afterRestoreDone(flows, info.restoreEpoch);
            state.lastError = null;
          } catch (error) {
            // Offline, or the server refused: the next change or round tries again. The code is kept for the Sharing page.
            state.lastError = codeOf(error);
            // A signature the server refuses under the account's current keys: another device rotated them. They are read
            // again, and the upkeep runs once more with them.
            if (!keysReread && error instanceof ApiError && error.status === 422 && KEYS_MOVED.includes(error.code)) {
              keysReread = true;
              await keysAgain();
              state.again = keysFresh();
            }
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
   * Whether a kept version of `id` must go up under a fresh item key: always. A "Keep mine", a restore from the trash and an
   * Undo of a deletion write a version this device sealed earlier, perhaps under an item key from before a stop that a former
   * recipient still holds; whether the item is shared is the server's list, which never decides that an old key goes up again.
   * @param {string} _id @param {{ resurrect?: boolean }} [_why]
   */
  async function needed(_id, _why = {}) {
    return true;
  }

  /**
   * The version of `handle` as the row at `rev` under a fresh item key: the version at the revision below, under its old key,
   * in memory only, re-keyed to `rev`. With the server's row the version is kept over (`held`), the item's shares whose
   * contact book entries name that row's item key move to the fresh key first (the book goes up before the version), so the
   * upkeep's re-key of the version seals to them, and so does a re-key of the server's row if the version never goes up; a
   * stale entry for another key (a stopped share in an older book) never moves. Without one, or without a book on this
   * device, the book is left as it is and the next re-key ends the item's shares. A version that brings a deleted item back
   * (`resurrect`) takes the item's shares out of the book first (a deletion ended them), so a server that lists one of them
   * again later never gets it sealed to. Refused with `sharing_keys` while keys the server answered are not open.
   * @param {string} id @param {number} rev @param {number} handle
   * @param {{ resurrect?: boolean, held?: { rev: number, envelope: Uint8Array, tag: Uint8Array } }} [why]
   */
  async function seal(id, rev, handle, why = {}) {
    if (!alive() || !keysFresh()) throw keysNotOpen();
    const flows = env();
    const vault = flows.client.vault;
    const itemId = hex16.decode(id);
    // At revision 1 (an item written again after its tombstone was purged) there is no revision below to re-key from: the
    // version keeps the key of the queued write, which this seam made fresh when that write brought the item back.
    if (rev < 2) return vault.encrypt_item(itemId, rev, {}, handle, now());
    const step = await vault.encrypt_item(itemId, rev - 1, {}, handle, now());
    const below = await vault.open_item(itemId, rev - 1, step.envelope, step.tag);
    const resurrect = why.resurrect === true;
    /** The server's row the version is kept over, open: the shares of its item key go with the fresh key. @type {number | null} */
    let server = null;
    try {
      if (!resurrect && why.held) server = await vault.open_item(itemId, why.held.rev, why.held.envelope, why.held.tag);
      for (let tries = 0; ; tries += 1) {
        const made = await bookTurn(flows, async () => {
          // A resurrection names the item: none of its shares stays in the book (a deletion ended them); otherwise the shares of
          // the server row's key move to the fresh key.
          let m;
          try {
            m = await vault.rekey_item(below, [], false, resurrect ? itemId : null, null, server);
          } catch (error) {
            // No book open on this device: the version still goes up, with the book left as it is (its shares end at the
            // next re-key).
            if (server === null || /** @type {any} */ (error)?.code !== "invalid_state") throw error;
            m = await vault.rekey_item(below, [], false, null, null, null);
          }
          return !m.book || (await putBook(flows, m.book)) ? m : null;
        });
        if (made !== null) {
          await feed.saveRecord();
          return { envelope: made.item.envelope, tag: made.item.tag };
        }
        if (tries >= 2) throw new ApiError(409, "conflict");
        await loadContacts(flows);
      }
    } finally {
      await Promise.resolve(vault.close_item(below)).catch(() => {});
      if (server !== null) await Promise.resolve(vault.close_item(server)).catch(() => {});
    }
  }

  /**
   * "Replace my sharing keys": new keys at the next generation above the open ones, uploaded with the device's proof, then every
   * item the user shares is re-keyed under them (at this run and, for an item with a change waiting, at later ones). The server
   * marks every shared item `rekey_due` with the upload, so a rotation cut off before its re-keys is finished by any device of
   * the user later. Refused with `sharing_keys` while keys the server answered are not open.
   * @returns {Promise<{ code: string, ended: EndedShare[] }>} `ended`: the shares the re-keys ended (their recipient's key changed)
   */
  async function rotate() {
    if (!alive() || !keysFresh()) throw keysNotOpen();
    // An upkeep that runs now signs with the old keys: it ends first.
    await state.running?.catch(() => {});
    const got = await rotateUserKeys(env());
    if (!alive()) return { code: got.code, ended: [] };
    onRotated(got);
    state.keysReadAt = now();
    state.rekeyAll = true;
    const ended = await maintain();
    return { code: got.code, ended };
  }

  return {
    maintain,
    rotate,
    newerKeys,
    needed,
    seal,
    keysCheck,
    keysAgain,
    noteUnknown,
    /** Every shared item is re-keyed at the next runs of the upkeep (after a rotation of the user keys). */
    setRekeyAll() {
      state.rekeyAll = true;
    },
    /** Whether the upkeep runs now (a rotation waits for it). */
    running: () => state.running,
    outgoing: () => state.outgoing,
    lastError: () => state.lastError,
    /** How many items the server listed with more than 10 shares at the last run (they were left as they were). */
    overfull: () => state.overfull.length,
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
    /** @param {string} id @param {number} rev @param {number} handle @param {{ resurrect?: boolean, held?: { rev: number, envelope: Uint8Array, tag: Uint8Array } }} [why] */
    seal: async (id, rev, handle, why = {}) => {
      const side = sideOf();
      if (side === null) throw keysNotOpen();
      return side.seal(id, rev, handle, why);
    },
  };
}
