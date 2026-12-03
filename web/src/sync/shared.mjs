// The recipient's feed of shared items (spec Fase 1 § 8.9, "The recipient's feed", "Refuse, keep the last good",
// "The floor", "A share that ends", "Storage and offline"). It runs beside the sync engine, in the same tab (the
// tab lock of `sync/owner.mjs`) or in the extension's background, and stops with it. The web vault and the
// extension share this file (extension/shared.json).
//
// A round (`refresh()`, at start, on the stream's `shared` event, on focus and every five minutes):
//
//   1. the contact book (`flows/contacts.mjs`): who is confirmed, with which keys, and the floors
//   2. GET /api/sharing/inbox: every active share to the account, with the item's newest signed revision
//   3. a share that is not in the inbox any more is closed and removed from the list, the open handles and the
//      store `shared` in that same round (only its floor stays: in the book, and in the device's sealed record)
//   4. each listed share is opened (`share_open`): the sharer must be confirmed with exactly the keys the
//      inbox shows, and the grant must verify. A refused grant is shown under Sharing with its code
//      (`health().waiting`). A share that never opened is never in the list, and nothing of it is stored
//   5. where the inbox names a revision above the last good one, GET /api/sharing/rows/{id} and
//      `open_shared_item`: a row that is unsigned, badly signed, under another item key or below the floor is
//      refused and the last good version stays (`health().refused`); a good one raises the floor in the device's
//      sharing record (sealed under K_record; it survives a sign-out), which is stored before the row is shown, the row
//      is stored, and the floor goes into the book too; the record keeps it for good in that restore epoch (a book is
//      no proof: two devices of the user can seal two books of one revision)
//
// A refusal never removes an item (§ 8.9 "Refuse, keep the last good"): a share that opened before and whose grant or
// newest row stops checking out keeps its last good copy, open in memory (`kept`: the grant it opened from, its share
// handle, the row and its view) and in the store, and stays in the list marked `shared.refused`, so a lying server cannot
// make a shared item vanish silently. The copy goes when a new grant and row check out (they replace it), when the server
// no longer lists the share (it ended), or when the user removed the sharer from the contact book (the book is the user's
// own act, sealed under VK: the share then waits for a new comparison, and leaves the list and the store).
//
// The store holds per share the grant and the last good row as the wire has them (ciphertext), never an item
// key or plaintext, so a share opens offline from it. A grant needs the own user keys to open: until they are open
// (`user_keys_missing`, which is the case right after an unlock) a kept share waits in memory with its row, stays in
// the store and is not listed; `reopen()` opens the waiting ones once the keys are open, without the network. `stop()` closes every shared handle and empties the
// index; the binding's `lock()` wipes the item keys with the vault.
import { ApiError } from "../api.mjs";
import { b64u, hex16 } from "../b64.mjs";
import { bookTurn, loadContacts, openCachedContacts, publicOf, putBook } from "../flows/contacts.mjs";
import { shared } from "../store/shared.mjs";
import { codeOf, isFatal } from "./errors.mjs";

export const INBOX_PATH = "/api/sharing/inbox";
/** @param {string} shareId */
export const rowPath = (shareId) => `/api/sharing/rows/${shareId}`;

/** A round every five minutes, besides the event, the focus and the start. */
export const POLL_MS = 5 * 60_000;

/** The codes of a grant the binding refuses, and how the Sharing page names them. */
const GRANT_STATES = Object.freeze({
  share_unverified: "unverified",
  share_key_changed: "key_changed",
  contact_key_older: "key_older",
});

/**
 * @typedef {import("./engine.mjs").ItemSummary & {
 *   shared: { by: string, verified: true, refused?: "key_changed" | "key_older" | "refused" }, readOnly: true, source: "shared",
 *   itemId: string, sharerId: string,
 * }} SharedSummary a shared item as the list shows it: `id` is the share id, `by` the e-mail from the contact book; `refused`:
 *   this is the last good copy, because what the server shows now did not check out (the sharer's key changed, or is older
 *   than this device confirmed, or a grant or the newest row was refused)
 *
 * @typedef {object} Entry what the feed holds of one share
 * @property {Record<string, any>} grant the share as the inbox listed it (wire form)
 * @property {number | null} share the binding's opened share, or null
 * @property {Record<string, any> | null} [opened] the grant `share` was opened from
 * @property {{ grant: Record<string, any>, share: number, row: Record<string, any>, view: any } | null} [kept] the last good copy,
 *   held while the grant the inbox lists now, or its newest row, does not check out (see the top of this file)
 * @property {Record<string, any> | null} row the last good row (wire form)
 * @property {any} view the view of the last good row (no secret), for the list
 * @property {"open" | "keys" | "unverified" | "key_changed" | "key_older" | "refused"} state `keys`: the own user keys are not open yet
 * @property {string | null} code why the grant was refused
 * @property {string | null} rowCode why the newest row was refused (the last good one is shown)
 * @property {number} bookRev the book revision the share was opened under
 * @property {boolean} [floorPending] the floor of the last good row has not reached the book yet (a 409): the next round raises it
 * @property {{ claim: number, own: number } | null} [staleClaim] a newer generation the grant claimed that the keys read from the
 *   server at generation `own` did not open: refused at once while the open keys stay at `own`
 *
 * @typedef {{ set(fn: () => void, ms: number): unknown, clear(handle: unknown): void }} Timers
 */

const realTimers = /** @type {Timers} */ ({
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (handle) => clearTimeout(/** @type {any} */ (handle)),
});

/** The grant as the binding takes it. @param {Record<string, any>} g */
const grantOf = (g) => ({
  share_id: hex16.decode(g.share_id),
  sharer_id: hex16.decode(g.sharer_id),
  sharer_vault_id: hex16.decode(g.sharer_vault_id),
  item_id: hex16.decode(g.item_id),
  key_generation: g.key_generation,
  ik_seal: b64u.decode(g.ik_seal),
  grant_sig: b64u.decode(g.grant_sig),
});

/** The row as the binding takes it. @param {Record<string, any>} r */
const rowOf = (r) => ({
  rev: r.rev,
  envelope: b64u.decode(r.blob),
  tag: b64u.decode(r.tag),
  ik_commit: b64u.decode(r.ik_commit),
  row_sig: b64u.decode(r.row_sig),
});

/** The plain user name field of a view ("" when the item has none). @param {any} view */
function usernameOf(view) {
  const field = Array.isArray(view.fields) ? view.fields.find((/** @type {any} */ f) => f?.id === "username") : null;
  return typeof field?.value === "string" ? field.value : "";
}


/** @param {Record<string, any>} a @param {Record<string, any>} b */
const sameKeys = (a, b) =>
  a.key_generation === b.key_generation && a.sign_public === b.sign_public && a.seal_public === b.seal_public && a.self_sig === b.self_sig;

/** @param {Record<string, any>} a @param {Record<string, any>} b */
const sameGrant = (a, b) =>
  a.share_id === b.share_id && a.sharer_id === b.sharer_id && a.sharer_vault_id === b.sharer_vault_id && a.item_id === b.item_id
  && a.key_generation === b.key_generation && a.ik_seal === b.ik_seal && a.grant_sig === b.grant_sig && sameKeys(a.sharer_keys, b.sharer_keys);

/**
 * The restore epoch the floors of shared items belong to on this device (spec § 4.5, § 8.9 "The floor"): the highest one
 * the user accepted in the restore flow here ({@link noteAcceptedRestore}), or the one the feed worked in before. The sync
 * state's epoch counts only at the first contact, when the device holds nothing of sharing yet (no record, no book, no
 * epoch): it is the device's starting point, trusted on first use as the vault's is. Later the engine raises the sync
 * state's epoch by itself whenever the server raises its own and the device's checkpoint verifies, without asking the user,
 * so that epoch never moves the floors: a server cannot make an older genuine row open again by raising a number.
 * @param {{ store: { open(): Promise<any>, loadSyncState?: (db: any, serverUrl: string, accountId: string) => Promise<any> }, scope: { serverUrl: string, accountId: string } }} env
 * @returns {Promise<number | null>} null on a first contact before the sync has stored an epoch: the feed waits for it
 */
export async function acceptedRestoreEpoch({ store, scope }) {
  const db = await store.open();
  const meta = await shared.meta(db, scope);
  const held = Math.max(meta.restoreEpoch, meta.acceptedEpoch ?? 0);
  if (held > 0 || meta.book !== null || (await shared.record(db, scope)) !== null) return held;
  const state = typeof store.loadSyncState === "function" ? await store.loadSyncState(db, scope.serverUrl, scope.accountId) : null;
  // Not before the engine's first pass has stored the epoch: a device that started at 0 would keep 0 for good.
  return Number.isSafeInteger(state?.restoreEpoch) ? state.restoreEpoch : null;
}

/**
 * The user accepted an older state of the server in the restore flow (the engine's "Accept older state"), at `epoch`: the
 * floors of shared items move to it at the feed's next round.
 * @param {{ store: { open(): Promise<any> }, scope: { serverUrl: string, accountId: string } }} env @param {number} epoch
 */
export async function noteAcceptedRestore({ store, scope }, epoch) {
  if (!Number.isSafeInteger(epoch) || epoch <= 0) return;
  await shared.updateMeta(await store.open(), scope, (meta) => ((meta.acceptedEpoch ?? 0) >= epoch ? null : { ...meta, acceptedEpoch: epoch }));
}

/**
 * The feed of one account's shared items.
 * @param {{
 *   api: any,
 *   client: any,
 *   store: { open(): Promise<any>, loadSyncState?: (db: any, serverUrl: string, accountId: string) => Promise<any> },
 *   scope: { serverUrl: string, accountId: string, vaultId?: string, vkEpoch?: number },
 *   now?: () => number,
 *   timers?: Timers,
 *   win?: any,
 *   restoreEpoch?: () => Promise<number | null>,
 *   pollMs?: number,
 *   ownGeneration?: () => number | null,
 *   onNewerKeys?: (generation: number) => void,
 * }} options `restoreEpoch` is the restore epoch the device has accepted (by default {@link acceptedRestoreEpoch}: one the
 *   user accepted in the restore flow, never one the server raised by itself); `ownGeneration` the generation of the own keys that are open (null: not known), and `onNewerKeys` is told of a grant
 *   sealed to a newer generation than that (another device rotated): the share waits for the keys of that generation
 *   instead of being refused; `now`, `timers` and `win` are for tests
 */
export function createSharedFeed({
  api, client, store, scope, now = Date.now, timers = realTimers, win = globalThis, restoreEpoch, pollMs = POLL_MS, ownGeneration, onNewerKeys,
}) {
  const where = { serverUrl: scope.serverUrl, accountId: scope.accountId };
  const epochOf = restoreEpoch ?? (() => acceptedRestoreEpoch({ store, scope: where }));
  /** @type {Map<string, Entry>} */
  const entries = new Map();
  /** Item handles that `open` gave out. @type {Set<number>} */
  const handles = new Set();
  /** @type {Set<() => void>} */
  const listeners = new Set();
  let running = false;
  let started = false;
  /** Moves on with each start and stop, so work of an earlier run is seen to be stale. */
  let generation = 0;
  /** @type {unknown} */
  let pollTimer = null;
  /** The round that is going on, and whether another was asked for meanwhile. @type {Promise<void> | null} */
  let inflight = null;
  let again = false;
  /** The revision of the open book; a change makes every share be checked again. */
  let bookRev = -1;
  /** The restore epoch the record was opened with. */
  let epoch = 0;
  /** A first contact whose epoch the sync has not stored yet: the record is not opened, and the rounds wait. */
  let waitingEpoch = false;
  /** The device's record could not be opened: it works as a device with no record (said, never silent). */
  let recordUnreadable = false;
  /** The record no longer fits its sealed form: it is kept as last stored. */
  let recordFull = false;
  let offline = false;
  /** The device took a newer restore epoch in this run: the data of the sharers was restored. */
  let restored = false;
  /**
   * The sync's restore epoch when it is above the one the floors belong to, without the user's accept: the engine took a
   * server restore by itself (nothing of the user's own vault was lower), and the Sharing page asks the user. Null otherwise.
   * @type {number | null}
   */
  let restoreOffer = null;
  /** The contacts (sharer ids) whose budget of floors is spent: their new shares are refused until the user removes them. */
  const crowded = new Set();
  /** The book could not be taken (`contacts_older`): an attack warning. @type {string | null} */
  let bookCode = null;
  /** The items of the device's sharing record, as `sharing_record_open` named them. @type {{ item_id: Uint8Array, rev: number }[]} */
  let recordItems = [];
  /** @type {number | null} */
  let lastRound = null;

  const stale = (/** @type {number} */ mine) => !running || mine !== generation;

  function changed() {
    for (const fn of [...listeners]) {
      try {
        fn();
      } catch {
        // A listener must not stop the feed or the others.
      }
    }
  }

  /**
   * The writes of the device's sharing record, one after the other, each from its seal to its write in the store (and, for
   * a floor, to its commit): a seal made before another write and stored after it would undo that write. Every flow stores
   * the record through this feed (`record.save`), so this is the one queue.
   */
  /** @type {Promise<unknown>} */
  let recordTail = Promise.resolve();
  /** @template T @param {() => Promise<T>} fn @returns {Promise<T>} */
  function recordTurn(fn) {
    const run = recordTail.then(fn, fn);
    recordTail = run.catch(() => {});
    return run;
  }

  /**
   * Stores the device's sharing record sealed. A record too large to seal stays as it was stored last (`record_full`, said
   * in `health().recordFull`). Answers whether it was stored.
   * @returns {Promise<boolean>}
   */
  function saveRecord() {
    return recordTurn(saveRecordNow);
  }
  /** `saveRecord` in the record's turn. @returns {Promise<boolean>} */
  async function saveRecordNow() {
    try {
      const sealed = await client.vault.sharing_record_seal();
      await shared.setRecord(await store.open(), where, sealed);
      recordFull = false;
      return true;
    } catch (error) {
      if (codeOf(error) !== "too_large") throw error;
      recordFull = true;
      return false;
    }
  }
  /**
   * Stores the device's record with the floor of a share's item raised to `rev`, and only then raises it in the record the
   * binding holds. A record too large to seal changes nothing (`record_full`, said in `health().recordFull`). Answers
   * whether the floor is stored.
   * @param {Entry} entry @param {number} rev @returns {Promise<boolean>}
   */
  function storeFloor(entry, rev) {
    return recordTurn(() => storeFloorNow(entry, rev));
  }
  /** `storeFloor` in the record's turn. @param {Entry} entry @param {number} rev @returns {Promise<boolean>} */
  async function storeFloorNow(entry, rev) {
    let sealed;
    try {
      sealed = await client.vault.sharing_record_seal_floor(entry.share, rev);
    } catch (error) {
      const code = codeOf(error);
      if (code === "contacts_full") {
        crowded.add(entry.grant.sharer_id); // the contact's budget of floors is spent: said, by name; only a removal frees it
        return false;
      }
      if (code !== "too_large") throw error;
      recordFull = true;
      return false;
    }
    await shared.setRecord(await store.open(), where, sealed);
    await client.vault.sharing_floor_commit(entry.share, rev);
    recordFull = false;
    return true;
  }
  /** The shares of the feed (the ones the inbox lists), `sharer_id ‖ item_id`, 32 bytes each. */
  function listedPairs() {
    const list = [...entries.values()];
    const out = new Uint8Array(32 * list.length);
    list.forEach((e, n) => {
      out.set(hex16.decode(e.grant.sharer_id), 32 * n);
      out.set(hex16.decode(e.grant.item_id), 32 * n + 16);
    });
    return out;
  }
  /** Opens the device's record again from what is stored (a change that could not be kept is undone). */
  function reloadRecord() {
    return recordTurn(async () => {
      recordItems = (await client.vault.sharing_record_open(await shared.record(await store.open(), where), epoch)).items;
    });
  }
  const record = { save: saveRecord, reload: reloadRecord };
  const env = { api, client, store, scope: where, record, now };

  /** Opens the record for the restore epoch the device has accepted. */
  function openRecord() {
    return recordTurn(openRecordNow);
  }
  /** `openRecord` in the record's turn (no write of the record lands between its read and the open). */
  async function openRecordNow() {
    const db = await store.open();
    const stored = await shared.record(db, where);
    const known = await epochOf();
    // A first contact waits for the epoch of the engine's first pass: nothing of sharing is opened or stored before it.
    waitingEpoch = known === null;
    if (known === null) return;
    epoch = known;
    try {
      recordItems = (await client.vault.sharing_record_open(stored, epoch)).items;
      recordUnreadable = false;
    } catch (error) {
      if (stored === null || codeOf(error) !== "decrypt") throw error;
      // A rekey this device did not see: say so, and work as a device with no record until it has one again.
      recordUnreadable = true;
      recordItems = (await client.vault.sharing_record_open(null, epoch)).items;
    }
    // Read and written in one transaction, so a change another writer makes to the meta record meanwhile stays.
    const at = epoch;
    await shared.updateMeta(db, where, (meta) => {
      if (meta.restoreEpoch >= at) return null;
      // A device that held something before sees its sharers' data restored; a fresh one has nothing to re-key.
      restored = meta.restoreEpoch !== 0 || meta.book !== null || recordItems.length > 0;
      return { ...meta, restoreEpoch: at, rekeyEpoch: restored ? meta.rekeyEpoch : at };
    });
  }

  /** The sync's restore epoch when it passed the one the floors belong to, else null (see `restoreOffer`). */
  async function offerOf() {
    if (restoreEpoch !== undefined || typeof store.loadSyncState !== "function") return null;
    const state = await store.loadSyncState(await store.open(), scope.serverUrl, scope.accountId);
    const synced = state?.restoreEpoch;
    return Number.isSafeInteger(synced) && synced > epoch ? synced : null;
  }

  /** @param {number} share */
  function closeShare(share) {
    try {
      Promise.resolve(client.vault.share_close(share)).catch(() => {});
    } catch {
      // The worker is gone already.
    }
  }

  /** Closes the share the entry opened from the grant listed now (a kept copy stays). @param {Entry} entry */
  function closeEntry(entry) {
    entry.opened = null;
    if (entry.share === null) return;
    const share = entry.share;
    entry.share = null;
    closeShare(share);
  }

  /** The kept copy goes. @param {Entry} entry */
  function dropKept(entry) {
    const kept = entry.kept ?? null;
    entry.kept = null;
    if (kept !== null) closeShare(kept.share);
  }

  /** Whether the entry's current copy checks out: its grant open, a row and its view. @param {Entry} entry */
  const good = (entry) => entry.share !== null && entry.row !== null && entry.view !== null;

  /**
   * Before a grant is opened again: a current copy that checks out becomes the kept one (it stays until a new copy checks
   * out); any other share is closed.
   * @param {Entry} entry
   */
  function keepCurrent(entry) {
    if (!good(entry) || !entry.opened) {
      closeEntry(entry);
      return;
    }
    dropKept(entry);
    entry.kept = { grant: entry.opened, share: /** @type {number} */ (entry.share), row: /** @type {Record<string, any>} */ (entry.row), view: entry.view };
    entry.share = null;
    entry.opened = null;
    entry.row = null;
    entry.view = null;
  }

  /**
   * After a grant opened: the kept copy's row is opened through it, and becomes the current copy when it checks out (the same
   * item key, sealed anew or confirmed under other book keys). Answers whether it did.
   * @param {Entry} entry
   */
  async function adoptKept(entry) {
    const kept = entry.kept ?? null;
    if (kept === null || entry.share === null || entry.row !== null) return false;
    try {
      entry.view = await viewOf(entry, kept.row);
    } catch (error) {
      if (isFatal(error)) throw error;
      entry.view = null;
      return false;
    }
    entry.row = kept.row;
    dropKept(entry);
    return true;
  }

  /**
   * Whether a refused share keeps what it has: a copy that checked out before (in memory, or in the store) of a sharer who is
   * still in the contact book. A sharer the user removed takes the copy along: the share waits for a new comparison. With no
   * book open (none was read yet, or the server's did not open) a removal cannot be judged: the copy is kept, and the round
   * goes on.
   * @param {Entry} entry
   */
  async function keepsCopy(entry) {
    const stored = await shared.get(await store.open(), where, entry.grant.share_id);
    const sharer = entry.kept?.grant.sharer_id ?? (stored?.row ? stored.grant?.sharer_id : null);
    if (typeof sharer !== "string") return false;
    /** @type {any[]} */
    let book;
    try {
      book = await client.vault.contacts_list();
    } catch (error) {
      if (isFatal(error)) throw error;
      return true;
    }
    return book.some((/** @type {any} */ c) => hex16.encode(c.account_id) === sharer);
  }

  /** The share ends here: closed, out of the list and the store. Its floor stays (in the book, or on the device). @param {string} id */
  async function end(id) {
    const entry = entries.get(id);
    if (entry) {
      closeEntry(entry);
      dropKept(entry);
    }
    entries.delete(id);
    await shared.remove(await store.open(), where, id);
  }

  /**
   * Opens a row through the share and reads its view; the handle is closed again. The floor is the book's and the one the
   * device's sealed record holds (spec § 8.9, "The floor"); a row that opens raises the record's.
   * @param {Entry} entry @param {Record<string, any>} row
   */
  async function viewOf(entry, row) {
    const handle = await client.vault.open_shared_item(entry.share, rowOf(row), null);
    try {
      return await client.vault.item_view(handle);
    } finally {
      await Promise.resolve(client.vault.close_item(handle)).catch(() => {});
    }
  }

  /**
   * Opens the grant of an entry. A refusal shows it under Sharing; a copy that checked out before stays (kept, in the list
   * and the store) unless its sharer is no longer in the book, and a share without one is taken off the store.
   * A grant sealed to a newer generation than the open keys waits for them (and the caller is told, to read the keys again);
   * once the keys were read from the server (`fresh`) and still do not open it, it is refused like any grant that does not
   * open (`decrypt`), and the same claim at the same open generation is refused at once from then on: a server cannot hide a
   * share it tampered with behind a generation it made up.
   * @param {Entry} entry @param {{ fresh?: boolean }} [how] @returns {Promise<boolean>}
   */
  async function openGrant(entry, { fresh = false } = {}) {
    keepCurrent(entry);
    const g = entry.grant;
    try {
      entry.share = await client.vault.share_open(grantOf(g), publicOf(g.sharer_id, g.sharer_keys));
      entry.opened = g;
      entry.state = "open";
      entry.code = null;
      entry.bookRev = bookRev;
      entry.staleClaim = null;
      return true;
    } catch (error) {
      if (isFatal(error)) throw error;
      const code = codeOf(error);
      const own = ownGeneration?.() ?? null;
      let newer = code === "decrypt" && Number.isSafeInteger(own) && Number.isSafeInteger(g.key_generation) && g.key_generation > /** @type {number} */ (own);
      if (newer && (fresh || (entry.staleClaim?.claim === g.key_generation && entry.staleClaim?.own === own))) {
        // The keys were read from the server since this claim was seen, and are still older than it: the claim is not true.
        entry.staleClaim = { claim: g.key_generation, own: /** @type {number} */ (own) };
        newer = false;
      }
      if (code === "user_keys_missing" || newer) {
        // The own keys are not open yet, or only an older generation is: the share waits for them, kept as it is (in the
        // store, and its row here). For a newer generation the caller is told, and reads the keys again.
        entry.state = "keys";
        entry.code = code;
        entry.view = null;
        if (newer) {
          try {
            onNewerKeys?.(g.key_generation);
          } catch {
            // The caller's to handle; the share waits in any case.
          }
        }
        return false;
      }
      entry.state = /** @type {Entry["state"]} */ (GRANT_STATES[/** @type {keyof typeof GRANT_STATES} */ (code)] ?? "refused");
      entry.code = code;
      entry.view = null;
      if (!(await keepsCopy(entry))) {
        dropKept(entry);
        await shared.remove(await store.open(), where, g.share_id);
      }
      return false;
    }
  }

  /**
   * Raises the floor of a share's item in the book to the revision just opened. The device's record holds it already, and
   * keeps it while the book is full or a write of it loses a race. Answers whether the book holds the floor now.
   * @param {Entry} entry @param {number} rev @returns {Promise<boolean>}
   */
  async function raiseFloor(entry, rev) {
    if (entry.share === null) return false;
    let held = false;
    try {
      await bookTurn(env, async () => {
        const up = await client.vault.contacts_floor(entry.share, rev);
        entry.floorPending = false;
        if (up === null) {
          held = true; // the book holds that floor already
          return;
        }
        // The record keeps the floor for good: neither the server's answer to the write nor a book read back is proof
        // (two devices of the user can seal two books of one revision).
        if (await putBook(env, up)) {
          bookRev = up.rev;
          held = true;
        } else {
          entry.floorPending = true; // a 409: the next round reads the book again and raises it then
        }
      });
    } catch (error) {
      if (codeOf(error) !== "contacts_full") throw error; // the book is full: the device's record keeps the floor
    }
    return held;
  }

  /**
   * Fetches and opens the newest signed row of an open share. A refusal keeps the last good one.
   * @param {Entry} entry @param {number} mine
   */
  async function fetchRow(entry, mine) {
    /** @type {Record<string, any>} */
    let row;
    try {
      row = await api.get(rowPath(entry.grant.share_id), { shape: "shared_row_res" });
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) return; // `row_unsigned`: keep what is there
      if (error instanceof ApiError && error.status === 404) {
        await end(entry.grant.share_id); // stopped or paused between the inbox and the row
        return;
      }
      throw error;
    }
    if (stale(mine) || entry.share === null) return;
    if (row.share_id !== entry.grant.share_id || row.item_id !== entry.grant.item_id) {
      entry.rowCode = "shared_row_invalid";
      return;
    }
    /** @type {any} */
    let view;
    try {
      view = await viewOf(entry, row);
    } catch (error) {
      if (isFatal(error)) throw error;
      entry.rowCode = codeOf(error); // shared_rev_lower, shared_row_invalid, shared_row_unsigned, decrypt
      return;
    }
    // A row is shown and kept only once its floor is durable in this device's sealed record, whatever becomes of the write
    // of the book, so a share that disappears and comes back, or a sign-out, never loses it (spec § 8.9). The book is no
    // proof (two devices of the user can seal two books of one revision): a record too full to seal (`record_full`) keeps
    // the last copy that checked out, and health() says so; the record's floor then stays where it was, so that copy opens.
    if (!(await storeFloor(entry, row.rev))) {
      entry.rowCode = crowded.has(entry.grant.sharer_id) ? "contact_full" : "record_full";
      return;
    }
    entry.view = view;
    entry.row = row;
    entry.rowCode = null;
    dropKept(entry); // the new copy checked out: it replaces the kept one
    await shared.put(await store.open(), where, { shareId: entry.grant.share_id, grant: entry.grant, row });
    await raiseFloor(entry, row.rev);
  }

  /** Opens what the store holds, without the network: the book the device last had, then each kept share. @param {number} mine */
  async function openCached(mine) {
    try {
      if (await openCachedContacts(env)) bookRev = (await shared.meta(await store.open(), where)).book?.rev ?? 0;
    } catch (error) {
      if (isFatal(error)) throw error;
      bookCode = codeOf(error);
    }
    for (const kept of await shared.list(await store.open(), where)) {
      if (stale(mine)) return;
      /** @type {Entry} */
      const entry = { grant: kept.grant, share: null, row: null, view: null, state: "refused", code: null, rowCode: null, bookRev };
      entries.set(kept.shareId, entry);
      if (!(await openGrant(entry))) {
        // Waiting for the own keys: the kept row is opened by `reopen()` once they are.
        if (entry.state === "keys") entry.row = kept.row;
        continue;
      }
      if (kept.row === null) continue;
      await openKept(entry, kept.row);
    }
  }

  /** Opens a kept row of an entry whose grant is open. @param {Entry} entry @param {Record<string, any>} row */
  async function openKept(entry, row) {
    try {
      entry.view = await viewOf(entry, row);
      entry.row = row;
    } catch (error) {
      if (isFatal(error)) throw error;
      entry.row = null;
      entry.rowCode = codeOf(error);
    }
  }

  /** One round with the server. @param {number} mine */
  async function round(mine) {
    if (waitingEpoch) {
      await openRecord();
      if (waitingEpoch || stale(mine)) return;
    }
    // A restore accepted meanwhile (the engine's "Accept older state", or the Sharing page's): the record takes the newer epoch.
    const known = await epochOf();
    if (known !== null && known !== epoch) {
      await saveRecord();
      await openRecord();
      for (const entry of entries.values()) closeEntry(entry);
      bookRev = -1;
    }
    restoreOffer = await offerOf();
    if (stale(mine)) return;
    /** @type {any} */
    let inbox;
    try {
      try {
        const book = await loadContacts(env);
        bookCode = null;
        bookRev = book.rev;
      } catch (error) {
        if (error instanceof ApiError || isFatal(error)) throw error;
        bookCode = codeOf(error); // contacts_older, decrypt: the book that was open stays
      }
      if (stale(mine)) return;
      inbox = await api.get(INBOX_PATH, { shape: "inbox_res" });
      offline = false;
    } catch (error) {
      if (error instanceof ApiError && (error.status === 0 || error.status >= 500 || error.status === 429)) {
        offline = error.status === 0;
        return; // keep what is cached
      }
      throw error;
    }
    if (stale(mine)) return;
    /** @type {Map<string, Record<string, any>>} */
    const listed = new Map(inbox.shares.map((/** @type {any} */ g) => [g.share_id, g]));
    crowded.clear(); // said again by this round's refusals
    // 3. Ended shares go in this round.
    for (const id of [...entries.keys()]) if (!listed.has(id)) await end(id);
    for (const kept of await shared.list(await store.open(), where)) if (!listed.has(kept.shareId)) await end(kept.shareId);
    // 4 and 5.
    for (const [id, grant] of listed) {
      if (stale(mine)) return;
      let entry = entries.get(id);
      const known = entry !== undefined && sameGrant(entry.grant, grant);
      if (entry === undefined) {
        entry = { grant, share: null, row: null, view: null, state: "refused", code: null, rowCode: null, bookRev: -1 };
        entries.set(id, entry);
      } else if (!known) {
        // A new grant or other sharer keys: the last good row stays only if the new grant opens it.
        entry.grant = grant;
      }
      /** A share that was refused before (and so taken off the store) and opens again in this round is kept again. */
      const wasClosed = entry.share === null || entry.state !== "open";
      let reopened = false;
      if (!known || entry.share === null || entry.bookRev !== bookRev) {
        if (!(await openGrant(entry))) continue;
        reopened = wasClosed;
        if (entry.row !== null) {
          try {
            entry.view = await viewOf(entry, entry.row);
          } catch (error) {
            if (isFatal(error)) throw error;
            entry.row = null;
            entry.view = null;
          }
        } else {
          await adoptKept(entry);
        }
      }
      if (grant.rev > (entry.row?.rev ?? 0)) {
        await fetchRow(entry, mine);
      } else if (entry.row !== null) {
        if (!known || reopened) await shared.put(await store.open(), where, { shareId: id, grant, row: entry.row });
        if (entry.floorPending === true) await raiseFloor(entry, entry.row.rev);
      }
    }
    await saveRecord();
    lastRound = now();
  }

  function schedule() {
    if (pollTimer !== null) timers.clear(pollTimer);
    pollTimer = running ? timers.set(() => void feed.refresh().catch(() => {}), pollMs) : null;
  }

  const onFocus = () => void feed.refresh().catch(() => {});

  /** The e-mails of the book, by account. @returns {Promise<Map<string, string>>} */
  async function emails() {
    const list = await client.vault.contacts_list();
    return new Map(list.map((/** @type {any} */ c) => [hex16.encode(c.account_id), c.email]));
  }
  /** @type {Map<string, string>} */
  let byAccount = new Map();

  /**
   * The copy of a share the list shows: the current one when it checks out, else the kept last good one, else none.
   * @param {Entry} entry
   * @returns {{ grant: Record<string, any>, share: number, row: Record<string, any>, view: any } | null}
   */
  function copyOf(entry) {
    if (entry.state === "open" && good(entry)) {
      return { grant: entry.grant, share: /** @type {number} */ (entry.share), row: /** @type {Record<string, any>} */ (entry.row), view: entry.view };
    }
    return entry.kept ?? null;
  }

  /**
   * Why the list shows the last good copy of a share instead of what the server shows now: the sharer's key changed, or is
   * older than this device confirmed, or a grant or the newest row was refused. Null when nothing was refused (also while a
   * share waits for the own keys of a newer generation).
   * @param {Entry} entry
   * @returns {"key_changed" | "key_older" | "refused" | null}
   */
  function refusalOf(entry) {
    if (entry.state === "open") return entry.rowCode !== null ? "refused" : null;
    if (entry.state === "keys") return null;
    return entry.state === "key_changed" || entry.state === "key_older" ? entry.state : "refused";
  }

  const feed = {
    /**
     * Opens the device's record and what the store holds (offline first), then reads the server once. Resolves
     * when the cached shares are open; the round with the server runs on.
     */
    async start() {
      if (running) return;
      running = true;
      generation += 1;
      const mine = generation;
      try {
        await openRecord();
        if (stale(mine)) return;
        if (!waitingEpoch) await openCached(mine);
      } catch (error) {
        if (mine === generation) feed.stop();
        throw error;
      }
      if (stale(mine)) return;
      byAccount = await emails().catch(() => new Map());
      started = true;
      win?.addEventListener?.("focus", onFocus);
      schedule();
      changed();
    },

    /** Closes every shared handle and empties the index. The store keeps the ciphertext for the next unlock. */
    stop() {
      if (!running) return;
      running = false;
      started = false;
      generation += 1;
      win?.removeEventListener?.("focus", onFocus);
      if (pollTimer !== null) timers.clear(pollTimer);
      pollTimer = null;
      for (const handle of handles) {
        try {
          Promise.resolve(client.vault.close_item(handle)).catch(() => {});
        } catch {
          // The worker is gone already.
        }
      }
      handles.clear();
      for (const entry of entries.values()) {
        closeEntry(entry);
        dropKept(entry);
      }
      entries.clear();
      byAccount = new Map();
      inflight = null;
      again = false;
      listeners.clear();
    },

    /**
     * Opens the shares that wait for the own user keys (after an unlock, once the keys are open), from what the
     * store kept: no network. A share whose grant still does not open stays out of the list as before.
     * `fresh`: the keys were just read from the server. A grant that waited for a newer generation and still does not open is
     * then refused (it shows under Sharing as one that does not open), never kept waiting for keys that do not come.
     * @param {{ fresh?: boolean }} [how]
     */
    async reopen({ fresh = false } = {}) {
      if (!running) return;
      // A round that runs opens the entries itself: wait for it, so the two never open the same entry at once.
      if (inflight !== null) await inflight.catch(() => {});
      const mine = generation;
      let any = false;
      for (const entry of [...entries.values()]) {
        if (stale(mine)) return;
        if (entry.state !== "keys") continue;
        const row = entry.row;
        entry.row = null;
        if (!(await openGrant(entry, { fresh }))) {
          if (entry.state === "keys") entry.row = row;
          else any = true;
          continue;
        }
        any = true;
        if (row === null) {
          // A copy kept from before the wait opens through the new grant when it can (the same item key, sealed anew).
          if ((await adoptKept(entry)) && entry.row !== null) {
            await shared.put(await store.open(), where, { shareId: entry.grant.share_id, grant: entry.grant, row: entry.row });
          }
          continue;
        }
        const share = entry.share;
        try {
          entry.view = await viewOf(entry, row);
          entry.row = row;
        } catch (error) {
          if (isFatal(error)) throw error;
          // A round that closed the share meanwhile is not a refused row: it opens the entry again itself.
          if (entry.share !== share) {
            entry.row = entry.row ?? row;
            continue;
          }
          entry.row = null;
          entry.rowCode = codeOf(error);
        }
      }
      if (any && !stale(mine)) changed();
    },

    /** A round with the server now; a round asked for while one runs follows it once. */
    refresh() {
      if (!running) return Promise.resolve();
      if (inflight !== null) {
        again = true;
        return inflight;
      }
      const mine = generation;
      inflight = (async () => {
        try {
          do {
            again = false;
            await round(mine);
            if (stale(mine)) return;
            byAccount = await emails().catch(() => byAccount);
          } while (again && !stale(mine));
        } finally {
          if (mine === generation) inflight = null;
          if (!stale(mine)) {
            schedule();
            changed();
          }
        }
      })();
      return inflight;
    },

    /** @returns {SharedSummary[]} */
    list() {
      if (!started) return [];
      /** @type {SharedSummary[]} */
      const out = [];
      for (const [id, entry] of entries) {
        const copy = copyOf(entry);
        if (copy === null) continue;
        const by = byAccount.get(copy.grant.sharer_id);
        if (typeof by !== "string" || by === "") continue; // only a confirmed sharer, named from the book
        const refused = refusalOf(entry);
        const v = copy.view;
        out.push({
          id,
          itemId: copy.grant.item_id,
          sharerId: copy.grant.sharer_id,
          rev: copy.row.rev,
          type: String(v.item_type ?? ""),
          name: String(v.name ?? ""),
          favorite: false,
          urls: Array.isArray(v.urls) ? v.urls.map((/** @type {any} */ u) => String(u?.url ?? "")) : [],
          username: usernameOf(v),
          hasTotp: v.has_totp === true,
          passkeySite: typeof v.passkey?.rp_id === "string" && v.passkey.rp_id !== "" ? v.passkey.rp_id : null,
          hasPasskey: typeof v.passkey?.rp_id === "string" && v.passkey.rp_id !== "",
          modified: Number.isSafeInteger(v.modified) ? v.modified : 0,
          pending: false,
          damaged: false,
          quarantined: false,
          missingOnServer: false,
          blocked: false,
          blockedReason: null,
          conflict: false,
          readOnly: true,
          folders: [],
          shared: { by, verified: true, ...(refused === null ? {} : { refused }) },
          source: "shared",
        });
      }
      return out.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || (a.id < b.id ? -1 : 1));
    },

    /**
     * Opens a shared item for a screen, as the engine's `open` does: its view has `shared` and `read_only`, and
     * every write of the handle is `shared_read_only`. Close the handle when done.
     * @param {string} id the share id
     * @returns {Promise<{ handle: number, view: any, close(): Promise<void> }>}
     */
    async open(id) {
      const entry = typeof id === "string" ? entries.get(id) : undefined;
      const copy = entry ? copyOf(entry) : null;
      if (!running || copy === null || !byAccount.has(copy.grant.sharer_id)) {
        throw Object.assign(new Error("not_found"), { code: "not_found" });
      }
      const handle = await client.vault.open_shared_item(copy.share, rowOf(copy.row), null);
      handles.add(handle);
      const close = async () => {
        if (!handles.delete(handle)) return;
        await Promise.resolve(client.vault.close_item(handle)).catch(() => {});
      };
      try {
        return { handle, view: await client.vault.item_view(handle), close };
      } catch (error) {
        await close();
        throw error;
      }
    },

    /**
     * What the Sharing page shows of the feed: the shares that wait (a sharer who is not confirmed, a key that
     * changed or is older than this device saw, a grant that does not verify), the newest rows that were
     * refused (the last good one is shown), and the warnings of the device.
     */
    health() {
      const waiting = [];
      const refused = [];
      for (const [id, entry] of entries) {
        // A share that waits for the device's own keys waits for nothing of the user's: the page says the keys wait.
        if (entry.state === "keys") continue;
        // `kept`: the last good copy of the share is still shown (marked), while it waits.
        if (entry.state !== "open") waiting.push({ shareId: id, sharerId: entry.grant.sharer_id, sharerEmail: entry.grant.sharer_email, state: entry.state, code: entry.code, kept: (entry.kept ?? null) !== null });
        else if (entry.rowCode !== null) refused.push({ shareId: id, code: entry.rowCode });
      }
      return { offline, restored, recordUnreadable, recordFull, bookCode, lastRound, waiting, refused, restoreOffer, crowded: [...crowded] };
    },

    /**
     * The user accepts, on the Sharing page, the restore of the server that the sync took by itself (`health().restoreOffer`),
     * for the epoch the notice showed: the floors of shared items move to it, as after the engine's "Accept older state", and
     * the feed reads again. An epoch that is not the one offered now (it rose again while the notice was open) accepts
     * nothing: the feed looks again, and the page shows a fresh notice. Answers whether that epoch was accepted.
     * @param {number} epochShown
     * @returns {Promise<boolean>}
     */
    async acceptRestore(epochShown) {
      restoreOffer = await offerOf();
      const offered = restoreOffer;
      if (offered === null || epochShown !== offered) {
        changed();
        return false;
      }
      await noteAcceptedRestore({ store, scope: where }, offered);
      restoreOffer = null;
      await feed.refresh();
      return true;
    },

    /**
     * The shares active in the inbox (`sharer_id ‖ item_id`, 32 bytes each, one after the other), for a confirmation
     * that has to make room in a full book (`confirmContact`). Null before the first round with the server: the cache
     * alone could leave out a share that is active, whose floor must not go.
     * @returns {Uint8Array | null}
     */
    activeShares() {
      return lastRound === null ? null : listedPairs();
    },

    /** The items of the device's sharing record and the restore epoch it was opened with (for the sharer's re-keys). */
    recordInfo: () => ({ items: recordItems, restoreEpoch: epoch }),

    /** Stores the device's sharing record (sealed) after a change a flow made. */
    saveRecord,

    /** Opens the device's sharing record again from what is stored (a flow's change that could not be kept is undone). */
    reloadRecord,

    /**
     * Calls `fn` when the list or the health changed. Returns the function that removes it.
     * @param {() => void} fn
     */
    onChange(fn) {
      listeners.add(fn);
      return () => void listeners.delete(fn);
    },
  };
  return feed;
}

/**
 * The user's own items and the shared ones in one list: own first, then shared. `own` is the engine's reading
 * part only (`{ list, open }`, never the engine: only writers get it). An id is routed to the source that has it,
 * own first; a shared item whose share id is also an own item's id is left out, so the two never mix.
 * @param {{ list(): any[], open(id: string): Promise<any> }} own
 * @param {{ list(): any[], open(id: string): Promise<any> }} feed
 * @returns {{ list(): any[], open(id: string): Promise<any> }}
 */
export function mergedItems(own, feed) {
  return {
    list() {
      const mine = own.list();
      const ids = new Set(mine.map((item) => item.id));
      return [...mine, ...feed.list().filter((item) => !ids.has(item.id))];
    },
    /**
     * The engine first (an own id wins, and the engine finds its items by id), then the feed (its index), so an open
     * builds no list. An id neither holds gets the engine's answer.
     * @param {string} id
     */
    async open(id) {
      try {
        return await own.open(id);
      } catch (error) {
        if (codeOf(error) !== "not_found") throw error;
        try {
          return await feed.open(id);
        } catch (theirs) {
          if (codeOf(theirs) !== "not_found") throw theirs;
          throw error;
        }
      }
    },
  };
}
