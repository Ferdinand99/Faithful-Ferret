// The store `shared` (IndexedDB version 4): what this device keeps of the items other accounts share with
// this one (spec Fase 1 § 8.9, "Storage and offline").
//
// Every record is keyed by `[serverUrl, accountId, shareId]` (the origin of the server, the account that
// receives, and the share as 32 lower-case hex characters). There are three kinds:
//
//   a share     `{ grant, row }`: the grant as the inbox gave it and the last good row of the item, both as
//               the wire has them (ciphertext, signatures and public keys); never an item key or plaintext
//   "_meta"     `{ contactsRevMax, restoreEpoch, rekeyEpoch, acceptedEpoch?, book?, floors?, ownKeys? }`: the highest revision of the
//               contact book this device opened (shown, not enforced: the binding's record holds the floor that
//               refuses a lower book), the restore epoch the feed last worked in, the restore epoch
//               whose re-keys of the sharer's items are done (spec § 4.5), the highest restore epoch the user
//               accepted in the restore flow on this device (the floors of shared items follow only that one, never
//               an epoch the server raised by itself; absent until there is one), the book itself as the server
//               gave it (sealed under K_contacts, so the feed opens offline), the floors this device holds until
//               the book has them (`"<sharer_id>.<item_id>"` to `{ rev, epoch }`, the revision and the restore epoch
//               it belongs to: the highest revision that opened, noted before it is shown and dropped once a write
//               of the book holds it), and the own user keys as the server last showed
//               them (`GET /api/sharing/keys/self`: public keys, a signature and the seeds sealed under VK), so the
//               keys open offline after an unlock and the cached shares with them
//   "_record"   `{ sealed }`: the device's sharing record, sealed under K_record (spec § 4.5). It survives a
//               lock and a sign-out; only "Forget this server" or cleared site data removes it
//
// A lock touches none of it (the feed closes its handles); signing out clears the shares and the meta record of
// the account but its two restore epochs (`clearAccount`), and "Forget this server" clears everything of the
// account on that server.
// Removal is logical, as everywhere in IndexedDB (spec § 8.8).
import { hex16 } from "../b64.mjs";
import { req, run, serverKey } from "./idb.mjs";

/** The key of the meta record and of the sealed device record: never a share id (those are hex). */
export const META_KEY = "_meta";
export const RECORD_KEY = "_record";

/**
 * Where a record lives: a server and the account that receives.
 * @typedef {{ serverUrl: string, accountId: string }} SharedScope
 *
 * @typedef {object} SharedMeta
 * @property {number} contactsRevMax the highest revision of the contact book this device opened
 * @property {number} restoreEpoch the restore epoch the feed last worked in
 * @property {number} [acceptedEpoch] the highest restore epoch the user accepted in the restore flow on this device (the
 *   engine's "Accept older state"); absent until there is one
 * @property {number} rekeyEpoch the restore epoch whose re-keys of the shared items are done
 * @property {{ rev: number, blob: Uint8Array } | null} [book] the book as the server last gave it (sealed)
 * @property {Record<string, { rev: number, epoch: number }>} [floors] floors this device holds until the book has them, by
 *   `"<sharer_id>.<item_id>"`: the revision and the restore epoch it belongs to (only the accepted epoch's floors hold)
 * @property {Record<string, any> | null} [ownKeys] the own user keys as the server last showed them (wire form, the seeds
 *   sealed under VK), or null
 *
 * @typedef {object} SharedRecord a share as this device keeps it
 * @property {string} shareId
 * @property {Record<string, any>} grant the share as the inbox listed it (wire form)
 * @property {Record<string, any> | null} row the last good row of the item (wire form), or null before one opened
 */

/** @param {SharedScope} scope */
function prefix(scope) {
  if (!hex16.is(scope?.accountId)) throw new TypeError("an account id is 32 lower-case hex characters");
  return [serverKey(scope.serverUrl), scope.accountId];
}

/** @param {unknown} shareId */
function checkShare(shareId) {
  if (!hex16.is(shareId)) throw new TypeError("a share id is 32 lower-case hex characters");
}

/** @param {import("./idb.mjs").Store} store @param {SharedScope} scope */
const rangeOf = (store, scope) => {
  const [server, account] = prefix(scope);
  return store.keyRange.bound([server, account], [server, account, []]);
};

/** @returns {SharedMeta} */
const emptyMeta = () => ({ contactsRevMax: 0, restoreEpoch: 0, rekeyEpoch: 0, book: null, floors: {} });

/** The meta record as stored, read into its fields. @param {any} found @returns {SharedMeta} */
function metaOf(found) {
  if (found === undefined) return emptyMeta();
  return {
    contactsRevMax: Number.isSafeInteger(found.contactsRevMax) ? found.contactsRevMax : 0,
    restoreEpoch: Number.isSafeInteger(found.restoreEpoch) ? found.restoreEpoch : 0,
    rekeyEpoch: Number.isSafeInteger(found.rekeyEpoch) ? found.rekeyEpoch : 0,
    book: found.book ?? null,
    floors: found.floors ?? {},
    // Only on a record that has one (written only when it is above 0).
    ...(Number.isSafeInteger(found.acceptedEpoch) && found.acceptedEpoch > 0 ? { acceptedEpoch: found.acceptedEpoch } : {}),
    // Only on a record that has them (the field is left out otherwise, as in the records written before it).
    ...(found.ownKeys ? { ownKeys: found.ownKeys } : {}),
  };
}

/** The meta record as it is stored. @param {string} serverUrl @param {string} accountId @param {SharedMeta} meta */
const metaRecord = (serverUrl, accountId, meta) => ({
  serverUrl, accountId, shareId: META_KEY,
  contactsRevMax: meta.contactsRevMax, restoreEpoch: meta.restoreEpoch, rekeyEpoch: meta.rekeyEpoch ?? 0,
  book: meta.book ?? null, floors: meta.floors ?? {},
  ...(Number.isSafeInteger(meta.acceptedEpoch) && /** @type {number} */ (meta.acceptedEpoch) > 0 ? { acceptedEpoch: meta.acceptedEpoch } : {}),
  ...(meta.ownKeys ? { ownKeys: meta.ownKeys } : {}),
});

export const shared = Object.freeze({
  /**
   * @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {string} shareId
   * @returns {Promise<SharedRecord | null>}
   */
  async get(store, scope, shareId) {
    checkShare(shareId);
    const found = await run(store, ["shared"], "readonly", ([t]) => req(t.get([...prefix(scope), shareId])));
    return found === undefined ? null : { shareId: found.shareId, grant: found.grant, row: found.row ?? null };
  },

  /** @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {SharedRecord} record */
  async put(store, scope, record) {
    checkShare(record?.shareId);
    const [serverUrl, accountId] = prefix(scope);
    await run(store, ["shared"], "readwrite", async ([t]) => {
      await req(t.put({ serverUrl, accountId, shareId: record.shareId, grant: record.grant, row: record.row ?? null }));
    });
  },

  /** @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {string} shareId */
  async remove(store, scope, shareId) {
    checkShare(shareId);
    await run(store, ["shared"], "readwrite", async ([t]) => {
      await req(t.delete([...prefix(scope), shareId]));
    });
  },

  /**
   * Every share kept for the account (not the meta record or the device record).
   * @param {import("./idb.mjs").Store} store @param {SharedScope} scope
   * @returns {Promise<SharedRecord[]>}
   */
  async list(store, scope) {
    const all = await run(store, ["shared"], "readonly", ([t]) => req(t.getAll(rangeOf(store, scope))));
    return all.filter((r) => hex16.is(r.shareId)).map((r) => ({ shareId: r.shareId, grant: r.grant, row: r.row ?? null }));
  },

  /**
   * Removes the shares and the meta record of the account; the device's sealed record stays.
   * @param {import("./idb.mjs").Store} store @param {SharedScope} scope
   */
  async clear(store, scope) {
    await run(store, ["shared"], "readwrite", async ([t]) => {
      for (const key of await req(t.getAllKeys(rangeOf(store, scope)))) {
        if (/** @type {any[]} */ (key)[2] !== RECORD_KEY) await req(t.delete(key));
      }
    });
  },

  /** @param {import("./idb.mjs").Store} store @param {SharedScope} scope @returns {Promise<SharedMeta>} */
  async meta(store, scope) {
    return metaOf(await run(store, ["shared"], "readonly", ([t]) => req(t.get([...prefix(scope), META_KEY]))));
  },

  /** @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {SharedMeta} meta */
  async setMeta(store, scope, meta) {
    const [serverUrl, accountId] = prefix(scope);
    await run(store, ["shared"], "readwrite", async ([t]) => {
      await req(t.put(metaRecord(serverUrl, accountId, meta)));
    });
  },

  /**
   * Changes the meta record in one transaction: `change` gets the record as it is stored and answers the new one, or
   * null to leave it as it is. A writer in between (the feed's floors, a write of the book) is never undone.
   * @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {(meta: SharedMeta) => SharedMeta | null} change
   */
  async updateMeta(store, scope, change) {
    const [serverUrl, accountId] = prefix(scope);
    await run(store, ["shared"], "readwrite", async ([t]) => {
      const next = change(metaOf(await req(t.get([serverUrl, accountId, META_KEY]))));
      if (next !== null) await req(t.put(metaRecord(serverUrl, accountId, next)));
    });
  },

  /**
   * Keeps the own keys the server showed (wire form) in the meta record, read and written in one transaction (a writer of
   * the floors or the book in between is never undone). Nothing is written when the copy is the same.
   * @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {Record<string, any>} ownKeys
   */
  async setOwnKeys(store, scope, ownKeys) {
    const [serverUrl, accountId] = prefix(scope);
    await run(store, ["shared"], "readwrite", async ([t]) => {
      const found = await req(t.get([serverUrl, accountId, META_KEY]));
      const kept = found?.ownKeys;
      if (kept && ["key_generation", "sign_public", "seal_public", "self_sig", "keys_wrap", "vk_epoch"].every((k) => kept[k] === ownKeys[k])) return;
      const base = found ?? { serverUrl, accountId, shareId: META_KEY, ...emptyMeta() };
      await req(t.put({ ...base, ownKeys: { ...ownKeys } }));
    });
  },

  /**
   * The device's sharing record as it was last stored (sealed under K_record), or null.
   * @param {import("./idb.mjs").Store} store @param {SharedScope} scope
   * @returns {Promise<Uint8Array | null>}
   */
  async record(store, scope) {
    const found = await run(store, ["shared"], "readonly", ([t]) => req(t.get([...prefix(scope), RECORD_KEY])));
    return found?.sealed instanceof Uint8Array ? found.sealed : null;
  },

  /** @param {import("./idb.mjs").Store} store @param {SharedScope} scope @param {Uint8Array} sealed */
  async setRecord(store, scope, sealed) {
    if (!(sealed instanceof Uint8Array)) throw new TypeError("the sealed record is bytes");
    const [serverUrl, accountId] = prefix(scope);
    await run(store, ["shared"], "readwrite", async ([t]) => {
      await req(t.put({ serverUrl, accountId, shareId: RECORD_KEY, sealed }));
    });
  },
});

/**
 * The records of an account in an open `shared` table, on every server: what signing out removes (`all`
 * false: the device record stays, and the meta record keeps only its restore epochs (and the one the user accepted), so the next sign-in does
 * not take the same restore for a new one) and what "Forget this server" removes (`server` given: only that one,
 * the device record too). Returns how many records went.
 * @param {IDBObjectStore} table
 * @param {string} accountId
 * @param {{ server?: string, all?: boolean }} [options]
 */
export async function removeOfAccount(table, accountId, { server, all = false } = {}) {
  let removed = 0;
  for (const key of /** @type {any[][]} */ (await req(table.getAllKeys()))) {
    if (key[1] !== accountId || (server !== undefined && key[0] !== server)) continue;
    if (!all && key[2] === RECORD_KEY) continue;
    if (!all && key[2] === META_KEY) {
      const meta = await req(table.get(key));
      await req(table.put({
        serverUrl: key[0], accountId: key[1], shareId: META_KEY, contactsRevMax: 0,
        restoreEpoch: Number.isSafeInteger(meta?.restoreEpoch) ? meta.restoreEpoch : 0,
        rekeyEpoch: Number.isSafeInteger(meta?.rekeyEpoch) ? meta.rekeyEpoch : 0, book: null, floors: {},
        ...(Number.isSafeInteger(meta?.acceptedEpoch) && meta.acceptedEpoch > 0 ? { acceptedEpoch: meta.acceptedEpoch } : {}),
      }));
      removed += 1;
      continue;
    }
    await req(table.delete(key));
    removed += 1;
  }
  return removed;
}
