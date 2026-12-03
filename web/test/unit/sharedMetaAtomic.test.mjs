// The meta record of the store `shared` (spec Fase 1 § 8.9, "Storage and offline") has several writers: the feed, a
// write or a read of the contact book, the sharer's upkeep after a restore, in this tab or another. None of them may undo
// what another wrote between its read and its write: each change of the record is read and written in one transaction
// (`shared.updateMeta`). Here another writer changes the record right after the reader's read of it, every time.
import assert from "node:assert/strict";
import { test } from "node:test";
import { loadContacts } from "../../src/flows/contacts.mjs";
import { afterRestoreDone } from "../../src/flows/share.mjs";
import { META_KEY, shared } from "../../src/store/shared.mjs";
import { createSharedFeed } from "../../src/sync/shared.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { SERVER, sharingApi, twoAccounts } from "./sharingHelpers.mjs";

/** Calls a method with its own object as `this`, or hands a value on. @param {any} target @param {PropertyKey} key */
const pass = (target, key) => {
  const value = target[key];
  return typeof value === "function" ? value.bind(target) : value;
};

/**
 * A store service whose first read of the meta record (in a transaction of any kind) is followed, before the reader goes on, by a write of another
 * writer (`change`, in a transaction of its own). The write is started when the read's transaction completes, so it is
 * queued before any write the reader makes after its read.
 * @param {any} db @param {{ serverUrl: string, accountId: string }} scope @param {(meta: any) => any} change
 */
function racing(db, scope, change) {
  const real = db.store;
  let armed = true;
  const objectStore = (/** @type {any} */ os, /** @type {() => void} */ sawMeta) =>
    new Proxy(os, {
      get(o, key) {
        if (key !== "get") return pass(o, key);
        return (/** @type {any} */ k) => {
          if (Array.isArray(k) && k[2] === META_KEY) sawMeta();
          return o.get(k);
        };
      },
    });
  const proxyDb = new Proxy(real.db, {
    get(target, key) {
      if (key !== "transaction") return pass(target, key);
      return (/** @type {any} */ names, /** @type {any} */ mode) => {
        const tx = target.transaction(names, mode);
        if (!armed) return tx;
        let meta = false;
        // Added before the reader sets its own handler, so it runs first.
        tx.addEventListener("complete", () => {
          if (!meta || !armed) return;
          armed = false;
          void shared.updateMeta(real, scope, change);
        });
        return new Proxy(tx, {
          get(t, k) {
            if (k !== "objectStore") return pass(t, k);
            return (/** @type {string} */ name) => objectStore(t.objectStore(name), () => (meta = true));
          },
          set(t, k, v) {
            t[k] = v;
            return true;
          },
        });
      };
    },
  });
  const store = { ...real, db: proxyDb };
  return { open: async () => store, loadSyncState: async () => ({ restoreEpoch: 0 }), fired: () => !armed };
}

test("a_read_of_the_contact_book_never_undoes_a_change_of_the_meta_record_made_meanwhile", async () => {
  const { server, bea, clients } = await twoAccounts();
  const db = await freshStore();
  const scope = { serverUrl: SERVER, accountId: bea };
  const store = racing(db, scope, (meta) => ({ ...meta, rekeyEpoch: 7 }));
  await loadContacts({ api: sharingApi(server, bea), client: clients[bea], store, scope });
  assert.equal(store.fired(), true, "the other writer ran between the read and the write");
  const meta = await shared.meta(db.store, scope);
  assert.equal(meta.rekeyEpoch, 7, "the other writer's change stays");
  assert.ok(meta.book !== null, "and the book that was read is kept");
});

test("the_feed_opening_its_record_never_undoes_a_change_of_the_meta_record_made_meanwhile", async () => {
  const { server, bea, clients } = await twoAccounts();
  const db = await freshStore();
  const scope = { serverUrl: SERVER, accountId: bea };
  const store = racing(db, scope, (meta) => ({ ...meta, contactsRevMax: 99 }));
  const feed = createSharedFeed({ api: sharingApi(server, bea), client: clients[bea], store, scope, restoreEpoch: async () => 3, win: null });
  await feed.start();
  feed.stop();
  assert.equal(store.fired(), true, "the other writer ran between the read and the write");
  const meta = await shared.meta(db.store, scope);
  assert.equal(meta.contactsRevMax, 99, "the other writer's change stays");
  assert.equal(meta.restoreEpoch, 3, "and the feed's epoch is kept");
});

test("the_end_of_the_re_keys_after_a_restore_never_undoes_a_change_of_the_meta_record_made_meanwhile", async () => {
  const db = await freshStore();
  const scope = { serverUrl: SERVER, accountId: "0a1b2c3d4e5f60718293a4b5c6d7e8f9" };
  const store = racing(db, scope, (meta) => ({ ...meta, contactsRevMax: 99 }));
  await afterRestoreDone({ store, scope }, 4);
  assert.equal(store.fired(), true, "the other writer ran between the read and the write");
  const meta = await shared.meta(db.store, scope);
  assert.equal(meta.contactsRevMax, 99, "the other writer's change stays");
  assert.equal(meta.rekeyEpoch, 4, "and the re-keys are noted as done");
});
