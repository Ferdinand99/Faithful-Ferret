// The recipient's feed of shared items (spec Fase 1 § 8.9): verified shares only, refuse and keep the last good, a
// share that ends leaves the store in the same round, a changed key hides the sharer's items, the event and the focus
// read the inbox, the store opens the shares offline, the merged list keeps the sources apart, and a lock and
// "Forget this server" leave nothing behind.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64u, hex16 } from "../../src/b64.mjs";
import { CONTACTS_PATH, confirmContact, lookupContact, removeContact } from "../../src/flows/contacts.mjs";
import { shareItem, stopSharing } from "../../src/flows/share.mjs";
import { ensureUserKeys, openUserKeys } from "../../src/flows/userKeys.mjs";
import { cache } from "../../src/store/cache.mjs";
import { forgetServer } from "../../src/store/forget.mjs";
import { STORES } from "../../src/store/idb.mjs";
import { shared } from "../../src/store/shared.mjs";
import { createLiveChannel } from "../../src/sync/events.mjs";
import { createSharedFeed, mergedItems, noteAcceptedRestore, POLL_MS } from "../../src/sync/shared.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { fakePageEvents, fakeStreamApi } from "./liveHelpers.mjs";
import { fakeClock, settle } from "./vaultHelpers.mjs";
import { fakeOwn, fakeSharingClient, keysOf, SERVER, sharingApi, storeService, twoAccounts } from "./sharingHelpers.mjs";

const LOGIN = { item_type: "login", name: "Netflix", urls: [{ url: "https://netflix.example" }], fields: [{ id: "username", value: "ada" }] };

/** Ada (the sharer) and Bea (the recipient), with Bea's store and feed. */
async function world({ clock = fakeClock(), page = fakePageEvents() } = {}) {
  const { server, ada, bea, clients } = await twoAccounts();
  const db = await freshStore();
  const store = storeService(db);
  const scope = { serverUrl: SERVER, accountId: bea };
  const timers = { set: (fn, ms) => clock.setTimeout(fn, ms), clear: (id) => clock.clearTimeout(id) };
  const makeFeed = (client = clients[bea], extra = {}) => createSharedFeed({ api: sharingApi(server, bea), client, store, scope, timers, win: page, now: clock.now, ...extra });
  const sharer = fakeOwn(clients[ada]);
  const adaEnv = { api: sharingApi(server, ada), client: clients[ada], guard: sharer.guard, store: storeService(await freshStore()), scope: { serverUrl: SERVER, accountId: ada } };
  /** Ada writes an item (an ordinary write, as her engine makes it). */
  const write = (item, body = LOGIN) => server.writeRow(ada, item, clients[ada].write(item, body));
  /** Ada shares an item with someone. */
  const share = async (item, recipient = bea, env = adaEnv) => {
    const handle = clients[ada].openOwn(item);
    try {
      return (await shareItem(env, handle, item, { accountId: recipient, keys: server.account(recipient).keys })).shareId;
    } finally {
      clients[ada].vault.close_item(handle);
    }
  };
  /** Ada signs the newest row of an item (what her client does right after an edit). */
  const sign = async (item) => {
    const handle = clients[ada].openOwn(item);
    const sig = clients[ada].vault.row_sign(handle, null);
    clients[ada].vault.close_item(handle);
    server.handle(ada, "PUT", "/api/sharing/row-sig", { item_id: item, rev: sig.rev, ik_commit: b64u.encode(sig.ik_commit), row_sig: b64u.encode(sig.row_sig) });
  };
  return { server, ada, bea, clients, db, store, scope, clock, page, makeFeed, write, share, sign, adaEnv, sharer };
}

/** A third account that confirmed Bea's code (Bea has not confirmed hers) and can share with her. */
async function stranger(w, email = "cid@example.test") {
  const id = w.server.addAccount(email);
  const client = fakeSharingClient({ accountId: id });
  client.vault.sharing_record_open(null, 0);
  const up = client.vault.user_keys_new(null);
  client.vault.user_keys_commit();
  w.server.account(id).keys = { key_generation: up.key_generation, sign_public: b64u.encode(up.sign_public), seal_public: b64u.encode(up.seal_public), self_sig: b64u.encode(up.self_sig) };
  w.server.account(id).keysWrap = b64u.encode(up.keys_wrap);
  const env = { api: sharingApi(w.server, id), client, store: storeService(await freshStore()), scope: { serverUrl: SERVER, accountId: id }, now: () => 1 };
  client.vault.contacts_open(0, null);
  await confirmContact(env, (await lookupContact(env, "bea@example.test")).pending);
  return { id, client, env, guard: fakeOwn(client).guard };
}

/** Every key and value of every store, read straight from the database. */
async function everything(db) {
  const out = [];
  await new Promise((resolve, reject) => {
    const tx = db.store.db.transaction([...STORES], "readonly");
    for (const name of STORES) {
      const table = tx.objectStore(name);
      table.getAllKeys().onsuccess = (e) => out.push(...e.target.result);
      table.getAll().onsuccess = (e) => out.push(...e.target.result);
    }
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  return out;
}

/** Whether `needle` (text, or bytes in any of their spellings) is anywhere in `value`. */
function holds(value, needle) {
  const bytes = typeof needle === "string" ? null : needle;
  const texts = bytes ? [Buffer.from(bytes).toString("hex"), b64u.encode(bytes)] : [needle];
  const seen = new Set();
  const walk = (v) => {
    if (v === null || v === undefined) return false;
    if (typeof v === "string") return texts.some((t) => v.includes(t)) || (bytes !== null && Buffer.from(v).includes(Buffer.from(bytes)));
    if (v instanceof Uint8Array) return (bytes !== null && Buffer.from(v).includes(Buffer.from(bytes))) || texts.some((t) => Buffer.from(v).includes(Buffer.from(t)));
    if (typeof v !== "object" || seen.has(v)) return false;
    seen.add(v);
    return Object.values(v).some(walk);
  };
  return walk(value);
}

test("the_feed_opens_verified_shares_and_keeps_unverified_ones_out_of_the_list", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const cid = await stranger(w);
  const other = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.server.writeRow(cid.id, other, cid.client.write(other, { item_type: "login", name: "From Cid" }));
  const handle = cid.client.openOwn(other);
  const cidShare = (await shareItem({ ...cid.env, guard: cid.guard }, handle, other, { accountId: w.bea, keys: w.server.account(w.bea).keys })).shareId;

  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const list = feed.list();
  assert.equal(list.length, 1, "only the share of a confirmed sharer");
  assert.equal(list[0].id, shareId, "the id is the share id");
  assert.equal(list[0].name, "Netflix");
  assert.equal(list[0].username, "ada");
  assert.deepEqual(list[0].shared, { by: "ada@example.test", verified: true }, "the e-mail from the contact book");
  assert.equal(list[0].readOnly, true);
  assert.equal(list[0].source, "shared");
  assert.equal(list[0].itemId, item);
  // The share of a sender Bea has not confirmed waits under Sharing, with the server's e-mail and the reason.
  assert.deepEqual(feed.health().waiting, [{ shareId: cidShare, sharerId: cid.id, sharerEmail: "cid@example.test", state: "unverified", code: "share_unverified", kept: false }]);
  await assert.rejects(feed.open(cidShare), (e) => e.code === "not_found");
  // Only the verified share is kept in the store: its grant and the last good row, as ciphertext.
  const kept = await shared.list(await w.store.open(), w.scope);
  assert.deepEqual(kept.map((r) => r.shareId), [shareId]);
  assert.equal(kept[0].row.rev, 1);
  // The item opens read-only, as a shared handle.
  const opened = await feed.open(shareId);
  assert.equal(opened.view.shared, true);
  assert.equal(opened.view.read_only, true);
  await opened.close();
  // Bea's floor for the item went into her book.
  assert.ok(w.server.account(w.bea).book.rev >= 2);
  feed.stop();
});

test("a_stopped_share_leaves_no_byte_in_indexeddb", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const grant = w.server.shares.get(shareId);
  const { ik_seal: ikSeal } = grant;
  const blob = w.server.account(w.ada).items.get(item).blob;
  assert.ok(holds(await everything(w.db), shareId) && holds(await everything(w.db), ikSeal) && holds(await everything(w.db), blob), "the share is in the store (the check can fail)");
  // Ada stops between two rounds.
  await stopSharing(w.adaEnv, item, [shareId]);
  await feed.refresh();
  assert.deepEqual(feed.list(), []);
  assert.equal(w.clients[w.bea].opened.size, 0, "the share is closed");
  const all = await everything(w.db);
  for (const needle of [shareId, ikSeal, blob, b64u.decode(ikSeal), b64u.decode(blob)]) assert.ok(!holds(all, needle), "nothing of the share is left");
  feed.stop();
});

test("a_lower_rev_is_refused_and_the_last_good_version_stays", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const old = w.server.handle(w.bea, "GET", `/api/sharing/rows/${shareId}`).body; // revision 1, signed
  w.write(item, { ...LOGIN, name: "Netflix (new)" });
  await w.sign(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2);
  // The sharer writes revision 3, and the server answers the row with the old revision 1.
  w.write(item, { ...LOGIN, name: "Netflix (newest)" });
  await w.sign(item);
  const real = w.server.handle.bind(w.server);
  w.server.handle = (who, method, path, body) => (path === `/api/sharing/rows/${shareId}` ? { status: 200, body: old } : real(who, method, path, body));
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2, "the last good version stays");
  assert.equal(feed.list()[0].name, "Netflix (new)");
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_rev_lower" }]);
  assert.equal((await shared.get(await w.store.open(), w.scope, shareId)).row.rev, 2, "the store keeps the last good row");
  // A row without a valid signature is refused the same way.
  w.server.handle = (who, method, path, body) => (path === `/api/sharing/rows/${shareId}`
    ? { status: 200, body: { ...real(who, method, path, body).body, row_sig: b64u.encode(new Uint8Array(64)) } } : real(who, method, path, body));
  await feed.refresh();
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_row_invalid" }]);
  assert.equal(feed.list()[0].rev, 2);
  // An honest server again: the newest signed revision opens.
  w.server.handle = real;
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 3);
  assert.deepEqual(feed.health().refused, []);
  feed.stop();
});

/** The floor the device's sealed record holds for a sharer's item, as it is stored (the fake seals it as JSON). */
async function storedFloor(w, key) {
  const sealed = await shared.record(await w.store.open(), w.scope);
  return sealed === null ? undefined : JSON.parse(new TextDecoder().decode(sealed).slice(3)).floors?.[key];
}

/** Ada's item at three signed revisions, and the rows Bea's server gave for the first two. */
async function threeRevisions(w) {
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const rowAt = () => w.server.handle(w.bea, "GET", `/api/sharing/rows/${shareId}`).body;
  const row1 = rowAt();
  w.write(item, { ...LOGIN, name: "Netflix 2" });
  await w.sign(item);
  const row2 = rowAt();
  w.write(item, { ...LOGIN, name: "Netflix 3" });
  await w.sign(item);
  return { item, shareId, row1, row2, key: `${w.ada}.${item}` };
}

/** Makes Bea's server answer the inbox and the row of one share as `serve` says; `serve` null is the honest server. */
function serveShare(w, shareId) {
  const real = w.server.handle.bind(w.server);
  /** @type {{ listed: boolean, rev?: number, row?: any, refuseBook?: boolean } | null} */
  let serve = null;
  w.server.handle = (who, method, path, body) => {
    if (serve?.refuseBook === true && who === w.bea && method === "PUT" && path === CONTACTS_PATH) {
      return { status: 409, body: { current_rev: w.server.account(w.bea).book.rev } }; // every write of the book loses a race
    }
    const answer = real(who, method, path, body);
    if (serve === null || who !== w.bea) return answer;
    if (method === "GET" && path === "/api/sharing/inbox") {
      const shares = answer.body.shares.filter((s) => s.share_id !== shareId || serve.listed).map((s) => (s.share_id === shareId && serve.rev !== undefined ? { ...s, rev: serve.rev } : s));
      return { ...answer, body: { shares } };
    }
    if (method === "GET" && path === `/api/sharing/rows/${shareId}` && serve.row !== undefined) return { status: 200, body: serve.row };
    return answer;
  };
  return { set: (/** @type {typeof serve} */ s) => (serve = s) };
}

test("a_device_floor_of_an_older_restore_epoch_does_not_hold_back_the_restored_item", async () => {
  const w = await world();
  // The book takes no floor (contacts_full): the device keeps the floors itself.
  w.clients[w.bea].state.maxFloors = 0;
  const { shareId, row1, row2, key } = await threeRevisions(w);
  let restoreEpoch = 0;
  const feed = w.makeFeed(undefined, { restoreEpoch: async () => restoreEpoch });
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 3);
  assert.deepEqual(await storedFloor(w, key), { rev: 3, epoch: 0 }, "the device's floor, with its restore epoch");
  // The device accepts a restore: the sharer's data is older now. The share is missing from one inbox, then listed again
  // at the restored revision 2, which is genuine and signed.
  const server = serveShare(w, shareId);
  restoreEpoch = 1;
  server.set({ listed: false });
  await feed.refresh();
  assert.deepEqual(feed.list(), []);
  server.set({ listed: true, rev: 2, row: row2 });
  await feed.refresh();
  assert.deepEqual(feed.health().refused, [], "the floor of the older epoch does not refuse the restored revision");
  assert.equal(feed.list()[0].rev, 2, "the first good row of the new epoch opens");
  assert.equal(feed.list()[0].name, "Netflix 2");
  assert.deepEqual(await storedFloor(w, key), { rev: 2, epoch: 1 }, "and is the new floor");
  // An ordinary round never resets it: an older genuine row of the same epoch is refused.
  server.set({ listed: true, rev: 3, row: row1 });
  await feed.refresh();
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_rev_lower" }]);
  assert.equal(feed.list()[0].rev, 2, "the last good version stays");
  feed.stop();
});

test("a_fresh_device_takes_its_first_epoch_from_the_first_sync_pass_never_0_before_it", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  await w.share(item);
  // The server was restored before this device ever saw it (epoch 3), and the engine's first pass has not stored that yet.
  w.store.restoreEpoch = null;
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.deepEqual(feed.list(), [], "nothing is opened before the device knows its epoch");
  assert.equal(await shared.record(await w.store.open(), w.scope), null, "and no record is stored at a guessed epoch");
  // The first pass stores epoch 3: the feed starts at it.
  w.store.restoreEpoch = 3;
  await feed.refresh();
  assert.equal(feed.list().length, 1);
  assert.equal((await shared.meta(await w.store.open(), w.scope)).restoreEpoch, 3);
  feed.stop();
});

test("a_restore_epoch_the_server_raised_by_itself_keeps_the_floors_until_the_user_accepts_a_restore", async () => {
  const w = await world();
  const { shareId, row2 } = await threeRevisions(w);
  // The feed takes the epoch the floors belong to by itself (no `restoreEpoch` given), as in the clients.
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 3);
  // A lying server raises its restore epoch and leaves Bea's own vault as it is: her checkpoint verifies, so her engine
  // stores the epoch without asking her. The share is missing from one inbox, then listed again at the genuine revision 2.
  const server = serveShare(w, shareId);
  w.store.restoreEpoch = 1;
  server.set({ listed: false });
  await feed.refresh();
  server.set({ listed: true, rev: 2, row: row2 });
  await feed.refresh();
  assert.deepEqual(feed.list(), [], "the older revision is not shown");
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_rev_lower" }], "the floors of the epoch she accepted still hold");
  // The Sharing page asks her (nothing of her own vault was older, so the engine never did); she accepts the restored state
  // there: the floors move to that epoch, and the first good row of it opens.
  assert.equal(feed.health().restoreOffer, 1);
  // While the notice is open the server's epoch rises again: the click for epoch 1 accepts nothing, and the newer one is
  // offered afresh.
  w.store.restoreEpoch = 2;
  assert.equal(await feed.acceptRestore(1), false);
  assert.equal(feed.health().restoreOffer, 2, "a fresh notice for the newer epoch");
  assert.equal((await shared.meta(await w.store.open(), w.scope)).acceptedEpoch, undefined, "nothing was accepted");
  assert.deepEqual(feed.list(), []);
  // She accepts the epoch the notice now names.
  assert.equal(await feed.acceptRestore(2), true);
  assert.equal(feed.health().restoreOffer, null);
  assert.equal(feed.list()[0].rev, 2);
  assert.deepEqual(feed.health().refused, []);
  feed.stop();
});

test("a_floor_survives_a_share_that_disappears_before_the_book_took_it", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const row1 = w.server.handle(w.bea, "GET", `/api/sharing/rows/${shareId}`).body;
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 1);
  const bookRev = w.server.account(w.bea).book.rev;
  // Ada writes revision 2, and every write of Bea's book loses a race (409): the floor of revision 2 does not reach it.
  w.write(item, { ...LOGIN, name: "Netflix 2" });
  await w.sign(item);
  const server = serveShare(w, shareId);
  server.set({ listed: true, refuseBook: true });
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2, "revision 2 is shown");
  assert.equal(w.server.account(w.bea).book.rev, bookRev, "the book did not take its floor");
  assert.deepEqual(await storedFloor(w, `${w.ada}.${item}`), { rev: 2, epoch: 0 }, "the device's stored record holds it");
  // The share is missing from one inbox (it ends here), then listed again with the genuine, older revision 1.
  server.set({ listed: false, refuseBook: true });
  await feed.refresh();
  assert.deepEqual(feed.list(), []);
  server.set({ listed: true, rev: 2, row: row1, refuseBook: true });
  await feed.refresh();
  assert.deepEqual(feed.list(), [], "the older revision is never shown");
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_rev_lower" }]);
  // Once a write of the book succeeds, the floor goes into the book and the device lets its own copy go.
  server.set(null);
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2);
  assert.ok(w.server.account(w.bea).book.rev > bookRev, "the book took the floor");
  assert.deepEqual(await storedFloor(w, `${w.ada}.${item}`), { rev: 2, epoch: 0 }, "the server's answer to the write is not proof");
  // The next round reads the book back from the server, which holds the floor: the record keeps its own all the same.
  await feed.refresh();
  assert.deepEqual(await storedFloor(w, `${w.ada}.${item}`), { rev: 2, epoch: 0 }, "a floor the device recorded is never dropped");
  feed.stop();
});

test("a_book_of_the_same_revision_without_the_floor_never_lets_an_older_row_open", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const row1 = w.server.handle(w.bea, "GET", `/api/sharing/rows/${shareId}`).body;
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const early = structuredClone(w.server.account(w.bea).book); // the book with the floor of revision 1
  // Ada writes revision 2; Bea's book takes its floor, and a round reads that book back from the server.
  w.write(item, { ...LOGIN, name: "Netflix 2" });
  await w.sign(item);
  await feed.refresh();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2);
  // The server swaps in another book of the same revision that holds only the older floor (another device of Bea could
  // have sealed one), hides the share for one round, and lists it again with the genuine revision 1.
  const now = w.server.account(w.bea).book;
  const text = new TextDecoder().decode(b64u.decode(early.blob)).replace(`BOOK${early.rev}:`, `BOOK${now.rev}:`);
  w.server.account(w.bea).book = { rev: now.rev, blob: b64u.encode(new TextEncoder().encode(text)) };
  const server = serveShare(w, shareId);
  server.set({ listed: false });
  await feed.refresh();
  server.set({ listed: true, rev: 2, row: row1 });
  await feed.refresh();
  assert.deepEqual(feed.list(), [], "the older revision is never shown");
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_rev_lower" }]);
  feed.stop();
});

test("a_floor_stays_on_the_device_until_a_book_read_back_from_the_server_holds_it", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const row1 = w.server.handle(w.bea, "GET", `/api/sharing/rows/${shareId}`).body;
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 1);
  // Ada writes revision 2. Bea's server answers the write of her book that raises its floor, keeps it not, and keeps in
  // its place a book of the same revision without that floor (what another device of Bea could have written).
  w.write(item, { ...LOGIN, name: "Netflix 2" });
  await w.sign(item);
  const real = w.server.handle.bind(w.server);
  let fork = true;
  w.server.handle = (who, method, path, body) => {
    if (fork && who === w.bea && method === "PUT" && path === CONTACTS_PATH) {
      fork = false;
      const book = w.server.account(w.bea).book;
      const text = new TextDecoder().decode(b64u.decode(book.blob)).replace(`BOOK${book.rev}:`, `BOOK${body.base_rev + 1}:`);
      w.server.account(w.bea).book = { rev: body.base_rev + 1, blob: b64u.encode(new TextEncoder().encode(text)) };
      return { status: 200, body: { rev: body.base_rev + 1 } };
    }
    return real(who, method, path, body);
  };
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2);
  // The share is missing from one inbox, then listed again with the genuine, older revision 1.
  const server = serveShare(w, shareId);
  server.set({ listed: false });
  await feed.refresh();
  server.set({ listed: true, rev: 2, row: row1 });
  await feed.refresh();
  assert.deepEqual(feed.list(), [], "the older revision is never shown");
  assert.deepEqual(feed.health().refused, [{ shareId, code: "shared_rev_lower" }]);
  assert.deepEqual(await storedFloor(w, `${w.ada}.${item}`), { rev: 2, epoch: 0 }, "the device still holds the floor");
  feed.stop();
});

test("a_row_whose_floor_cannot_be_kept_is_not_shown_and_the_last_good_copy_stays", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 1);
  // The device's record is full: it can no longer be sealed. Ada writes revision 2.
  w.clients[w.bea].state.recordTooLarge = true;
  w.write(item, { ...LOGIN, name: "Netflix 2" });
  await w.sign(item);
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 1, "a row whose floor the device's record cannot keep is not shown, whatever the book holds");
  assert.equal(feed.list()[0].name, "Netflix");
  assert.equal(feed.health().recordFull, true, "the page says the record is full");
  assert.deepEqual(feed.health().refused, [{ shareId, code: "record_full" }]);
  assert.equal((await shared.get(await w.store.open(), w.scope, shareId)).row.rev, 1, "nor kept in the store");
  // The kept copy still opens: the check of the newer row raised no floor that was not stored.
  const kept = await feed.open(shareId);
  assert.equal(kept.view.name, "Netflix");
  await kept.close();
  assert.deepEqual(await storedFloor(w, `${w.ada}.${item}`), { rev: 1, epoch: 0 });
  // Room again: the next round shows it.
  w.clients[w.bea].state.recordTooLarge = false;
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 2);
  assert.equal(feed.health().recordFull, false);
  feed.stop();
});

test("a_record_write_of_another_flow_and_the_floor_of_a_shown_row_both_survive", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  w.write(item, { ...LOGIN, name: "Netflix 2" });
  await w.sign(item);
  // While the feed stores the floor of revision 2, another flow changes the record (a contact) and stores it as well.
  const client = w.clients[w.bea];
  const MARK = "c".repeat(32);
  const seal = client.vault.sharing_record_seal_floor;
  /** @type {Promise<unknown> | null} */
  let other = null;
  // That flow is slow to reach the store (its write lands a little later).
  const open = w.store.open;
  let slow = false;
  w.store.open = async () => {
    if (slow) {
      slow = false;
      await new Promise((resolve) => setTimeout(resolve, 30));
    }
    return open();
  };
  client.vault.sharing_record_seal_floor = (/** @type {any[]} */ ...args) => {
    const sealed = seal(...args);
    other ??= (async () => {
      client.record().contactPins[MARK] = { key_generation: 1 };
      slow = true;
      await feed.saveRecord();
    })();
    return sealed;
  };
  await feed.refresh();
  await other;
  assert.equal(feed.list()[0].rev, 2);
  const stored = JSON.parse(new TextDecoder().decode(await shared.record(await w.store.open(), w.scope)).slice(3));
  assert.deepEqual(stored.floors[`${w.ada}.${item}`], { rev: 2, epoch: 0 }, "the floor of the shown row is stored");
  assert.ok(stored.contactPins[MARK], "and so is the other flow's change");
  feed.stop();
});

test("a_contact_that_shares_and_stops_over_and_over_fills_only_its_own_room", async () => {
  const w = await world();
  // The budget of floors per contact, small for the test (300 in the core).
  w.clients[w.bea].state.floorBudget = 3;
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const cid = await stranger(w);
  const beaEnv = { api: sharingApi(w.server, w.bea), client: w.clients[w.bea], store: w.store, scope: w.scope, now: () => 1, record: { save: () => feed.saveRecord() } };
  await confirmContact(beaEnv, (await lookupContact(beaEnv, "cid@example.test")).pending);
  /** Cid shares a new item of theirs with Bea. */
  const cidShares = async (/** @type {string} */ name) => {
    const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
    w.server.writeRow(cid.id, item, cid.client.write(item, { item_type: "login", name }));
    const handle = cid.client.openOwn(item);
    const { shareId } = await shareItem({ ...cid.env, guard: cid.guard }, handle, item, { accountId: w.bea, keys: w.server.account(w.bea).keys });
    cid.client.vault.close_item(handle);
    return { item, shareId };
  };
  const first = [];
  for (const n of [1, 2, 3]) first.push(await cidShares(`Cid ${n}`));
  await feed.refresh();
  assert.equal(feed.list().length, 3);
  // A fourth share while all three are active: Cid's room is spent, the share is refused and Cid is named.
  const fourth = await cidShares("Cid 4");
  await feed.refresh();
  assert.equal(feed.list().length, 3, "Cid's fourth share is held back");
  assert.deepEqual(feed.health().crowded, [cid.id]);
  assert.ok(feed.health().refused.some((r) => r.shareId === fourth.shareId && r.code === "contact_full"));
  // Another contact is not touched: Ada's share opens.
  const ada = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(ada);
  const adaShare = await w.share(ada);
  await feed.refresh();
  assert.ok(feed.list().some((i) => i.id === adaShare), "Ada's share opens");
  // The server hides one of Cid's active shares from the inbox: its absence is the server's word, and frees nothing.
  const hidden = serveShare(w, first[0].shareId);
  hidden.set({ listed: false });
  await feed.refresh();
  assert.ok(!feed.list().some((i) => i.id === fourth.shareId), "a withheld share's floor is never evicted");
  assert.deepEqual(feed.health().crowded, [cid.id]);
  // Nor does a stop: no server data ever lowers a floor.
  hidden.set(null);
  await stopSharing({ ...cid.env, guard: cid.guard }, first[0].item, [first[0].shareId]);
  await feed.refresh();
  assert.ok(!feed.list().some((i) => i.id === fourth.shareId), "an ended share frees nothing either");
  const before = (await w.clients[w.bea].vault.contacts_list()).find((c) => hex16.encode(c.account_id) === cid.id);
  assert.equal(before.floors, 3);
  // An ordinary removal (what the server can steer: "Remove on this device" after older keys) keeps Cid's floors.
  const storedFloors = async () => JSON.parse(new TextDecoder().decode(await shared.record(await w.store.open(), w.scope)).slice(3)).floors;
  await removeContact(beaEnv, cid.id);
  assert.equal(Object.keys(await storedFloors()).filter((k) => k.startsWith(`${cid.id}.`)).length, 3, "an ordinary removal keeps the floors");
  // Only the user's removal to make room frees Cid's room on this device.
  await confirmContact(beaEnv, (await lookupContact(beaEnv, "cid@example.test")).pending);
  await removeContact(beaEnv, cid.id, { freeRoom: true });
  assert.deepEqual(Object.keys(await storedFloors()).filter((k) => k.startsWith(`${cid.id}.`)), [], "Cid's floors are gone");
  assert.ok(Object.keys(await storedFloors()).some((k) => k.startsWith(`${w.ada}.`)), "Ada's stay");
  feed.stop();
});

test("a_sign_out_keeps_the_floors_the_book_does_not_hold", async () => {
  const w = await world();
  // The book takes no floor (contacts_full): only the device holds them.
  w.clients[w.bea].state.maxFloors = 0;
  const { shareId, row1 } = await threeRevisions(w);
  const client = w.clients[w.bea];
  const env = () => ({ api: sharingApi(w.server, w.bea), client, store: w.store, scope: w.scope, record: { save: async () => {} } });
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list()[0].rev, 3);
  feed.stop();
  // Bea signs out (the shares and the meta record go; the device's sealed record stays) and signs in again.
  await cache.clearAccount(await w.store.open(), w.bea);
  client.lock();
  const again = w.makeFeed();
  await again.start();
  await ensureUserKeys(env());
  // The server lists the share again with the genuine, older revision 1.
  serveShare(w, shareId).set({ listed: true, rev: 3, row: row1 });
  await again.refresh();
  assert.deepEqual(again.list(), [], "the older revision is never shown");
  assert.deepEqual(again.health().refused, [{ shareId, code: "shared_rev_lower" }]);
  again.stop();
});

test("a_changed_sharer_key_keeps_the_last_good_copy_marked_and_says_key_changed", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  assert.equal(feed.list().length, 1);
  assert.equal(feed.list()[0].shared.refused, undefined);
  // The server shows other keys for Ada (a rotation, or a swap): nothing newer opens until Bea compares the code again, and
  // the last version that checked out stays, marked (a refusal never removes an item).
  w.server.account(w.ada).keys = keysOf(w.ada, 2);
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => [i.id, i.name, i.shared.refused]), [[shareId, "Netflix", "key_changed"]]);
  assert.deepEqual(feed.health().waiting.map((x) => [x.shareId, x.state, x.code, x.kept]), [[shareId, "key_changed", "share_key_changed", true]]);
  assert.deepEqual((await shared.list(await w.store.open(), w.scope)).map((r) => [r.shareId, r.row.rev]), [[shareId, 1]], "the store keeps it");
  const opened = await feed.open(shareId);
  assert.equal(opened.view.name, "Netflix");
  await opened.close();
  // The next unlock opens the kept copy from the store; the server's other keys are refused again, and the copy stays.
  feed.stop();
  const again = w.makeFeed();
  await again.start();
  await again.refresh();
  assert.deepEqual(again.list().map((i) => [i.id, i.shared.refused]), [[shareId, "key_changed"]]);
  // The server goes back to the keys of generation 1, older than the ones it showed: refused as older, the copy still stays.
  w.server.account(w.ada).keys = keysOf(w.ada, 1);
  await again.refresh();
  assert.deepEqual(again.list().map((i) => [i.id, i.shared.refused]), [[shareId, "key_older"]]);
  assert.deepEqual(again.health().waiting.map((x) => [x.state, x.kept]), [["key_older", true]]);
  again.stop();
});

test("a_forged_grant_of_an_opened_share_never_makes_it_vanish", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const honest = { ...w.server.shares.get(shareId) };
  // The server swaps the seal and the signature of the grant: it does not verify, and the last good copy stays, marked.
  Object.assign(w.server.shares.get(shareId), { ik_seal: b64u.encode(new Uint8Array(b64u.decode(honest.ik_seal).length)), grant_sig: b64u.encode(new Uint8Array(64)) });
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => [i.id, i.name, i.shared.refused]), [[shareId, "Netflix", "refused"]]);
  assert.deepEqual(feed.health().waiting.map((x) => [x.shareId, x.state, x.kept]), [[shareId, "refused", true]]);
  const kept = await shared.get(await w.store.open(), w.scope, shareId);
  assert.equal(kept?.grant.grant_sig, honest.grant_sig, "the store keeps the grant that checked out, never the forged one");
  // A restart of the feed: the kept copy opens from the store, and stays marked once the server lies again.
  feed.stop();
  const again = w.makeFeed();
  await again.start();
  await again.refresh();
  assert.deepEqual(again.list().map((i) => [i.id, i.shared.refused]), [[shareId, "refused"]]);
  // The honest grant again: the copy checks out, unmarked.
  Object.assign(w.server.shares.get(shareId), { ik_seal: honest.ik_seal, grant_sig: honest.grant_sig });
  await again.refresh();
  assert.deepEqual(again.list().map((i) => [i.id, i.shared.refused]), [[shareId, undefined]]);
  assert.deepEqual(again.health().waiting, []);
  again.stop();
  assert.equal(w.clients[w.bea].opened.size, 0, "the stop closes the kept copy's share too");
});

test("a_re_keyed_grant_whose_new_row_is_withheld_keeps_the_last_good_copy", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const old = w.server.handle(w.bea, "GET", `/api/sharing/rows/${shareId}`).body;
  // Ada re-keys the item (a new item key, Bea's grant sealed again); the server serves Bea the old row instead of the new one.
  await stopSharing(w.adaEnv, item, []);
  const real = w.server.handle.bind(w.server);
  w.server.handle = (who, method, path, body) => (path === `/api/sharing/rows/${shareId}` ? { status: 200, body: old } : real(who, method, path, body));
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => [i.id, i.rev, i.name, i.shared.refused]), [[shareId, 1, "Netflix", "refused"]], "the old copy stays, marked");
  assert.equal(feed.health().refused.length, 1);
  assert.equal((await shared.get(await w.store.open(), w.scope, shareId))?.row.rev, 1);
  // The server serves the new row: it opens through the new grant and replaces the kept copy.
  w.server.handle = real;
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => [i.id, i.rev, i.shared.refused]), [[shareId, 2, undefined]]);
  assert.deepEqual(feed.health().refused, []);
  feed.stop();
  assert.equal(w.clients[w.bea].opened.size, 0, "no share handle is left open");
});

test("the_shared_event_and_focus_refresh_the_feed", async () => {
  const clock = fakeClock();
  const page = fakePageEvents();
  const w = await world({ clock, page });
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const stream = fakeStreamApi();
  const channel = createLiveChannel({
    api: stream, onHint: () => {}, onShared: () => feed.refresh(), win: fakePageEvents(),
    timers: { set: (fn, ms) => clock.setTimeout(fn, ms), clear: (id) => clock.clearTimeout(id) }, now: clock.now, random: () => 0.5,
  });
  channel.start();
  await settle();
  stream.last.hello(1);
  await settle();
  const first = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(first);
  await w.share(first);
  assert.equal(feed.list().length, 0, "nothing until the feed reads");
  stream.last.push("event: shared\ndata: {}\n\n");
  await settle(200);
  assert.equal(feed.list().length, 1, "the event read the inbox");
  const second = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(second);
  await w.share(second);
  page.fire("focus");
  await settle(200);
  assert.equal(feed.list().length, 2, "the focus read it");
  const third = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(third);
  await w.share(third);
  clock.advance(POLL_MS);
  await settle(200);
  assert.equal(feed.list().length, 3, "and so does the five-minute round");
  channel.stop();
  feed.stop();
  // A stopped feed hears nothing more.
  page.fire("focus");
  assert.equal(page.count(), 0);
});

test("offline_the_cached_shares_open", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  feed.stop();
  // The next unlock, without a network: the record, the book and the shares come from the store.
  w.server.offline = true;
  const again = w.makeFeed();
  await again.start();
  assert.deepEqual(again.list().map((i) => [i.id, i.name, i.shared.by]), [[shareId, "Netflix", "ada@example.test"]]);
  await again.refresh();
  assert.equal(again.health().offline, true);
  assert.equal(again.list().length, 1, "an offline round keeps what is cached");
  const opened = await again.open(shareId);
  assert.equal(opened.view.name, "Netflix");
  await opened.close();
  again.stop();
});

test("after_an_unlock_without_a_network_the_kept_shares_wait_for_the_own_keys_and_open_with_the_kept_copy", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const client = w.clients[w.bea];
  const env = () => ({ api: sharingApi(w.server, w.bea), client, store: w.store, scope: w.scope, record: { save: async () => {} } });
  const feed = w.makeFeed();
  await feed.start();
  // Online, the keys the server shows are kept on the device.
  const { code } = await ensureUserKeys(env());
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => i.id), [shareId]);
  assert.equal((await shared.meta(await w.store.open(), w.scope)).ownKeys?.sign_public, w.server.account(w.bea).keys.sign_public);
  feed.stop();

  // A lock wipes the keys with the vault; the next unlock has no network.
  client.lock();
  w.server.offline = true;
  const again = w.makeFeed();
  await again.start();
  assert.deepEqual(again.list(), [], "a grant does not open without the own keys");
  assert.deepEqual((await shared.list(await w.store.open(), w.scope)).map((r) => r.shareId), [shareId], "the kept share stays in the store");
  assert.deepEqual(again.health().waiting, [], "it waits for the device's keys, not for the user");
  assert.deepEqual(await openUserKeys(env()), { code, offline: true, keyGeneration: 1 }, "the kept copy opens offline");
  await again.reopen();
  assert.deepEqual(again.list().map((i) => [i.id, i.name]), [[shareId, "Netflix"]]);
  const opened = await again.open(shareId);
  assert.equal(opened.view.name, "Netflix");
  await opened.close();
  again.stop();
});

test("a_grant_sealed_to_a_newer_generation_than_the_open_keys_waits_and_asks_for_a_fresh_read", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const client = w.clients[w.bea];
  const shareId = await w.share(item);
  /** @type {number[]} */
  const asked = [];
  const feed = createSharedFeed({
    api: sharingApi(w.server, w.bea), client, store: w.store, scope: w.scope, timers: { set: (fn, ms) => w.clock.setTimeout(fn, ms), clear: (id) => w.clock.clearTimeout(id) },
    win: w.page, now: w.clock.now, ownGeneration: () => 1, onNewerKeys: (g) => void asked.push(g),
  });
  await feed.start();
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => i.id), [shareId], "open with the keys of generation 1");
  // Bea's keys are rotated on another device, and Ada's client seals the share again to generation 2 (as the server lists
  // it). This device still holds generation 1, so the seal does not open with its keys.
  w.server.shares.get(shareId).key_generation = 2;
  await feed.refresh();
  assert.deepEqual(asked, [2], "the feed asks for the keys of that generation");
  assert.deepEqual(feed.list().map((i) => [i.id, i.shared.refused]), [[shareId, undefined]], "the last good copy stays meanwhile, unmarked");
  assert.deepEqual(feed.health().waiting, [], "not refused, not waiting for the user");
  assert.deepEqual((await shared.list(await w.store.open(), w.scope)).map((r) => r.shareId), [shareId], "kept in the store");
  feed.stop();
});

test("a_tampered_grant_claiming_a_newer_generation_is_refused_after_the_fresh_read", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const client = w.clients[w.bea];
  const shareId = await w.share(item);
  /** @type {number[]} */
  const asked = [];
  const feed = createSharedFeed({
    api: sharingApi(w.server, w.bea), client, store: w.store, scope: w.scope, timers: { set: (fn, ms) => w.clock.setTimeout(fn, ms), clear: (id) => w.clock.clearTimeout(id) },
    win: w.page, now: w.clock.now, ownGeneration: () => 1, onNewerKeys: (g) => void asked.push(g),
  });
  await feed.start();
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => i.id), [shareId]);
  // The server claims a generation the account never had: the grant does not open with the keys of generation 1.
  w.server.shares.get(shareId).key_generation = 7;
  await feed.refresh();
  assert.deepEqual(asked, [7], "first the keys are read again");
  assert.deepEqual(feed.health().waiting, [], "waiting for that read, not yet refused");
  // The keys read from the server are still of generation 1: the claim is not true, and the share shows as one that does not open.
  await feed.reopen({ fresh: true });
  assert.deepEqual(feed.health().waiting.map((x) => [x.shareId, x.state, x.code]), [[shareId, "refused", "decrypt"]]);
  assert.deepEqual(feed.list().map((i) => [i.id, i.shared.refused]), [[shareId, "refused"]], "the last good copy stays, marked refused");
  assert.deepEqual((await shared.list(await w.store.open(), w.scope)).map((r) => r.shareId), [shareId], "and stays in the store");
  // The next rounds keep the warning, and ask for no more reads of the same claim while the open keys stay at generation 1.
  await feed.refresh();
  await feed.refresh();
  assert.deepEqual(asked, [7]);
  assert.deepEqual(feed.health().waiting.map((x) => x.state), ["refused"]);
  // A grant that opens again (the true generation) is shown again: the warning goes with it.
  w.server.shares.get(shareId).key_generation = 1;
  await feed.refresh();
  assert.deepEqual(feed.health().waiting, []);
  feed.stop();
});

test("mergedItems_routes_open_to_the_right_source_and_keeps_ids_apart", async () => {
  // The engine opens its own items and answers `not_found` for any other id, as the real one does.
  let ownLists = 0;
  const own = {
    list: () => (ownLists += 1, [{ id: "a".repeat(32), name: "Mine" }]),
    open: async (id) => {
      if (id !== "a".repeat(32)) throw Object.assign(new Error("not_found"), { code: "not_found" });
      return { from: "own", id };
    },
  };
  const feed = {
    list: () => [{ id: "b".repeat(32), name: "Shared", source: "shared" }, { id: "a".repeat(32), name: "Collides", source: "shared" }],
    // The feed opens only a share it holds (by its index, no list either).
    open: async (id) => {
      if (id !== "b".repeat(32)) throw Object.assign(new Error("not_found"), { code: "not_found" });
      return { from: "shared", id };
    },
  };
  const merged = mergedItems(own, feed);
  assert.deepEqual(merged.list().map((i) => i.name), ["Mine", "Shared"], "own first; a shared id that is an own id is left out");
  assert.deepEqual(await merged.open("b".repeat(32)), { from: "shared", id: "b".repeat(32) });
  assert.deepEqual(await merged.open("a".repeat(32)), { from: "own", id: "a".repeat(32) });
  await assert.rejects(merged.open("c".repeat(32)), (e) => /** @type {any} */ (e).code === "not_found", "the engine's answer for an id nobody has");
  // Opening reads no list: the engine is asked first (an own id wins), then the feed.
  ownLists = 0;
  for (let n = 0; n < 50; n += 1) await merged.open("b".repeat(32));
  assert.equal(ownLists, 0, "no list is built per open");
  // The merged view is given the engine's reading part only: it has no write to hand on.
  assert.deepEqual(Object.keys(merged).sort(), ["list", "open"]);
});

test("lock_and_forget_server_clear_the_feed", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const opened = await feed.open(shareId);
  assert.ok(w.clients[w.bea].handles.has(opened.handle));
  // A lock: every shared handle closes and the index is empty. The ciphertext stays for the next unlock.
  feed.stop();
  assert.deepEqual(feed.list(), []);
  assert.equal(w.clients[w.bea].opened.size, 0);
  assert.equal(w.clients[w.bea].handles.size, 0);
  assert.equal((await shared.list(await w.store.open(), w.scope)).length, 1);
  // Another account on the same browser, and the same account on another server, keep theirs.
  const db = await w.store.open();
  const elsewhere = { serverUrl: "https://other.example", accountId: w.bea };
  await shared.put(db, elsewhere, { shareId, grant: { kept: true }, row: null });
  await shared.setRecord(db, { serverUrl: SERVER, accountId: w.ada }, new Uint8Array([1, 2, 3]));
  await shared.setMeta(db, w.scope, { ...(await shared.meta(db, w.scope)), restoreEpoch: 2, rekeyEpoch: 2 });
  // Signing out clears the shares and the meta record but its restore epochs; the device's sealed record stays.
  await cache.clearAccount(db, w.bea);
  assert.deepEqual(await shared.list(db, w.scope), []);
  assert.ok((await shared.record(db, w.scope)) !== null);
  assert.deepEqual(await shared.meta(db, w.scope), { contactsRevMax: 0, restoreEpoch: 2, rekeyEpoch: 2, book: null, floors: {} });
  assert.deepEqual(await shared.list(db, elsewhere), [], "signing out is for the account on every server");
  await shared.put(db, w.scope, { shareId, grant: { kept: true }, row: null });
  await shared.put(db, elsewhere, { shareId, grant: { kept: true }, row: null });
  // "Forget this server" clears everything of the account on this server, the record too.
  const result = await forgetServer(db, SERVER, w.bea);
  assert.equal(result.removed.shared, 3, "the share, the meta record and the device record");
  assert.deepEqual(await shared.list(db, w.scope), []);
  assert.equal(await shared.record(db, w.scope), null);
  assert.equal((await shared.list(db, elsewhere)).length, 1, "another server's records stay");
  assert.ok((await shared.record(db, { serverUrl: SERVER, accountId: w.ada })) !== null, "another account's record stays");
});

test("a_share_that_opens_again_after_a_new_confirmation_is_kept_in_the_store_again", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const kept = async () => (await shared.list(await w.store.open(), w.scope)).map((r) => r.shareId);
  assert.deepEqual(await kept(), [shareId]);

  // Bea removes Ada from her contacts: the share waits, and leaves the list and the store.
  const env = { api: sharingApi(w.server, w.bea), client: w.clients[w.bea], store: w.store, scope: w.scope };
  await removeContact(env, w.ada);
  await feed.refresh();
  assert.deepEqual(feed.list(), []);
  assert.equal(feed.health().waiting[0]?.state, "unverified");
  assert.deepEqual(await kept(), []);

  // She compares the codes again and confirms Ada: the share opens, and is kept for the next unlock (offline too).
  await confirmContact(env, (await lookupContact(env, "ada@example.test")).pending);
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => i.id), [shareId]);
  assert.deepEqual(await kept(), [shareId]);
  feed.stop();
});

test("a_refusal_with_no_book_open_keeps_the_copy_and_the_round_goes_on", async () => {
  const w = await world();
  const item = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(item);
  const shareId = await w.share(item);
  const client = w.clients[w.bea];
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  const before = feed.health().lastRound;
  // The server forges the grant, and no book is open on the device (the core refuses to list one).
  Object.assign(w.server.shares.get(shareId), { grant_sig: b64u.encode(new Uint8Array(64)) });
  const list = client.vault.contacts_list;
  client.vault.contacts_list = () => {
    throw Object.assign(new Error("invalid_state"), { code: "invalid_state" });
  };
  w.clock.advance(1000);
  await feed.refresh();
  client.vault.contacts_list = list;
  assert.notEqual(feed.health().lastRound, before, "the round ran to its end");
  assert.deepEqual((await shared.list(await w.store.open(), w.scope)).map((r) => r.shareId), [shareId], "a removal cannot be judged: kept");
  feed.stop();
});

test("a_stop_or_a_removal_of_the_sharer_still_removes_a_kept_copy", async () => {
  const w = await world();
  const one = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  const two = hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
  w.write(one);
  w.write(two);
  const first = await w.share(one);
  const second = await w.share(two);
  const feed = w.makeFeed();
  await feed.start();
  await feed.refresh();
  // Ada's keys change on the server: both shares keep their last good copy, marked.
  w.server.account(w.ada).keys = keysOf(w.ada, 2);
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => [i.id, i.shared.refused]).sort(), [[first, "key_changed"], [second, "key_changed"]].sort());
  // Ada stops the first share (the server no longer lists it): it goes, kept copy and all.
  w.server.account(w.ada).keys = keysOf(w.ada, 1);
  await stopSharing(w.adaEnv, one, [first]);
  w.server.account(w.ada).keys = keysOf(w.ada, 2);
  await feed.refresh();
  assert.deepEqual(feed.list().map((i) => i.id), [second]);
  assert.deepEqual((await shared.list(await w.store.open(), w.scope)).map((r) => r.shareId), [second]);
  // Bea removes Ada from her contacts: the kept copy of the other share goes too.
  const env = { api: sharingApi(w.server, w.bea), client: w.clients[w.bea], store: w.store, scope: w.scope };
  await removeContact(env, w.ada);
  await feed.refresh();
  assert.deepEqual(feed.list(), []);
  assert.deepEqual(await shared.list(await w.store.open(), w.scope), []);
  feed.stop();
  assert.equal(w.clients[w.bea].opened.size, 0, "no share handle is left open");
});
