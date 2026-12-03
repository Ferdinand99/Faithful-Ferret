// The sync service and sharing: the feed runs beside the engine and stops with it, the user keys are made or opened
// after every unlock and tried again (with a growing wait) when the unlock had no network, and the sharer's side runs
// once they are open. Keys the server shows that this device's pin refuses are never tried again.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../../src/api.mjs";
import { b64u, hex16 } from "../../src/b64.mjs";
import { shared } from "../../src/store/shared.mjs";
import syncService from "../../src/services/sync.service.mjs";
import { ACCOUNT, SERVER, VAULT } from "./idbHelpers.mjs";
import { codeOf, fakeSharingClient, keysOf, SharingServer, sharingApi } from "./sharingHelpers.mjs";
import { sharingData } from "../../src/views/sharedSource.mjs";
import { createSharedFeed } from "../../src/sync/shared.mjs";
import { createFakeApi, createFakeClient, createFakeStore, FakeLocks, Model, settle, until } from "./syncHelpers.mjs";
import { fakeClock } from "./vaultHelpers.mjs";

const scope = { accountId: ACCOUNT, vaultId: VAULT, vkEpoch: 1 };

/** A service whose crypto client has the sharing calls, over a model of the sync routes and one of the sharing routes. */
async function world({ wrapFeed = /** @type {((feed: any, options: any) => any) | null} */ (null) } = {}) {
  const server = new SharingServer();
  server.addAccount("ada@example.test", ACCOUNT);
  const share = sharingApi(server, ACCOUNT);
  const model = new Model();
  const sync = createFakeApi(model);
  const sharing = (/** @type {string} */ path) => path.startsWith("/api/sharing") || path === "/api/auth/challenge";
  let keyReads = 0; // every read of the own keys, also those the network refused
  /** The next reads of the own keys answer 429 with this Retry-After (seconds). */
  const throttle = { left: 0, seconds: 60 };
  const api = {
    get: async (path, options) => {
      if (path === "/api/sharing/keys/self") {
        keyReads += 1;
        if (throttle.left > 0) {
          throttle.left -= 1;
          throw new ApiError(429, "throttled", throttle.seconds);
        }
      }
      return sharing(path) ? share.get(path, options) : sync.get(path, options);
    },
    post: (path, body, options) => (sharing(path) ? share.post(path, body, options) : sync.post(path, body, options)),
    put: (path, body, options) => (sharing(path) ? share.put(path, body, options) : sync.put(path, body, options)),
    sendSigned: share.sendSigned,
  };
  const engineClient = createFakeClient();
  const keysClient = fakeSharingClient({ accountId: ACCOUNT });
  /** The binding's re-key, over the engine's fake core: the row at the next revision, marked `fresh`. */
  const rekeys = [];
  /** The shares the next re-key cannot seal to (their recipient's key changed): the binding ends them. */
  const endNext = { ids: /** @type {string[]} */ ([]) };
  const rekey_item = async (handle, remaining, afterRestore) => {
    rekeys.push({ remaining, afterRestore });
    const open = engineClient.vault.handles.get(handle);
    const rev = engineClient.vault.calls.filter((c) => c[0] === "open_item").at(-1)[2] + 1;
    const made = await engineClient.vault.encrypt_item(hex16.decode(open.id), rev, { fresh: true }, handle);
    const ended = endNext.ids.map((id) => hex16.decode(id));
    endNext.ids = [];
    return { item: { rev, envelope: made.envelope, tag: made.tag }, ik_commit: new Uint8Array(32), row_sig: new Uint8Array(64), reseal: [], ended, unknown: [], book: null };
  };
  const clock = fakeClock();
  const store = await createFakeStore();
  const service = syncService.create({
    api, store, client: { vault: { ...keysClient.vault, ...engineClient.vault, rekey_item } }, serverUrl: SERVER, locks: new FakeLocks(), nav: { userAgent: "" }, timers: clock,
    ...(wrapFeed ? { createFeed: (/** @type {any} */ options) => wrapFeed(createSharedFeed(options), options) } : {}),
  });
  return { server, service, clock, keyReads: () => keyReads, keysClient, engineClient, model, rekeys, throttle, store, endNext };
}

/** Lets the service's work run: the feed's start, the keys, a round. */
const run = () => settle(400);

test("the_feed_starts_and_stops_with_the_engine_and_the_keys_open_after_the_unlock", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  assert.equal(w.service.sharedFeed(), null);
  assert.equal(w.service.sharing(), null);
  assert.equal(w.service.items(), null);
  await w.service.start(scope);
  await run();
  assert.ok(w.service.sharedFeed(), "a feed runs beside the engine");
  assert.match(w.service.sharing().keys.code, /^\d{5}( \d{5}){5}$/);
  assert.equal(w.server.account(ACCOUNT).keys.key_generation, 1, "the first keys were made and uploaded");
  assert.ok(w.server.log.some(([, method, path]) => method === "GET" && path === "/api/sharing/outgoing"), "the sharer's side ran");
  assert.deepEqual(Object.keys(w.service.items()).sort(), ["list", "open"]);
  w.service.stop();
  assert.equal(w.service.sharedFeed(), null, "and stops with it");
  assert.equal(w.service.items(), null);
});

test("an_unlock_without_the_network_tries_the_user_keys_again_and_then_keeps_the_sharer_side_up", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  w.server.offline = true;
  await w.service.start(scope);
  await run();
  assert.equal(w.service.sharing().keys.code, null);
  assert.equal(w.service.sharing().keys.error, "network");
  // The network is back: the next try (after its wait) opens them, and the sharer's side runs.
  w.server.offline = false;
  w.clock.advance(5_000);
  await run();
  assert.match(w.service.sharing().keys.code ?? "", /^\d{5}( \d{5}){5}$/);
  assert.ok(w.server.log.some(([, method, path]) => method === "GET" && path === "/api/sharing/outgoing"));
  w.service.stop();
});

test("the_tries_wait_longer_each_time_and_a_round_of_the_feed_tries_at_once", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  w.server.offline = true;
  await w.service.start(scope);
  await run();
  const first = w.keyReads();
  w.clock.advance(5_000);
  await run();
  assert.equal(w.keyReads(), first + 1, "a try after five seconds");
  w.clock.advance(5_000);
  await run();
  assert.equal(w.keyReads(), first + 1, "the next waits longer");
  w.clock.advance(5_000);
  await run();
  assert.equal(w.keyReads(), first + 2, "ten seconds");
  // A round of the feed that reaches the server tries at once.
  w.server.offline = false;
  await w.service.sharedFeed().refresh();
  await run();
  assert.ok(w.service.sharing().keys.code !== null);
  w.service.stop();
});

test("keys_the_pin_refuses_are_never_tried_again", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  await w.service.start(scope);
  await run();
  const code = w.service.sharing().keys.code;
  assert.ok(code);
  w.service.stop();
  // The next unlock: the server shows other keys at the pinned generation (an attack, or a denial).
  w.server.account(ACCOUNT).keys = keysOf(ACCOUNT, 1, "swapped");
  await w.service.start(scope);
  await run();
  assert.equal(w.service.sharing().keys.error, "user_keys_older");
  const reads = w.keyReads();
  w.clock.advance(600_000);
  await w.service.sharedFeed().refresh();
  await run();
  assert.equal(w.keyReads(), reads, "no new try, and no keys are made");
  assert.equal(w.server.log.filter(([, method, path]) => method === "PUT" && path === "/api/sharing/keys/self").length, 1);
  w.service.stop();
});

test("a_429_on_the_user_keys_waits_for_its_retry_after", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  w.throttle.left = 1;
  await w.service.start(scope);
  await run();
  assert.equal(w.service.sharing().keys.error, "throttled");
  const reads = w.keyReads();
  w.clock.advance(5_000);
  await run();
  await w.service.sharedFeed().refresh();
  await run();
  assert.equal(w.keyReads(), reads, "neither the five-second try nor a round of the feed goes before the server's wait");
  w.clock.advance(55_000);
  await run();
  assert.equal(w.keyReads(), reads + 1, "after sixty seconds");
  assert.ok(w.service.sharing().keys.code !== null);
});

test("keep_mine_of_a_shared_item_goes_through_the_real_seam", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  const ID = "11".repeat(16);
  const content = { item_type: "login", name: "Original", fields: [] };
  w.model.set(ID, { rev: 1, ...w.engineClient.wireRow(ID, 1, content) });
  // The outgoing list names the item: it is shared.
  w.server.sigs.set(`${ACCOUNT}.${ID}`, { rev: 1, ik_commit: b64u.encode(new Uint8Array(32).fill(1)), row_sig: b64u.encode(new Uint8Array(64).fill(2)) });
  const engine = await w.service.start(scope);
  await run();
  assert.ok(w.service.sharing().keys.code !== null);
  await until(() => engine.list().some((i) => i.id === ID), "the item");
  w.model.set(ID, { rev: 2, ...w.engineClient.wireRow(ID, 2, { ...content, name: "Server name" }) });
  await engine.update(ID, { name: "Local name" }, 1);
  await until(() => engine.list().find((i) => i.id === ID)?.conflict === true, "the conflict");
  const recordsBefore = w.keysClient.state.sealedRecords;
  await engine.resolve(ID, "mine");
  await until(() => w.model.items.get(ID).rev === 3, "revision 3");
  // The seam sealed the version at revision 2 in memory, opened it and re-keyed it to revision 3, and stored the record.
  assert.deepEqual(w.rekeys.map((r) => [r.remaining, r.afterRestore]), [[[], false]]);
  const row = w.model.items.get(ID);
  const handle = await w.engineClient.vault.open_item(hex16.decode(ID), 3, b64u.decode(row.blob), b64u.decode(row.tag));
  assert.equal(w.engineClient.vault.handles.get(handle).body.fresh, true, "under a fresh item key");
  assert.equal(w.engineClient.vault.handles.get(handle).body.name, "Local name");
  await w.engineClient.vault.close_item(handle);
  assert.ok(w.keysClient.state.sealedRecords > recordsBefore, "the record was stored after the re-key");
  assert.ok((await shared.record(await w.store.open(), { serverUrl: SERVER, accountId: ACCOUNT })) !== null);
});

test("replacing_the_sharing_keys_rekeys_every_share_and_the_pages_hear_of_it", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  await w.service.start(scope);
  await run();
  const before = w.service.sharing().keys.code;
  assert.match(before ?? "", /^\d{5}( \d{5}){5}$/);
  assert.deepEqual(w.service.outgoing(), [], "the outgoing list as the sharer's side read it");
  let heard = 0;
  const off = w.service.onSharing(() => {
    heard += 1;
  });
  const { code } = await w.service.sharing().rotate();
  await run();
  assert.equal(w.server.account(ACCOUNT).keys.key_generation, 2, "new keys at the next generation");
  assert.equal(w.service.sharing().keys.code, code);
  assert.ok(heard > 0, "the pages were told");
  assert.ok(w.server.log.filter(([, method, path]) => method === "GET" && path === "/api/sharing/outgoing").length >= 2, "the sharer's side ran again, with every share to re-key");
  off();
  w.service.stop();
  assert.equal(w.service.outgoing(), null);
});

test("a_share_a_rotation_ends_is_named_for_the_sharing_page", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  const ID = "22".repeat(16);
  const SHARE = "5e".repeat(16);
  const content = { item_type: "login", name: "Netflix", fields: [] };
  w.model.set(ID, { rev: 1, ...w.engineClient.wireRow(ID, 1, content) });
  // Ada's item is shared with Bea, and signed at revision 1.
  const bea = w.server.addAccount("bea@example.test");
  w.server.account(bea).keys = keysOf(bea, 1);
  const row = w.engineClient.wireRow(ID, 1, content);
  w.server.account(ACCOUNT).items.set(ID, { rev: 1, blob: row.blob, tag: row.tag });
  w.server.shares.set(SHARE, { id: SHARE, sharer: ACCOUNT, item: ID, recipient: bea, key_generation: 1, ik_seal: "A", grant_sig: "B", paused: false });
  w.server.sigs.set(`${ACCOUNT}.${ID}`, { rev: 1, ik_commit: b64u.encode(new Uint8Array(32)), row_sig: b64u.encode(new Uint8Array(64)) });
  const engine = await w.service.start(scope);
  await run();
  await until(() => engine.list().some((i) => i.id === ID), "the item");
  await until(() => (w.service.outgoing() ?? []).length === 1, "the outgoing list");
  assert.deepEqual(w.service.sharing().ended, []);

  // Ada replaces her keys; the re-key of the item cannot seal to Bea (her key changed), so her share ends.
  w.endNext.ids = [SHARE];
  const { ended } = await w.service.sharing().rotate();
  assert.deepEqual(ended, [{ shareId: SHARE, itemId: ID, email: "bea@example.test" }], "the rotation names the share it ended");
  assert.equal(w.server.shares.has(SHARE), false, "ended on the server in the re-key's request");
  assert.deepEqual(w.service.outgoing(), [], "it left the list of the user's shares");
  assert.deepEqual(w.service.sharing().ended.map((e) => e.email), ["bea@example.test"], "and is kept to be named");

  // The Sharing page's data names it, with the item's name, until it is dismissed.
  const data = sharingData({ sync: w.service, engine });
  assert.deepEqual(data.health().ended, [{ shareId: SHARE, email: "bea@example.test", name: "Netflix" }]);
  data.dismissEnded(SHARE);
  assert.deepEqual(data.health().ended, []);
});

test("keys_opened_offline_from_the_kept_copy_are_read_again_once_the_server_answers", async (t) => {
  const w = await world();
  t.after(() => w.service.stop());
  // Online: the keys are made, and the device keeps the copy the server took.
  await w.service.start(scope);
  await run();
  const first = w.service.sharing().keys.code;
  assert.match(first ?? "", /^\d{5}( \d{5}){5}$/);
  w.service.stop();
  w.keysClient.lock();
  // Another device rotates the keys meanwhile; this one unlocks without a network.
  const newer = keysOf(ACCOUNT, 2, "other-device");
  w.server.account(ACCOUNT).keys = newer;
  w.server.offline = true;
  await w.service.start(scope);
  await run();
  const offline = w.service.sharing().keys;
  assert.equal(offline.code, first, "opened from the kept copy");
  assert.equal(offline.offline, true, "and marked as such");
  // Nothing re-keys, signs or rotates with keys the server was not asked about.
  const outgoing = () => w.server.log.filter(([, method, path]) => method === "GET" && path === "/api/sharing/outgoing").length;
  const before = outgoing();
  await assert.rejects(w.service.sharing().rotate(), (e) => /** @type {any} */ (e).code === "sharing_keys");
  assert.deepEqual(await w.service.sharing().maintain(), []);
  // The first round that reaches the server reads them again: the newer generation is pinned and kept.
  w.server.offline = false;
  await w.service.sharedFeed().refresh();
  await run();
  const fresh = w.service.sharing().keys;
  assert.equal(fresh.offline, false);
  assert.equal(fresh.code, codeOf(ACCOUNT, newer));
  assert.equal(w.keysClient.record().ownPin.key_generation, 2, "the pin follows the server");
  assert.equal((await shared.meta(await w.store.open(), { serverUrl: SERVER, accountId: ACCOUNT })).ownKeys?.key_generation, 2, "the copy too");
  assert.ok(outgoing() > before, "the sharer's side runs once the keys are fresh");
  w.service.stop();
});

test("the_web_vault_keeps_a_newer_generation_grant_waiting_and_reads_the_keys_again", async (t) => {
  /** What the service gave the feed, and how the feed was asked to open its waiting shares. */
  const seen = { options: /** @type {any} */ (null), reopens: /** @type {any[]} */ ([]) };
  const w = await world({
    wrapFeed: (feed, options) => {
      seen.options = options;
      const reopen = feed.reopen;
      return Object.assign(feed, { reopen: (/** @type {any} */ how) => (seen.reopens.push(how ?? {}), reopen(how)) });
    },
  });
  t.after(() => w.service.stop());
  await w.service.start(scope);
  await run();
  assert.equal(typeof seen.options?.onNewerKeys, "function", "the feed is told where to ask for newer keys");
  assert.equal(seen.options.ownGeneration(), 1, "and which generation is open");
  assert.deepEqual(seen.reopens.at(-1), { fresh: true }, "keys the server answered open the waiting shares as fresh");
  // Another device rotated: a grant sealed to generation 2 asks for a fresh read, once while it runs.
  w.server.account(ACCOUNT).keys = keysOf(ACCOUNT, 2, "other-device");
  const reads = w.keyReads();
  seen.options.onNewerKeys(2);
  seen.options.onNewerKeys(2);
  await run();
  assert.equal(w.keyReads(), reads + 1, "one fresh read");
  assert.equal(seen.options.ownGeneration(), 2, "the newer keys are open");
  assert.deepEqual(seen.reopens.at(-1), { fresh: true });
  // A made-up generation is taken as one above the open one: a read, which brings nothing newer; a real rotation later still reads.
  seen.options.onNewerKeys(4_294_967_295);
  await run();
  assert.equal(w.keyReads(), reads + 2);
  assert.equal(seen.options.ownGeneration(), 2);
  w.server.account(ACCOUNT).keys = keysOf(ACCOUNT, 3, "third");
  seen.options.onNewerKeys(3);
  await run();
  assert.equal(w.keyReads(), reads + 3, "the made-up claim did not use up the read of the real rotation");
  assert.equal(seen.options.ownGeneration(), 3);
  // A claim at or below the open generation reads nothing.
  seen.options.onNewerKeys(3);
  assert.equal(w.keyReads(), reads + 3, "nothing to read for the open generation (no read was started)");
  // A read the network refuses is tried again at the next claim, and the open keys stay.
  w.server.offline = true;
  seen.options.onNewerKeys(4);
  await run();
  assert.equal(w.keyReads(), reads + 4);
  assert.equal(seen.options.ownGeneration(), 3, "the open keys stay while the server cannot be reached");
  w.server.offline = false;
  w.server.account(ACCOUNT).keys = keysOf(ACCOUNT, 4, "fourth");
  seen.options.onNewerKeys(4);
  await run();
  // The claim reads again, and so may the first round that reaches the server after the offline one (a reconnect).
  assert.ok(w.keyReads() >= reads + 5 && w.keyReads() <= reads + 6, "tried again");
  assert.equal(seen.options.ownGeneration(), 4);
  w.service.stop();
});
