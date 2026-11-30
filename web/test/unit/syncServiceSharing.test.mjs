// The sync service and sharing: the feed runs beside the engine and stops with it, the user keys are made or opened
// after every unlock and tried again (with a growing wait) when the unlock had no network, and the sharer's side runs
// once they are open. Keys the server shows that this device's pin refuses are never tried again.
import assert from "node:assert/strict";
import { test } from "node:test";
import syncService from "../../src/services/sync.service.mjs";
import { ACCOUNT, SERVER, VAULT } from "./idbHelpers.mjs";
import { fakeSharingClient, keysOf, SharingServer, sharingApi } from "./sharingHelpers.mjs";
import { createFakeApi, createFakeClient, createFakeStore, FakeLocks, Model, settle } from "./syncHelpers.mjs";
import { fakeClock } from "./vaultHelpers.mjs";

const scope = { accountId: ACCOUNT, vaultId: VAULT, vkEpoch: 1 };

/** A service whose crypto client has the sharing calls, over a model of the sync routes and one of the sharing routes. */
async function world() {
  const server = new SharingServer();
  server.addAccount("ada@example.test", ACCOUNT);
  const share = sharingApi(server, ACCOUNT);
  const sync = createFakeApi(new Model());
  const sharing = (/** @type {string} */ path) => path.startsWith("/api/sharing") || path === "/api/auth/challenge";
  let keyReads = 0; // every read of the own keys, also those the network refused
  const api = {
    get: (path, options) => {
      if (path === "/api/sharing/keys/self") keyReads += 1;
      return sharing(path) ? share.get(path, options) : sync.get(path, options);
    },
    post: (path, body, options) => (sharing(path) ? share.post(path, body, options) : sync.post(path, body, options)),
    put: (path, body, options) => (sharing(path) ? share.put(path, body, options) : sync.put(path, body, options)),
    sendSigned: share.sendSigned,
  };
  const engineClient = createFakeClient();
  const keysClient = fakeSharingClient({ accountId: ACCOUNT });
  const clock = fakeClock();
  const store = await createFakeStore();
  const service = syncService.create({
    api, store, client: { vault: { ...keysClient.vault, ...engineClient.vault } }, serverUrl: SERVER, locks: new FakeLocks(), nav: { userAgent: "" }, timers: clock,
  });
  return { server, service, clock, keyReads: () => keyReads, keysClient };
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
