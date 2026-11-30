// The user keys after every unlock (spec Fase 1 § 4.5 "When they are made", "Opening them", "Rotation"): read them,
// make them once (two tabs: one 201, one 409, the same code), never make keys over a suspicious 404, rotate forward
// after an accepted restore, and a rotation at the next generation.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError, createApi } from "../../src/api.mjs";
import { b64u } from "../../src/b64.mjs";
import { ensureUserKeys, openUserKeys, readUserKeys, rotateUserKeys } from "../../src/flows/userKeys.mjs";
import { shared } from "../../src/store/shared.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { fakeSharingClient, SERVER, SharingServer, sharingApi, storeService } from "./sharingHelpers.mjs";

/** One account, and a device (a tab) of it with its record open. */
function device(server, accountId, stored = null, epoch = 0) {
  const client = fakeSharingClient({ accountId });
  client.vault.sharing_record_open(stored, epoch);
  let saved = 0;
  return { client, api: sharingApi(server, accountId), record: { save: async () => void (saved += 1) }, saved: () => saved };
}

const puts = (server) => server.log.filter(([, method, path]) => method === "PUT" && path === "/api/sharing/keys/self").length;

test("two_tabs_create_the_user_keys_once", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const one = device(server, ada);
  const two = device(server, ada);
  const [a, b] = await Promise.all([ensureUserKeys(one), ensureUserKeys(two)]);
  // Both found no keys and both uploaded: the server took one (201) and refused the other (409), which read the
  // winner's keys again and pinned those.
  assert.equal(puts(server), 2);
  assert.equal(a.code, b.code, "the same code in both tabs");
  assert.equal(server.account(ada).keys.key_generation, 1);
  assert.equal(one.client.record().ownPin.sign_public, two.client.record().ownPin.sign_public);
  assert.equal(one.client.record().ownPin.sign_public, server.account(ada).keys.sign_public);
  assert.ok(one.saved() >= 1 && two.saved() >= 1, "each tab stored its record");
  // The next unlock opens them and uploads nothing.
  const three = device(server, ada, one.client.vault.sharing_record_seal());
  assert.deepEqual(await ensureUserKeys(three), { code: a.code, offline: false, keyGeneration: 1 });
  assert.equal(puts(server), 2);
});

test("a_suspicious_404_makes_no_keys_and_an_accepted_restore_rotates_forward", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const first = device(server, ada);
  const { code } = await ensureUserKeys(first);
  const stored = first.client.vault.sharing_record_seal();
  // The server "lost" the keys inside the same restore epoch: an attack or a denial. Nothing is made.
  const kept = server.account(ada).keys;
  server.account(ada).keys = null;
  const again = device(server, ada, stored, 0);
  await assert.rejects(ensureUserKeys(again), (e) => e.code === "user_keys_older");
  assert.equal(puts(server), 1, "no new keys over the 404");
  assert.equal(server.account(ada).keys, null);
  // Older keys in the same epoch are refused the same way.
  server.account(ada).keys = { ...kept, key_generation: 1, sign_public: kept.seal_public };
  await assert.rejects(ensureUserKeys(device(server, ada, stored, 0)), (e) => e.code === "user_keys_older");
  assert.equal(puts(server), 1);
  // After a restore the user accepted (epoch 1), the 404 is a reason to rotate forward, above the pin.
  server.account(ada).keys = null;
  const restored = device(server, ada, stored, 1);
  const next = await ensureUserKeys(restored);
  assert.equal(server.account(ada).keys.key_generation, 2);
  assert.notEqual(next.code, code, "a new code: her contacts compare again");
});

test("rotation_makes_the_next_generation_and_a_lost_race_pins_the_winner", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const one = device(server, ada);
  await ensureUserKeys(one);
  const two = device(server, ada, one.client.vault.sharing_record_seal());
  await ensureUserKeys(two);
  const rotated = await rotateUserKeys(one);
  assert.equal(server.account(ada).keys.key_generation, 2);
  // The other device rotates at the same generation and loses: it pins the keys the server holds.
  const lost = await rotateUserKeys(two);
  assert.equal(lost.code, rotated.code);
  assert.equal(two.client.record().ownPin.key_generation, 2);
  assert.equal(await readUserKeys(two).then((k) => k.key_generation), 2);
});

test("the_upload_takes_an_empty_201_and_refuses_another_body", async () => {
  const answers = [];
  const fetchImpl = async () => answers.shift();
  const api = createApi({ fetchImpl });
  const nonce = new Uint8Array(32).fill(1);
  const proof = new Uint8Array(64).fill(2);
  answers.push(new Response(null, { status: 201 }));
  assert.equal(await api.sendSigned("PUT", "/api/sharing/keys/self", new Uint8Array([123, 125]), { nonce, proof }, { empty: true }), null);
  answers.push(new Response("", { status: 200 }));
  assert.equal(await api.put("/api/sharing/row-sig", "{}", { empty: true }), null);
  // Without `empty`, or with a body, a success that is not JSON is a proxy page.
  answers.push(new Response(null, { status: 201 }));
  await assert.rejects(api.sendSigned("PUT", "/api/sharing/keys/self", new Uint8Array([1]), { nonce, proof }), (e) => e instanceof ApiError && e.code === "bad_response");
  answers.push(new Response("<html>", { status: 200, headers: { "content-type": "text/html" } }));
  await assert.rejects(api.put("/api/sharing/row-sig", "{}", { empty: true }), (e) => e instanceof ApiError && e.code === "bad_response");
});

test("the_keys_open_offline_from_the_copy_the_device_kept_and_nothing_is_made_from_it", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const store = storeService(await freshStore());
  const scope = { serverUrl: SERVER, accountId: ada };
  const one = { ...device(server, ada), store, scope };
  const { code } = await ensureUserKeys(one);
  const kept = (await shared.meta(await store.open(), scope)).ownKeys;
  assert.equal(kept?.sign_public, server.account(ada).keys.sign_public, "the keys the device made are kept");
  // The next unlock without a network: the kept copy opens, on both paths, and nothing goes up.
  server.offline = true;
  const sealed = one.client.vault.sharing_record_seal();
  assert.deepEqual(await ensureUserKeys({ ...device(server, ada, sealed), store, scope }), { code, offline: true, keyGeneration: 1 });
  assert.deepEqual(await openUserKeys({ ...device(server, ada, sealed), store, scope }), { code, offline: true, keyGeneration: 1 });
  assert.equal(puts(server), 1);
  // Without a kept copy an offline unlock opens nothing.
  const bare = { ...device(server, ada, sealed), store: storeService(await freshStore()), scope };
  await assert.rejects(openUserKeys(bare), (e) => e instanceof ApiError && e.status === 0);
});

test("the_read_only_path_makes_no_keys", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  // No keys on the server, and none pinned: the extension's path refuses and uploads nothing.
  await assert.rejects(openUserKeys(device(server, ada)), (e) => e.code === "no_sharing_keys");
  assert.equal(puts(server), 0);
  // Keys made elsewhere open on it.
  const { code } = await ensureUserKeys(device(server, ada));
  assert.deepEqual(await openUserKeys(device(server, ada)), { code, offline: false, keyGeneration: 1 });
  assert.equal(puts(server), 1);
});

test("a_set_the_pin_refuses_never_replaces_the_kept_copy", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const store = storeService(await freshStore());
  const scope = { serverUrl: SERVER, accountId: ada };
  const one = { ...device(server, ada), store, scope };
  await ensureUserKeys(one);
  const good = (await shared.meta(await store.open(), scope)).ownKeys;
  assert.equal(good?.key_generation, 1);
  // The server shows other keys at the same generation once (a rollback or a swap): refused, and the copy stays.
  const sealed = one.client.vault.sharing_record_seal();
  server.account(ada).keys = { ...server.account(ada).keys, sign_public: b64u.encode(new Uint8Array(32).fill(9)) };
  await assert.rejects(openUserKeys({ ...device(server, ada, sealed), store, scope }), (e) => /** @type {any} */ (e).code === "user_keys_older");
  assert.deepEqual((await shared.meta(await store.open(), scope)).ownKeys, good, "the last good copy is kept");
  // The answer says where the keys came from.
  server.account(ada).keys = { key_generation: good.key_generation, sign_public: good.sign_public, seal_public: good.seal_public, self_sig: good.self_sig };
  assert.equal((await openUserKeys({ ...device(server, ada, sealed), store, scope })).offline, false);
  server.offline = true;
  const offline = await openUserKeys({ ...device(server, ada, sealed), store, scope });
  assert.equal(offline.offline, true);
  assert.equal(offline.keyGeneration, 1);
});
