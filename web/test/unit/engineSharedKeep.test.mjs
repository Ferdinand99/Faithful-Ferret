// "Keep mine" and the resurrection of a shared item (spec Fase 1 § 4.4 "Re-key", § 8.9 "Writes of the sharer"): the
// local version of an item the user shares (or shared) is never written again under the item key it had, which a
// former recipient may hold. With the engine's `freshKey` seam it is sealed under a fresh item key; while the user keys
// are not open the choice is held (nothing is written, and nothing waits in the outbox) and made once they are.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64u, hex16 } from "../../src/b64.mjs";
import { outbox } from "../../src/store/outbox.mjs";
import { scope } from "./idbHelpers.mjs";
import { createFakeClient, currentRev, Model, settle, syncDevice, until } from "./syncHelpers.mjs";

const ID_A = "11".repeat(16);
const body = (name) => ({ item_type: "login", name, fields: [{ id: "username", label: "User", kind: "text", value: "ada" }] });
const setRow = (model, client, id, rev, content) => model.set(id, { rev, ...client.wireRow(id, rev, content) });
const setTomb = (model, client, id, rev) => model.set(id, { rev, deleted: true, tomb: client.wireTomb(id, rev) });
const itemOf = (d, id = ID_A) => d.engine.list().find((entry) => entry.id === id);

/**
 * The seam as the sync service gives it: `needed` says the item is shared, `seal` makes the row under a fresh item key
 * (the fake marks the body with `fresh`) or refuses while the keys are not open.
 */
function seam(client, { shared = [ID_A] } = {}) {
  const s = {
    ready: true,
    sealed: [],
    needed: async (id) => shared.includes(id),
    seal: async (id, rev, handle) => {
      if (!s.ready) throw Object.assign(new Error("user_keys_missing"), { code: "user_keys_missing" });
      s.sealed.push([id, rev]);
      const made = await client.vault.encrypt_item(hex16.decode(id), rev, { fresh: true }, handle);
      return { envelope: made.envelope, tag: made.tag };
    },
  };
  return s;
}

/** The body of the row the server holds for an item, as the core opens it. */
async function serverBody(d, id = ID_A) {
  const row = d.model.items.get(id);
  const handle = await d.client.vault.open_item(hex16.decode(id), row.rev, b64u.decode(row.blob), b64u.decode(row.tag));
  try {
    return d.client.vault.handles.get(handle).body;
  } finally {
    await d.client.vault.close_item(handle);
  }
}

/** Every body this device sent for an item, as the core opens them. */
async function sentBodies(d, id = ID_A) {
  const out = [];
  for (const put of d.api.puts.filter((p) => p.id === id)) {
    const sent = JSON.parse(put.text);
    if (!sent.blob) continue;
    const handle = await d.client.vault.open_item(hex16.decode(id), sent.base_rev + 1, b64u.decode(sent.blob), b64u.decode(sent.tag));
    out.push(d.client.vault.handles.get(handle).body);
    await d.client.vault.close_item(handle);
  }
  return out;
}

/** A conflict on a shared item: the server has revision 2 (`theirs`, or a tombstone), this device wrote from revision 1. */
async function conflictWorld({ deletedThere = false, shared } = {}) {
  const model = new Model();
  const client = createFakeClient();
  setRow(model, client, ID_A, 1, body("Original"));
  const keys = seam(client, shared ? { shared } : {});
  const d = await syncDevice({ model, client, freshKey: keys });
  await d.engine.start();
  if (deletedThere) setTomb(model, client, ID_A, 2);
  else setRow(model, client, ID_A, 2, body("Server name"));
  await d.engine.update(ID_A, { name: "Local name" }, currentRev(d.engine, ID_A));
  await until(() => itemOf(d)?.conflict === true, "the conflict");
  await settle(10);
  return { d, keys };
}

test("keep_mine_of_a_shared_item_is_written_under_a_fresh_item_key", async () => {
  const { d, keys } = await conflictWorld();
  await d.engine.resolve(ID_A, "mine");
  await until(() => d.model.items.get(ID_A).rev === 3, "revision 3 on the server");
  assert.deepEqual(keys.sealed, [[ID_A, 3]], "sealed at the server's revision + 1 through the seam");
  const kept = await serverBody(d);
  assert.equal(kept.name, "Local name");
  assert.equal(kept.fresh, true, "under a fresh item key");
  // Nothing of the item was ever sent under its old key after the choice: the only other write is the refused one.
  const sent = await sentBodies(d);
  assert.deepEqual(sent.map((b) => b.fresh === true), [false, true]);
  await until(() => itemOf(d)?.conflict === false && itemOf(d).pending === false, "the conflict is over");
  d.engine.stop();
});

test("keep_mine_over_a_deleted_shared_item_resurrects_under_a_fresh_item_key", async () => {
  const { d, keys } = await conflictWorld({ deletedThere: true });
  await d.engine.resolve(ID_A, "mine");
  await until(() => d.model.items.get(ID_A).deleted === false, "back on the server");
  const last = JSON.parse(d.model.writes.at(-1).body);
  assert.deepEqual([last.base_rev, last.resurrect], [2, true]);
  assert.equal((await serverBody(d)).fresh, true);
  assert.deepEqual(keys.sealed, [[ID_A, 3]]);
  d.engine.stop();
});

test("while_the_user_keys_are_not_open_the_choice_is_held_and_made_once_they_are", async () => {
  const { d, keys } = await conflictWorld();
  keys.ready = false;
  const writes = d.model.writes.length;
  await assert.rejects(d.engine.resolve(ID_A, "mine"), (e) => e.code === "sharing_keys");
  await settle(20);
  assert.equal(d.model.writes.length, writes, "nothing is written");
  assert.equal(itemOf(d).conflict, true, "the conflict stays");
  const waiting = await outbox.all(d.store.database.store, scope());
  assert.equal(waiting.length, 1, "only the refused draft is in the outbox");
  assert.notEqual(waiting[0].baseRev, 2, "and no write on top of the server's revision waits there");
  assert.deepEqual(d.engine.heldChoices(), [ID_A]);
  // The keys open: the held choice is made, under a fresh item key.
  keys.ready = true;
  assert.deepEqual(await d.engine.retryHeld(), [ID_A]);
  await until(() => d.model.items.get(ID_A).rev === 3, "revision 3");
  assert.equal((await serverBody(d)).fresh, true);
  assert.deepEqual(d.engine.heldChoices(), []);
  d.engine.stop();
});

test("damaged_and_quarantined_keep_mine_of_a_shared_item_take_a_fresh_item_key", async () => {
  for (const kind of ["damaged", "quarantined"]) {
    const model = new Model();
    const client = createFakeClient();
    setRow(model, client, ID_A, 1, body("Kept"));
    const keys = seam(client);
    const d = await syncDevice({ model, client, freshKey: keys });
    await d.engine.start();
    if (kind === "damaged") model.set(ID_A, { rev: 2, blob: b64u.encode(new Uint8Array(40).fill(9)), tag: b64u.encode(new Uint8Array(32).fill(8)) });
    else model.set(ID_A, { rev: 2, deleted: true, tomb: b64u.encode(new Uint8Array(40).fill(1)) });
    await d.engine.syncNow();
    assert.equal(itemOf(d)[kind], true, kind);
    await d.engine.keepMine(ID_A);
    await until(() => d.model.items.get(ID_A).rev === 3 && !d.model.items.get(ID_A).deleted, `${kind}: written`);
    assert.equal((await serverBody(d)).fresh, true, kind);
    assert.deepEqual(keys.sealed, [[ID_A, 3]], kind);
    d.engine.stop();
  }
});

test("restore_from_the_trash_of_a_shared_item_takes_a_fresh_item_key", async () => {
  const model = new Model();
  const client = createFakeClient();
  setRow(model, client, ID_A, 2, body("Trashed"));
  const keys = seam(client);
  const d = await syncDevice({ model, client, freshKey: keys });
  await d.engine.start();
  setTomb(model, client, ID_A, 3);
  await d.engine.syncNow();
  await d.engine.restoreFromTrash(ID_A);
  await until(() => d.model.items.get(ID_A).deleted === false, "back on the server");
  assert.equal((await serverBody(d)).fresh, true);
  assert.deepEqual(keys.sealed, [[ID_A, 4]]);
  d.engine.stop();
});

test("an_item_that_is_not_shared_keeps_its_item_key", async () => {
  const { d, keys } = await conflictWorld({ shared: [] });
  await d.engine.resolve(ID_A, "mine");
  await until(() => d.model.items.get(ID_A).rev === 3, "revision 3");
  assert.deepEqual(keys.sealed, [], "the seam was not used");
  assert.equal((await serverBody(d)).fresh, undefined);
  d.engine.stop();
});
