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
    /** The `why` of each seal: `held` is the server's row the device holds (its revision, envelope and tag). */
    whys: [],
    asked: [],
    /** A code the seal refuses with (for revision `refuseAt` only, when that is set). */
    failWith: null,
    refuseAt: null,
    // As the web vault's seam: every resurrection, and the items it knows are shared.
    needed: async (id, why) => {
      s.asked.push([id, why?.resurrect === true]);
      return why?.resurrect === true || shared.includes(id);
    },
    seal: async (id, rev, handle, why) => {
      s.whys.push(why);
      if (!s.ready) throw Object.assign(new Error("user_keys_missing"), { code: "user_keys_missing" });
      if (s.failWith !== null && (s.refuseAt === null || s.refuseAt === rev)) throw Object.assign(new Error(s.failWith), { code: s.failWith });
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

test("every_resurrection_asks_the_seam_as_one_also_for_an_item_no_list_names", async () => {
  // Restore from the trash and "Keep mine" over a tombstone: the server lists no deleted item as shared, so a list of shared
  // items cannot say no; the seam is asked as for a resurrection and seals under a fresh item key.
  const { d, keys } = await conflictWorld({ deletedThere: true, shared: [] });
  await d.engine.resolve(ID_A, "mine");
  await until(() => d.model.items.get(ID_A).deleted === false, "back on the server");
  assert.deepEqual(keys.asked, [[ID_A, true]]);
  assert.equal((await serverBody(d)).fresh, true);
  d.engine.stop();

  const model = new Model();
  const client = createFakeClient();
  setRow(model, client, ID_A, 2, body("Trashed"));
  const seam2 = seam(client, { shared: [] });
  const e = await syncDevice({ model, client, freshKey: seam2 });
  await e.engine.start();
  setTomb(model, client, ID_A, 3);
  await e.engine.syncNow();
  await e.engine.restoreFromTrash(ID_A);
  await until(() => e.model.items.get(ID_A).deleted === false, "restored");
  assert.deepEqual(seam2.asked, [[ID_A, true]]);
  assert.equal((await serverBody(e)).fresh, true);
  e.engine.stop();

  // A "Keep mine" on a live row is no resurrection: an item that is not shared keeps its key.
  const { d: live, keys: liveKeys } = await conflictWorld({ shared: [] });
  await live.engine.resolve(ID_A, "mine");
  await until(() => live.model.items.get(ID_A).rev === 3, "revision 3");
  assert.deepEqual(liveKeys.asked, [[ID_A, false]]);
  assert.equal((await serverBody(live)).fresh, undefined);
  live.engine.stop();
});

test("a_seam_that_cannot_make_a_fresh_key_refuses_the_choice_and_holds_nothing", async () => {
  for (const code of ["sharing_web_vault", "invalid_state"]) {
    const { d, keys } = await conflictWorld();
    keys.failWith = code;
    const writes = d.model.writes.length;
    await assert.rejects(d.engine.resolve(ID_A, "mine"), (e) => e.code === code, code);
    await settle(20);
    assert.equal(d.model.writes.length, writes, `${code}: nothing is written`);
    assert.deepEqual(d.engine.heldChoices(), [], `${code}: and nothing is held silently`);
    assert.equal(itemOf(d).conflict, true);
    d.engine.stop();
  }
});

test("an_item_written_again_after_its_tombstone_was_purged_goes_through_the_seam", async () => {
  // An item the core will not copy (a passkey) is written again under its own id at revision 1, as a resurrection.
  const run = async (refuse) => {
    const model = new Model();
    const client = createFakeClient();
    const keys = seam(client, { shared: [] });
    if (refuse) {
      keys.failWith = "sharing_web_vault";
      keys.refuseAt = 1;
    }
    const d = await syncDevice({ model, client, freshKey: keys });
    await d.engine.start();
    const id = await d.engine.create({ item_type: "login", name: "with a passkey", passkey: { rp: "example.test" } });
    await until(() => d.model.items.get(id)?.rev === 1);
    await d.engine.syncNow();
    await d.engine.remove(id);
    await until(() => d.model.items.get(id)?.rev === 2);
    await d.engine.syncNow();
    d.model.pinCheckpoint();
    d.model.items.delete(id);
    d.model.minValidSince = 2;
    await d.engine.restoreFromTrash(id);
    return { d, keys, id };
  };
  const ok = await run(false);
  await until(() => ok.d.model.items.get(ok.id)?.rev === 1, "the item is back under its id");
  assert.deepEqual(ok.keys.sealed.map(([, rev]) => rev), [3, 1], "the restore and the write again, both through the seam");
  assert.equal((await serverBody(ok.d, ok.id)).fresh, true);
  ok.d.engine.stop();
  // A seam that cannot make the write at revision 1: the refusal stands as a conflict, and nothing goes up.
  const no = await run(true);
  await until(() => no.d.engine.list().find((i) => i.id === no.id)?.conflict === true, "a conflict");
  assert.equal(no.d.model.items.has(no.id), false, "nothing was written under the old key");
  no.d.engine.stop();
});

test("keep_mine_hands_the_seam_the_server_row_the_device_holds_and_a_resurrection_none", async () => {
  const { d, keys } = await conflictWorld();
  await d.engine.resolve(ID_A, "mine");
  await until(() => d.model.items.get(ID_A).rev === 3, "revision 3 on the server");
  const held = keys.whys.at(-1).held;
  // The server's revision 2, as this device holds it: its sealed body, so the seam can tell which shares are the current ones.
  assert.equal(held.rev, 2);
  const server = await (async () => {
    const h = await d.client.vault.open_item(hex16.decode(ID_A), held.rev, held.envelope, held.tag);
    try {
      return d.client.vault.handles.get(h).body;
    } finally {
      await d.client.vault.close_item(h);
    }
  })();
  assert.equal(server.name, "Server name");
  d.engine.stop();
  // A Keep mine over a deletion brings the item back: the deletion ended its shares, and no row is handed over.
  const gone = await conflictWorld({ deletedThere: true });
  await gone.d.engine.resolve(ID_A, "mine");
  await until(() => gone.d.model.items.get(ID_A).deleted === false, "back on the server");
  assert.equal(gone.keys.whys.at(-1).held, undefined);
  gone.d.engine.stop();
});

test("keep_mine_of_a_damaged_row_hands_the_seam_the_last_good_row", async () => {
  const model = new Model();
  const client = createFakeClient();
  setRow(model, client, ID_A, 1, body("Kept"));
  const keys = seam(client);
  const d = await syncDevice({ model, client, freshKey: keys });
  await d.engine.start();
  model.set(ID_A, { rev: 2, blob: b64u.encode(new Uint8Array(40).fill(9)), tag: b64u.encode(new Uint8Array(32).fill(8)) });
  await d.engine.syncNow();
  await d.engine.keepMine(ID_A);
  await until(() => d.model.items.get(ID_A).rev === 3, "written");
  assert.equal(keys.whys.at(-1).held.rev, 1, "the last row of the server this device could open");
  d.engine.stop();
});
