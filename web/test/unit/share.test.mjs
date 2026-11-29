// The sharer's side (spec Fase 1 § 4.4 "Re-key", § 8.9 "Stopping a share, and re-keying", "Writes of the sharer",
// "Pause and resume"): a stop re-keys and reseals in one request, online only and never while the item has a change
// waiting; a recipient whose key changed ends with it; the sharer's client signs a newer row or re-keys it; a resume
// and a new share after a restore re-key first; and a record that is full refuses a new share.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../../src/api.mjs";
import { hex16 } from "../../src/b64.mjs";
import { confirmContact, lookupContact } from "../../src/flows/contacts.mjs";
import { maintainShares, outgoingShares, resumeShare, shareItem, stopSharing } from "../../src/flows/share.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { fakeOwn, keysOf, SERVER, sharingApi, storeService, twoAccounts } from "./sharingHelpers.mjs";

const LOGIN = { item_type: "login", name: "Netflix" };
const newItem = () => hex16.encode(crypto.getRandomValues(new Uint8Array(16)));

/** Ada shares; Bea and Cid receive (Ada confirmed both). */
async function world() {
  const t = await twoAccounts();
  const { server, ada, clients } = t;
  const cid = server.addAccount("cid@example.test");
  server.account(cid).keys = keysOf(cid, 1);
  server.account(cid).keysWrap = "B".repeat(139);
  const sharer = fakeOwn(clients[ada]);
  const api = sharingApi(server, ada);
  const env = { api, client: clients[ada], guard: sharer.guard, store: storeService(await freshStore()), scope: { serverUrl: SERVER, accountId: ada }, now: () => 1 };
  await confirmContact(env, (await lookupContact(env, "cid@example.test")).pending);
  const write = (item, body = LOGIN) => server.writeRow(ada, item, clients[ada].write(item, body));
  const share = async (item, to) => {
    const handle = clients[ada].openOwn(item);
    try {
      return (await shareItem(env, handle, item, { accountId: to, keys: server.account(to).keys })).shareId;
    } finally {
      clients[ada].vault.close_item(handle);
    }
  };
  const requests = (method, path) => server.log.filter(([who, m, p]) => who === ada && m === method && p === path).length;
  return { ...t, cid, sharer, env, write, share, requests };
}

test("stop_sharing_rekeys_and_reseals_in_one_request_and_is_online_only", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const toCid = await w.share(item, w.cid);
  const before = w.server.account(w.ada).items.get(item);
  const cidSeal = w.server.shares.get(toCid).ik_seal;

  // A change waiting in the outbox: "Sync first", and nothing is sent.
  w.sharer.pending.add(item);
  await assert.rejects(stopSharing(w.env, item, [toBea]), (e) => e.code === "sync_pending");
  w.sharer.pending.delete(item);
  // Offline: the request fails and nothing is written.
  w.server.offline = true;
  await assert.rejects(stopSharing(w.env, item, [toBea]), (e) => e instanceof ApiError && e.status === 0);
  w.server.offline = false;
  assert.equal(w.server.account(w.ada).items.get(item).rev, before.rev);
  assert.equal(w.requests("POST", "/api/sharing/stop"), 0);

  const result = await stopSharing(w.env, item, [toBea]);
  assert.deepEqual(result, { ended: [] });
  assert.equal(w.requests("POST", "/api/sharing/stop"), 1, "one request");
  assert.equal(w.server.shares.has(toBea), false, "Bea's share ended");
  const after = w.server.account(w.ada).items.get(item);
  assert.equal(after.rev, before.rev + 1, "the item was written under a new item key");
  assert.notEqual(after.blob, before.blob);
  assert.notEqual(w.server.shares.get(toCid).ik_seal, cidSeal, "Cid's share was sealed again in the same request");
  assert.equal(w.server.sigs.get(`${w.ada}.${item}`).rev, after.rev, "and the new row is signed");
  assert.ok(w.sharer.syncs() > 0, "the engine reads the new row");
  // A share that is not the item's is refused before anything is sent.
  await assert.rejects(stopSharing(w.env, item, [toBea]), (e) => e.code === "not_found");
});

test("a_stop_never_waits_for_a_recipient_whose_key_changed", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const toCid = await w.share(item, w.cid);
  // Cid's keys change; Ada has not compared the new code. Stopping Bea's share ends Cid's too, and says so.
  w.server.account(w.cid).keys = keysOf(w.cid, 2);
  const result = await stopSharing(w.env, item, [toBea]);
  assert.deepEqual(result.ended, [toCid]);
  assert.deepEqual([...w.server.shares.keys()].filter((id) => id === toBea || id === toCid), []);
});

test("the_sharers_client_signs_a_newer_row_and_re_keys_one_under_another_item_key", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  await w.share(item, w.bea);
  // An edit keeps the item key: the client signs the new row.
  w.write(item, { ...LOGIN, name: "Netflix (edited)" });
  let done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done, { signed: [item], rekeyed: [], skipped: [] });
  assert.equal(w.server.sigs.get(`${w.ada}.${item}`).rev, 2);
  // Nothing to do when the newest row is signed.
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done, { signed: [], rekeyed: [], skipped: [] });
  // An older client's "Keep mine" wrote a version under an item key from before a stop: never signed, re-keyed.
  w.server.writeRow(w.ada, item, w.clients[w.ada].writeUnderOldKey(item));
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done, { signed: [], rekeyed: [item], skipped: [] });
  assert.equal(w.server.sigs.get(`${w.ada}.${item}`).rev, 4);
  // The server marks an item `rekey_due` (a recipient's account was deleted): re-keyed, unless a change waits.
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  w.sharer.pending.add(item);
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done, { signed: [], rekeyed: [], skipped: [item] });
  w.sharer.pending.delete(item);
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.rekeyed, [item]);
  assert.equal(w.server.rekeyDue.size, 0);
  // A deleted item is never re-keyed.
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  done = await maintainShares({ ...w.env, own: { list: () => [] } });
  assert.deepEqual(done, { signed: [], rekeyed: [], skipped: [] });
});

test("after_a_restore_writes_resumes_and_new_shares_re_key_first", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const other = newItem();
  w.write(other);
  await w.share(other, w.cid);
  w.server.pauseAll();
  // The sharer's first write of an item with a paused share is a re-key, never a signature of the old item key.
  w.write(item, { ...LOGIN, name: "after the restore" });
  let done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.rekeyed, [item]);
  assert.deepEqual(done.signed, []);
  // The server allows a new share of an item whose other shares are paused: the client re-keys before it seals.
  const beforeNew = w.server.account(w.ada).items.get(other).rev;
  const toBeaOther = await w.share(other, w.bea);
  assert.equal(w.server.account(w.ada).items.get(other).rev, beforeNew + 1, "re-keyed first");
  assert.equal(w.server.sigs.get(`${w.ada}.${other}`).rev, beforeNew + 1, "the new share signs the re-keyed row");
  assert.equal(w.server.shares.get(toBeaOther).paused, false);
  // "Continue sharing": a re-key whose reseal holds the resumed share and every other active one.
  const rev = w.server.account(w.ada).items.get(item).rev;
  await resumeShare(w.env, toBea);
  assert.equal(w.server.shares.get(toBea).paused, false);
  assert.equal(w.server.account(w.ada).items.get(item).rev, rev + 1);
  assert.deepEqual((await outgoingShares(w.env)).filter((s) => s.paused).map((s) => s.itemId), [other]);
  await assert.rejects(resumeShare(w.env, toBea), (e) => e.code === "not_found", "not paused any more");
  // After the restore is accepted, every live item of the record is re-keyed once.
  done = await maintainShares({ ...w.env, own: w.sharer.own, afterRestore: [item, other] });
  assert.deepEqual(done.rekeyed.sort(), [item, other].sort());
});

test("a_full_sharing_record_refuses_a_new_share_and_sends_nothing", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  w.clients[w.ada].state.recordTooLarge = true;
  await assert.rejects(w.share(item, w.bea), (e) => e.code === "record_full");
  assert.equal(w.requests("POST", "/api/sharing/shares"), 0);
});
