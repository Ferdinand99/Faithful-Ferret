// The sharer's side (spec Fase 1 § 4.4 "Re-key", § 8.9 "Stopping a share, and re-keying", "Writes of the sharer",
// "Pause and resume"): a stop re-keys and reseals in one request, online only and never while the item has a change
// waiting; a recipient whose key changed ends with it; the sharer's client signs a newer row or re-keys it; a resume
// and a new share after a restore re-key first; and a record that is full refuses a new share.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../../src/api.mjs";
import { b64u, hex16 } from "../../src/b64.mjs";
import { confirmContact, lookupContact, putBook } from "../../src/flows/contacts.mjs";
import { maintainShares, outgoingShares, resumeShare, shareItem, stopSharing } from "../../src/flows/share.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { fakeOwn, keysOf, SERVER, sharingApi, storeService, twoAccounts } from "./sharingHelpers.mjs";

const LOGIN = { item_type: "login", name: "Netflix" };
const newItem = () => hex16.encode(crypto.getRandomValues(new Uint8Array(16)));
/** What a round of the sharer's side did. */
const acts = ({ signed, rekeyed, skipped }) => ({ signed, rekeyed, skipped });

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
  assert.deepEqual(result, { ended: [], unknown: [] });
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
  assert.deepEqual(acts(done), { signed: [item], rekeyed: [], skipped: [] });
  assert.equal(w.server.sigs.get(`${w.ada}.${item}`).rev, 2);
  // Nothing to do when the newest row is signed.
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [], skipped: [] });
  // An older client's "Keep mine" wrote a version under an item key from before a stop: never signed, re-keyed.
  w.server.writeRow(w.ada, item, w.clients[w.ada].writeUnderOldKey(item));
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [item], skipped: [] });
  assert.equal(w.server.sigs.get(`${w.ada}.${item}`).rev, 4);
  // The server marks an item `rekey_due` (a recipient's account was deleted): re-keyed, unless a change waits.
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  w.sharer.pending.add(item);
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [], skipped: [item] });
  w.sharer.pending.delete(item);
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.rekeyed, [item]);
  assert.equal(w.server.rekeyDue.size, 0);
  // A deleted item is never re-keyed.
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  done = await maintainShares({ ...w.env, own: { list: () => [] } });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [], skipped: [] });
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

test("a_row_under_a_fresh_key_of_this_device_is_resealed_to_the_active_shares_and_signed_without_them", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const seal = w.server.shares.get(toBea).ik_seal;
  // The seam sealed a kept version under a fresh item key, moving the item's shares in the book to it, and the engine wrote
  // it: the recipient's grant has the old key.
  const writeFresh = async () => {
    const handle = w.clients[w.ada].openOwn(item);
    const made = w.clients[w.ada].vault.rekey_item(handle, [], false, new Uint8Array(0));
    w.clients[w.ada].vault.close_item(handle);
    if (made.book) assert.ok(await putBook(w.env, made.book));
    w.server.writeRow(w.ada, item, { rev: made.item.rev, blob: b64u.encode(made.item.envelope), tag: b64u.encode(made.item.tag) });
  };
  await writeFresh();
  let done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [item], skipped: [] }, "re-keyed, so the share gets the key");
  assert.notEqual(w.server.shares.get(toBea).ik_seal, seal);
  assert.deepEqual(done.items, [item]);
  // With no share left, a fresh row is only signed.
  await stopSharing(w.env, item, [toBea]);
  await writeFresh();
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [item], rekeyed: [], skipped: [] });
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [], skipped: [] }, "and then left alone");
});

test("a_background_re_key_names_the_shares_it_ended", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  await w.share(item, w.bea);
  const toCid = await w.share(item, w.cid);
  w.server.account(w.cid).keys = keysOf(w.cid, 2);
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  const done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.rekeyed, [item]);
  assert.deepEqual(done.ended, [toCid], "her key changed: the share ended, and the page can say so");
  assert.equal(w.server.shares.has(toCid), false);
});

test("a_record_that_is_full_goes_back_to_what_was_stored", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const stored = w.clients[w.ada].vault.sharing_record_seal();
  const env = { ...w.env, record: { save: async () => {}, reload: async () => void w.clients[w.ada].vault.sharing_record_open(stored, 0) } };
  w.clients[w.ada].state.recordTooLarge = true;
  const handle = w.clients[w.ada].openOwn(item);
  await assert.rejects(shareItem(env, handle, item, { accountId: w.bea, keys: w.server.account(w.bea).keys }), (e) => e.code === "record_full");
  assert.equal(w.clients[w.ada].record().items[item], undefined, "the item the seal noted is gone again");
  w.clients[w.ada].state.recordTooLarge = false;
  assert.ok(w.clients[w.ada].vault.sharing_record_seal().length > 0, "the record seals again");
});

/** The requests of an account in order, as `METHOD path`. */
const order = (w) => w.server.log.filter(([who]) => who === w.ada).map(([, m, p]) => `${m} ${p.replace(/[0-9a-f]{32}/g, ":id")}`);

test("a_share_goes_into_the_contact_book_before_it_is_made_and_a_stop_takes_it_out_first", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const bookBefore = w.server.account(w.ada).book.rev;
  const toBea = await w.share(item, w.bea);
  const sent = order(w);
  assert.ok(sent.lastIndexOf("PUT /api/sharing/contacts") < sent.lastIndexOf("POST /api/sharing/shares"), "the book goes up first");
  assert.equal(w.server.account(w.ada).book.rev, bookBefore + 1);
  assert.ok(w.clients[w.ada].bookShares()[toBea], "the book holds the share");
  // A stop: the book without the share goes up before the stop is sent.
  w.server.log.length = 0;
  await stopSharing(w.env, item, [toBea]);
  const stopped = order(w);
  assert.ok(stopped.indexOf("PUT /api/sharing/contacts") < stopped.indexOf("POST /api/sharing/stop"), "the book goes up before the stop");
  assert.equal(w.clients[w.ada].bookShares()[toBea], undefined);
});

test("a_share_the_server_lists_that_the_user_never_made_is_never_sealed_to_and_is_named", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  // The server makes up a share of the item to Cid (a confirmed contact of Ada's) and marks the item for a re-key.
  const fake = "fa".repeat(16);
  w.server.shares.set(fake, { id: fake, sharer: w.ada, item, recipient: w.cid, key_generation: 1, ik_seal: "A", grant_sig: "B", paused: false });
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  const named = [];
  const done = await maintainShares({ ...w.env, own: w.sharer.own, noteUnknown: (list) => named.push(...list) });
  assert.deepEqual(done.rekeyed, [item]);
  assert.deepEqual(done.unknown, [fake]);
  assert.deepEqual(named.map((s) => [s.shareId, s.recipient.email]), [[fake, "cid@example.test"]], "named for the Sharing page");
  assert.equal(w.server.shares.has(fake), false, "ended in the same request");
  assert.ok(w.server.shares.has(toBea), "the user's own share stays, sealed again");
  const rekey = w.clients[w.ada].state.rekeys.at(-1);
  assert.deepEqual(rekey.unknown, [fake], "the binding was given the made-up share and sealed nothing to it");
});

test("a_resurrection_takes_the_items_shares_out_of_the_book", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  // The seam's re-key of a version that brings the deleted item back keeps nothing of the item's shares in the book.
  const handle = w.clients[w.ada].openOwn(item);
  const made = w.clients[w.ada].vault.rekey_item(handle, [], false, hex16.decode(item));
  assert.ok(made.book, "the book without the item's shares is staged");
  w.clients[w.ada].vault.contacts_commit(made.book.rev);
  assert.equal(w.clients[w.ada].bookShares()[toBea], undefined);
  // A re-key of this device alone (a kept version of a live item) leaves the book as it is.
  assert.equal(w.clients[w.ada].vault.rekey_item(handle, [], false, null).book, null);
});

test("a_row_under_an_older_item_key_is_re_keyed_before_it_is_shared", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  await w.share(item, w.bea);
  const seal = w.clients[w.ada].vault.share_seal;
  let refused = 0;
  w.clients[w.ada].vault.share_seal = (...args) => {
    if (refused === 0) {
      refused += 1;
      throw Object.assign(new Error("shared_row_invalid"), { code: "shared_row_invalid" });
    }
    return seal(...args);
  };
  const stopsBefore = w.requests("POST", "/api/sharing/stop");
  await w.share(item, w.cid);
  assert.equal(w.requests("POST", "/api/sharing/stop"), stopsBefore + 1, "a re-key first");
});

test("a_write_refused_under_the_current_keys_reads_them_again_and_goes_once_more", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  let reads = 0;
  // The fake binding moves its own copy of the item on at a re-key; the engine still holds the server's row after a refusal.
  const held = { ...w.clients[w.ada].own.get(item) };
  const env = {
    ...w.env,
    keysAgain: async () => {
      reads += 1;
      if (reads === 1) w.clients[w.ada].own.set(item, held);
    },
  };
  w.server.refuseNext = { route: "POST /api/sharing/stop", status: 422, error: "grant_invalid" };
  await stopSharing(env, item, [toBea]);
  assert.equal(reads, 1, "the keys were read again");
  assert.equal(w.server.shares.has(toBea), false, "and the stop went through on the second try");
  // A new share whose signature the server refuses the same way is made again after the read.
  w.server.refuseNext = { route: "POST /api/sharing/shares", status: 422, error: "row_sig_invalid" };
  const handle = w.clients[w.ada].openOwn(item);
  try {
    await shareItem(env, handle, item, { accountId: w.cid, keys: w.server.account(w.cid).keys });
  } finally {
    w.clients[w.ada].vault.close_item(handle);
  }
  assert.equal(reads, 2);
  assert.ok([...w.server.shares.values()].some((sh) => sh.item === item && sh.recipient === w.cid));
  // Without a way to read the keys again the refusal is the caller's.
  w.server.refuseNext = { route: "POST /api/sharing/stop", status: 422, error: "grant_invalid" };
  const toCid = [...w.server.shares.values()].find((sh) => sh.item === item && sh.recipient === w.cid).id;
  await assert.rejects(stopSharing(w.env, item, [toCid]), (e) => e instanceof ApiError && e.code === "grant_invalid");
});

test("a_withheld_rekey_due_after_the_only_recipients_deletion_still_re_keys_at_the_next_write", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  await maintainShares({ ...w.env, own: w.sharer.own });
  const commitBea = w.server.sigs.get(`${w.ada}.${item}`).ik_commit;
  // Bea's account is deleted: the server ends the share, and a lying server leaves `rekey_due` out of the outgoing list.
  w.server.shares.delete(toBea);
  w.server.rekeyDue.delete(`${w.ada}.${item}`);
  let done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(acts(done), { signed: [], rekeyed: [], skipped: [] }, "no new version yet: Bea holds only what she had");
  // Ada's next write: a row under the item key Bea held, of an item with no share left, is re-keyed, never signed as it is.
  w.write(item, { item_type: "login", name: "Netflix (new)" });
  const stops = w.requests("POST", "/api/sharing/stop");
  done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.rekeyed, [item]);
  assert.equal(w.requests("POST", "/api/sharing/stop"), stops + 1, "a re-key, in one request");
  assert.equal(w.requests("PUT", "/api/sharing/row-sig"), 0, "and no signature of the row under the old key");
  assert.notEqual(w.server.sigs.get(`${w.ada}.${item}`)?.ik_commit, commitBea, "the version after the deletion is under another item key");
});

test("a_re_key_reads_the_newest_book_first", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  // A share another device of the user made since this one read the book is in the server's book: a stop reads it before the
  // re-key, so that share is the user's own there and is sealed again, never ended as unknown.
  w.server.log.length = 0;
  await stopSharing(w.env, item, [toBea]);
  const sent = order(w);
  const read = sent.indexOf("GET /api/sharing/contacts");
  assert.ok(read >= 0 && read < sent.indexOf("POST /api/sharing/stop"), sent.join(", "));
});

test("a_share_another_device_made_stays_in_the_book_when_this_one_re_keys_without_it", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  // The upkeep re-keys the item from an outgoing list that does not show the share (another device's POST is not in yet).
  const hidden = w.server.shares.get(toBea);
  w.server.shares.delete(toBea);
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  await maintainShares({ ...w.env, own: w.sharer.own });
  assert.ok(w.clients[w.ada].bookShares()[toBea], "the share stays in the book");
  w.server.shares.set(toBea, hidden);
});

test("a_stop_is_refused_while_the_contact_book_cannot_be_read", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const stops = w.requests("POST", "/api/sharing/stop");
  // The server's book does not open on this device.
  const book = { ...w.server.account(w.ada).book };
  w.server.account(w.ada).book = { rev: book.rev + 1, blob: book.blob };
  await assert.rejects(stopSharing(w.env, item, [toBea]), (e) => e.code === "contacts_unreadable");
  assert.equal(w.requests("POST", "/api/sharing/stop"), stops, "nothing was sent");
  assert.ok(w.server.shares.has(toBea));
  // The upkeep leaves the item for a later round instead of re-keying it with the book that is open.
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  const done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.skipped, [item]);
  assert.equal(w.requests("POST", "/api/sharing/stop"), stops);
  w.server.account(w.ada).book = book;
});

test("a_stop_on_a_version_under_a_fresh_key_seals_to_the_shares_the_seam_moved_to_it", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const toCid = await w.share(item, w.cid);
  // A "Keep mine" sealed the version under a fresh item key (the seam moves the item's shares in the book to it), and the
  // user stops Cid's share before the upkeep ran.
  const handle = w.clients[w.ada].openOwn(item);
  const fresh = w.clients[w.ada].vault.rekey_item(handle, [], false, new Uint8Array(0));
  w.clients[w.ada].vault.close_item(handle);
  assert.ok(fresh.book && (await putBook(w.env, fresh.book)));
  w.server.writeRow(w.ada, item, { rev: fresh.item.rev, blob: b64u.encode(fresh.item.envelope), tag: b64u.encode(fresh.item.tag) });
  const result = await stopSharing(w.env, item, [toCid]);
  assert.deepEqual(result, { ended: [], unknown: [] }, "Bea's share is sealed again, not ended");
  assert.ok(w.server.shares.has(toBea));
  assert.equal(w.server.shares.has(toCid), false);
});

test("a_stop_the_server_never_took_leaves_the_other_shares_sealed_to_at_the_next_re_key", async () => {
  const w = await world();
  const item = newItem();
  w.write(item);
  const toBea = await w.share(item, w.bea);
  const toCid = await w.share(item, w.cid);
  // The stop's request fails after the book went up (an edit at the same time on another device).
  w.server.refuseNext = { route: "POST /api/sharing/stop", status: 409, error: "shares_changed" };
  const synced = w.clients[w.ada].own.get(item);
  await assert.rejects(stopSharing(w.env, item, [toCid]));
  // The stop's row lived only in the open item: the vault's copy is still the server's row (the fake keeps its re-keys).
  w.clients[w.ada].own.set(item, synced);
  assert.ok(w.server.shares.has(toCid), "the server still has both shares");
  // The next re-key (the upkeep) opens the server's row again: Bea is the user's own share and is sealed to again.
  w.server.rekeyDue.add(`${w.ada}.${item}`);
  const done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.rekeyed, [item]);
  assert.ok(!done.unknown.includes(toBea), "never named as a share the user did not make");
  assert.ok(w.server.shares.has(toBea));
});

test("an_item_listed_with_more_than_ten_shares_is_left_alone_and_the_others_are_looked_after", async () => {
  const w = await world();
  const crowded = newItem();
  const other = newItem();
  w.write(crowded);
  w.write(other);
  await w.share(crowded, w.bea);
  await w.share(other, w.bea);
  for (let n = 0; n < 11; n += 1) {
    const id = `${n.toString(16).padStart(2, "0")}`.repeat(16);
    w.server.shares.set(id, { id, sharer: w.ada, item: crowded, recipient: w.cid, key_generation: 1, ik_seal: "A", grant_sig: "B", paused: false });
  }
  w.server.rekeyDue.add(`${w.ada}.${crowded}`);
  w.server.rekeyDue.add(`${w.ada}.${other}`);
  const done = await maintainShares({ ...w.env, own: w.sharer.own });
  assert.deepEqual(done.overfull, [crowded]);
  assert.deepEqual(done.rekeyed, [other]);
});

test("the_upkeep_prunes_the_book_entries_of_items_that_are_gone", async () => {
  const w = await world();
  const item = newItem();
  const kept = newItem();
  w.write(item);
  w.write(kept);
  const toBea = await w.share(item, w.bea);
  const stays = await w.share(kept, w.bea);
  // The item is deleted: the server ends its shares and lists it no more, and it is not live here.
  w.server.shares.delete(toBea);
  w.server.sigs.delete(`${w.ada}.${item}`);
  w.clients[w.ada].own.delete(item);
  await maintainShares({ ...w.env, own: w.sharer.own });
  assert.equal(w.clients[w.ada].bookShares()[toBea], undefined, "the deleted item's entry went");
  assert.ok(w.clients[w.ada].bookShares()[stays], "a live item's entry stays");
  // A round with nothing to prune uploads no book.
  const puts = w.requests("PUT", "/api/sharing/contacts");
  await maintainShares({ ...w.env, own: w.sharer.own });
  assert.equal(w.requests("PUT", "/api/sharing/contacts"), puts);
});
