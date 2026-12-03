// Sharing from the extension's pages, the background's side (spec Fase 1 § 8.9 "The browser extension", § 2.4, § 10.1; L2
// task EXT-a): the codes come from this extension's core, a comparison stores only on "match", a share goes only to a
// contact confirmed with exactly the keys the server shows, a stop never waits for anyone and waits for a change of the
// item to be sent, and every reference is bound to its page session and dies with a lock. The shared flows' own rules (the
// book at base_rev + 1 and its 409, the re-key) are tested in the web vault; the real core and server in spec 73.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ADA, ITEM, ITEM2, KARI, OLA, OTHER_SESSION, OWN_CODE, PASSWORD, PER, RECEIVED, SESSION, codeOf, keysOf, shareWorld } from "./shareWorld.mjs";

const REF = /^[0-9a-f]{32}$/;

/** Adds Per to the book (confirmed here) and shares the item with Kari and Per, as the server holds it. @param {any} w */
async function sharedWithTwo(w) {
  w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: false });
  const open = await w.call("share_open", { ref: "h1" });
  for (const email of ["kari@example.test", "per@example.test"]) {
    const contact = open.contacts.find((/** @type {any} */ c) => c.email === email);
    assert.deepEqual((await w.call("share_create", { dialog_id: open.dialog_id, contact_id: contact.contact_id })).ok, true, email);
  }
  return w.server.shares.map((/** @type {any} */ s) => s.share_id);
}

test("lookup_gives_a_candidate_with_the_code_from_the_extensions_wasm", async () => {
  const w = await shareWorld();
  const reply = await w.call("sharing_lookup", { email: "per@example.test" });
  // The code is the core's, for exactly the keys the server showed (the fake core makes it as the real one is asked to).
  assert.equal(reply.ok, true, JSON.stringify(reply));
  assert.equal(reply.sharing_code, codeOf(PER, keysOf(PER, 1)));
  assert.equal(reply.state, "unknown");
  assert.equal(reply.here, false);
  assert.match(reply.candidate_id, REF);
  assert.deepEqual(w.core.calls, [["contact_candidate", PER]]);
  // The e-mail went in the body, never in the address.
  assert.deepEqual(w.server.log.map((/** @type {any} */ [m, p]) => `${m} ${p}`), ["POST /api/sharing/lookup"]);
  assert.equal(w.server.log[0][2].email, "per@example.test");
  // A contact confirmed here with the same keys is verified, and says so.
  const kari = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.deepEqual([kari.state, kari.here], ["verified", true]);
  // The server's refusals and a missing network have their reasons; an unknown e-mail asks nothing of the core.
  assert.deepEqual(await w.call("sharing_lookup", { email: "nobody@example.test" }), { ok: false, reason: "not_found" });
  w.server.fail.set("/api/sharing/lookup", [[409, "no_sharing_keys"], [429, "throttled"]]);
  assert.deepEqual(await w.call("sharing_lookup", { email: "per@example.test" }), { ok: false, reason: "no_sharing_keys" });
  assert.deepEqual(await w.call("sharing_lookup", { email: "per@example.test" }), { ok: false, reason: "throttled" });
  w.state.online = false;
  const before = w.server.log.length;
  assert.deepEqual(await w.call("sharing_lookup", { email: "per@example.test" }), { ok: false, reason: "offline" });
  assert.equal(w.server.log.length, before, "nothing is sent offline");
});

test("a_match_confirms_the_contact_and_uploads_the_book_at_base_rev_plus_one", async () => {
  const w = await shareWorld();
  const found = await w.call("sharing_lookup", { email: "per@example.test" });
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: true, added: true });
  // The shared flow is given exactly the keys whose code the user compared, the inbox's active shares and the env.
  assert.equal(w.confirmed.length, 1);
  const { env, pending } = w.confirmed[0];
  assert.equal(pending.accountId, PER);
  assert.deepEqual(pending.keys, keysOf(PER, 1));
  assert.equal(pending.code, found.sharing_code);
  assert.deepEqual(env.active, new Uint8Array(0));
  assert.equal(typeof env.record.save, "function");
  // The person's waiting shares are read again at once.
  assert.equal(w.state.refreshes, 1);
  // The reference was good for one answer.
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  // The book now holds Per: the dialog lists Per as confirmed here.
  const open = await w.call("share_open", { ref: "h1" });
  assert.deepEqual(open.contacts.map((/** @type {any} */ c) => [c.email, c.state]).sort(), [["kari@example.test", "here"], ["per@example.test", "here"]]);
});

test("no_match_stores_nothing_and_drops_the_candidate", async () => {
  const w = await shareWorld();
  const found = await w.call("sharing_lookup", { email: "per@example.test" });
  const sent = w.server.log.length;
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "no_match" }), { ok: true, added: false });
  assert.equal(w.confirmed.length, 0, "no book is made or uploaded");
  assert.equal(w.server.log.length, sent, "no request");
  assert.equal(w.core.book.has(PER), false);
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
});

test("a_409_on_the_book_reloads_merges_and_confirms_once_more", async () => {
  // The shared flow reads the book again on 409 and confirms on top of it with the same keys (tested in the web vault); when the
  // book keeps moving under it, the extension says the contacts changed. A full book, and a candidate the core dropped, too.
  const w = await shareWorld();
  for (const [failure, reason] of [[[409, "conflict"], "contacts_changed"], [["core", "contacts_full"], "contacts_full"], [["core", "invalid_handle"], "candidate_gone"], [[0, "network"], "offline"]]) {
    const found = await w.call("sharing_lookup", { email: "per@example.test" });
    w.server.fail.set("confirm", [failure]);
    assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: false, reason }, String(failure));
  }
  assert.equal(w.core.book.has(PER), false);
});

test("a_changed_key_is_changed_until_confirmed_again", async () => {
  const w = await shareWorld();
  // Kari rotated her keys: the server shows newer ones than the book holds.
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 2);
  const found = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.deepEqual([found.state, found.sharing_code], ["changed", codeOf(KARI, keysOf(KARI, 2))]);
  // The dialog shows her as changed, and refuses to share with her before any request.
  let open = await w.call("share_open", { ref: "h1" });
  assert.equal(open.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test").state, "changed");
  // Confirmed again with the new keys: confirmed here, and the share goes.
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: true, added: true });
  open = await w.call("share_open", { ref: "h1" });
  const kari = open.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test");
  assert.equal(kari.state, "here");
  assert.equal((await w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id })).ok, true);
});

test("confirming_a_waiting_sender_opens_their_shares_at_once", async () => {
  const w = await shareWorld();
  // Ola shares two items with the user, who has not confirmed Ola: the feed lists them as waiting.
  w.state.waiting = [
    { shareId: "e1".repeat(16), sharerId: OLA, sharerEmail: "ola@example.test", state: "unverified", code: "share_unverified" },
    { shareId: "e2".repeat(16), sharerId: OLA, sharerEmail: "ola@example.test", state: "unverified", code: "share_unverified" },
  ];
  w.server.inbox = w.state.waiting.map((x) => ({ share_id: x.shareId, sharer_id: OLA, sharer_email: "ola@example.test", sharer_keys: keysOf(OLA, 1) }));
  const waiting = await w.call("sharing_waiting", {});
  assert.equal(waiting.ok, true);
  assert.deepEqual(waiting.senders.map((/** @type {any} */ s) => [s.email, s.state, s.items]), [["ola@example.test", "unknown", 2]]);
  assert.equal(w.core.calls.length, 0, "listing who waits makes no candidate");
  // "Confirm": the comparison opens, with the code of the keys the shares are signed with (the inbox's), made in this core.
  const compare = await w.call("sharing_compare", { sender_ref: waiting.senders[0].sender_ref });
  assert.equal(compare.ok, true, JSON.stringify(compare));
  assert.deepEqual([compare.email, compare.sharing_code, compare.state], ["ola@example.test", codeOf(OLA, keysOf(OLA, 1)), "unknown"]);
  assert.deepEqual(w.core.calls.at(-1), ["contact_candidate", OLA]);
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: compare.candidate_id, verdict: "match" }), { ok: true, added: true });
  assert.deepEqual(w.confirmed[0].pending.keys, keysOf(OLA, 1));
  assert.equal(w.state.refreshes, 1, "the feed reads the inbox again: the waiting shares open");
  // Nothing waits: no inbox read, no candidate.
  w.state.waiting = [];
  const calls = w.core.calls.length;
  assert.deepEqual(await w.call("sharing_waiting", { automatic: true }), { ok: true, senders: [] });
  assert.equal(w.core.calls.length, calls);
});

test("share_refuses_an_unverified_or_changed_contact_before_any_request", async () => {
  const w = await shareWorld();
  w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: true, refused: true });
  const open = await w.call("share_open", { ref: "h1" });
  const per = open.contacts.find((/** @type {any} */ c) => c.email === "per@example.test");
  assert.equal(per.state, "refused");
  const sent = w.server.log.length;
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: per.contact_id }), { ok: false, reason: "contact_key_changed" });
  assert.equal(w.server.log.length, sent, "no request at all");
  // The e-mail now names another account: never shared with that one.
  const kari = open.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test");
  const kariAccount = w.server.accounts.get("kari@example.test");
  w.server.accounts.set("kari@example.test", { id: OLA, keys: keysOf(OLA, 1) });
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id }), { ok: false, reason: "contact_unverified" });
  // The server shows other keys for Kari than the book: refused after the look-up, before /api/sharing/shares.
  w.server.accounts.set("kari@example.test", { ...kariAccount, keys: keysOf(KARI, 1, "swapped") });
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id }), { ok: false, reason: "contact_key_changed" });
  // From then on she is `changed` on this device: refused before any request, until she is confirmed again.
  const sentNow = w.server.log.length;
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id }), { ok: false, reason: "contact_key_changed" });
  assert.equal(w.server.log.length, sentNow);
  assert.equal(w.server.log.some((/** @type {any} */ [, p]) => p === "/api/sharing/shares"), false, "no share was asked for");
  assert.equal(w.core.calls.some((/** @type {any} */ c) => c[0] === "share_seal"), false, "nothing was sealed");
});

test("share_refuses_a_shared_item_and_every_item_editableBy_refuses", async () => {
  const w = await shareWorld();
  // A received item (h3 names the sharer's item id of a received share).
  assert.deepEqual(await w.call("share_open", { ref: "h3" }), { ok: false, reason: "shared_read_only" });
  // An own item the edit form's gate refuses (damaged): not shareable, with the gate's reason.
  assert.deepEqual(await w.call("share_open", { ref: "h2" }), { ok: false, reason: "not_shareable", edit_reason: "damaged" });
  // A reference this session never got, and one of another session.
  assert.deepEqual(await w.call("share_open", { ref: "h9" }), { ok: false, reason: "not_found" });
  assert.deepEqual(await w.call("share_open", { ref: "h1" }, OTHER_SESSION), { ok: false, reason: "not_found" });
  assert.deepEqual(w.server.log, [], "nothing asked of the server");
  // The item view's marks say the same: Share on an own item only, and how many it is shared with.
  assert.deepEqual(await w.flow.marks("d1".repeat(16)), { shareable: false });
  assert.deepEqual(await w.flow.marks(ITEM2), { shareable: false });
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: true });
  w.state.outgoing = [{ shareId: "f1".repeat(16), itemId: ITEM, recipient: { accountId: KARI, email: "kari@example.test", keyGeneration: 1 }, paused: false, createdAt: 1 }];
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: true, shared_out: 1 });
});

test("each_refusal_of_the_server_has_its_reason", async () => {
  const w = await shareWorld();
  const open = await w.call("share_open", { ref: "h1" });
  const kari = open.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test");
  const share = () => w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id });
  for (const [failure, reason] of /** @type {const} */ ([
    [[404, "not_found"], "not_found"],
    [[409, "key_changed"], "key_changed"],
    [[413, "quota_exceeded"], "quota_exceeded"],
    [[409, "conflict"], "conflict"],
    [[409, "conflict", { current_rev: 9 }], "item_changed"],
    [[429, "throttled"], "throttled"],
    [[0, "network"], "offline"],
    [[422, "grant_invalid"], "internal"],
  ])) {
    w.server.fail.set("/api/sharing/shares", [/** @type {any} */ (failure)]);
    assert.deepEqual(await share(), { ok: false, reason }, String(failure));
  }
  // The look-up's own: no keys for the person.
  w.server.fail.set("/api/sharing/lookup", [[409, "no_sharing_keys"]]);
  assert.deepEqual(await share(), { ok: false, reason: "no_sharing_keys" });
  // A dialog or a contact that is not this session's.
  assert.deepEqual(await w.call("share_create", { dialog_id: "00".repeat(16), contact_id: kari.contact_id }), { ok: false, reason: "dialog_gone" });
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id }, OTHER_SESSION), { ok: false, reason: "dialog_gone" });
  // And the share goes, with the guard's reading open (closed again) and the sharer's side asked to run.
  const done = await share();
  assert.equal(done.ok, true);
  assert.deepEqual(done.recipients.map((/** @type {any} */ r) => [r.email, r.state, r.paused]), [["kari@example.test", "here", false]]);
  assert.ok(w.opened.open > 0);
  assert.equal(w.opened.closed, w.opened.open, "every reading open of the item is closed again, also after a refusal");
  assert.ok(w.state.maintains >= 1);
});

test("stop_names_the_recipients_whose_share_also_ends_and_never_blocks", async () => {
  const w = await shareWorld();
  const [toKari, toPer] = await sharedWithTwo(w);
  // Per's key changed since: the server shows other keys. A stop for Kari ends Per's share too, and says so first.
  w.server.accounts.get("per@example.test").keys = keysOf(PER, 2);
  const outgoing = await w.call("share_outgoing", {});
  const kariRef = outgoing.shares.find((/** @type {any} */ s) => s.email === "kari@example.test").share_ref;
  const preview = await w.call("share_stop_preview", { share_refs: [kariRef] });
  assert.equal(preview.ok, true);
  assert.deepEqual(preview.stopping, ["kari@example.test"]);
  assert.deepEqual(preview.also_ends, [{ email: "per@example.test", why: "key_changed" }]);
  assert.equal(preview.name, "Netflix");
  assert.match(preview.stop_id, REF);
  const stopped = await w.call("share_stop", { stop_id: preview.stop_id });
  assert.equal(stopped.ok, true);
  assert.deepEqual(stopped.ended.sort(), ["kari@example.test", "per@example.test"]);
  assert.equal(stopped.offer_change, true, "a login: offer a new password");
  assert.equal(stopped.edit_ref, "e1", "an edit reference of this session for the edit form");
  assert.deepEqual(w.issued.at(-1), [SESSION, "copy", { purpose: "copy", itemId: ITEM }]);
  // One request: Kari asked for, Per moved into the stop because she cannot be sealed to again.
  const stops = w.server.log.filter((/** @type {any} */ [m, p]) => m === "POST" && p === "/api/sharing/stop");
  assert.equal(stops.length, 1);
  assert.deepEqual(stops[0][2].stop.sort(), [toKari, toPer].sort());
  assert.deepEqual(stops[0][2].reseal, []);
  assert.deepEqual(w.server.shares, []);
  // A stop is made once.
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "stop_gone" });
});

test("stop_refuses_with_sync_pending_while_the_item_waits_or_conflicts", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  const outgoing = await w.call("share_outgoing", {});
  const preview = await w.call("share_stop_preview", { share_refs: [outgoing.shares[0].share_ref] });
  w.pending.add(ITEM);
  const sent = w.server.log.filter((/** @type {any} */ [, p]) => p === "/api/sharing/stop").length;
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "sync_pending" });
  assert.equal(w.server.log.filter((/** @type {any} */ [, p]) => p === "/api/sharing/stop").length, sent, "nothing is sent");
  assert.equal(w.server.shares.length, 2);
});

test("stop_rekeys_and_reseals_in_one_request_and_retries_shares_changed_once", async () => {
  const w = await shareWorld();
  const [toKari, toPer] = await sharedWithTwo(w);
  const outgoing = await w.call("share_outgoing", {});
  const kariRef = outgoing.shares.find((/** @type {any} */ s) => s.email === "kari@example.test").share_ref;
  let preview = await w.call("share_stop_preview", { share_refs: [kariRef] });
  assert.deepEqual(preview.also_ends, []);
  // The server answers shares_changed once (another device changed the shares): the stop is made once more, and goes.
  w.server.fail.set("/api/sharing/stop", [[409, "shares_changed"]]);
  const stopped = await w.call("share_stop", { stop_id: preview.stop_id });
  assert.deepEqual(stopped.ended, ["kari@example.test"]);
  const stops = w.server.log.filter((/** @type {any} */ [m, p]) => m === "POST" && p === "/api/sharing/stop");
  assert.equal(stops.length, 2, "tried once more");
  // The item key is new (`rekey_item`), and Per's share is sealed again to it in the same request.
  assert.deepEqual(stops[1][2].stop, [toKari]);
  assert.deepEqual(stops[1][2].reseal.map((/** @type {any} */ r) => r.share_id), [toPer]);
  assert.ok(w.core.calls.some((/** @type {any} */ c) => c[0] === "rekey_item"));
  // A second shares_changed in a row is the answer.
  const again = await w.call("share_outgoing", {});
  preview = await w.call("share_stop_preview", { share_refs: [again.shares[0].share_ref] });
  w.server.fail.set("/api/sharing/stop", [[409, "shares_changed"], [409, "shares_changed"]]);
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "shares_changed" });
  // A stop of shares of two items at once is not one stop.
  const both = await w.call("share_outgoing", {});
  assert.deepEqual(await w.call("share_stop_preview", { share_refs: [both.shares[0].share_ref, "00".repeat(16)] }), { ok: false, reason: "shares_changed" });
});

test("share_stop_and_resume_are_online_only", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  const outgoing = await w.call("share_outgoing", {});
  const preview = await w.call("share_stop_preview", { share_refs: [outgoing.shares[0].share_ref] });
  w.server.shares[1].paused = true;
  const paused = (await w.call("share_outgoing", {})).shares.find((/** @type {any} */ s) => s.paused);
  w.state.online = false;
  const sent = w.server.log.length;
  for (const [type, body] of [["share_stop", { stop_id: preview.stop_id }], ["share_resume", { share_ref: paused.share_ref }], ["share_outgoing", {}], ["share_open", { ref: "h1" }], ["sharing_waiting", {}], ["sharing_compare", { sender_ref: "00".repeat(16) }]]) {
    assert.deepEqual(await w.call(/** @type {string} */ (type), body), { ok: false, reason: "offline" }, String(type));
  }
  assert.equal(w.server.log.length, sent, "nothing is sent");
  // Online again: "Continue sharing" resumes with a re-key of the item.
  w.state.online = true;
  assert.deepEqual(await w.call("share_resume", { share_ref: paused.share_ref }), { ok: true });
  assert.ok(w.server.log.some((/** @type {any} */ [m, p]) => m === "POST" && /\/resume$/.test(p)));
  assert.equal(w.server.shares.every((/** @type {any} */ s) => !s.paused), true);
});

test("user_keys_missing_says_so_and_makes_nothing", async () => {
  // While the user keys are not open (the extension makes them after the unlock, or they could not be read), no flow of
  // sharing runs: nothing is looked up, shared or stopped.
  const w = await shareWorld({ keys: false });
  for (const [type, body] of [["sharing_lookup", { email: "per@example.test" }], ["share_open", { ref: "h1" }], ["share_outgoing", {}], ["sharing_waiting", {}]]) {
    assert.deepEqual(await w.call(/** @type {string} */ (type), body), { ok: false, reason: "user_keys_missing" }, String(type));
  }
  assert.deepEqual(w.server.log, []);
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: false }, "no Share while the keys are not open");
  // No sharing at all (the vault runs without a feed).
  w.state.running = false;
  assert.deepEqual(await w.call("share_outgoing", {}), { ok: false, reason: "sync_not_running" });
  assert.deepEqual(await w.flow.marks(ITEM), {});
});

test("every_reference_dies_with_the_lock_and_the_session", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  const found = await w.call("sharing_lookup", { email: "per@example.test" });
  const open = await w.call("share_open", { ref: "h1" });
  const outgoing = await w.call("share_outgoing", {});
  const preview = await w.call("share_stop_preview", { share_refs: [outgoing.shares[0].share_ref] });
  // A lock: every kind of reference is worth nothing after it.
  w.lock();
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: open.contacts[0]?.contact_id ?? "00".repeat(16) }), { ok: false, reason: "dialog_gone" });
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "stop_gone" });
  assert.deepEqual(await w.call("share_resume", { share_ref: outgoing.shares[0].share_ref }), { ok: false, reason: "not_found" });
  // The end of a session ends its references, and only its own.
  const mine = await w.call("share_outgoing", {});
  const theirs = await w.call("share_outgoing", {}, OTHER_SESSION);
  w.flow.endSession(SESSION);
  assert.deepEqual(await w.call("share_stop_preview", { share_refs: [mine.shares[0].share_ref] }), { ok: false, reason: "shares_changed" });
  assert.equal((await w.call("share_stop_preview", { share_refs: [theirs.shares[0].share_ref] }, OTHER_SESSION)).ok, true);
  // References expire: 15 minutes, a stop 5.
  const later = await w.call("share_outgoing", {}, OTHER_SESSION);
  const stop = await w.call("share_stop_preview", { share_refs: [later.shares[0].share_ref] }, OTHER_SESSION);
  w.clock.now += 5 * 60_000;
  assert.deepEqual(await w.call("share_stop", { stop_id: stop.stop_id }, OTHER_SESSION), { ok: false, reason: "stop_gone" });
  assert.equal((await w.call("share_stop_preview", { share_refs: [later.shares[0].share_ref] }, OTHER_SESSION)).ok, true, "a share's reference still holds");
  w.clock.now += 10 * 60_000;
  assert.deepEqual(await w.call("share_stop_preview", { share_refs: [later.shares[0].share_ref] }, OTHER_SESSION), { ok: false, reason: "shares_changed" });
});

test("a_reference_of_another_session_is_worth_nothing", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  const found = await w.call("sharing_lookup", { email: "per@example.test" });
  const outgoing = await w.call("share_outgoing", {});
  const open = await w.call("share_open", { ref: "h1" });
  const preview = await w.call("share_stop_preview", { share_refs: [outgoing.shares[0].share_ref] });
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }, OTHER_SESSION), { ok: false, reason: "candidate_gone" });
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: open.contacts[0]?.contact_id ?? "00".repeat(16) }, OTHER_SESSION), { ok: false, reason: "dialog_gone" });
  assert.deepEqual(await w.call("share_stop_preview", { share_refs: [outgoing.shares[0].share_ref] }, OTHER_SESSION), { ok: false, reason: "shares_changed" });
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }, OTHER_SESSION), { ok: false, reason: "stop_gone" });
  assert.deepEqual(await w.call("share_resume", { share_ref: outgoing.shares[0].share_ref }, OTHER_SESSION), { ok: false, reason: "not_found" });
  // Still good in its own session.
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "no_match" }), { ok: true, added: false });
  // A session name that is not one is refused outright.
  await assert.rejects(w.flow.ops.share_outgoing.run({}, { session: "x" }), (/** @type {any} */ e) => e.code === "invalid_input");
});

test("the_core_s_candidate_limit_drops_the_references_with_it", async () => {
  // The core keeps 16 candidates and drops them all at the 17th: a reference to one of them is gone with it, never a reference
  // to a candidate of other keys.
  const w = await shareWorld();
  const first = await w.call("sharing_lookup", { email: "per@example.test" });
  // 15 more comparisons of other keys (Kari's keys as the server shows them, changed each time).
  for (let n = 0; n < 15; n += 1) {
    w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1, `other-${n}`);
    await w.call("sharing_lookup", { email: "kari@example.test" });
  }
  const last = await w.call("sharing_lookup", { email: "ola@example.test" });
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: first.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: last.candidate_id, verdict: "match" }), { ok: true, added: true });
  assert.equal(w.confirmed.at(-1).pending.accountId, OLA);
});

test("sharing_replies_carry_no_key_material_and_no_stored_secret", async () => {
  const w = await shareWorld();
  /** Every reply of the nine types, as the page gets them. @type {any[]} */
  const replies = [];
  const keep = async (/** @type {string} */ type, /** @type {any} */ body) => {
    const reply = await w.call(type, body);
    replies.push(reply);
    return reply;
  };
  w.state.waiting = [{ shareId: "e1".repeat(16), sharerId: OLA, sharerEmail: "ola@example.test", state: "key_changed", code: "share_key_changed" }];
  w.server.inbox = [{ share_id: "e1".repeat(16), sharer_id: OLA, sharer_email: "ola@example.test", sharer_keys: keysOf(OLA, 1), ik_seal: "SEAL", grant_sig: "SIG" }];
  const found = await keep("sharing_lookup", { email: "per@example.test" });
  const waiting = await keep("sharing_waiting", {});
  await keep("sharing_compare", { sender_ref: waiting.senders[0].sender_ref });
  await keep("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" });
  const open = await keep("share_open", { ref: "h1" });
  for (const c of open.contacts) await keep("share_create", { dialog_id: open.dialog_id, contact_id: c.contact_id });
  const outgoing = await keep("share_outgoing", {});
  const preview = await keep("share_stop_preview", { share_refs: [outgoing.shares[0].share_ref] });
  await keep("share_stop", { stop_id: preview.stop_id });
  w.server.shares[0].paused = true;
  const paused = await keep("share_outgoing", {});
  await keep("share_resume", { share_ref: paused.shares[0].share_ref });
  const text = JSON.stringify(replies);
  // The canaries: every public key, seal, signature and seed the server or the core handled, the account and share and item
  // ids, and the item's password.
  const canaries = [
    ...[KARI, PER, OLA].flatMap((id) => [id, ...Object.values(keysOf(id, 1)).filter((v) => typeof v === "string")]),
    ITEM, ITEM2, ...w.server.shares.map((/** @type {any} */ s) => s.share_id), "e1".repeat(16), "SEAL", "SIG", PASSWORD, OWN_CODE.replaceAll(" ", ""),
    "keys_wrap", "seed_s", "seed_x", "ik_seal", "grant_sig", "sign_public", "seal_public", "self_sig", "share_id", "item_id", "account_id",
  ];
  for (const canary of canaries) assert.equal(text.includes(canary), false, `a reply carries ${canary}`);
  // Positive control: the check finds a canary where one is planted.
  assert.ok(JSON.stringify([...replies, { leaked: keysOf(PER, 1).sign_public }]).includes(keysOf(PER, 1).sign_public));
  assert.ok(replies.length >= 10 && replies.every((r) => r.ok === true), JSON.stringify(replies.map((r) => r.reason)));
});

// ------------------------------------------------------------------------------------------------ references

const LEA = "a4".repeat(16);

/** Ola and Lea share items the user has not confirmed: the feed lists them as waiting, the inbox has their keys. @param {any} w */
function twoWaiting(w) {
  w.state.waiting = [
    { shareId: "e1".repeat(16), sharerId: OLA, sharerEmail: "ola@example.test", state: "unverified", code: "share_unverified" },
    { shareId: "e2".repeat(16), sharerId: LEA, sharerEmail: "lea@example.test", state: "key_changed", code: "share_key_changed" },
  ];
  w.server.inbox = [
    { share_id: "e1".repeat(16), sharer_id: OLA, sharer_email: "ola@example.test", sharer_keys: keysOf(OLA, 1) },
    { share_id: "e2".repeat(16), sharer_id: LEA, sharer_email: "lea@example.test", sharer_keys: keysOf(LEA, 1) },
  ];
}

const candidatesMade = (/** @type {any} */ w) => w.core.calls.filter((/** @type {any} */ c) => c[0] === "contact_candidate").length;

test("repeated_waiting_and_outgoing_reads_make_no_candidate_and_reuse_their_references", async () => {
  const w = await shareWorld();
  twoWaiting(w);
  await sharedWithTwo(w);
  const before = candidatesMade(w);
  const first = await w.call("sharing_waiting", { automatic: true });
  const firstOut = await w.call("share_outgoing", { automatic: true });
  for (let n = 0; n < 30; n += 1) {
    await w.call("sharing_waiting", { automatic: true });
    await w.call("share_outgoing", { automatic: true });
  }
  assert.equal(candidatesMade(w), before, "reads the page makes by itself make no candidate of the core");
  const again = await w.call("sharing_waiting", { automatic: true });
  const againOut = await w.call("share_outgoing", { automatic: true });
  assert.deepEqual(again.senders.map((/** @type {any} */ s) => s.sender_ref), first.senders.map((/** @type {any} */ s) => s.sender_ref), "the same reference for the same person");
  assert.deepEqual(againOut.shares.map((/** @type {any} */ s) => s.share_ref), firstOut.shares.map((/** @type {any} */ s) => s.share_ref), "the same reference for the same share");
  // A look-up is the user's own step: each one asks the core afresh (its state is never kept from an earlier answer).
  const a = await w.call("sharing_lookup", { email: "ola@example.test" });
  const made = candidatesMade(w);
  const b = await w.call("sharing_lookup", { email: "ola@example.test" });
  assert.notEqual(b.candidate_id, a.candidate_id);
  assert.equal(candidatesMade(w), made + 1);
});

test("keys_the_server_rolls_back_to_are_refused_and_offer_no_comparison", async () => {
  const w = await shareWorld();
  // Kari is confirmed here with her first keys; the look-up says so.
  const first = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.deepEqual([first.ok, first.state], [true, "verified"]);
  // She rotates; the user compares and confirms her new keys.
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 2);
  const rotated = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.equal(rotated.state, "changed");
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: rotated.candidate_id, verdict: "match" }), { ok: true, added: true });
  // The server shows her first keys again: an attack. The answer warns, and offers no comparison to confirm.
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1);
  const back = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.deepEqual([back.ok, back.reason, REF.test(back.contact_id)], [false, "contact_key_older", true]);
  // The comparison opened before the rotation can no longer be confirmed either.
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: first.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
});

test("a_refusal_that_means_wait_keeps_the_stop", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  const out = await w.call("share_outgoing", {});
  const preview = await w.call("share_stop_preview", { share_refs: [out.shares[0].share_ref] });
  // Offline, then keys from the device's copy: the stop waits, and its reference stays good.
  w.state.online = false;
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "offline" });
  w.state.online = true;
  w.state.keys = { code: OWN_CODE, offline: true, error: null };
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "keys_provisional" });
  w.state.keys = { code: OWN_CODE, offline: false, error: null };
  assert.equal((await w.call("share_stop", { stop_id: preview.stop_id })).ok, true);
  // Made once.
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "stop_gone" });
});

test("a_person_confirmed_at_those_keys_is_not_listed_as_waiting", async () => {
  const w = await shareWorld();
  twoWaiting(w);
  const before = await w.call("sharing_waiting", {});
  assert.deepEqual(before.senders.map((/** @type {any} */ s) => s.email).sort(), ["lea@example.test", "ola@example.test"]);
  // Ola is confirmed now (the feed has not run its next round yet, so it still names her share as unverified).
  const compare = await w.call("sharing_compare", { sender_ref: before.senders.find((/** @type {any} */ s) => s.email === "ola@example.test").sender_ref });
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: compare.candidate_id, verdict: "match" }), { ok: true, added: true });
  const after = await w.call("sharing_waiting", {});
  assert.deepEqual(after.senders.map((/** @type {any} */ s) => s.email), ["lea@example.test"]);
  // Other keys of the same generation than her shares are signed with: still waiting. Lea is confirmed with the keys the
  // look-up showed, which are not the keys of her waiting share.
  w.state.waiting = [{ shareId: "e2".repeat(16), sharerId: LEA, sharerEmail: "lea@example.test", state: "unverified", code: "share_unverified" }];
  w.server.accounts.set("lea@example.test", { id: LEA, keys: keysOf(LEA, 1, "other keys") });
  const lea = await w.call("sharing_lookup", { email: "lea@example.test" });
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: lea.candidate_id, verdict: "match" }), { ok: true, added: true });
  assert.deepEqual((await w.call("sharing_waiting", {})).senders.map((/** @type {any} */ s) => s.email), ["lea@example.test"]);
});

test("an_open_comparison_survives_refreshes_and_stops_and_still_confirms", async () => {
  const w = await shareWorld();
  twoWaiting(w);
  await sharedWithTwo(w);
  // The user opens a comparison of Ola's code, and the page keeps refreshing its lists meanwhile.
  const waiting = await w.call("sharing_waiting", {});
  const ola = waiting.senders.find((/** @type {any} */ s) => s.email === "ola@example.test");
  const compare = await w.call("sharing_compare", { sender_ref: ola.sender_ref });
  const dialog = await w.call("share_open", { ref: "h1" });
  for (let n = 0; n < 20; n += 1) {
    await w.call("sharing_waiting", { automatic: true });
    const out = await w.call("share_outgoing", { automatic: true });
    // Stop previews of every share (the user looks, and says no): never a candidate either.
    for (const share of out.shares) assert.equal((await w.call("share_stop_preview", { share_refs: [share.share_ref] })).ok, true);
  }
  // The comparison and the dialog are still good.
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: compare.candidate_id, verdict: "match" }), { ok: true, added: true });
  assert.deepEqual(w.confirmed.at(-1).pending.keys, keysOf(OLA, 1));
  const olaContact = (await w.call("share_open", { ref: "h1" })).contacts.find((/** @type {any} */ c) => c.email === "ola@example.test");
  assert.equal((await w.call("share_create", { dialog_id: dialog.dialog_id, contact_id: olaContact.contact_id })).ok, true, "the dialog opened before the refreshes still shares");
});

test("a_reply_of_more_than_512_shares_carries_live_references", async () => {
  const w = await shareWorld();
  // 600 shares, of 600 items (at most 10 people an item), to 600 people.
  for (let n = 0; n < 600; n += 1) {
    const hexN = n.toString(16).padStart(4, "0");
    const item = `${"7".repeat(28)}${hexN}`;
    const person = `${"8".repeat(28)}${hexN}`;
    w.server.accounts.set(`p${n}@example.test`, { id: person, keys: keysOf(person, 1) });
    w.server.shares.push({ share_id: `${"9".repeat(28)}${hexN}`, item_id: item, recipient_id: person, recipient_email: `p${n}@example.test`, key_generation: 1, paused: false, created_at: 1 });
  }
  const dialog = await w.call("share_open", { ref: "h1" });
  const out = await w.call("share_outgoing", {});
  assert.equal(out.shares.length, 600);
  assert.equal(new Set(out.shares.map((/** @type {any} */ s) => s.share_ref)).size, 600);
  // Every reference of the reply is alive: the first and the last name their share.
  for (const share of [out.shares[0], out.shares[299], out.shares[599]]) {
    const preview = await w.call("share_stop_preview", { share_refs: [share.share_ref] });
    assert.equal(preview.ok, true, JSON.stringify(preview));
    assert.deepEqual(preview.stopping, [share.email]);
  }
  // Reading it again gives the same references, and evicts no other kind: the dialog opened before still holds.
  const again = await w.call("share_outgoing", { automatic: true });
  assert.deepEqual(again.shares.map((/** @type {any} */ s) => s.share_ref), out.shares.map((/** @type {any} */ s) => s.share_ref));
  const kari = dialog.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test");
  assert.equal((await w.call("share_create", { dialog_id: dialog.dialog_id, contact_id: kari.contact_id })).ok, true);
});

test("writes_wait_while_the_keys_come_from_the_device_s_copy", async () => {
  const w = await shareWorld();
  const [toKari] = await sharedWithTwo(w);
  const out = await w.call("share_outgoing", {});
  const preview = await w.call("share_stop_preview", { share_refs: [out.shares.find((/** @type {any} */ s) => s.email === "kari@example.test").share_ref] });
  const open = await w.call("share_open", { ref: "h1" });
  // The keys were opened from this device's copy and not yet confirmed by the server: nothing is sealed, signed or re-keyed.
  w.state.keys = { code: OWN_CODE, offline: true, error: null };
  const sent = w.server.log.length;
  assert.deepEqual(await w.call("share_stop", { stop_id: preview.stop_id }), { ok: false, reason: "keys_provisional" });
  assert.deepEqual(await w.call("share_create", { dialog_id: open.dialog_id, contact_id: "00".repeat(16) }), { ok: false, reason: "dialog_gone" });
  w.server.shares[0].paused = true;
  assert.deepEqual(await w.call("share_resume", { share_ref: out.shares[0].share_ref }), { ok: false, reason: "keys_provisional" });
  assert.equal(w.server.log.length, sent, "no request");
  assert.ok(w.server.shares.some((/** @type {any} */ s) => s.share_id === toKari));
  // Reads still answer.
  assert.equal((await w.call("share_outgoing", {})).ok, true);
});

// ------------------------------------------------------------------------------------------------ the Sharing page's own reads

test("the_overview_lists_contacts_with_references_held_choices_and_ended_shares", async () => {
  const w = await shareWorld();
  w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: false, refused: true });
  w.state.held = [ITEM, "f0".repeat(16)];
  w.state.ended = [{ shareId: "e9".repeat(16), itemId: ITEM, email: "ola@example.test" }];
  const sent = w.server.log.length;
  const reply = await w.call("sharing_overview", {});
  assert.equal(reply.ok, true, JSON.stringify(reply));
  assert.deepEqual(reply.contacts.map((/** @type {any} */ c) => [c.email, c.sharing_code, c.state]), [
    ["kari@example.test", codeOf(KARI, keysOf(KARI, 1)), "here"],
    ["per@example.test", codeOf(PER, keysOf(PER, 1)), "refused"],
  ]);
  for (const c of reply.contacts) assert.match(c.contact_id, REF);
  // The held choices by name (an item no longer in the list has no name), and the share a re-key ended, by name and person.
  assert.deepEqual(reply.held, ["Netflix", ""]);
  assert.deepEqual(reply.ended.map((/** @type {any} */ e) => [e.item_name, e.email]), [["Netflix", "ola@example.test"]]);
  assert.match(reply.ended[0].ended_ref, REF);
  assert.equal(w.server.log.length, sent, "the overview sends nothing");
  // Read again: the same references.
  const again = await w.call("sharing_overview", { automatic: true });
  assert.deepEqual(again.contacts.map((/** @type {any} */ c) => c.contact_id), reply.contacts.map((/** @type {any} */ c) => c.contact_id));
  assert.equal(again.ended[0].ended_ref, reply.ended[0].ended_ref);
  // Offline, the overview still answers (it reads what this device holds).
  w.state.online = false;
  assert.equal((await w.call("sharing_overview", {})).ok, true);
  // "Dismiss" ends the note once; a second dismissal of the same reference is nothing.
  assert.deepEqual(await w.call("sharing_dismiss", { ended_ref: reply.ended[0].ended_ref }), { ok: true });
  assert.deepEqual(w.state.ended, []);
  assert.deepEqual(await w.call("sharing_dismiss", { ended_ref: reply.ended[0].ended_ref }), { ok: false, reason: "ended_gone" });
  assert.deepEqual((await w.call("sharing_overview", {})).ended, []);
  // A contact reference of the overview is a contact of the share dialog too: the same person, the same reference.
  w.state.online = true;
  const dialog = await w.call("share_open", { ref: "h1" });
  assert.equal(dialog.contacts.find((/** @type {any} */ c) => c.email === "per@example.test").contact_id, reply.contacts[1].contact_id);
});

test("a_restore_the_sync_took_by_itself_is_offered_and_accepted_only_on_the_users_request", async () => {
  const w = await shareWorld();
  assert.equal((await w.call("sharing_overview", {})).restore_offer, undefined);
  assert.deepEqual(await w.call("sharing_accept_restore", { epoch: 4 }), { ok: false, reason: "offer_changed" });
  // The sync stored a raised restore epoch by itself: the overview offers it, and nothing is accepted by reading it.
  /** @type {any} */ (w.state).restoreOffer = 4;
  const reply = await w.call("sharing_overview", { automatic: true });
  assert.equal(reply.restore_offer, 4, "the notice names the epoch it offers");
  assert.equal(/** @type {any} */ (w.state).accepted, undefined);
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  assert.deepEqual(decode(encode("sharing_overview", reply, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
  // The epoch rose again while the page showed epoch 4: that click accepts nothing, and the overview names the new one.
  /** @type {any} */ (w.state).restoreOffer = 5;
  assert.deepEqual(await w.call("sharing_accept_restore", { epoch: 4 }), { ok: false, reason: "offer_changed" });
  assert.equal(/** @type {any} */ (w.state).accepted, undefined);
  assert.equal((await w.call("sharing_overview", {})).restore_offer, 5);
  // An epoch is any whole number the sync protocol takes (as high as 2^53 - 1), in the overview and in the accept alike.
  /** @type {any} */ (w.state).restoreOffer = Number.MAX_SAFE_INTEGER;
  const high = await w.call("sharing_overview", {});
  assert.equal(high.restore_offer, Number.MAX_SAFE_INTEGER);
  assert.deepEqual(decode(encode("sharing_overview", high, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, high);
  /** @type {any} */ (w.state).restoreOffer = 5;
  // The user's "Accept the restored state" for the epoch shown now.
  assert.deepEqual(await w.call("sharing_accept_restore", { epoch: 5 }), { ok: true });
  assert.equal(/** @type {any} */ (w.state).accepted, 5);
  assert.equal((await w.call("sharing_overview", {})).restore_offer, undefined);
});

test("only_a_removal_to_make_room_asks_to_let_the_floors_go", async () => {
  const w = await shareWorld();
  const someone = (await w.call("sharing_overview", {})).contacts[0];
  assert.deepEqual(await w.call("sharing_remove", { contact_id: someone.contact_id, free_room: true }), { ok: true });
  assert.equal(w.removed[0].freeRoom, true);
});

test("a_full_record_and_a_contact_out_of_room_are_named_with_a_reference_to_remove_them", async () => {
  const w = await shareWorld();
  const first = await w.call("sharing_overview", {});
  assert.equal(first.record_full, false);
  assert.deepEqual(first.room_most, []);
  assert.deepEqual(first.crowded, []);
  const someone = first.contacts[0];
  const id = [...w.core.book.keys()].find((k) => w.core.book.get(k).email === someone.email);
  /** @type {any} */ (w.core.book.get(id)).floors = 300;
  /** @type {any} */ (w.state).recordFull = true;
  /** @type {any} */ (w.state).crowded = [id];
  const reply = await w.call("sharing_overview", { automatic: true });
  assert.equal(reply.record_full, true);
  assert.deepEqual(reply.room_most, [{ contact_id: someone.contact_id, email: someone.email }], "the same reference as the contact's");
  assert.deepEqual(reply.crowded, [{ contact_id: someone.contact_id, email: someone.email }]);
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  assert.deepEqual(decode(encode("sharing_overview", reply, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
});

test("the_overview_says_when_the_server_showed_an_older_contact_book", async () => {
  const w = await shareWorld();
  assert.equal((await w.call("sharing_overview", {})).book_older, false);
  // The feed's last round refused the book the server showed: older than the one this device has seen (an attack warning).
  /** @type {any} */ (w.state).bookCode = "contacts_older";
  const reply = await w.call("sharing_overview", { automatic: true });
  assert.equal(reply.book_older, true);
  // The reply passes its schema.
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  assert.deepEqual(decode(encode("sharing_overview", reply, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
  assert.equal(reply.book_unreadable, false);
  /** @type {any} */ (w.state).bookCode = "decrypt";
  const unreadable = await w.call("sharing_overview", {});
  assert.equal(unreadable.book_older, false, "only an older book is that warning");
  // A book that does not open here is said too (never taken as an empty one).
  assert.equal(unreadable.book_unreadable, true);
  assert.deepEqual(decode(encode("sharing_overview", unreadable, { id: "b".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, unreadable);
});

test("the_overview_says_when_an_item_with_more_than_ten_shares_was_left_as_it_is", async () => {
  const w = await shareWorld();
  assert.equal((await w.call("sharing_overview", {})).overfull, false);
  /** @type {any} */ (w.state).overfull = 1;
  const reply = await w.call("sharing_overview", {});
  assert.equal(reply.overfull, true);
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  assert.deepEqual(decode(encode("sharing_overview", reply, { id: "c".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
});

test("removing_a_contact_lets_a_new_comparison_take_older_keys", async () => {
  const w = await shareWorld();
  // Kari was confirmed at her second generation; she restored her account from a backup, so the server shows her first keys.
  w.core.book.set(KARI, { email: "kari@example.test", keys: keysOf(KARI, 2), here: true });
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1);
  const older = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.deepEqual([older.ok, older.reason, REF.test(older.contact_id)], [false, "contact_key_older", true]);
  // A comparison of hers that is open (of other keys) ends with the removal.
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 2, "swapped");
  const open = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.equal(open.state, "changed");
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1);
  const overview = await w.call("sharing_overview", {});
  const kari = overview.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test");
  const refreshes = w.state.refreshes;
  assert.deepEqual(await w.call("sharing_remove", { contact_id: kari.contact_id }), { ok: true });
  assert.deepEqual(w.removed.map((/** @type {any} */ r) => r.accountId), [KARI]);
  assert.equal(w.removed[0].env.api, w.env.api, "the shared flow gets the sync's env");
  assert.equal(w.removed[0].freeRoom, false, "an ordinary removal keeps the floors of her shares");
  assert.equal(w.core.book.has(KARI), false);
  assert.ok(w.state.refreshes > refreshes, "the feed reads again: her shares wait for a new comparison");
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: open.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  // The reference is used up, and the overview no longer lists her.
  assert.deepEqual(await w.call("sharing_remove", { contact_id: kari.contact_id }), { ok: false, reason: "contact_gone" });
  assert.deepEqual((await w.call("sharing_overview", {})).contacts.map((/** @type {any} */ c) => c.email), []);
  // A new comparison of all 30 digits takes her first keys.
  const found = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.deepEqual([found.ok, found.state, found.sharing_code], [true, "unknown", codeOf(KARI, keysOf(KARI, 1))]);
  assert.deepEqual(await w.call("sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: true, added: true });
  assert.deepEqual(w.core.book.get(KARI)?.keys, keysOf(KARI, 1));
});

test("the_refusal_of_older_keys_names_the_person_for_a_removal_on_this_device", async () => {
  const w = await shareWorld();
  w.core.book.set(KARI, { email: "kari@example.test", keys: keysOf(KARI, 2), here: true });
  w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1);
  const older = await w.call("sharing_lookup", { email: "kari@example.test" });
  assert.equal(older.reason, "contact_key_older");
  // The reference is a contact's: "Remove on this device" runs the shared removal, which forgets a contact that only this
  // device still holds as well.
  assert.deepEqual(await w.call("sharing_remove", { contact_id: older.contact_id }), { ok: true });
  assert.deepEqual(w.removed.map((/** @type {any} */ r) => r.accountId), [KARI]);
  // It is bound to the session: another one gets nothing.
  assert.deepEqual(await w.call("sharing_remove", { contact_id: older.contact_id }, OTHER_SESSION), { ok: false, reason: "contact_gone" });
});

test("replace_my_sharing_keys_runs_the_shared_rotation_with_keys_the_server_answered", async () => {
  const w = await shareWorld();
  const state = /** @type {any} */ (w.state);
  state.rotateEnded = [{ shareId: "e9".repeat(16), itemId: ITEM, email: "per@example.test" }, { shareId: "e8".repeat(16), itemId: ITEM, email: "per@example.test" }];
  const reply = await w.call("sharing_rotate", {});
  assert.deepEqual(reply, { ok: true, ended: ["per@example.test"] });
  assert.equal(state.rotations, 1);
  // The reply passes its schema; a page of another extension or a content script cannot reach the type (shareManage.test.mjs).
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  assert.deepEqual(decode(encode("sharing_rotate", reply, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
  // Keys from the device's copy, no keys, offline: refused before anything is made.
  w.state.keys = { ...w.state.keys, offline: true };
  assert.deepEqual(await w.call("sharing_rotate", {}), { ok: false, reason: "keys_provisional" });
  w.state.keys = { ...w.state.keys, offline: false };
  w.state.online = false;
  assert.deepEqual(await w.call("sharing_rotate", {}), { ok: false, reason: "offline" });
  w.state.online = true;
  state.rotateFails = Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
  assert.deepEqual(await w.call("sharing_rotate", {}), { ok: false, reason: "keys_provisional" });
  assert.equal(state.rotations, 2);
});

test("remove_is_online_only_and_says_why", async () => {
  const w = await shareWorld();
  w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: true });
  const { contacts } = await w.call("sharing_overview", {});
  const per = contacts.find((/** @type {any} */ c) => c.email === "per@example.test");
  // Offline: nothing is asked of the flow, and the reference stays good.
  w.state.online = false;
  assert.deepEqual(await w.call("sharing_remove", { contact_id: per.contact_id }), { ok: false, reason: "offline" });
  assert.deepEqual(w.removed, []);
  w.state.online = true;
  // The book changed on other devices meanwhile; the server's limit; a refusal of the core.
  w.server.fail.set("remove", [[409, "conflict"], [429, "throttled"], ["core", "contacts_older"]]);
  assert.deepEqual(await w.call("sharing_remove", { contact_id: per.contact_id }), { ok: false, reason: "contacts_changed" });
  assert.deepEqual(await w.call("sharing_remove", { contact_id: per.contact_id }), { ok: false, reason: "throttled" });
  assert.deepEqual(await w.call("sharing_remove", { contact_id: per.contact_id }), { ok: false, reason: "internal" });
  // A reference of another session, or one from before a lock, is nothing.
  assert.deepEqual(await w.call("sharing_remove", { contact_id: per.contact_id }, OTHER_SESSION), { ok: false, reason: "contact_gone" });
  w.lock();
  assert.deepEqual(await w.call("sharing_remove", { contact_id: per.contact_id }), { ok: false, reason: "contact_gone" });
  assert.equal(w.core.book.has(PER), true);
  // Gone already (another device removed her): said as gone, nothing else.
  const fresh = (await w.call("sharing_overview", {})).contacts.find((/** @type {any} */ c) => c.email === "per@example.test");
  w.core.book.delete(PER);
  assert.deepEqual(await w.call("sharing_remove", { contact_id: fresh.contact_id }), { ok: false, reason: "contact_gone" });
});

test("the_page_s_reads_and_removal_carry_no_key_material", async () => {
  const w = await shareWorld();
  w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: true });
  w.state.held = [ITEM];
  w.state.ended = [{ shareId: "e9".repeat(16), itemId: ITEM, email: "ola@example.test" }];
  const overview = await w.call("sharing_overview", {});
  const replies = [overview, await w.call("sharing_dismiss", { ended_ref: overview.ended[0].ended_ref }), await w.call("sharing_remove", { contact_id: overview.contacts[1].contact_id })];
  assert.ok(replies.every((r) => r.ok === true), JSON.stringify(replies));
  const text = JSON.stringify(replies);
  const canaries = [
    ...[KARI, PER].flatMap((id) => [id, ...Object.values(keysOf(id, 1)).filter((v) => typeof v === "string")]),
    ITEM, "e9".repeat(16), PASSWORD, "sign_public", "seal_public", "share_id", "item_id", "account_id",
  ];
  for (const canary of canaries) assert.equal(text.includes(canary), false, `a reply carries ${canary}`);
  assert.ok(JSON.stringify([...replies, { x: ITEM }]).includes(ITEM), "positive control");
});

// ------------------------------------------------------------------------------------------------ key warnings on the item, and the pages' notes

test("the_item_marks_warn_of_a_changed_or_refused_key_both_ways", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  w.state.outgoing = await (await import("./sessionHelpers.mjs")).pkg().then(({ load }) => load("shared/flows/share.mjs")).then((m) => m.outgoingShares(w.env));
  // Nothing changed: no warning, only the count.
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: true, shared_out: 2 });
  // Per's key changed (the feed found it), and the device refuses the keys the book holds for Kari: both are named on the item.
  w.state.waiting = [{ shareId: "e2".repeat(16), sharerId: PER, sharerEmail: "per@example.test", state: "key_changed", code: "share_key_changed" }];
  w.core.book.set(KARI, { email: "kari@example.test", keys: keysOf(KARI, 1), here: true, refused: true });
  assert.deepEqual(await w.flow.marks(ITEM), {
    shareable: true, shared_out: 2, key_warnings: [{ email: "kari@example.test", why: "refused" }, { email: "per@example.test", why: "changed" }],
  });
  // The other way: Ada shares an item with the user, and a look-up of this unlock found other keys for her.
  w.core.book.set(ADA, { email: "ada@example.test", keys: keysOf(ADA, 1), here: true });
  assert.deepEqual(await w.flow.marks(RECEIVED), { shareable: false });
  w.server.accounts.get("ada@example.test").keys = keysOf(ADA, 1, "swapped");
  assert.equal((await w.call("sharing_lookup", { email: "ada@example.test" })).state, "changed");
  assert.deepEqual(await w.flow.marks(RECEIVED), { shareable: false, key_warnings: [{ email: "ada@example.test", why: "changed" }] });
  // The reply passes the protocol (the item type's schema), and carries no key.
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  const reply = { ok: true, name: "Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], ...(await w.flow.marks(ITEM)) };
  assert.deepEqual(decode(encode("item", reply, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
});

test("the_item_marks_name_a_recipient_no_longer_a_contact_and_a_received_item_s_last_good_copy", async () => {
  const w = await shareWorld();
  await sharedWithTwo(w);
  w.state.outgoing = await (await import("./sessionHelpers.mjs")).pkg().then(({ load }) => load("shared/flows/share.mjs")).then((m) => m.outgoingShares(w.env));
  // Per is removed from the book: the next stop or new share of the item ends his share, so the item says so.
  w.core.book.delete(PER);
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: true, shared_out: 2, key_warnings: [{ email: "per@example.test", why: "unverified" }] });
  // The other way: the feed shows the last good copy of an item Ada shares, because what the server shows now did not check
  // out; her key changed as well.
  w.core.book.set(ADA, { email: "ada@example.test", keys: keysOf(ADA, 1), here: true });
  w.received[0].shared = { by: "ada@example.test", verified: true, refused: "key_changed" };
  assert.deepEqual(await w.flow.marks(RECEIVED), {
    shareable: false, key_warnings: [{ email: "ada@example.test", why: "changed" }, { email: "ada@example.test", why: "kept" }],
  });
  w.received[0].shared = { by: "ada@example.test", verified: true, refused: "refused" };
  assert.deepEqual(await w.flow.marks(RECEIVED), { shareable: false, key_warnings: [{ email: "ada@example.test", why: "kept" }] });
  // Both pass the item reply's schema.
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { encode, decode, UI_TYPES } = await load("shared/protocol.mjs");
  for (const id of [ITEM, RECEIVED]) {
    const reply = { ok: true, name: "Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], ...(await w.flow.marks(id)) };
    assert.deepEqual(decode(encode("item", reply, { id: "a".repeat(16), reply: true }), UI_TYPES, { reply: true }).body, reply);
  }
});

test("the_item_marks_judge_nothing_from_a_book_that_cannot_be_read", async () => {
  let closed = false;
  const { load } = await (await import("./sessionHelpers.mjs")).pkg();
  const { SHARING_FLOWS } = await load("background/shareFlow.mjs");
  const contactsOf = (/** @type {any} */ env) => {
    if (closed) return Promise.reject(Object.assign(new Error("invalid_state"), { code: "invalid_state" }));
    return SHARING_FLOWS.contactsOf(env);
  };
  const w = await shareWorld({ flows: { contactsOf } });
  await sharedWithTwo(w);
  w.state.outgoing = await load("shared/flows/share.mjs").then((m) => m.outgoingShares(w.env));
  // No book is open (none read yet, or the server's did not open): nobody is "no longer a contact".
  closed = true;
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: true, shared_out: 2 });
  // What is known without the book is still said: the feed found Per's key changed.
  w.state.waiting = [{ shareId: "e2".repeat(16), sharerId: PER, sharerEmail: "per@example.test", state: "key_changed", code: "share_key_changed" }];
  assert.deepEqual(await w.flow.marks(ITEM), { shareable: true, shared_out: 2, key_warnings: [{ email: "per@example.test", why: "changed" }] });
});

test("the_overview_names_the_unlock_it_was_read_in", async () => {
  const w = await shareWorld();
  const first = await w.call("sharing_overview", {});
  assert.equal(Number.isSafeInteger(first.unlock), true);
  assert.equal((await w.call("sharing_overview", { automatic: true })).unlock, first.unlock);
  // A lock (and the next unlock) gives another number: a page that drew from the earlier one draws again.
  w.lock();
  assert.notEqual((await w.call("sharing_overview", {})).unlock, first.unlock);
});
