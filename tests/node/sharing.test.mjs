// The binding of sharing (delivery 2): user keys, the contact book, the
// device's sharing record, making a share, opening one, the re-key of a stop,
// and the rule that a shared item is never written by its recipient.
// Run: node --test tests/node/sharing.test.mjs
import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { parseOps, runVectorFile } from "../../bindings/wasm/js/vector-runner.mjs";
import {
  IDS, LOGIN_DRAFT, NOW, NO_EXISTING, PASSWORD, URL_, enc, fill, newAccount, passkeyCreate, pinned, root, signIn, wasm,
} from "./helpers.mjs";

const CALLER = { origin: "https://example.com", top_origin_is_same: true };
const UV = { user_present: true, user_verified: true };
const CREATE = {
  challenge: fill(32, 9),
  rp_id: "example.com",
  rp_name: "Example",
  user_id: fill(8, 1),
  user_name: "alice",
  user_display_name: "Alice",
  algorithms: [-7],
  exclude: [],
  user_verification: "preferred",
  prf: {},
};
const GET = { challenge: fill(32, 3), rp_id: "example.com", allow: [], user_verification: "required" };

/** The code of a failure (the test fails if there is none). */
function code(fn) {
  try {
    fn();
  } catch (e) {
    assert.equal(e.name, "FerretError", "an error that is a code");
    return e.code;
  }
  throw new Error("expected a failure");
}

/** A second account with ids of its own (`newAccount` is the first one). */
function otherAccount(seed, byte) {
  const ids = {
    account_id: fill(16, byte),
    vault_id: fill(16, byte + 1),
    password_method_id: fill(16, byte + 2),
    recovery_method_id: fill(16, byte + 3),
  };
  const server = new wasm.TestServer(enc.encode(seed));
  const job = new wasm.UnlockJob();
  const request = job.register_start(enc.encode(PASSWORD), { kind: "none" });
  const registration = job.register_finish(server.register_response(ids.account_id, request), 1);
  const created = job.create_account(URL_, ids);
  return { ids, server, created, vault: created.vault, record: registration.record };
}

/** The public part of an upload of `user_keys_new`, as the server shows it to others. */
const publicOf = (vault, up) => ({
  account_id: vault.context().account_id,
  key_generation: up.key_generation,
  sign_public: up.sign_public,
  seal_public: up.seal_public,
  self_sig: up.self_sig,
});

/** Opens an empty record and book, makes the first keys and has the server take them. */
function withKeys(acc) {
  const { vault } = acc;
  vault.sharing_record_open(null, 0);
  assert.deepEqual(vault.user_keys_action(null), { action: "create", key_generation: 1 });
  acc.up = vault.user_keys_new(null);
  acc.code = vault.user_keys_commit().code;
  acc.pub = publicOf(vault, acc.up);
  vault.contacts_open(0, null);
  assert.equal(vault.contacts_list().length, 0);
  return acc;
}

/** `a` compares the code of `b` and confirms her; the server takes the book. */
function confirm(a, b, email) {
  const candidate = a.vault.contact_candidate(b.pub, email);
  assert.equal(candidate.code, b.code);
  const book = a.vault.contact_confirm(candidate.pending, NOW);
  a.vault.contacts_commit(book.rev);
  return book;
}

function pair() {
  const alice = withKeys(newAccount("sharing-alice"));
  const bob = withKeys(otherAccount("sharing-bob", 0x30));
  confirm(alice, bob, "bob@example.test");
  confirm(bob, alice, "alice@example.test");
  return { alice, bob };
}

/** Alice's item, open. */
function aliceItem(alice, id = fill(16, 0x51), draft = LOGIN_DRAFT) {
  const sealed = alice.vault.encrypt_item(id, 1, draft, undefined, NOW);
  return { id, sealed, handle: alice.vault.open_item(id, 1, sealed.envelope, sealed.tag) };
}

/** The grant of a share as the inbox gives it to the recipient. */
function grantOf(alice, s) {
  const ctx = alice.vault.context();
  return {
    share_id: s.share_id,
    sharer_id: ctx.account_id,
    sharer_vault_id: ctx.vault_id,
    item_id: s.item_id,
    key_generation: s.key_generation,
    ik_seal: s.ik_seal,
    grant_sig: s.grant_sig,
  };
}

/** `share_seal` with the ids and the generation the caller passes beside its answer, as the body of the share carries them. */
function sealFor(alice, item, recipient, shareId) {
  return { ...alice.vault.share_seal(item.handle, recipient, shareId, null), share_id: shareId, item_id: item.id, key_generation: recipient.key_generation };
}

/** Shares an open item of Alice with Bob (the server takes the book with the share first); Bob opens the share and the row. */
function share(alice, bob, item, shareId = fill(16, 0x91)) {
  const s = sealFor(alice, item, bob.pub, shareId);
  assert.equal(s.rev, item.sealed.rev);
  alice.vault.contacts_commit(s.book.rev);
  const opened = bob.vault.share_open(grantOf(alice, s), alice.pub);
  const row = { rev: s.rev, envelope: item.sealed.envelope, tag: item.sealed.tag, ik_commit: s.ik_commit, row_sig: s.row_sig };
  const handle = bob.vault.open_shared_item(opened, row, null);
  return { s, opened, row, handle };
}

test("user_keys_new_then_open_on_another_vault_handle_gives_the_same_code", () => {
  const alice = withKeys(newAccount("sharing-keys"));
  assert.match(alice.code, /^\d{5}( \d{5}){5}$/);
  assert.equal(alice.up.key_generation, 1);
  assert.equal(alice.up.keys_wrap.length, 104);
  assert.deepEqual(alice.up.vk_epoch, 1);
  // The keys the server holds now open on another handle of the same vault,
  // with the record this device stored and without one.
  const stored = alice.vault.sharing_record_seal();
  for (const record of [stored, null]) {
    const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
    other.sharing_record_open(record, 0);
    assert.deepEqual(other.user_keys_action(alice.up), { action: "open", key_generation: null });
    assert.equal(other.user_keys_open(alice.up).code, alice.code);
    // Keys are open: a new pair is not made over them.
    assert.equal(code(() => other.user_keys_new(alice.up)), "invalid_state");
  }
  // A rotation: the next generation, kept aside until the server takes it.
  const rotated = alice.vault.user_keys_rotate();
  assert.equal(rotated.key_generation, 2);
  const newCode = alice.vault.user_keys_commit().code;
  assert.notEqual(newCode, alice.code);
  // The device's pin refuses the older keys now (the server showing them is an attack).
  assert.equal(code(() => alice.vault.user_keys_action(alice.up)), "user_keys_older");
  assert.equal(code(() => alice.vault.user_keys_open(alice.up)), "user_keys_older");
  assert.equal(code(() => alice.vault.user_keys_action(null)), "user_keys_older");
  // After an accepted restore the device rotates forward instead.
  alice.vault.sharing_record_open(alice.vault.sharing_record_seal(), 1);
  assert.deepEqual(alice.vault.user_keys_action(alice.up), { action: "rotate_forward", key_generation: 3 });
  assert.equal(alice.vault.user_keys_new(alice.up).key_generation, 3);
  // Changed keys do not open.
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 0);
  const bad = { ...rotated, seal_public: rotated.sign_public };
  assert.equal(code(() => other.user_keys_open(bad)), "decrypt");
});

test("sharing_calls_need_the_record_and_the_keys", () => {
  const { vault } = newAccount("sharing-order");
  assert.equal(code(() => vault.user_keys_action(null)), "invalid_state");
  assert.equal(code(() => vault.sharing_record_seal()), "invalid_state");
  assert.equal(code(() => vault.contacts_open(0, null)), "invalid_state");
  vault.sharing_record_open(null, 0);
  assert.equal(code(() => vault.user_keys_rotate()), "user_keys_missing");
  assert.equal(code(() => vault.user_keys_commit()), "invalid_input");
  assert.equal(code(() => vault.contacts_list()), "invalid_state");
  const item = aliceItem({ vault });
  assert.equal(code(() => vault.share_seal(item.handle, { account_id: fill(16, 1), key_generation: 1, sign_public: fill(32, 1), seal_public: fill(32, 1), self_sig: fill(64, 1) }, fill(16, 2))), "user_keys_missing");
  assert.equal(code(() => vault.row_sign(item.handle, null)), "user_keys_missing");
  assert.equal(code(() => vault.rekey_item(item.handle, [], false)), "user_keys_missing");
  // A record of another vault does not open.
  const other = otherAccount("sharing-order-2", 0x40);
  other.vault.sharing_record_open(null, 0);
  assert.equal(code(() => vault.sharing_record_open(other.vault.sharing_record_seal(), 0)), "decrypt");
  // A book without a blob is the empty book at revision 0 only.
  assert.equal(code(() => vault.contacts_open(3, null)), "invalid_input");
});

test("contact_confirm_needs_commit_and_rollback_keeps_the_old_book", () => {
  const alice = withKeys(newAccount("sharing-book"));
  const bob = withKeys(otherAccount("sharing-book-bob", 0x30));
  const first = alice.vault.contact_candidate(bob.pub, "bob@example.test");
  assert.deepEqual({ code: first.code, state: first.state }, { code: bob.code, state: "unknown" });
  const book = alice.vault.contact_confirm(first.pending, NOW);
  assert.equal(book.rev, 1);
  assert.ok(book.blob instanceof Uint8Array && book.blob.length > 0);
  // Not in the book until the server has it.
  assert.deepEqual(alice.vault.contacts_list(), []);
  alice.vault.contacts_rollback();
  assert.deepEqual(alice.vault.contacts_list(), []);
  assert.equal(code(() => alice.vault.contacts_commit(1)), "invalid_input");
  // The candidate is used up.
  assert.equal(code(() => alice.vault.contact_confirm(first.pending, NOW)), "invalid_handle");
  const again = alice.vault.contact_candidate(bob.pub, "bob@example.test");
  const stored = alice.vault.contact_confirm(again.pending, NOW);
  assert.equal(code(() => alice.vault.contacts_commit(2)), "invalid_input", "another revision");
  alice.vault.contacts_commit(1);
  const list = alice.vault.contacts_list();
  assert.equal(list.length, 1);
  assert.deepEqual(
    { email: list[0].email, code: list[0].code, key_generation: list[0].key_generation, verified_at: list[0].verified_at, here: list[0].here },
    { email: "bob@example.test", code: bob.code, key_generation: 1, verified_at: NOW, here: true },
  );
  assert.deepEqual(list[0].account_id, bob.pub.account_id);
  assert.equal(alice.vault.contact_candidate(bob.pub, "bob@example.test").state, "verified");
  // The book opens again from what the server stored, on this device and another.
  alice.vault.contacts_open(stored.rev, stored.blob);
  assert.equal(alice.vault.contacts_list().length, 1);
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 0);
  other.contacts_open(1, stored.blob);
  assert.equal(other.contacts_list().length, 1);
  assert.equal(other.contacts_list()[0].here, false, "confirmed elsewhere");
  assert.equal(code(() => other.contacts_open(2, stored.blob)), "decrypt", "another revision");
  // The record's floor refuses an older book.
  const removed = alice.vault.contact_remove(bob.pub.account_id);
  alice.vault.contacts_commit(removed.rev);
  assert.deepEqual(alice.vault.contacts_list(), []);
  assert.equal(code(() => alice.vault.contacts_open(1, stored.blob)), "contacts_older");
  assert.equal(code(() => alice.vault.contact_remove(bob.pub.account_id)), "invalid_input");
  // Rotated keys are "changed"; the old ones then are an attack.
  confirm(alice, bob, "bob@example.test");
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const bobNew = publicOf(bob.vault, rotated);
  assert.equal(alice.vault.contact_candidate(bobNew, "bob@example.test").state, "changed");
  const reconfirm = alice.vault.contact_candidate(bobNew, "bob@example.test");
  alice.vault.contacts_commit(alice.vault.contact_confirm(reconfirm.pending, NOW).rev);
  assert.equal(code(() => alice.vault.contact_candidate(bob.pub, "bob@example.test")), "contact_key_older");
  // Keys whose self-signature does not verify.
  assert.equal(code(() => alice.vault.contact_candidate({ ...bobNew, self_sig: fill(64, 1) }, "bob@example.test")), "decrypt");
});

test("share_seal_refuses_an_unverified_contact", () => {
  const alice = withKeys(newAccount("sharing-unverified"));
  const bob = withKeys(otherAccount("sharing-unverified-bob", 0x30));
  const item = aliceItem(alice);
  assert.equal(code(() => alice.vault.share_seal(item.handle, bob.pub, fill(16, 0x91))), "contact_unverified");
  confirm(alice, bob, "bob@example.test");
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  assert.equal(code(() => alice.vault.share_seal(item.handle, publicOf(bob.vault, rotated), fill(16, 0x91))), "contact_key_changed");
  // The recipient side: a sharer who is not confirmed opens nothing.
  const s = sealFor(alice, item, bob.pub, fill(16, 0x91));
  assert.equal(code(() => bob.vault.share_open(grantOf(alice, s), alice.pub)), "share_unverified");
});

test("a_shared_handle_cannot_be_sealed_copied_or_deleted", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { handle } = share(alice, bob, item);
  const view = bob.vault.item_view(handle);
  assert.equal(view.shared, true);
  assert.equal(view.read_only, true);
  assert.equal(view.name, "Example");
  assert.equal(bob.vault.reveal_item_field(handle, 1), "hunter2-secret");
  // The sharer's own view is not shared.
  assert.equal(alice.vault.item_view(item.handle).shared, false);
  assert.equal(alice.vault.item_view(item.handle).read_only, false);
  // The five writes.
  assert.equal(code(() => bob.vault.encrypt_item(item.id, 2, { name: "x" }, handle, NOW)), "shared_read_only");
  assert.equal(code(() => bob.vault.copy_item(handle, fill(16, 0x52), NOW)), "shared_read_only");
  assert.equal(code(() => bob.vault.make_tombstone(item.id, 2)), "shared_read_only");
  assert.equal(code(() => bob.vault.rekey_item(handle, [], false)), "shared_read_only");
  assert.equal(code(() => bob.vault.passkey_create(item.id, 2, "x", CREATE, CALLER, UV, NO_EXISTING, NOW, handle)), "shared_read_only");
  // Nor a new item under the shared id, a share or a signature of it.
  assert.equal(code(() => bob.vault.encrypt_item(item.id, 1, LOGIN_DRAFT, undefined, NOW)), "shared_read_only");
  assert.equal(code(() => bob.vault.share_seal(handle, alice.pub, fill(16, 0x92))), "shared_read_only");
  assert.equal(code(() => bob.vault.row_sign(handle, null)), "shared_read_only");
});

test("closing_a_share_closes_its_handles", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { opened, handle } = share(alice, bob, item);
  bob.vault.share_close(opened);
  assert.equal(code(() => bob.vault.item_view(handle)), "invalid_handle");
  assert.equal(code(() => bob.vault.share_close(opened)), "invalid_handle");
  // Once nothing of the share is open here, its id is the recipient's again.
  assert.ok(bob.vault.make_tombstone(item.id, 2).tomb.length > 0);
});

test("a_shared_row_must_be_signed_under_the_grants_key_and_above_the_floor", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { opened, row } = share(alice, bob, item);
  assert.equal(code(() => bob.vault.open_shared_item(opened, { ...row, row_sig: null }, null)), "shared_row_unsigned");
  assert.equal(code(() => bob.vault.open_shared_item(opened, { ...row, row_sig: fill(64, 1) }, null)), "shared_row_invalid");
  // An edit by the sharer keeps IK; the new row is signed in one step and opens.
  const edited = alice.vault.encrypt_item(item.id, 2, { name: "Renamed" }, item.handle, NOW + 1);
  const sig = alice.vault.row_sign(item.handle, null);
  assert.equal(sig.rev, 2);
  assert.deepEqual(sig.ik_commit, row.ik_commit);
  const row2 = { rev: 2, envelope: edited.envelope, tag: edited.tag, ik_commit: sig.ik_commit, row_sig: sig.row_sig };
  const h2 = bob.vault.open_shared_item(opened, row2, null);
  assert.equal(bob.vault.item_view(h2).name, "Renamed");
  // Opening a row changes no floor; the record's rises once stored, and the book's once the server has it.
  assert.ok(bob.vault.open_shared_item(opened, row, null) >= 0, "nothing raised the floor yet");
  bob.vault.sharing_record_seal_floor(opened, 2);
  assert.ok(bob.vault.open_shared_item(opened, row, null) >= 0, "sealing with the floor changes nothing by itself");
  bob.vault.sharing_floor_commit(opened, 2);
  assert.equal(code(() => bob.vault.open_shared_item(opened, row, null)), "shared_rev_lower", "the record holds the committed floor");
  const floor = bob.vault.contacts_floor(opened, 2);
  assert.equal(floor.rev, 2);
  bob.vault.contacts_commit(floor.rev);
  assert.equal(code(() => bob.vault.open_shared_item(opened, row, null)), "shared_rev_lower");
  assert.equal(bob.vault.contacts_floor(opened, 2), null, "the book holds that floor");
  const carol = withKeys(otherAccount("sharing-floor-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  confirm(carol, alice, "alice@example.test");
  const toCarol = share(alice, carol, { ...item, sealed: edited });
  assert.equal(code(() => carol.vault.open_shared_item(toCarol.opened, row, 3)), "shared_rev_lower");
  // A row under another item key than the last signature's is never signed.
  // The record's `ik_commit` counts; a device whose record does not hold the
  // item takes the one the server gives.
  assert.deepEqual(alice.vault.row_sign(item.handle, fill(32, 7)).ik_commit, sig.ik_commit, "the record's value wins");
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 0);
  other.user_keys_open(alice.up);
  const h = other.open_item(item.id, 2, edited.envelope, edited.tag);
  assert.equal(code(() => other.row_sign(h, fill(32, 7))), "shared_row_invalid");
  assert.deepEqual(other.row_sign(h, sig.ik_commit).row_sig, sig.row_sig);
  assert.deepEqual(other.row_sign(h, null).ik_commit, sig.ik_commit);
});

test("a_shared_passkey_signs_and_is_listed_as_shared", () => {
  const { alice, bob } = pair();
  const id = fill(16, 0x55);
  const created = passkeyCreate(alice.vault, id, 1, "Example", CREATE, CALLER, UV, NO_EXISTING, NOW, undefined);
  const sealed = created.item;
  const { handle } = share(alice, bob, { id, sealed, handle: created.handle });
  assert.deepEqual(bob.vault.passkey_candidates(CALLER, GET), [handle]);
  assert.equal(bob.vault.item_view(handle).shared, true);
  const got = bob.vault.passkey_get(handle, GET, CALLER, UV);
  const key = createPublicKey({ key: Buffer.from(created.response.public_key_spki), format: "der", type: "spki" });
  const signed = Buffer.concat([
    Buffer.from(got.authenticator_data),
    createHash("sha256").update(Buffer.from(got.client_data_json)).digest(),
  ]);
  assert.ok(verify("sha256", signed, { key, dsaEncoding: "der" }, Buffer.from(got.signature)));
  // The shared credential counts for `excludeCredentials` at the recipient.
  const exclude = { ...CREATE, exclude: [created.response.id] };
  assert.equal(code(() => bob.vault.passkey_create(fill(16, 0x56), 1, "x", exclude, CALLER, UV, NO_EXISTING, NOW, undefined)), "invalid_state");
});

test("rekey_item_gives_a_new_ik_and_reseals_follow_it", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { s, opened } = share(alice, bob, item);
  const r = alice.vault.rekey_item(item.handle, [{ share_id: s.share_id, recipient: bob.pub }], false, ids());
  // Bob's entry in the book moves to the new item key (the book goes up before the request).
  alice.vault.contacts_commit(r.book.rev);
  assert.equal(r.item.rev, 2);
  assert.notDeepEqual(r.ik_commit, s.ik_commit);
  assert.equal(r.reseal.length, 1);
  assert.deepEqual(r.ended, []);
  assert.deepEqual(r.reseal[0].share_id, s.share_id);
  const newRow = { rev: 2, envelope: r.item.envelope, tag: r.item.tag, ik_commit: r.ik_commit, row_sig: r.row_sig };
  // The old grant's key does not open the new row.
  assert.equal(code(() => bob.vault.open_shared_item(opened, newRow, null)), "shared_row_invalid");
  // The new grant does.
  const resealed = bob.vault.share_open(grantOf(alice, { ...r.reseal[0], item_id: item.id }), alice.pub);
  const h = bob.vault.open_shared_item(resealed, newRow, null);
  assert.equal(bob.vault.item_view(h).name, "Example");
  // The open item holds the new row: an edit keeps the new key, and the next signature agrees.
  const edited = alice.vault.encrypt_item(item.id, 3, { name: "After" }, item.handle, NOW + 2);
  const sig = alice.vault.row_sign(item.handle, null);
  assert.deepEqual(sig.ik_commit, r.ik_commit);
  bob.vault.open_shared_item(resealed, { rev: 3, envelope: edited.envelope, tag: edited.tag, ik_commit: sig.ik_commit, row_sig: sig.row_sig }, null);
  // A stop of the only share, and a recipient whose key changed is ended, never resealed.
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const ended = alice.vault.rekey_item(item.handle, [{ share_id: s.share_id, recipient: publicOf(bob.vault, rotated) }], false, ids());
  assert.deepEqual(ended.reseal, []);
  assert.deepEqual(ended.ended, [s.share_id]);
  // The re-key after a restore lowers the record's entry once per newer accepted epoch.
  assert.equal(code(() => alice.vault.rekey_item(item.handle, [], true)), "invalid_state");
  alice.vault.sharing_record_open(alice.vault.sharing_record_seal(), 1);
  alice.vault.rekey_item(item.handle, [], true);
  assert.equal(code(() => alice.vault.rekey_item(item.handle, [], true)), "invalid_state");
  assert.ok(alice.vault.rekey_item(item.handle, [], false).item.rev > 0);
  // One recipient listed twice.
  assert.equal(code(() => alice.vault.rekey_item(item.handle, [{ share_id: s.share_id, recipient: bob.pub }, { share_id: s.share_id, recipient: bob.pub }], false)), "malformed_entries");
});

test("the_record_holds_the_floor_of_a_row_it_opened_across_a_seal_whatever_the_book_holds", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { opened, row } = share(alice, bob, item);
  const edited = alice.vault.encrypt_item(item.id, 2, { name: "Renamed" }, item.handle, NOW + 1);
  const sig = alice.vault.row_sign(item.handle, null);
  bob.vault.close_item(bob.vault.open_shared_item(opened, { rev: 2, envelope: edited.envelope, tag: edited.tag, ik_commit: sig.ik_commit, row_sig: sig.row_sig }, null));
  // The record sealed with the floor is what is stored; it is opened again (a sign-out keeps it): the floor of revision 2
  // holds, though the book has none.
  const stored = bob.vault.sharing_record_seal_floor(opened, 2);
  bob.vault.sharing_floor_commit(opened, 2);
  // The room the sharer uses on this device: one floor.
  assert.equal(bob.vault.contacts_list().find((/** @type {any} */ c) => c.email === "alice@example.test")?.floors, 1);
  bob.vault.sharing_record_open(stored, 0);
  assert.equal(code(() => bob.vault.open_shared_item(opened, row, null)), "shared_rev_lower");
  bob.vault.contacts_commit(bob.vault.contacts_floor(opened, 2).rev);
  assert.equal(code(() => bob.vault.open_shared_item(opened, row, null)), "shared_rev_lower");
});

test("only_a_removal_to_make_room_lets_the_floors_of_a_contacts_shares_go", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { opened } = share(alice, bob, item);
  bob.vault.sharing_record_seal_floor(opened, 1);
  bob.vault.sharing_floor_commit(opened, 1);
  bob.vault.contacts_commit(bob.vault.contacts_floor(opened, 1).rev);
  const floorsOfAlice = () => bob.vault.contacts_list().find((/** @type {any} */ c) => c.email === "alice@example.test")?.floors;
  assert.equal(floorsOfAlice(), 1);
  // An ordinary removal (a server can lead the user to it) drops the pin only: after a new comparison the floor holds.
  bob.vault.contacts_commit(bob.vault.contact_remove(alice.pub.account_id).rev);
  confirm(bob, alice, "alice@example.test");
  assert.equal(floorsOfAlice(), 1, "an ordinary removal keeps the floors");
  // The user's removal to make room lets them go, in the record and in the book.
  bob.vault.contacts_commit(bob.vault.contact_remove(alice.pub.account_id, true).rev);
  confirm(bob, alice, "alice@example.test");
  assert.equal(floorsOfAlice(), 0, "a removal to make room frees the room");
});

test("the_record_keeps_the_shares_across_a_seal", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  share(alice, bob, item);
  const out = alice.vault.sharing_record_open(alice.vault.sharing_record_seal(), 0);
  assert.equal(out.items.length, 1);
  assert.deepEqual(out.items[0].item_id, item.id);
});

test("the_rekey_job_refuses_an_account_that_shares", () => {
  const alice = withKeys(newAccount("sharing-rekey"));
  const stored = alice.vault.sharing_record_seal();
  const input = (extra) => ({
    base_seq: 1,
    old_checkpoint: { seq: 1, digest: fill(32, 1), mac: fill(32, 2), entries: new Uint8Array(0) },
    old_manifest: alice.created.manifest,
    items: [],
    tombstones: [],
    password_method_id: IDS.password_method_id,
    recovery_method_id: IDS.recovery_method_id,
    ...extra,
  });
  const rekey = (vault, extra) => {
    const job = new wasm.UnlockJob();
    const ke1 = job.login_start(enc.encode(PASSWORD), alice.vault.reveal_secret_key_code());
    job.login_finish(alice.server.login_start(alice.record, IDS.account_id, ke1), 1, pinned(alice.created.pinned));
    return code(() => job.rekey(vault, input(extra), alice.created.pinned, wasm.sync_memory_new()));
  };
  // The two sharing fields are required.
  assert.equal(rekey(alice.vault, {}), "invalid_input");
  assert.equal(rekey(alice.vault, { user_keys: null }), "invalid_input");
  // The vault's open keys and record count whatever the input says.
  assert.equal(rekey(alice.vault, { user_keys: null, sharing_record: null }), "unsupported");
  // On a handle with nothing open: the keys the server shows, or the stored record.
  const fresh = () =>
    signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  assert.equal(rekey(fresh(), { user_keys: alice.up, sharing_record: null }), "unsupported");
  assert.equal(rekey(fresh(), { user_keys: null, sharing_record: stored }), "unsupported");
  // A stored record that does not open is refused, never taken as empty.
  assert.equal(rekey(fresh(), { user_keys: null, sharing_record: fill(64, 9) }), "decrypt");
});

test("lock_wipes_user_keys_contacts_and_shares", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const { opened, handle } = share(alice, bob, item);
  assert.equal(bob.vault.test_user_key_seeds().length, 64);
  assert.equal(bob.vault.test_share_key(opened).length, 32);
  bob.vault.lock();
  assert.equal(bob.vault.test_user_key_seeds(), undefined);
  assert.equal(bob.vault.test_share_key(opened), undefined);
  for (const call of [
    () => bob.vault.contacts_list(),
    () => bob.vault.user_keys_rotate(),
    () => bob.vault.sharing_record_seal(),
    () => bob.vault.item_view(handle),
    () => bob.vault.open_shared_item(opened, { rev: 1, envelope: item.sealed.envelope, tag: item.sealed.tag, ik_commit: fill(32, 0), row_sig: null }, null),
  ]) {
    assert.equal(code(call), "vault_locked");
  }
});

test("the_vector_ops_of_sharing_match_the_core", () => {
  // The same files run through the core in crates/ferret-core/tests/sharing.rs
  // and tests/share.rs: every case runs in the WASM build too.
  const ops = parseOps(readFileSync(join(root, "vectors", "OPS.md"), "utf8"));
  for (const [name, group, min] of [["sharing_keys.json", "sharing_keys", 60], ["sharing_share.json", "sharing_share", 60]]) {
    const file = JSON.parse(readFileSync(join(root, "vectors", "internal", name), "utf8"));
    assert.equal(file.group, group);
    const r = runVectorFile(wasm, file, ops);
    assert.deepEqual(r.failures, [], name);
    assert.equal(r.skipped, 0, name);
    assert.equal(r.passed, file.cases.length, name);
    assert.ok(r.passed >= min, `${name}: ${r.passed}`);
    assert.ok(file.cases.some((c) => c.status === "invalid"), name);
  }
});

test("no_book_is_refused_below_the_records_book_floor", () => {
  // A fresh device with no floor takes "no book" (a 404) as the empty book.
  const alice = withKeys(newAccount("sharing-404"));
  const bob = withKeys(otherAccount("sharing-404-bob", 0x30));
  const book = confirm(alice, bob, "bob@example.test");
  assert.equal(book.rev, 1);
  // With a floor in this restore epoch, a server that hides the book cannot
  // drop it, its contacts and its floors.
  assert.equal(code(() => alice.vault.contacts_open(0, null)), "contacts_older");
  assert.equal(alice.vault.contacts_list().length, 1, "the book stays as it was");
  // The same on a device that only has the stored record.
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(alice.vault.sharing_record_seal(), 0);
  assert.equal(code(() => other.contacts_open(0, null)), "contacts_older");
  // After a newer accepted restore epoch the floor no longer holds.
  alice.vault.sharing_record_open(alice.vault.sharing_record_seal(), 1);
  alice.vault.contacts_open(0, null);
  assert.equal(alice.vault.contacts_list().length, 0);
});

test("a_re_key_that_keeps_a_share_needs_the_book_and_a_stop_does_not", () => {
  const { vault } = newAccount("sharing-rekey-book");
  vault.sharing_record_open(null, 0);
  const up = vault.user_keys_new(null);
  vault.user_keys_commit();
  // The upload is signed with the operation the server checks (user-keys.put).
  assert.equal(vault.auth_sign("user-keys.put", fill(32, 4), enc.encode(JSON.stringify({ key_generation: up.key_generation }))).length, 64);
  const item = aliceItem({ vault });
  const keep = [{ share_id: fill(16, 0x91), recipient: publicOf(vault, up) }];
  assert.equal(code(() => vault.rekey_item(item.handle, keep, false)), "invalid_state");
  // A stop is never made without the book (the stopped share must leave it); a re-key of this device alone is.
  assert.equal(code(() => vault.rekey_item(item.handle, [], false, new Uint8Array(0))), "invalid_state");
  assert.equal(vault.rekey_item(item.handle, [], false).item.rev, 2);
});

test("after_an_accepted_restore_the_devices_newer_book_goes_up_again", () => {
  // The device holds book 2; a restore brought the server back to book 1.
  const alice = withKeys(newAccount("sharing-rebase"));
  const bob = withKeys(otherAccount("sharing-rebase-bob", 0x30));
  const carol = withKeys(otherAccount("sharing-rebase-carol", 0x40));
  const first = confirm(alice, bob, "bob@example.test");
  const second = confirm(alice, carol, "carol@example.test");
  assert.equal(second.rev, 2);
  // In the same restore epoch the older book is refused.
  assert.equal(code(() => alice.vault.contacts_open(first.rev, first.blob)), "contacts_older");
  // After the restore is accepted the server's book opens, and the device's copy goes up as its next revision.
  alice.vault.sharing_record_open(alice.vault.sharing_record_seal(), 1);
  alice.vault.contacts_open(first.rev, first.blob);
  assert.equal(alice.vault.contacts_list().length, 1);
  assert.equal(code(() => alice.vault.contacts_rebase(1, first.blob)), "invalid_input", "not newer than the server's");
  assert.equal(code(() => alice.vault.contacts_rebase(3, second.blob)), "decrypt", "another revision");
  const up = alice.vault.contacts_rebase(second.rev, second.blob);
  assert.equal(up.rev, 2, "the next revision of the server's book");
  alice.vault.contacts_commit(up.rev);
  assert.deepEqual(alice.vault.contacts_list().map((c) => c.email).sort(), ["bob@example.test", "carol@example.test"]);
  // What went up opens on another device at the server's revision.
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 1);
  other.contacts_open(up.rev, up.blob);
  assert.equal(other.contacts_list().length, 2);
});

test("a_contact_whose_book_keys_the_pin_refuses_is_marked", () => {
  const { alice, bob } = pair();
  assert.deepEqual(alice.vault.contacts_list().map((c) => c.refused), [false]);
  // A copy of the book with Bob's first keys (sealed as revision 2, never stored).
  const firstKeysBook = alice.vault.contacts_seal();
  alice.vault.contacts_rollback();
  // Bob rotates and Alice confirms his new keys: her device pins generation 2.
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const candidate = alice.vault.contact_candidate(publicOf(bob.vault, rotated), "bob@example.test");
  assert.equal(candidate.state, "changed");
  alice.vault.contacts_commit(alice.vault.contact_confirm(candidate.pending, NOW).rev);
  assert.deepEqual(alice.vault.contacts_list().map((c) => [c.key_generation, c.refused]), [[2, false]]);
  // After an accepted restore a book with Bob's first keys opens, and the pin refuses that contact: warn.
  alice.vault.sharing_record_open(alice.vault.sharing_record_seal(), 1);
  alice.vault.contacts_open(firstKeysBook.rev, firstKeysBook.blob);
  assert.equal(alice.vault.contacts_list().length, 1);
  assert.deepEqual(alice.vault.contacts_list().map((c) => [c.key_generation, c.refused]), [[1, true]]);
  assert.equal(code(() => alice.vault.contact_candidate(bob.pub, "bob@example.test")), "contact_key_older");
});

test("a_confirmation_takes_the_active_shares_and_refuses_a_list_that_is_not_one", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const s = sealFor(alice, item, bob.pub, fill(16, 0x92));
  const share = bob.vault.share_open(grantOf(alice, s), alice.pub);
  bob.vault.contacts_commit(bob.vault.contacts_floor(share, 1).rev);
  // With the active shares named, a confirmation that fits goes as it does without them.
  const carol = withKeys(otherAccount("sharing-room-carol", 0x40));
  const candidate = bob.vault.contact_candidate(carol.pub, "carol@example.test");
  const active = new Uint8Array([...alice.vault.context().account_id, ...s.item_id]);
  bob.vault.contacts_commit(bob.vault.contact_confirm(candidate.pending, NOW, active).rev);
  assert.deepEqual(bob.vault.contacts_list().map((c) => c.email).sort(), ["alice@example.test", "carol@example.test"]);
  // A list that does not name whole shares (32 bytes each) is refused.
  for (const bad of [fill(16, 1), fill(33, 2), new Uint8Array([...active, 1])]) {
    const again = bob.vault.contact_candidate(carol.pub, "carol@example.test");
    assert.equal(code(() => bob.vault.contact_confirm(again.pending, NOW, bad)), "invalid_input");
  }
});

test("a_candidate_of_older_keys_made_before_a_newer_confirmation_cannot_lower_the_book", () => {
  const { alice, bob } = pair();
  // Alice opens a comparison of Bob's first keys (the book holds them), and leaves it open.
  const stale = alice.vault.contact_candidate(bob.pub, "bob@example.test");
  assert.equal(stale.state, "verified");
  // Bob rotates and Alice confirms his new keys.
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const fresh = alice.vault.contact_candidate(publicOf(bob.vault, rotated), "bob@example.test");
  alice.vault.contacts_commit(alice.vault.contact_confirm(fresh.pending, NOW).rev);
  // The comparison of the first keys, answered "match" now, never takes the book back to them.
  assert.equal(code(() => alice.vault.contact_confirm(stale.pending, NOW)), "contact_key_older");
  assert.deepEqual(alice.vault.contacts_list().map((c) => c.key_generation), [2]);
});

test("removing_a_contact_lets_a_new_comparison_take_older_keys_and_nothing_else_does", () => {
  const { alice, bob } = pair();
  // Bob's first keys are copied aside, then he rotates and Alice confirms generation 2: her device pins it.
  const first = bob.pub;
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const second = alice.vault.contact_candidate(publicOf(bob.vault, rotated), "bob@example.test");
  alice.vault.contacts_commit(alice.vault.contact_confirm(second.pending, NOW).rev);
  // A legitimate restore took Bob back to his first keys. Without a removal they are refused for good.
  assert.equal(code(() => alice.vault.contact_candidate(first, "bob@example.test")), "contact_key_older");
  // A removal the server has not taken yet changes nothing either.
  alice.vault.contact_remove(first.account_id);
  alice.vault.contacts_rollback();
  assert.equal(code(() => alice.vault.contact_candidate(first, "bob@example.test")), "contact_key_older");
  // Alice removes Bob (the server takes the book): the pin of him goes with the contact.
  const removed = alice.vault.contact_remove(first.account_id);
  alice.vault.contacts_commit(removed.rev);
  assert.deepEqual(alice.vault.contacts_list(), []);
  // A new comparison of all 30 digits is offered for his first keys, and confirms them.
  const again = alice.vault.contact_candidate(first, "bob@example.test");
  assert.equal(again.state, "unknown");
  assert.equal(again.code, bob.code);
  alice.vault.contacts_commit(alice.vault.contact_confirm(again.pending, NOW).rev);
  assert.deepEqual(alice.vault.contacts_list().map((c) => [c.key_generation, c.here, c.refused]), [[1, true, false]]);
  assert.equal(alice.vault.contact_candidate(first, "bob@example.test").state, "verified");
});

test("a_removal_on_one_device_lets_the_other_device_compare_older_keys", () => {
  const { alice, bob } = pair();
  // Bob's first keys are copied aside, then he rotates and Alice confirms generation 2 on device A.
  const first = bob.pub;
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const second = alice.vault.contact_candidate(publicOf(bob.vault, rotated), "bob@example.test");
  const withSecond = alice.vault.contact_confirm(second.pending, NOW);
  alice.vault.contacts_commit(withSecond.rev);
  // Device B of Alice opens that book: it pins Bob's generation 2 and refuses his first keys.
  const deviceB = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  deviceB.sharing_record_open(null, 0);
  deviceB.contacts_open(withSecond.rev, withSecond.blob);
  assert.equal(deviceB.contacts_list().length, 1);
  assert.equal(code(() => deviceB.contact_candidate(first, "bob@example.test")), "contact_key_older");
  // A legitimate restore took Bob back to his first keys; device A removes him.
  const removed = alice.vault.contact_remove(first.account_id);
  alice.vault.contacts_commit(removed.rev);
  // Device B opens the newer book without Bob: its pin of him goes, also across a seal of its record.
  deviceB.contacts_open(removed.rev, removed.blob);
  assert.equal(deviceB.contacts_list().length, 0);
  // The book with Bob's generation 2, shown again, is below the floor now and pins nothing.
  assert.equal(code(() => deviceB.contacts_open(withSecond.rev, withSecond.blob)), "contacts_older");
  deviceB.sharing_record_open(deviceB.sharing_record_seal(), 0);
  deviceB.contacts_open(removed.rev, removed.blob);
  assert.equal(deviceB.contacts_list().length, 0);
  const again = deviceB.contact_candidate(first, "bob@example.test");
  assert.equal(again.state, "unknown");
  assert.equal(again.code, bob.code);
  // Device B compares all 30 digits and confirms his first keys: confirmed here, not refused.
  const confirmed = deviceB.contact_confirm(again.pending, NOW);
  deviceB.contacts_commit(confirmed.rev);
  assert.deepEqual(deviceB.contacts_list().map((c) => [c.key_generation, c.here, c.refused]), [[1, true, false]]);
  assert.equal(deviceB.contact_candidate(first, "bob@example.test").state, "verified");
  // Device A, which removed Bob, takes that book too.
  alice.vault.contacts_open(confirmed.rev, confirmed.blob);
  assert.equal(alice.vault.contacts_list().length, 1);
  assert.deepEqual(alice.vault.contacts_list().map((c) => [c.key_generation, c.here, c.refused]), [[1, false, false]]);
});

/** 16-byte ids one after the other, as `rekey_item`'s `keep` takes them. */
const ids = (...list) => {
  const out = new Uint8Array(16 * list.length);
  list.forEach((id, n) => out.set(id, 16 * n));
  return out;
};

test("a_re_key_seals_only_to_shares_the_book_holds_and_a_stop_drops_them_first", () => {
  const { alice, bob } = pair();
  // Carol is a confirmed contact both ways, but Alice never shares the item with Carol.
  const carol = withKeys(otherAccount("sharing-own-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  confirm(carol, alice, "alice@example.test");
  const item = aliceItem(alice);
  const { s } = share(alice, bob, item);
  // The share went into the book: another device of Alice that opens it has it.
  const injected = fill(16, 0x9c);
  const remaining = [{ share_id: injected, recipient: carol.pub }, { share_id: s.share_id, recipient: bob.pub }];
  const r = alice.vault.rekey_item(item.handle, remaining, false, ids());
  assert.deepEqual(r.unknown, [injected], "the share the server made up is never sealed to");
  assert.deepEqual(r.ended, []);
  assert.deepEqual(r.reseal.map((g) => g.share_id), [s.share_id]);
  assert.ok(r.book, "Bob's entry moves to the new item key");
  alice.vault.contacts_commit(r.book.rev);
  // A share the server's list did not show (another device made it meanwhile, or it is paused) stays in the book as it is.
  const unlisted = alice.vault.rekey_item(item.handle, [], false, ids());
  assert.equal(unlisted.book, null, "nothing of the book changes");
  // A stop of Bob's share: the book without it goes up first; afterwards that share is unknown too.
  const stopped = alice.vault.rekey_item(item.handle, [], false, ids(s.share_id));
  assert.ok(stopped.book && stopped.book.rev > 0, "the book without the share is staged");
  alice.vault.contacts_commit(stopped.book.rev);
  const after = alice.vault.rekey_item(item.handle, [{ share_id: s.share_id, recipient: bob.pub }], false, ids());
  assert.deepEqual(after.unknown, [s.share_id]);
  assert.deepEqual(after.reseal, []);
  // A re-key of this device alone (`stop` null) leaves the book as it is.
  const second = aliceItem(alice, fill(16, 0x5a));
  share(alice, bob, second, fill(16, 0x9d));
  assert.equal(alice.vault.rekey_item(second.handle, [], false, null).book, null);
  // More than ten remaining shares are refused.
  const eleven = Array.from({ length: 11 }, (_, n) => ({ share_id: fill(16, 0xa0 + n), recipient: bob.pub }));
  assert.equal(code(() => alice.vault.rekey_item(item.handle, eleven, false, ids())), "malformed_entries");
});

test("the_book_holds_the_users_shares_for_every_device", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const s = sealFor(alice, item, bob.pub, fill(16, 0x91));
  const s2 = s;
  alice.vault.contacts_commit(s.book.rev);
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 0);
  other.user_keys_open(alice.up);
  other.contacts_open(s2.book.rev, s2.book.blob);
  const h = other.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  const r = other.rekey_item(h, [{ share_id: s.share_id, recipient: bob.pub }], false, ids());
  assert.deepEqual(r.reseal.map((g) => g.share_id), [s.share_id]);
  assert.deepEqual(r.unknown, []);
  // A resurrection re-keys with nothing remaining and nothing kept: the item's shares leave the book (a deletion ended them),
  // so a server that lists the old share again afterwards gets no seal.
  const resurrected = other.rekey_item(h, [], false, ids(item.id));
  other.contacts_commit(resurrected.book.rev);
  const gone = other.rekey_item(h, [{ share_id: s.share_id, recipient: bob.pub }], false, ids());
  assert.deepEqual(gone.unknown, [s.share_id]);
});

test("share_seal_refuses_a_row_under_another_item_key_than_the_last_signatures", () => {
  const { alice, bob } = pair();
  const carol = withKeys(otherAccount("sharing-seal-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  const item = aliceItem(alice);
  share(alice, bob, item);
  // A stop gives the item a new key; the record holds its commitment.
  const stopped = alice.vault.rekey_item(item.handle, [], false, ids(fill(16, 0x91)));
  alice.vault.contacts_commit(stopped.book.rev);
  // A version from before the stop (an older client's "Keep mine") is never sealed to anyone.
  const old = alice.vault.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  assert.equal(code(() => alice.vault.share_seal(old, carol.pub, fill(16, 0x92), null)), "shared_row_invalid");
  // The new row is.
  const fresh = alice.vault.open_item(item.id, 2, stopped.item.envelope, stopped.item.tag);
  alice.vault.share_seal(fresh, carol.pub, fill(16, 0x92), null);
  // A device whose record does not hold the item takes the commitment the server gives.
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 0);
  other.user_keys_open(alice.up);
  other.contacts_open(stopped.book.rev, stopped.book.blob);
  const h = other.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  assert.equal(code(() => other.share_seal(h, carol.pub, fill(16, 0x93), stopped.ik_commit)), "shared_row_invalid");
});

test("a_contact_no_longer_in_the_book_can_be_forgotten_on_this_device", () => {
  const { alice, bob } = pair();
  const first = bob.pub;
  const rotated = bob.vault.user_keys_rotate();
  bob.vault.user_keys_commit();
  const second = alice.vault.contact_candidate(publicOf(bob.vault, rotated), "bob@example.test");
  const withSecond = alice.vault.contact_confirm(second.pending, NOW);
  alice.vault.contacts_commit(withSecond.rev);
  // Device B pins Bob's generation 2, then accepts a restore: its pin is carried over.
  const deviceB = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  deviceB.sharing_record_open(null, 0);
  deviceB.contacts_open(withSecond.rev, withSecond.blob);
  deviceB.sharing_record_open(deviceB.sharing_record_seal(), 1);
  // Device A removes Bob. B opens that book, and the restore guard keeps its pin of Bob.
  const removed = alice.vault.contact_remove(first.account_id);
  alice.vault.contacts_commit(removed.rev);
  deviceB.contacts_open(removed.rev, removed.blob);
  assert.equal(code(() => deviceB.contact_candidate(first, "bob@example.test")), "contact_key_older");
  // "Remove on this device": nothing to stage, the pin goes, and a new comparison is offered.
  assert.equal(deviceB.contact_remove(first.account_id), null);
  assert.equal(deviceB.contact_candidate(first, "bob@example.test").state, "unknown");
  // An account the device neither has in the book nor pins is still refused.
  assert.equal(code(() => deviceB.contact_remove(fill(16, 0x77))), "invalid_input");
});

test("a_book_that_never_learned_of_a_stop_seals_nothing_to_the_stopped_share", () => {
  const { alice, bob } = pair();
  const carol = withKeys(otherAccount("sharing-stale-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  confirm(carol, alice, "alice@example.test");
  const item = aliceItem(alice);
  const toBob = share(alice, bob, item).s;
  const toCarol = share(alice, carol, item, fill(16, 0x92)).s;
  const before = alice.vault.contacts_seal(); // the book with both shares, as a device that lags behind holds it
  alice.vault.contacts_rollback();
  // Carol's share is stopped: Bob's moves to the new item key, Carol's leaves the book.
  const stopped = alice.vault.rekey_item(item.handle, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids(toCarol.share_id));
  alice.vault.contacts_commit(stopped.book.rev);
  // Another device of Alice opens the book from before the stop and the row after it; the server lists Carol's share again.
  const lagging = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  lagging.sharing_record_open(null, 0);
  lagging.user_keys_open(alice.up);
  lagging.contacts_open(before.rev, before.blob);
  const h = lagging.open_item(item.id, 2, stopped.item.envelope, stopped.item.tag);
  const both = [{ share_id: toBob.share_id, recipient: bob.pub }, { share_id: toCarol.share_id, recipient: carol.pub }];
  const r = lagging.rekey_item(h, both, false, ids());
  assert.ok(!r.reseal.some((g) => g.share_id.every((b, n) => b === toCarol.share_id[n])), "nothing is sealed to the stopped share");
  assert.ok(r.unknown.some((id) => id.every((b, n) => b === toCarol.share_id[n])));
});

test("a_share_another_device_made_stays_when_this_device_re_keys_without_it", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const s = sealFor(alice, item, bob.pub, fill(16, 0x91));
  alice.vault.contacts_commit(s.book.rev);
  // Device B opens the book that holds the share, and re-keys the item from an outgoing list that does not show it yet.
  const other = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  other.sharing_record_open(null, 0);
  other.user_keys_open(alice.up);
  other.contacts_open(s.book.rev, s.book.blob);
  const h = other.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  assert.equal(other.rekey_item(h, [], false, ids()).book, null, "the share stays in the book as it is");
  // The server refuses that re-key (its list of shares changed): the item is opened again from the server's row, and the
  // re-key that lists the share seals to it, as the entry was kept.
  const again = other.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  const listed = other.rekey_item(again, [{ share_id: s.share_id, recipient: bob.pub }], false, ids());
  assert.deepEqual(listed.reseal.map((g) => g.share_id), [s.share_id]);
});

test("a_prune_drops_only_the_book_entries_of_items_that_are_gone", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const s = sealFor(alice, item, bob.pub, fill(16, 0x91));
  alice.vault.contacts_commit(s.book.rev);
  // The share is kept while its share or its item is named (listed by the server, or live on this device).
  assert.equal(alice.vault.contacts_seal(ids(item.id)), null);
  assert.equal(alice.vault.contacts_seal(ids(s.share_id)), null);
  // Neither named: the item was deleted, and its entry goes.
  const pruned = alice.vault.contacts_seal(ids(fill(16, 0x01)));
  assert.ok(pruned && pruned.rev > s.book.rev);
  alice.vault.contacts_commit(pruned.rev);
  const h = alice.vault.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  assert.deepEqual(alice.vault.rekey_item(h, [{ share_id: s.share_id, recipient: bob.pub }], false, ids()).unknown, [s.share_id]);
});

test("a_stop_the_server_never_took_leaves_the_other_shares_sealed_to_at_the_next_re_key", () => {
  const { alice, bob } = pair();
  const carol = withKeys(otherAccount("sharing-failed-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  confirm(carol, alice, "alice@example.test");
  const item = aliceItem(alice);
  const toBob = share(alice, bob, item).s;
  const toCarol = share(alice, carol, item, fill(16, 0x92)).s;
  // Carol's share is stopped: the book goes up (Bob at the new key), and then the request fails.
  const stopped = alice.vault.rekey_item(item.handle, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids(toCarol.share_id));
  alice.vault.contacts_commit(stopped.book.rev);
  // The server still holds the row from before the stop; the device opens it again and re-keys (twice, the first request
  // failing too): Bob is sealed to each time, never named unknown.
  for (const round of [1, 2]) {
    const h = alice.vault.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
    const r = alice.vault.rekey_item(h, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids(toCarol.share_id));
    assert.deepEqual(r.reseal.map((g) => g.share_id), [toBob.share_id], `round ${round}`);
    assert.deepEqual(r.unknown, []);
    alice.vault.contacts_commit(r.book.rev);
  }
});

test("a_keep_mine_leaves_the_book_as_it_is_and_its_shares_end_at_the_next_re_key", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const toBob = share(alice, bob, item).s;
  // The seam re-keys the kept version on this device alone and leaves the book as it is.
  const kept = alice.vault.rekey_item(item.handle, [], false, null);
  assert.equal(kept.book, null);
  // The upkeep re-keys the version the engine wrote: Bob's entry is not for its key, so his share ends as unknown.
  const h = alice.vault.open_item(item.id, kept.item.rev, kept.item.envelope, kept.item.tag);
  const up = alice.vault.rekey_item(h, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids());
  assert.deepEqual(up.reseal, []);
  assert.deepEqual(up.unknown, [toBob.share_id]);
});

test("a_re_key_that_seals_to_nobody_moves_no_stale_entry_of_a_stopped_share", () => {
  const { alice, bob } = pair();
  const carol = withKeys(otherAccount("sharing-stale-move-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  confirm(carol, alice, "alice@example.test");
  const item = aliceItem(alice);
  const toBob = share(alice, bob, item).s;
  const toCarol = share(alice, carol, item, fill(16, 0x92)).s;
  const before = alice.vault.contacts_seal(null); // the book with both shares, as a device that lags behind holds it
  alice.vault.contacts_rollback();
  const stopped = alice.vault.rekey_item(item.handle, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids(toCarol.share_id));
  alice.vault.contacts_commit(stopped.book.rev);
  // The lagging device holds the row after the stop and the book from before it. A re-key that seals to nobody (a "Keep mine"
  // of its own, or the server listing nobody) must not move Carol's stale entry to the new key.
  const lagging = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  lagging.sharing_record_open(null, 0);
  lagging.user_keys_open(alice.up);
  lagging.contacts_open(before.rev, before.blob);
  const h = lagging.open_item(item.id, 2, stopped.item.envelope, stopped.item.tag);
  const moved = lagging.rekey_item(h, [], false, new Uint8Array(0));
  if (moved.book) lagging.contacts_commit(moved.book.rev);
  // The server takes it and then lists Carol: nothing is sealed to her.
  const next = lagging.open_item(item.id, moved.item.rev, moved.item.envelope, moved.item.tag);
  const r = lagging.rekey_item(next, [{ share_id: toCarol.share_id, recipient: carol.pub }], false, ids());
  assert.deepEqual(r.reseal, []);
  assert.equal(r.unknown.length, 1);
});

test("a_keep_mine_over_the_servers_row_keeps_its_shares_and_the_recipient_opens_the_kept_version", () => {
  const { alice, bob } = pair();
  const item = aliceItem(alice);
  const toBob = share(alice, bob, item).s;
  // This device kept its own version of the item (written at revision 1 here too); the server's row is revision 1 under the
  // shared key, which the device holds. The seam re-keys the kept version and names the server's row.
  const kept = alice.vault.encrypt_item(item.id, 2, { name: "Kept" }, alice.vault.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag), NOW + 5);
  const below = alice.vault.open_item(item.id, 2, kept.envelope, kept.tag);
  const server = alice.vault.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  const fresh = alice.vault.rekey_item(below, [], false, null, null, server);
  assert.ok(fresh.book, "Bob's share moves to the fresh key");
  alice.vault.contacts_commit(fresh.book.rev);
  // The upkeep re-keys the version the engine wrote: Bob's share is sealed again, not ended.
  const h = alice.vault.open_item(item.id, fresh.item.rev, fresh.item.envelope, fresh.item.tag);
  const up = alice.vault.rekey_item(h, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids());
  assert.deepEqual(up.reseal.map((g) => g.share_id), [toBob.share_id]);
  assert.deepEqual(up.unknown, []);
  // Bob opens the kept version with the new grant.
  const opened = bob.vault.share_open(grantOf(alice, { ...up.reseal[0], item_id: item.id }), alice.pub);
  const row = { rev: up.item.rev, envelope: up.item.envelope, tag: up.item.tag, ik_commit: up.ik_commit, row_sig: up.row_sig };
  assert.equal(bob.vault.item_view(bob.vault.open_shared_item(opened, row, null)).name, "Kept");
});

test("a_keep_mine_on_a_lagging_device_moves_no_stale_entry_of_a_stopped_share", () => {
  const { alice, bob } = pair();
  const carol = withKeys(otherAccount("sharing-keep-lag-carol", 0x50));
  confirm(alice, carol, "carol@example.test");
  confirm(carol, alice, "alice@example.test");
  const item = aliceItem(alice);
  const toBob = share(alice, bob, item).s;
  const toCarol = share(alice, carol, item, fill(16, 0x92)).s;
  const before = alice.vault.contacts_seal(null);
  alice.vault.contacts_rollback();
  const stopped = alice.vault.rekey_item(item.handle, [{ share_id: toBob.share_id, recipient: bob.pub }], false, ids(toCarol.share_id));
  alice.vault.contacts_commit(stopped.book.rev);
  // The lagging device keeps its version from before the stop over the server's row after it, with the book from before.
  const lagging = signIn(alice.server, alice.record, PASSWORD, alice.vault.reveal_secret_key_code(), pinned(alice.created.pinned), alice.created.wraps[0]).vault;
  lagging.sharing_record_open(null, 0);
  lagging.user_keys_open(alice.up);
  lagging.contacts_open(before.rev, before.blob);
  const below = lagging.open_item(item.id, 1, item.sealed.envelope, item.sealed.tag);
  const server = lagging.open_item(item.id, 2, stopped.item.envelope, stopped.item.tag);
  const fresh = lagging.rekey_item(below, [], false, null, null, server);
  assert.equal(fresh.book, null, "no entry of that book names the server row's key: nothing moves");
});
