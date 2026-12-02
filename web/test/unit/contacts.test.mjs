// The contact book (spec Fase 1 § 4.5): a lookup by exact e-mail in the body, a confirmation uploaded at
// base_rev + 1 and merged again on 409 (only with the keys whose code the user compared), the device's floor of the
// book (a lower revision is refused, except after an accepted restore, when the newer copy goes up again), and a
// contact the device's pin refuses is marked.
import assert from "node:assert/strict";
import { test } from "node:test";
import { confirmContact, contactsOf, loadContacts, lookupContact, removeContact } from "../../src/flows/contacts.mjs";
import { ensureUserKeys } from "../../src/flows/userKeys.mjs";
import { shared } from "../../src/store/shared.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { fakeSharingClient, keysOf, SERVER, SharingServer, sharingApi, storeService } from "./sharingHelpers.mjs";

/** A device of an account with its own store, record and keys. */
async function device(server, accountId, db = null) {
  const store = storeService(db ?? (await freshStore()));
  const client = fakeSharingClient({ accountId });
  const scope = { serverUrl: SERVER, accountId };
  client.vault.sharing_record_open(await shared.record(await store.open(), scope), 0);
  const env = {
    api: sharingApi(server, accountId), client, store, scope, now: () => 1_700_000_000_000,
    record: { save: async () => shared.setRecord(await store.open(), scope, client.vault.sharing_record_seal()) },
  };
  await ensureUserKeys(env);
  await loadContacts(env);
  return env;
}

/** Someone to confirm: an account with keys on the server. */
function person(server, email, generation = 1) {
  const id = server.addAccount(email);
  server.account(id).keys = keysOf(id, generation);
  server.account(id).keysWrap = "B".repeat(139);
  return id;
}

/** Looks the person up and confirms the code. */
async function confirm(env, email) {
  const found = await lookupContact(env, email);
  return confirmContact(env, found.pending);
}

test("a_lower_contacts_rev_is_refused_except_after_an_accepted_restore", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  person(server, "bea@example.test");
  person(server, "cid@example.test");
  const env = await device(server, ada);
  await confirm(env, "bea@example.test");
  const backup = { ...server.account(ada).book };
  assert.equal(backup.rev, 1);
  await confirm(env, "cid@example.test");
  assert.equal(server.account(ada).book.rev, 2);

  // The server shows the older book: refused inside the same restore epoch, and the book that was open stays.
  server.account(ada).book = { ...backup };
  await assert.rejects(loadContacts(env), (e) => e.code === "contacts_older");
  assert.deepEqual((await contactsOf(env)).map((c) => c.email).sort(), ["bea@example.test", "cid@example.test"]);
  assert.equal(server.account(ada).book.rev, 1, "nothing was uploaded");

  // After a restore the user accepted, the older book opens, and the device's newer copy goes up again on top of it.
  env.client.vault.sharing_record_open(env.client.vault.sharing_record_seal(), 1);
  const loaded = await loadContacts(env);
  assert.equal(loaded.reuploaded, true);
  assert.equal(loaded.rev, 2);
  assert.equal(server.account(ada).book.rev, 2, "stored at base_rev + 1");
  assert.deepEqual(loaded.contacts.map((c) => c.email).sort(), ["bea@example.test", "cid@example.test"]);
  // Another device of the account reads the book the device put back.
  const other = await device(server, ada);
  assert.deepEqual((await contactsOf(other)).map((c) => c.email).sort(), ["bea@example.test", "cid@example.test"]);
  // The meta record holds the book as the server has it, so the feed opens offline.
  const meta = await shared.meta(await env.store.open(), env.scope);
  assert.equal(meta.book.rev, 2);
  assert.equal(meta.contactsRevMax, 2);
});

test("a_confirmation_that_meets_409_is_made_again_on_the_newer_book_with_the_same_keys_only", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  person(server, "bea@example.test");
  const cid = person(server, "cid@example.test");
  const one = await device(server, ada);
  const two = await device(server, ada);
  // The second device looks Cid up before the first confirms Bea.
  const cidFound = await lookupContact(two, "cid@example.test");
  assert.equal(cidFound.state, "unknown");
  await confirm(one, "bea@example.test");
  const contacts = await confirmContact(two, cidFound.pending);
  assert.deepEqual(contacts.map((c) => c.email).sort(), ["bea@example.test", "cid@example.test"], "merged with the other device's change");
  assert.equal(server.account(ada).book.rev, 2);

  // A key that changes on the server between the comparison and the upload is not what gets confirmed: the keys the
  // user compared are, and the next lookup shows the new ones as changed.
  const dan = person(server, "dan@example.test");
  const danFound = await lookupContact(two, "dan@example.test");
  await confirm(one, "bea@example.test").catch(() => undefined); // the book moves on (a no-op change)
  await removeContact(one, cid);
  server.account(dan).keys = keysOf(dan, 2);
  const after = await confirmContact(two, danFound.pending);
  assert.deepEqual(after.filter((c) => c.email === "dan@example.test").map((c) => c.keyGeneration), [1]);
  assert.ok(!after.some((c) => c.email === "cid@example.test"), "merged with the removal");
  assert.equal((await lookupContact(two, "dan@example.test")).state, "changed");
});

test("a_lookup_sends_the_e_mail_in_the_body_and_gives_the_servers_refusals", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const env = await device(server, ada);
  server.addAccount("nokeys@example.test");
  await assert.rejects(lookupContact(env, "nobody@example.test"), (e) => e.status === 404 && e.code === "not_found");
  await assert.rejects(lookupContact(env, "nokeys@example.test"), (e) => e.status === 409 && e.code === "no_sharing_keys");
  await assert.rejects(lookupContact(env, "ada@example.test"), (e) => e.code === "not_found", "the caller's own");
  for (const [, , path] of server.log) assert.ok(!path.includes("@") && !path.includes("example"), path);
  const bea = person(server, "bea@example.test");
  const found = await lookupContact(env, "bea@example.test");
  assert.equal(found.accountId, bea);
  assert.equal(found.code.split(" ").length, 6);
  await confirmContact(env, found.pending);
  assert.equal((await lookupContact(env, "bea@example.test")).state, "verified");
  server.account(bea).keys = keysOf(bea, 2);
  assert.equal((await lookupContact(env, "bea@example.test")).state, "changed");
  // Keys older than the confirmed ones are an attack: never a state to confirm.
  server.account(bea).keys = keysOf(bea, 1, "other");
  await assert.rejects(lookupContact(env, "bea@example.test"), (e) => e.code === "contact_key_older");
});

test("a_contact_the_pin_refuses_is_marked_for_a_warning", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const bea = person(server, "bea@example.test");
  const env = await device(server, ada);
  await confirm(env, "bea@example.test");
  const older = { ...server.account(ada).book };
  server.account(bea).keys = keysOf(bea, 2);
  await confirm(env, "bea@example.test");
  assert.deepEqual((await contactsOf(env)).map((c) => [c.keyGeneration, c.refused]), [[2, false]]);
  // A restore brings back the book with Bea's first keys; the device accepted it. Its pin of Bea refuses them.
  server.account(ada).book = older;
  env.client.vault.sharing_record_open(env.client.vault.sharing_record_seal(), 1);
  await shared.setMeta(await env.store.open(), env.scope, { ...(await shared.meta(await env.store.open(), env.scope)), book: null });
  const loaded = await loadContacts(env);
  assert.deepEqual(loaded.contacts.map((c) => [c.email, c.keyGeneration, c.refused]), [["bea@example.test", 1, true]]);
});

test("a_contact_no_longer_in_the_book_but_pinned_here_is_forgotten_on_this_device_only", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const bea = person(server, "bea@example.test");
  const env = await device(server, ada);
  // This device still pins Bea (another device removed Bea; the pin came over a restore), and the book does not hold Bea.
  env.client.record().contactPins[bea] = server.account(bea).keys;
  const bookBefore = server.account(ada).book.rev;
  let saved = 0;
  const save = env.record.save;
  env.record.save = async () => {
    saved += 1;
    await save();
  };
  assert.deepEqual(await removeContact(env, bea), []);
  assert.equal(env.client.record().contactPins[bea], undefined, "the pin is gone");
  assert.equal(server.account(ada).book.rev, bookBefore, "nothing was uploaded");
  assert.ok(saved > 0, "the record was stored");
  // An account the device neither holds in the book nor pins is refused.
  await assert.rejects(removeContact(env, person(server, "cid@example.test")), (e) => e.code === "invalid_input");
});

test("a_lookup_refused_as_older_keys_names_the_account_for_a_removal_on_this_device", async () => {
  const server = new SharingServer();
  const ada = server.addAccount("ada@example.test");
  const bea = person(server, "bea@example.test", 2);
  const env = await device(server, ada);
  await confirm(env, "bea@example.test");
  // The server shows Bea's first keys again (a restore of that account, or an attack).
  server.account(bea).keys = keysOf(bea, 1);
  await assert.rejects(lookupContact(env, "bea@example.test"), (e) => e.code === "contact_key_older" && e.accountId === bea && e.email === "bea@example.test");
});
