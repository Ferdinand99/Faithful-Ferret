// The store `shared` (IndexedDB version 4): its records per server and account, the meta record and the device's
// sealed sharing record, what signing out and clearing leave, and the golden records of version 4 (a changed stored
// shape fails here until it has a reader for the old one).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { req, run } from "../../src/store/idb.mjs";
import { META_KEY, RECORD_KEY, shared } from "../../src/store/shared.mjs";
import { web } from "./helpers.mjs";
import { ACCOUNT, freshStore, SERVER } from "./idbHelpers.mjs";

const SCOPE = { serverUrl: SERVER, accountId: ACCOUNT };
const SHARE = "6c7d784e2500786e8707a944a0852302";

/** @param {any} x */
function decode(x) {
  if (x === null || typeof x !== "object") return x;
  if (Array.isArray(x)) return x.map(decode);
  const keys = Object.keys(x);
  if (keys.length === 1 && keys[0] === "$bytes") return Uint8Array.from(Buffer.from(x.$bytes, "hex"));
  return Object.fromEntries(keys.map((k) => [k, decode(x[k])]));
}

/** The type of every field, at every depth. @param {any} v @returns {any} */
function shapeOf(v) {
  if (v instanceof Uint8Array) return "bytes";
  if (Array.isArray(v)) return v.map(shapeOf);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, shapeOf(v[k])]));
  return v === null ? "null" : typeof v;
}

const golden = () => JSON.parse(readFileSync(join(web, "test", "fixtures", "stored", "v4", "shared.json"), "utf8")).records.map((r) => decode(r.value));

/** Every raw record of the store. @param {any} db */
const raw = (db) => run(db, ["shared"], "readonly", ([t]) => req(t.getAll()));

test("shares_meta_and_record_are_kept_per_server_and_account", async () => {
  const { store } = await freshStore();
  const grant = { share_id: SHARE, item_id: "ab".repeat(16) };
  assert.equal(await shared.get(store, SCOPE, SHARE), null);
  await shared.put(store, SCOPE, { shareId: SHARE, grant, row: null });
  assert.deepEqual(await shared.get(store, SCOPE, SHARE), { shareId: SHARE, grant, row: null });
  // A trailing slash is the same server; another account or server sees nothing of it.
  assert.ok(await shared.get(store, { ...SCOPE, serverUrl: `${SERVER}/` }, SHARE));
  assert.equal(await shared.get(store, { ...SCOPE, accountId: "ff".repeat(16) }, SHARE), null);
  assert.deepEqual(await shared.list(store, { ...SCOPE, serverUrl: "https://other.example" }), []);
  // The meta record and the device record are never listed as shares.
  assert.deepEqual(await shared.meta(store, SCOPE), { contactsRevMax: 0, restoreEpoch: 0, rekeyEpoch: 0, book: null, floors: {} });
  await shared.setMeta(store, SCOPE, { contactsRevMax: 3, restoreEpoch: 1, rekeyEpoch: 1, book: { rev: 3, blob: new Uint8Array([1]) }, floors: { "a.b": { rev: 2, epoch: 1 } } });
  await shared.setRecord(store, SCOPE, new Uint8Array([9, 9]));
  assert.deepEqual((await shared.list(store, SCOPE)).map((r) => r.shareId), [SHARE]);
  assert.deepEqual(await shared.record(store, SCOPE), new Uint8Array([9, 9]));
  assert.equal((await shared.meta(store, SCOPE)).book.rev, 3);
  // Clearing the account's shares keeps the device's sealed record (it survives a sign-out).
  await shared.clear(store, SCOPE);
  assert.deepEqual(await shared.list(store, SCOPE), []);
  assert.equal((await shared.meta(store, SCOPE)).contactsRevMax, 0);
  assert.deepEqual(await shared.record(store, SCOPE), new Uint8Array([9, 9]));
  await shared.put(store, SCOPE, { shareId: SHARE, grant, row: null });
  await shared.remove(store, SCOPE, SHARE);
  assert.equal(await shared.get(store, SCOPE, SHARE), null);
  // Ids are hex and the record is bytes: anything else is a programming error.
  await assert.rejects(shared.put(store, SCOPE, { shareId: META_KEY, grant, row: null }), TypeError);
  await assert.rejects(shared.get(store, SCOPE, RECORD_KEY), TypeError);
  await assert.rejects(shared.setRecord(store, SCOPE, /** @type {any} */ ("text")), TypeError);
});

test("stored_records_of_version_4_are_read_and_written_in_their_golden_form", async () => {
  const records = golden();
  const { store } = await freshStore();
  await run(store, ["shared"], "readwrite", async ([t]) => {
    for (const record of records) await req(t.put(record));
  });
  // Read as written.
  const [share, meta, record] = records;
  assert.deepEqual(await shared.list(store, SCOPE), [{ shareId: share.shareId, grant: share.grant, row: share.row }]);
  const { serverUrl: _s, accountId: _a, shareId: _m, ...metaFields } = meta;
  assert.deepEqual(await shared.meta(store, SCOPE), metaFields);
  assert.deepEqual(await shared.record(store, SCOPE), record.sealed);
  // What the code writes today has the form of the golden records.
  const { store: fresh } = await freshStore();
  await shared.put(fresh, SCOPE, { shareId: share.shareId, grant: share.grant, row: share.row });
  await shared.setMeta(fresh, SCOPE, metaFields);
  await shared.setRecord(fresh, SCOPE, record.sealed);
  const written = await raw(fresh);
  assert.deepEqual(written.map(shapeOf).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))), records.map(shapeOf).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))));
  assert.deepEqual(written, await raw(store), "and the same values");
  // Nothing in a kept share is a key: the grant holds the seal (to the recipient) and the row its ciphertext.
  assert.deepEqual(Object.keys(share.grant).sort(), ["created_at", "grant_sig", "ik_seal", "item_id", "key_generation", "rev", "share_id", "sharer_email", "sharer_id", "sharer_keys", "sharer_vault_id"]);
  assert.deepEqual(Object.keys(share.row).sort(), ["blob", "ik_commit", "item_id", "rev", "row_sig", "share_id", "tag"]);
});
