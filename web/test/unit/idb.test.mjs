// Opening the database.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { IDBFactory, IDBKeyRange } from "fake-indexeddb";
import { DB_VERSION, openStore, serverKey, STORES } from "../../src/store/idb.mjs";
import { web } from "./helpers.mjs";
import { freshStore } from "./idbHelpers.mjs";

test("the_store_tells_its_owner_when_another_tab_upgrades_the_database", async () => {
  let closed = 0;
  const db = await freshStore(() => {
    closed += 1;
  });
  // Another tab opens a newer version: this connection is asked to let go.
  const upgrade = db.factory.open("ferret", DB_VERSION + 1);
  await new Promise((resolve, reject) => {
    upgrade.onsuccess = () => {
      upgrade.result.close();
      resolve(undefined);
    };
    upgrade.onerror = () => reject(upgrade.error);
  });
  assert.equal(closed, 1);
});

test("the_database_has_the_nine_stores_of_version_4", async () => {
  const db = await freshStore();
  assert.equal(DB_VERSION, 4);
  assert.equal(STORES.length, 9);
  assert.deepEqual([...db.store.db.objectStoreNames].sort(), [...STORES].sort());
});

test("a_server_is_known_by_its_origin", () => {
  assert.equal(serverKey("https://vault.example"), "https://vault.example");
  assert.equal(serverKey("https://vault.example/"), "https://vault.example");
  assert.equal(serverKey("https://vault.example/app/?x=1#y"), "https://vault.example");
  assert.equal(serverKey("HTTPS://Vault.Example:443/"), "https://vault.example");
  assert.equal(serverKey("http://127.0.0.1:3041"), "http://127.0.0.1:3041");
  for (const bad of ["", "vault.example", "javascript:alert(1)", "file:///etc/passwd", null, 5]) {
    assert.throws(() => serverKey(bad), TypeError, String(bad));
  }
});

test("the_store_service_offers_one_sign_in_lookup", async () => {
  const { default: service } = await import("../../src/services/store.service.mjs");
  const store = service.create({});
  assert.equal(typeof store.pinnedForSignIn, "function");
  assert.equal("loadPinned" in store, false);
  assert.equal("loadPinnedByAccount" in store, false);
});

test("the_store_service_offers_sync_state_trash_and_forget", async () => {
  const { default: service } = await import("../../src/services/store.service.mjs");
  const store = service.create({});
  for (const name of ["loadSyncState", "saveSyncState", "forgetServer", "pendingWrites"]) {
    assert.equal(typeof store[name], "function", name);
  }
  for (const name of ["put", "all", "get", "remove", "purgeBefore", "clear"]) {
    assert.equal(typeof store.trash[name], "function", `trash.${name}`);
  }
});

// ------------------------------------------------------------ version 3 -> 4

/** The eight stores of version 3, as 0.13 made them. */
const V3 = Object.freeze({
  pinned: { keyPath: ["serverUrl", "accountId"], indexes: [["by_email", ["serverUrl", "email"], {}]] },
  rows: {},
  outbox: { autoIncrement: true, indexes: [["by_scope", ["accountId", "vaultId", "vkEpoch"], {}], ["by_idem", ["accountId", "vaultId", "vkEpoch", "idem"], { unique: true }]] },
  settings: {},
  device_secrets: {},
  sync_state: { keyPath: ["serverUrl", "accountId"] },
  trash: { keyPath: ["accountId", "vaultId", "vkEpoch", "itemId"] },
  device_keys: { keyPath: "serverUrl" },
});

/** A value of a golden file with its tagged bytes (a CryptoKey stands in as its raw bytes: it is compared as a value). */
function decodeGolden(x) {
  if (x === null || typeof x !== "object") return x;
  if (Array.isArray(x)) return x.map(decodeGolden);
  const keys = Object.keys(x);
  if (keys.length === 1 && (keys[0] === "$bytes" || keys[0] === "$aesGcmKey")) return Uint8Array.from(Buffer.from(x[keys[0]], "hex"));
  if (keys.length === 1 && keys[0] === "$bigint") return BigInt(x.$bigint);
  return Object.fromEntries(keys.map((k) => [k, decodeGolden(x[k])]));
}

/** Every key and value of each store, read straight from the database. */
function dumpAll(db, names) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(names, "readonly");
    const out = {};
    for (const name of names) {
      const table = tx.objectStore(name);
      out[name] = { keyPath: table.keyPath, autoIncrement: table.autoIncrement, indexes: [...table.indexNames].sort() };
      table.getAllKeys().onsuccess = (e) => {
        out[name].keys = e.target.result;
      };
      table.getAll().onsuccess = (e) => {
        out[name].values = e.target.result;
      };
    }
    tx.oncomplete = () => resolve(out);
    tx.onerror = () => reject(tx.error);
  });
}

test("the_v4_upgrade_creates_shared_and_touches_no_record", async () => {
  // A database of version 3, as 0.13 left it: the golden records of version 2 (rows, an outbox with its counter, the
  // pinned record, the sync state, the trash, the settings) and a device key of version 3.
  const factory = new IDBFactory();
  const old = await new Promise((resolve, reject) => {
    const request = factory.open("ferret", 3);
    request.onupgradeneeded = () => {
      for (const [name, { keyPath, autoIncrement, indexes }] of Object.entries(V3)) {
        const table = request.result.createObjectStore(name, { ...(keyPath ? { keyPath } : {}), ...(autoIncrement ? { autoIncrement } : {}) });
        for (const [index, path, options] of indexes ?? []) table.createIndex(index, path, options);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const golden = join(web, "test", "fixtures", "stored", "v2");
  await new Promise((resolve, reject) => {
    const tx = old.transaction(Object.keys(V3), "readwrite");
    for (const file of readdirSync(golden).sort()) {
      const data = JSON.parse(readFileSync(join(golden, file), "utf8"));
      for (const { key, value } of data.records) {
        if (key === undefined) tx.objectStore(data.store).put(decodeGolden(value));
        else tx.objectStore(data.store).put(decodeGolden(value), decodeGolden(key));
      }
    }
    tx.objectStore("device_keys").put({ serverUrl: "https://vault.example", deviceId: "ab".repeat(16), accountId: "cd".repeat(16), refreshToken: "x".repeat(43) });
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  const before = await dumpAll(old, Object.keys(V3));
  for (const name of ["rows", "outbox", "pinned", "device_keys"]) assert.ok(before[name].values.length > 0, `${name} has records`);
  old.close();

  const store = await openStore(factory, "ferret", IDBKeyRange);
  assert.equal(store.db.version, 4);
  assert.deepEqual([...store.db.objectStoreNames].sort(), [...Object.keys(V3), "shared"].sort(), "one store more, and only that one");
  const after = await dumpAll(store.db, [...Object.keys(V3), "shared"]);
  for (const name of Object.keys(V3)) assert.deepEqual(after[name], before[name], `${name} is as it was`);
  assert.deepEqual(after.shared, { keyPath: ["serverUrl", "accountId", "shareId"], autoIncrement: false, indexes: [], keys: [], values: [] });
  // The outbox counter goes on after the old entries.
  const next = await new Promise((resolve, reject) => {
    const request = store.db.transaction(["outbox"], "readwrite").objectStore("outbox").add({ accountId: "a", vaultId: "b", vkEpoch: 1, idem: "c", itemId: "d" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  assert.ok(next > Math.max(...before.outbox.keys));
  store.close();
  // Opening it again changes nothing more.
  const again = await openStore(factory, "ferret", IDBKeyRange);
  assert.equal(again.db.version, 4);
  assert.deepEqual(await dumpAll(again.db, Object.keys(V3)).then((d) => Object.keys(d).map((n) => d[n].values.length)), Object.keys(V3).map((n) => before[n].values.length + (n === "outbox" ? 1 : 0)));
  again.close();
});
