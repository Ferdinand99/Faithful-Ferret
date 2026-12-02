// "Keep mine", the restore from the trash and Undo of a deletion in the extension (spec Fase 1 § 4.4 "Re-key"): a kept
// version of an item that is, or may have been, shared goes up under a fresh item key, never under the one it had (a former
// recipient may hold that). The extension's engine gets the same seam as the web vault's (`freshKeyFor`): while the user keys
// are not open it refuses with `sharing_keys`, the engine holds the choice, and the choice is made once they are; with the keys
// open it seals the version again under a new item key (`rekey_item` of the revision below, in memory only).
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { coreClient, fakeEngines, pkg } from "./sessionHelpers.mjs";
import { fakeFeeds } from "./sharedWorld.mjs";
import { syncWorld, until } from "./syncWorld.mjs";

const SHARED = "ab".repeat(16);
const OTHER = "cd".repeat(16);
const OWN_CODE = "11111 22222 33333 44444 55555 66666";

/** The view of one version, as the core gives it (no secret in it). @param {string} name */
const viewOf = (name) => ({
  item_type: "login", name, modified: Date.UTC(2026, 10, 20), device: "Ferret for Firefox",
  fields: [{ id: "username", label: "Username", kind: "text", value: "anna@example.net" }],
  urls: [{ url: "https://login.example.net", matching: "host" }], has_notes: false,
});

/** The core's calls of the seam, recorded: the version below sealed in memory, opened, re-keyed and closed. */
function sealingCore() {
  /** @type {any[]} */
  const calls = [];
  return {
    calls,
    vault: {
      encrypt_item: (/** @type {Uint8Array} */ id, /** @type {number} */ rev, /** @type {any} */ _body, /** @type {number} */ handle) => {
        calls.push(["encrypt_item", Buffer.from(id).toString("hex"), rev, handle]);
        return { envelope: new Uint8Array([1, rev]), tag: new Uint8Array([2, rev]) };
      },
      open_item: (/** @type {Uint8Array} */ _id, /** @type {number} */ rev) => {
        calls.push(["open_item", rev]);
        return 77;
      },
      rekey_item: (/** @type {number} */ handle, /** @type {any[]} */ remaining, /** @type {boolean} */ afterRestore) => {
        calls.push(["rekey_item", handle, remaining.length, afterRestore]);
        return { item: { rev: 4, envelope: new Uint8Array([9, 9]), tag: new Uint8Array([8, 8]) }, ik_commit: new Uint8Array(32), row_sig: new Uint8Array(64), reseal: [], ended: [] };
      },
      close_item: (/** @type {number} */ handle) => void calls.push(["close_item", handle]),
    },
  };
}

/** A sync world with a feed, the core of the seam, and user keys that open once `gate.open` says so. */
async function seamWorld({ keys = true } = {}) {
  const feeds = fakeFeeds();
  const engines = fakeEngines();
  const core = sealingCore();
  /** @type {any[]} */
  const reads = [];
  const gate = { open: keys };
  const openKeys = async (/** @type {any} */ env) => {
    reads.push(env);
    if (!gate.open) throw Object.assign(new Error("network"), { code: "network", status: 0 });
    return { code: OWN_CODE, offline: false, keyGeneration: 1 };
  };
  const sync = await syncWorld({ engines, feeds, openKeys, client: coreClient(core.vault) });
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the first round");
  const [engine] = engines.made;
  return { sync, engine, feeds, core, reads, gate, seam: engine.options.freshKey };
}

test("the_extensions_engine_is_made_with_the_real_seam", async () => {
  const { seam, core } = await seamWorld();
  assert.equal(typeof seam?.needed, "function");
  assert.equal(typeof seam?.seal, "function");
  assert.equal(await seam.needed(OTHER, { resurrect: true }), true, "a resurrection always: the server lists no deleted item");
  assert.equal(await seam.needed(OTHER, {}), true, "the outgoing list could not be read (the fake server has none): every item");
  // With the keys open the version is sealed again under a fresh item key: the revision below in memory, re-keyed to `rev`.
  const sealed = await seam.seal(SHARED, 4, 12);
  assert.deepEqual(sealed, { envelope: new Uint8Array([9, 9]), tag: new Uint8Array([8, 8]) });
  assert.deepEqual(core.calls, [["encrypt_item", SHARED, 3, 12], ["open_item", 3], ["rekey_item", 77, 0, false], ["close_item", 77]]);
  // At revision 1 there is nothing below: the version keeps the key of the queued write the seam made fresh.
  core.calls.length = 0;
  await seam.seal(SHARED, 1, 13);
  assert.deepEqual(core.calls, [["encrypt_item", SHARED, 1, 13]]);
});

test("a_held_keep_mine_is_made_once_the_sharing_keys_open", async () => {
  const { sync, engine, seam, gate, reads, feeds, core } = await seamWorld({ keys: false });
  // Without the keys the seam refuses, and nothing is sealed.
  await assert.rejects(seam.seal(SHARED, 3, 1), (/** @type {any} */ e) => e.code === "sharing_keys");
  assert.deepEqual(core.calls, []);
  // The engine turns that into a held choice; the popup's "Keep mine" says so (`sharing_keys`).
  engine.items = [{ id: SHARED, name: "Shared", username: "", pending: true, blocked: true, blockedReason: "conflict", conflict: true }];
  engine.conflicts.set(SHARED, {
    local: { rev: 3, deleted: false, view: viewOf("Mine"), handle: 7 },
    server: { rev: 3, deleted: false, view: viewOf("Theirs"), handle: 8 },
    fields: [],
    seen: { rev: 3, deleted: false },
  });
  engine.resolve = async () => {
    engine.held.push(SHARED);
    throw Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
  };
  const request = sync.world.page("pages/popup.html").request;
  const ref = (await request("sync_items", {})).items[0].ref;
  await request("item_conflict", { ref });
  assert.deepEqual(await request("item_resolve", { ref, choice: "mine" }), { ok: false, reason: "sharing_keys" });
  assert.equal(engine.retried, 0, "nothing is made again while the keys are not open");
  // A round of the feed that reaches the server a minute later tries the keys again; they open, and the held choice is made.
  gate.open = true;
  const before = reads.length;
  const realNow = Date.now;
  Date.now = () => realNow() + 120_000;
  try {
    await feeds.made[0].refresh();
  } finally {
    Date.now = realNow;
  }
  await until(() => engine.retried > 0, "the held choice made once the keys are open");
  assert.equal(reads.length, before + 1, "one read of the keys");
  assert.deepEqual(engine.held, [], "nothing is held any more");
  // The page has a text for the reason in both languages, for Keep mine and for Undo, and the interim one is gone.
  const { dir, load } = await pkg();
  const { itemErrorKey } = await load("pages/popupFlow.mjs");
  for (const lang of ["en", "nb"]) {
    const texts = JSON.parse(await readFile(join(dir, `locales.${lang}.json`), "utf8"));
    assert.ok(typeof texts[itemErrorKey("sharing_keys")] === "string" && texts[itemErrorKey("sharing_keys")].length > 0, lang);
    assert.ok(typeof texts["edit.error.sharing_keys"] === "string", lang);
    assert.equal(texts["sync.item.error.sharing_web_vault"], undefined, `${lang}: the interim text is gone`);
    assert.equal(texts["edit.error.sharing_web_vault"], undefined, lang);
  }
});

test("the_extension_makes_its_user_keys_with_its_device_token", async () => {
  // The default opening of the keys is the web vault's `ensureUserKeys`: an account without keys (404) gets them from the
  // extension, uploaded with the device's token and the `sk_a` proof over the exact bytes (`user-keys.put`, a challenge of the
  // device), and opened. The real server's side of it is the e2e spec 73; the server accepts a device's challenge since sharing.
  const feeds = fakeFeeds();
  const bytes = (/** @type {number} */ n, /** @type {number} */ fill) => new Uint8Array(n).fill(fill);
  /** What the server holds: nothing until the PUT. @type {any} */
  let stored = null;
  const { answer, deviceServer } = await import("./sessionHelpers.mjs");
  const server = deviceServer({
    "/api/sharing/keys/self": (/** @type {any} */ call) => {
      if (call.method === "GET") return stored === null ? answer(404, { error: "not_found" }) : answer(200, stored);
      stored = JSON.parse(new TextDecoder().decode(call.body));
      return new Response(null, { status: 201 });
    },
    "/api/auth/challenge": () => answer(200, { nonce: Buffer.alloc(32, 5).toString("base64url"), expires_in: 60 }),
  });
  /** @type {any[]} */
  const signed = [];
  const core = {
    user_keys_action: (/** @type {any} */ shown) => ({ action: shown === null ? "create" : "open", key_generation: shown === null ? 1 : null }),
    user_keys_new: () => ({ key_generation: 1, sign_public: bytes(32, 1), seal_public: bytes(32, 2), self_sig: bytes(64, 3), keys_wrap: bytes(104, 4), vk_epoch: 1 }),
    auth_sign: (/** @type {string} */ op, /** @type {Uint8Array} */ nonce, /** @type {Uint8Array} */ body) => {
      signed.push({ op, nonce: Buffer.from(nonce).toString("hex"), body: new TextDecoder().decode(body) });
      return bytes(64, 9);
    },
    user_keys_commit: () => ({ code: OWN_CODE }),
  };
  const sync = await syncWorld({ engines: fakeEngines(), feeds, server, client: coreClient(core) });
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the first round");
  const codes = /** @type {any} */ (await sync.world.coreHost.call("sharing_codes", {}));
  assert.equal(codes.own, OWN_CODE, "the keys the extension made are open");
  const put = server.calls.find((/** @type {any} */ c) => c.method === "PUT" && c.path === "/api/sharing/keys/self");
  assert.ok(put, "uploaded");
  assert.match(put.headers.Authorization ?? "", /^DPoP /, "with the device's token");
  assert.ok(put.headers.DPoP, "and a proof of the device's key");
  assert.equal(put.headers["Ferret-Nonce"], Buffer.alloc(32, 5).toString("base64url"), "the nonce of the device's challenge");
  assert.equal(put.headers["Ferret-Proof"], Buffer.alloc(64, 9).toString("base64url"));
  assert.ok(server.calls.some((/** @type {any} */ c) => c.method === "POST" && c.path === "/api/auth/challenge" && /^DPoP /.test(c.headers.Authorization ?? "")));
  // The proof is over exactly the bytes that were sent.
  assert.deepEqual(signed.map((s) => s.op), ["user-keys.put"]);
  assert.equal(signed[0].body, new TextDecoder().decode(put.body));
  assert.equal(stored.key_generation, 1);
  // Nothing of it is a secret in the clear: public keys, a signature and the seeds sealed under VK.
  assert.deepEqual(Object.keys(stored).sort(), ["key_generation", "keys_wrap", "seal_public", "self_sig", "sign_public", "vk_epoch"]);
  // And a device client makes no other signed call.
  const { load } = await pkg();
  const api = await load("shared/api.mjs");
  assert.deepEqual(api.DEVICE_SIGNED, { method: "PUT", path: "/api/sharing/keys/self" });
});

test("both_clients_run_one_sharer_side_module", async () => {
  // The seam of kept versions, the sharer's upkeep and the reading of newer keys live once (`flows/sharerSide.mjs`, shared with
  // the web vault): neither client keeps a copy of its own, where a fix to one could miss the other.
  const { dir } = await pkg();
  const strip = (/** @type {string} */ text) => text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/[^\n]*/g, "$1");
  const ext = strip(await readFile(join(dir, "background", "sync.mjs"), "utf8"));
  const web = strip(await readFile(new URL("../../../web/src/services/sync.service.mjs", import.meta.url), "utf8"));
  for (const [name, text] of [["extension", ext], ["web vault", web]]) {
    assert.match(text, /from "\.\.\/(?:shared\/)?flows\/sharerSide\.mjs"/, `${name} imports the shared module`);
    for (const own of [/function\s+freshKeyFor\b/, /function\s+newerKeys\b/, /\bmaintainShares\s*\(/, /\brekey_item\s*\(/]) assert.doesNotMatch(text, own, `${name}: ${own}`);
  }
  assert.ok(JSON.parse(await readFile(new URL("../../shared.json", import.meta.url), "utf8")).includes("flows/sharerSide.mjs"));
});
