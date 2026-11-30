// "Keep mine" and the restore from the trash in the extension (spec Fase 1 § 4.4 "Re-key"): until the extension holds the
// user keys it cannot write a kept version of a shared item under a fresh item key, so it never writes one at all. Its
// engine gets a seam that refuses such a choice with `sharing_web_vault` (every resurrection, and an item the outgoing list
// names); the popup says to keep the version in the web vault, and nothing is uploaded under the old item key.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { fakeEngines, pkg } from "./sessionHelpers.mjs";
import { syncWorld } from "./syncWorld.mjs";

const SHARED = "ab".repeat(16);
const OTHER = "cd".repeat(16);

/** The view of one version, as the core gives it (no secret in it). @param {string} name */
const viewOf = (name) => ({
  item_type: "login", name, modified: Date.UTC(2026, 10, 20), device: "Ferret for Firefox",
  fields: [{ id: "username", label: "Username", kind: "text", value: "anna@example.net" }],
  urls: [{ url: "https://login.example.net", matching: "host" }], has_notes: false,
});

/** An API client that answers the outgoing list (or fails). */
function outgoingApi({ fail = false } = {}) {
  const calls = [];
  return {
    calls,
    async get(path, options) {
      calls.push([path, options?.shape]);
      if (fail) throw Object.assign(new Error("network"), { code: "network", status: 0 });
      return { shares: [], items: [{ item_id: SHARED, signed_rev: 2, ik_commit: "A".repeat(43), rekey_due: false }] };
    },
  };
}

test("the_seam_refuses_every_resurrection_and_every_listed_item_and_never_seals", async () => {
  const { load } = await pkg();
  const { webVaultFreshKey } = await load("background/sync.mjs");
  const api = outgoingApi();
  const seam = webVaultFreshKey(api);
  assert.equal(await seam.needed(OTHER, { resurrect: true }), true, "a resurrection always: the server lists no deleted item");
  assert.equal(api.calls.length, 0);
  assert.equal(await seam.needed(SHARED, { resurrect: false }), true, "an item the outgoing list names");
  assert.equal(await seam.needed(OTHER, { resurrect: false }), false, "an item it does not name keeps its key");
  assert.deepEqual(api.calls[0], ["/api/sharing/outgoing", "outgoing_res"]);
  assert.equal(await webVaultFreshKey(outgoingApi({ fail: true })).needed(OTHER, {}), true, "a list that cannot be read: every item");
  await assert.rejects(seam.seal(SHARED, 3, 1), (e) => e.code === "sharing_web_vault");
});

test("the_extensions_engine_is_made_with_the_seam", async () => {
  const engines = fakeEngines();
  const sync = await syncWorld({ engines });
  await sync.signIn();
  const [engine] = engines.made;
  const seam = engine.options.freshKey;
  assert.equal(typeof seam?.needed, "function");
  assert.equal(await seam.needed(OTHER, { resurrect: true }), true);
  await assert.rejects(seam.seal(OTHER, 2, 1), (e) => e.code === "sharing_web_vault");
});

test("keep_mine_refused_for_a_shared_item_says_to_use_the_web_vault", async () => {
  const engines = fakeEngines({
    resolve: () => {
      throw Object.assign(new Error("sharing_web_vault"), { code: "sharing_web_vault" });
    },
  });
  const sync = await syncWorld({ engines });
  await sync.signIn();
  const [engine] = engines.made;
  engine.items = [{ id: SHARED, name: "Shared", username: "", pending: true, blocked: true, blockedReason: "conflict", conflict: true }];
  engine.conflicts.set(SHARED, {
    local: { rev: 3, deleted: false, view: viewOf("Mine"), handle: 7 },
    server: { rev: 3, deleted: false, view: viewOf("Theirs"), handle: 8 },
    fields: [],
    seen: { rev: 3, deleted: false },
  });
  const request = sync.world.page("pages/popup.html").request;
  const ref = (await request("sync_items", {})).items[0].ref;
  await request("item_conflict", { ref });
  assert.deepEqual(await request("item_resolve", { ref, choice: "mine" }), { ok: false, reason: "sharing_web_vault" });
  // The popup has a text for it in both languages.
  const { dir, load } = await pkg();
  const { itemErrorKey } = await load("pages/popupFlow.mjs");
  for (const lang of ["en", "nb"]) {
    const texts = JSON.parse(await readFile(join(dir, `locales.${lang}.json`), "utf8"));
    assert.ok(typeof texts[itemErrorKey("sharing_web_vault")] === "string" && texts[itemErrorKey("sharing_web_vault")].length > 0, lang);
    assert.ok(typeof texts["edit.error.sharing_web_vault"] === "string", lang);
  }
});
