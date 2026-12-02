// The sharer's side shared by the web vault and the extension (spec Fase 1 § 4.4 "Re-key", § 8.9): every kept version goes
// up under a fresh item key whatever the server lists, and the user keys are read again at a reconnect, every ten minutes
// at most, and when the server refuses a signature under the account's current keys.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../../src/api.mjs";
import { createSharerSide, KEYS_RECHECK_MS } from "../../src/flows/sharerSide.mjs";
import { freshStore } from "./idbHelpers.mjs";
import { SERVER, storeService } from "./sharingHelpers.mjs";

const ITEM = "ab".repeat(16);

/** A sharer's side over a server whose outgoing list is `out` (a function may throw), with a clock. */
async function side({ out = () => ({ shares: [], items: [] }) } = {}) {
  const store = storeService(await freshStore());
  let clock = 1_000;
  /** @type {Array<{ fresh: boolean }>} */
  const reads = [];
  const api = {
    get: async (/** @type {string} */ path) => {
      if (path !== "/api/sharing/outgoing") throw new Error(path);
      return out();
    },
  };
  const s = createSharerSide({
    alive: () => true,
    keys: () => ({ code: "11111 22222 33333 44444 55555 66666", offline: false, generation: 1, read: true }),
    openKeys: async (how) => void reads.push(how),
    feed: { recordInfo: () => ({ items: [], restoreEpoch: 0 }), saveRecord: async () => {}, refresh: async () => {} },
    env: () => ({ api, client: { vault: {} }, store, scope: { serverUrl: SERVER, accountId: "12".repeat(16) }, guard: { pending: () => false, open: async () => ({}), syncNow: () => {} } }),
    own: () => [],
    now: () => clock,
  });
  return { s, reads, tick: (/** @type {number} */ ms) => void (clock += ms) };
}

test("every_kept_version_goes_up_under_a_fresh_item_key_whatever_the_server_lists", async () => {
  const { s } = await side();
  await s.maintain();
  assert.equal(s.lastError(), null, "the outgoing list was read, and names nothing");
  assert.equal(await s.needed(ITEM, {}), true, "a Keep mine on a live item the list does not name");
  assert.equal(await s.needed(ITEM, { resurrect: true }), true);
});

test("the_user_keys_are_read_again_at_a_reconnect_and_every_ten_minutes_at_most", async () => {
  const { s, reads, tick } = await side();
  s.keysCheck();
  assert.equal(reads.length, 0, "not right after the unlock");
  tick(KEYS_RECHECK_MS - 1);
  s.keysCheck();
  assert.equal(reads.length, 0);
  tick(1);
  s.keysCheck();
  await Promise.resolve();
  assert.deepEqual(reads, [{ fresh: true }], "ten minutes later");
  s.keysCheck();
  assert.equal(reads.length, 1, "not again at once");
  s.keysCheck({ reconnected: true });
  await Promise.resolve();
  assert.equal(reads.length, 2, "a reconnect reads them again");
});

test("a_signature_refused_under_the_current_keys_reads_them_again_and_runs_once_more", async () => {
  let calls = 0;
  const { s, reads } = await side({
    out: () => {
      calls += 1;
      if (calls === 1) throw new ApiError(422, "row_sig_invalid");
      return { shares: [], items: [] };
    },
  });
  await s.maintain();
  assert.deepEqual(reads, [{ fresh: true }], "the keys were read again");
  assert.equal(calls, 2, "and the upkeep ran once more");
  assert.equal(s.lastError(), null);
});

test("a_share_the_user_never_made_is_named_until_dismissed", async () => {
  const { s } = await side();
  s.noteUnknown([{ shareId: "cd".repeat(16), itemId: ITEM, paused: false, createdAt: 1, recipient: { accountId: "ef".repeat(16), email: "cid@example.test", keyGeneration: 1 } }]);
  assert.deepEqual(s.ended(), [{ shareId: "cd".repeat(16), itemId: ITEM, email: "cid@example.test", why: "unknown" }]);
  assert.equal(s.dismissEnded("cd".repeat(16)), true);
  assert.deepEqual(s.ended(), []);
});
