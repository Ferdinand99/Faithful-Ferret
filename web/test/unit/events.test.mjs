// The event `shared` (delivery 2, spec Fase 1 § 8.9): the stream's new event tells the feed of shared items to read
// its inbox, and nothing else. A client of 0.13 (its `events.mjs` is kept under test/fixtures/v0.13/, the file of the
// tag v0.13.0 as `git show v0.13.0:web/src/sync/events.mjs` gave it) hears it and does nothing.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { createLiveChannel } from "../../src/sync/events.mjs";
import { web } from "./helpers.mjs";
import { fakePageEvents, fakeStreamApi } from "./liveHelpers.mjs";
import { fakeClock, settle } from "./vaultHelpers.mjs";

/** The SHA-256 of `web/src/sync/events.mjs` at the tag v0.13.0 (line ends as LF). */
const V013_EVENTS_SHA256 = "64a3eaca3d551b478349fbd7bb8e6c8ee34a0ce852fa49bba30e2594b956ef95";

/** A channel of `make` over a fake stream, a fake clock and a fake page. */
function rig(make, extra = {}) {
  const clock = fakeClock();
  const api = fakeStreamApi();
  const hints = [];
  const channel = make({
    api,
    timers: { set: (fn, ms) => clock.setTimeout(fn, ms), clear: (id) => clock.clearTimeout(id) },
    now: clock.now,
    onHint: (seq) => hints.push(seq),
    win: fakePageEvents(),
    random: () => 0.5,
    ...extra,
  });
  return { api, hints, channel };
}

test("the_shared_event_reads_the_inbox_and_is_no_hint_to_the_engine", async () => {
  let reads = 0;
  const { api, hints, channel } = rig(createLiveChannel, { onShared: () => { reads += 1; } });
  channel.start();
  await settle();
  // Before the hello nothing of the stream is heard.
  api.last.push("event: shared\ndata: {}\n\n");
  await settle();
  assert.equal(reads, 0);
  api.last.hello(4);
  await settle();
  api.last.push("event: shared\ndata: {}\n\n");
  api.last.push('event: shared\ndata: {"seq":99,"item":"x"}\n\n');
  await settle();
  assert.equal(reads, 2, "each event is one read of the inbox; its data is not read");
  assert.deepEqual(hints, [4], "the engine is not woken by it");
  // A feed that fails to read does not break the stream.
  const failing = rig(createLiveChannel, { onShared: () => Promise.reject(new Error("offline")) });
  failing.channel.start();
  await settle();
  failing.api.last.hello(1);
  failing.api.last.push("event: shared\ndata: {}\n\n");
  failing.api.last.sync(2);
  await settle();
  assert.deepEqual(failing.hints, [1, 2]);
  assert.equal(failing.channel.state(), "live");
  channel.stop();
  failing.channel.stop();
});

test("a_zero_dot_thirteen_client_ignores_the_shared_event", async () => {
  const source = readFileSync(join(web, "test", "fixtures", "v0.13", "events.mjs"), "utf8").replace(/\r\n/g, "\n");
  assert.equal(createHash("sha256").update(source).digest("hex"), V013_EVENTS_SHA256, "the file of v0.13.0, unchanged");
  // It imports `../api.mjs`: the copy is loaded with that import pointed at today's file (ApiError is unchanged).
  const dir = mkdtempSync(join(tmpdir(), "ferret-v013-"));
  const copy = join(dir, "events.mjs");
  writeFileSync(copy, source.replace('from "../api.mjs"', `from ${JSON.stringify(pathToFileURL(join(web, "src", "api.mjs")).href)}`));
  const old = await import(pathToFileURL(copy).href);
  const { api, hints, channel } = rig(old.createLiveChannel, { onShared: () => assert.fail("0.13 has no feed") });
  channel.start();
  await settle();
  api.last.hello(3);
  api.last.push("event: shared\ndata: {}\n\n");
  api.last.push("event: shared\ndata: not json at all\n\n");
  api.last.sync(5);
  await settle();
  assert.deepEqual(hints, [3, 5], "only hello and sync are heard");
  assert.equal(channel.state(), "live", "the stream stays up");
  assert.equal(api.calls.length, 1, "no reconnect");
  channel.stop();
});
