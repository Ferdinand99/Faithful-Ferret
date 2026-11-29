// The message side of the passkey leak scan (background/test-only/leakTap.mjs): it reads port and runtime messages only once
// started, finds a needle in either direction, says where and never what, and refuses needles it cannot use.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createLeakTap } from "../../src/background/test-only/leakTap.mjs";

/** A port as the background is given one. @param {string} name */
function fakePort(name) {
  /** @type {Array<(m: unknown) => void>} */
  const listeners = [];
  /** @type {unknown[]} */
  const sent = [];
  return {
    name,
    sent,
    onMessage: { addListener: (/** @type {(m: unknown) => void} */ fn) => listeners.push(fn) },
    postMessage: (/** @type {unknown} */ m) => sent.push(m),
    receive: (/** @type {unknown} */ m) => listeners.forEach((fn) => fn(m)),
  };
}

const NEEDLE = "sentinel-needle-0123456789";

test("the_tap_finds_a_needle_on_ports_and_in_runtime_messages_and_says_only_where", async () => {
  const tap = createLeakTap();
  // Before the start nothing is read, and a port then is left alone.
  const before = fakePort("ferret-ui");
  tap.tapPort(before);
  before.receive({ text: NEEDLE });
  tap.tapMessage({ text: NEEDLE });
  assert.deepEqual(await tap.ops.leak_watch.run(null, { cmd: "read" }, /** @type {any} */ ({})), { ok: true, on: false, port_messages: 0, runtime_messages: 0, hits: [] });
  assert.deepEqual(await tap.ops.leak_watch.run(null, { cmd: "start", needles: [NEEDLE] }, /** @type {any} */ ({})), { ok: true });
  const port = fakePort("ferret-ui");
  tap.tapPort(port);
  port.receive({ text: "nothing here" });
  port.receive(`x${NEEDLE}y`);
  port.postMessage({ deep: { value: NEEDLE } });
  tap.tapMessage({ other: 1 });
  tap.tapMessage({ value: NEEDLE });
  assert.deepEqual(port.sent, [{ deep: { value: NEEDLE } }], "the message still goes out unchanged");
  const read = await tap.ops.leak_watch.run(null, { cmd: "read" }, /** @type {any} */ ({}));
  assert.deepEqual(read, { ok: true, on: true, port_messages: 3, runtime_messages: 2, hits: ["received on ferret-ui", "sent on ferret-ui", "runtime message"] });
  assert.equal(JSON.stringify(read).includes(NEEDLE), false, "the answer never holds the needle");
});

test("the_tap_refuses_needles_it_cannot_use", async () => {
  const tap = createLeakTap();
  for (const needles of [[], ["short"], Array.from({ length: 17 }, (_, i) => `needle-number-${i}`), [42], "x".repeat(20)]) {
    await assert.rejects(tap.ops.leak_watch.run(null, { cmd: "start", needles }, /** @type {any} */ ({})), /invalid_input/);
  }
  await assert.rejects(tap.ops.leak_watch.run(null, { cmd: "other" }, /** @type {any} */ ({})), /invalid_input/);
});

test("the_tap_names_the_type_of_a_ui_message_that_held_a_needle_and_never_its_value", async () => {
  // The edit specs allow what the user typed in the one request that carries it (`item_save`), so a hit on the UI port says
  // the message's type: a short protocol name, never anything else of the message.
  const tap = createLeakTap();
  await tap.ops.leak_watch.run(null, { cmd: "start", needles: [NEEDLE] }, /** @type {any} */ ({}));
  const port = fakePort("ferret-ui");
  tap.tapPort(port);
  port.receive(JSON.stringify({ v: 1, id: "u1", type: "item_save", body: { password: NEEDLE } }));
  port.postMessage(JSON.stringify({ v: 1, id: "u1", type: "item_save", body: { ok: true, echo: NEEDLE } }));
  port.receive({ type: "totp_preview", body: { totp_secret: NEEDLE } });
  // A type that is not a protocol name (or a message that is no JSON) is named by the port alone.
  port.receive(JSON.stringify({ type: `bad type ${NEEDLE}`, body: NEEDLE }));
  port.receive(`not json ${NEEDLE}`);
  const read = await tap.ops.leak_watch.run(null, { cmd: "read" }, /** @type {any} */ ({}));
  assert.deepEqual(read.hits, [
    "received on ferret-ui (item_save)",
    "sent on ferret-ui (item_save)",
    "received on ferret-ui (totp_preview)",
    "received on ferret-ui",
    "received on ferret-ui",
  ]);
  assert.equal(JSON.stringify(read).includes(NEEDLE), false, "the answer never holds the needle");
});
