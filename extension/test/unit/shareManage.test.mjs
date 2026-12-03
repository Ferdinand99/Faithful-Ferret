// The handler of sharing from the extension's pages (shareManage.handler.mjs; spec Fase 1 § 10.1): its types
// come only from a top-level page of the extension, in a page session of its own, with the vault open, and they move the
// lock's deadline (a read the page made by itself does not). A content script and a framed extension page get nothing.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createAlarmsAndIdle, createClock, createFakeClient, createSessionStorage } from "./backgroundHelpers.mjs";
import { contentScriptSender, createFakeBrowser, extensionPageSender } from "./fakeBrowser.mjs";
import { pkg, portPair } from "./sessionHelpers.mjs";
import { SESSION, shareWorld } from "./shareWorld.mjs";

/** The types of the handler, with a body each. */
const SAMPLES = /** @type {const} */ ([
  ["sharing_lookup", { email: "per@example.test" }],
  ["sharing_waiting", {}],
  ["sharing_compare", { sender_ref: "ab".repeat(16) }],
  ["sharing_confirm", { candidate_id: "ab".repeat(16), verdict: "no_match" }],
  ["share_open", { ref: "h1" }],
  ["share_create", { dialog_id: "ab".repeat(16), contact_id: "cd".repeat(16) }],
  ["share_outgoing", {}],
  ["share_stop_preview", { share_refs: ["ab".repeat(16)] }],
  ["share_stop", { stop_id: "ab".repeat(16) }],
  ["share_resume", { share_ref: "ab".repeat(16) }],
  ["sharing_overview", {}],
  ["sharing_remove", { contact_id: "ab".repeat(16) }],
  ["sharing_dismiss", { ended_ref: "ab".repeat(16) }],
  ["sharing_rotate", {}],
  ["sharing_accept_restore", { epoch: 3 }],
]);

/** The background's router, lock and core host as main.mjs wires them for sharing, over the share world's flow. */
async function routerWorld() {
  const { load } = await pkg();
  const [{ createCoreHost, CORE_OPS }, { createLock, LOCK_AT_KEY, LOCK_EXEMPT }, { createRouter }, ui, handler, { encode }] = await Promise.all([
    load("background/coreHost.mjs"), load("background/lock.mjs"), load("background/router.mjs"), load("pages/ui.mjs"),
    load("background/handlers/shareManage.handler.mjs"), load("shared/protocol.mjs"),
  ]);
  const w = await shareWorld();
  const fake = createFakeBrowser();
  const clock = createClock(1_790_000_000_000);
  /** Every op the core host ran, with its args. @type {any[]} */
  const ran = [];
  const ops = Object.fromEntries(Object.entries(w.flow.ops).map(([name, def]) => [name, { ...def, run: (/** @type {any} */ c, /** @type {any} */ a, /** @type {any} */ x) => (ran.push([name, a]), def.run(c, a, x)) }]));
  const probes = { unlock_probe: { vault: false, worker: "none", run: async (/** @type {any} */ _c, /** @type {any} */ _a, /** @type {any} */ ctx) => (ctx.setUnlocked(), { ok: true }) } };
  const coreHost = createCoreHost({ createClient: () => createFakeClient(), now: clock.now, ops: { ...ops, ...probes }, names: [...CORE_OPS, "unlock_probe"] });
  w.flow.attach(coreHost);
  const events = createAlarmsAndIdle();
  const storageSession = createSessionStorage();
  const lock = createLock({ alarms: events.alarms, idle: events.idle, storageSession, storageLocal: createSessionStorage(), now: clock.now, coreHost });
  let lastSession = "";
  /** How many times the router moved the deadline (the lock's `touch`, counted in the turn it is called). */
  const touches = { n: 0 };
  const watchedLock = { ...lock, touch: () => (touches.n += 1, lock.touch()), checkOrLock: (/** @type {string} */ t) => lock.checkOrLock(t) };
  const router = createRouter({
    runtime: fake.runtime, lock: watchedLock, coreHost, handlers: [handler.default],
    onSessionEnd: (/** @type {string} */ session) => w.flow.endSession(session),
    random: (/** @type {Uint8Array} */ bytes) => {
      globalThis.crypto.getRandomValues(bytes);
      lastSession = Buffer.from(bytes).toString("hex");
      return bytes;
    },
  });
  const page = (path = "pages/settings.html", extra = {}) => {
    let session = "";
    /** @type {any} */
    let pair = null;
    const connection = ui.connectUi({
      connect: (/** @type {{ name: string }} */ { name }) => {
        pair = portPair(name, extensionPageSender(fake, path, extra));
        router.onConnect(pair.background);
        session = lastSession;
        return pair.page;
      },
    });
    return { request: connection.request, close: connection.close, session: () => session, pair: () => pair };
  };
  const open = async () => {
    await coreHost.call("unlock_probe", {});
    lock.touch();
    await new Promise((resolve) => setTimeout(resolve, 0));
  };
  return { w, fake, clock, coreHost, lock, router, page, open, ran, touches, handler: handler.default, encode, LOCK_AT_KEY, LOCK_EXEMPT, storageSession };
}

test("sharing_ops_are_refused_from_a_content_script_and_a_framed_extension_page", async () => {
  const r = await routerWorld();
  await r.open();
  // A content script: none of the types is a content type, so the router drops the message and nothing runs.
  for (const [type, body] of SAMPLES) {
    const raw = JSON.stringify({ v: 1, id: "m1", type, body });
    assert.equal(await r.router.onMessage(raw, contentScriptSender(r.fake)), undefined, type);
  }
  // A sender the handler does not trust, whatever port it came on: an extension page in a frame, a content script, another
  // extension. Refused with `not_available` before anything is called.
  const runtime = { id: r.fake.runtime.id, getURL: (/** @type {string} */ p) => r.fake.runtime.getURL(p) };
  /** @type {unknown[]} */
  const called = [];
  for (const sender of [
    extensionPageSender(r.fake, "pages/popup.html", { tab: { id: 3 }, frameId: 2 }),
    contentScriptSender(r.fake),
    { id: "other@example.org", url: "moz-extension://0000/pages/popup.html", frameId: 0 },
  ]) {
    for (const [type] of SAMPLES) {
      const ctx = { channel: "ui", type, sender, session: SESSION, runtime, state: () => "unlocked", call: async (/** @type {unknown[]} */ ...args) => called.push(args) };
      await assert.rejects(Promise.resolve().then(() => r.handler.handle({}, ctx)), { code: "not_available" }, `${type} ${sender.url}`);
    }
  }
  // A session that is not the router's (or none): refused too.
  const top = extensionPageSender(r.fake, "pages/settings.html");
  for (const session of [undefined, "x", "AB".repeat(16)]) {
    const ctx = { channel: "ui", type: "share_outgoing", sender: top, session, runtime, state: () => "unlocked", call: async () => called.push(1) };
    await assert.rejects(Promise.resolve().then(() => r.handler.handle({}, ctx)), { code: "not_available" });
  }
  assert.deepEqual(called, []);
  assert.deepEqual(r.ran, [], "no operation of sharing ran");
  // The router refuses a framed page's port outright, so its page never gets one.
  const framed = r.page("pages/popup.html", { frameId: 2 });
  assert.equal(framed.pair()?.background.disconnected ?? true, true);
  // A top-level page of the extension reaches the ops, with the port's session and never a session of the message.
  const settings = r.page();
  const reply = await settings.request("share_outgoing", {});
  assert.equal(reply.ok, true);
  assert.equal(r.ran.at(-1)[1].session, settings.session());
});

test("sharing_ops_need_an_open_vault_and_move_the_lock_deadline", async () => {
  const r = await routerWorld();
  for (const [type] of SAMPLES) assert.equal(r.LOCK_EXEMPT.includes(type), false, type);
  // Locked: every type is refused before the handler runs.
  const locked = r.page();
  for (const [type, body] of SAMPLES) await assert.rejects(locked.request(type, body), { code: "vault_locked" }, type);
  for (const [type, body] of SAMPLES) await assert.rejects(r.coreHost.call(type, { session: SESSION, ...body }), { code: "vault_locked" }, type);
  assert.deepEqual(r.ran, []);
  // Open: each type moves the deadline, a read the page made by itself (`automatic`) does not. The router moves it in the
  // turn the message arrives, before the handler runs, so the count is exact when the answer is there.
  await r.open();
  const settings = r.page();
  for (const [type, body] of SAMPLES) {
    const before = r.touches.n;
    await settings.request(type, body);
    assert.equal(r.touches.n, before + 1, `${type} moves the deadline`);
  }
  for (const type of ["share_outgoing", "sharing_waiting", "sharing_overview"]) {
    const before = r.touches.n;
    await settings.request(type, { automatic: true });
    assert.equal(r.touches.n, before, `${type} with automatic does not`);
    // Positive control: the same type without the mark moves it.
    await settings.request(type, {});
    assert.equal(r.touches.n, before + 1, type);
  }
});

test("a_lock_and_the_end_of_the_port_end_the_references_of_sharing", async () => {
  const r = await routerWorld();
  await r.open();
  const settings = r.page();
  // A share as the server holds it, listed for this page.
  r.w.server.shares.push({ share_id: "f1".repeat(16), item_id: "b1".repeat(16), recipient_id: "a1".repeat(16), recipient_email: "kari@example.test", key_generation: 1, paused: true, created_at: 1 });
  const listed = await settings.request("share_outgoing", {});
  const ref = listed.shares[0].share_ref;
  assert.equal(r.w.flow.sessionCount(), 1);
  // The port goes: the page's references go with it.
  settings.close();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(r.w.flow.sessionCount(), 0);
  const next = r.page();
  assert.deepEqual(await next.request("share_resume", { share_ref: ref }), { ok: false, reason: "not_found" });
  // A lock ends every reference of every page.
  const again = (await next.request("share_outgoing", {})).shares[0].share_ref;
  await r.coreHost.lock("manual");
  assert.equal(r.w.flow.sessionCount(), 0);
  await r.open();
  assert.deepEqual(await next.request("share_resume", { share_ref: again }), { ok: false, reason: "not_found" });
});
