// Items another account shares with the user, in the extension (spec Fase 1 § 8.9, L2 task 10): they fill, copy and give
// one-time codes like the user's own; the popup marks them "Shared by <e-mail>"; they are read only (no Edit, no Delete, and
// every write of the background refuses them with `shared_read_only`, also when a page asks); a save offer never updates
// one; and the feed runs beside the engine: it stops at a lock and, at the next unlock, opens the kept shares only after
// the user keys and drops a share the server no longer lists at its first round.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { createOfferWriter } from "../../src/background/offerWrite.mjs";
import { ITEMS, LOGIN_ORIGIN, LOGIN_URL, TAB, TOTP_CODE, itemWorld } from "./itemHelpers.mjs";
import { capture, fakeVault, item, NEW, OLD } from "./offerWriteWorld.mjs";
import { click, one, settle, textsOf, useDocument } from "./pageDom.mjs";
import { answer, coreClient, deviceServer, fakeEngines, pkg } from "./sessionHelpers.mjs";
import { KEYS_SELF, SHARE, SHARED_ITEM, SHARER, OTHER_SHARE, fakeFeeds, sharedSummary, sharingCore } from "./sharedWorld.mjs";
import { MP, syncWorld, until } from "./syncWorld.mjs";

const SHARED_PASSWORD = "Shared-PASSWORD-of-ada-7";
const SHARED_ID = "09".repeat(16);
/** A login another account shares with the user, for the page of the item world. */
const SHARED_LOGIN = Object.freeze({
  id: SHARED_ID, name: "Family Netflix", username: "family@example.net", password: SHARED_PASSWORD, favorite: false, type: "login",
  urls: ["https://login.example.net/"], totp: true,
});

test("shared_items_fill_and_give_totp_codes_like_own_items", async () => {
  const world = await itemWorld({
    items: [...ITEMS, SHARED_LOGIN],
    frames: [{ frameId: 0, documentId: "doc-1", url: LOGIN_URL, origin: LOGIN_ORIGIN, itemIds: [SHARED_ID] }],
    shared: { [SHARED_ID]: SHARER },
  });
  await world.open();
  const popup = world.popup();
  const page = await popup.list.page(TAB);
  assert.ok(page);
  const [row] = page.rows;
  assert.equal(row.name, "Family Netflix");
  assert.equal(row.sharedBy, SHARER, "the candidate names who shares it");
  // "Fill": the values go from the background to the frame, as for an own item.
  assert.deepEqual(await popup.list.fill(row, TAB), { ok: true });
  assert.deepEqual(world.page.filled, { username: "family@example.net", password: SHARED_PASSWORD });
  // The one-time code: made in the core from the shared item, shown in the popup and filled into the page.
  const code = /** @type {any} */ (await popup.list.itemCode(row.ref));
  assert.equal(code.ok, true);
  assert.equal(code.code, TOTP_CODE);
  // A page that asks for the code next: its one field takes it.
  world.page.fields = ["totp"];
  assert.deepEqual(await popup.list.fill(row, TAB, { only: "totp" }), { ok: true });
  assert.equal(world.page.filled.totp, TOTP_CODE);
  // A search finds it too, marked, and copies its password.
  const found = await popup.list.search({ query: "netflix" });
  assert.deepEqual(found.rows.map((r) => [r.name, r.sharedBy]), [["Family Netflix", SHARER]]);
  assert.deepEqual(await popup.list.copy(found.rows[0].ref, "password"), { ok: true });
  assert.equal(world.written.at(-1), SHARED_PASSWORD);
  // Its view names who shares it; an own item's view does not.
  assert.equal(/** @type {any} */ (await popup.list.item(row.ref)).shared_by, SHARER);
  const own = (await popup.list.search({ query: "bank" })).rows[0];
  assert.equal(own.sharedBy, undefined);
  assert.equal(/** @type {any} */ (await popup.list.item(own.ref)).shared_by, undefined);
  // Nothing the popup received holds the shared password.
  assert.equal(popup.received().join("\n").includes(SHARED_PASSWORD), false);
});

/** The package's list of the popup and its texts. */
async function listParts() {
  const { dir, load } = await pkg();
  const catalog = JSON.parse(readFileSync(join(dir, "locales.en.json"), "utf8"));
  const [{ createVaultList }, { rowsOf }] = await Promise.all([load("pages/popupList.mjs"), load("pages/popupFlow.mjs")]);
  return { createVaultList, rowsOf, texts: textsOf(catalog, "en") };
}

/** The popup's list with one row and its view, against a canned background that records every request. @param {any} view @param {any} handle */
async function popupWith(view, handle) {
  const doc = /** @type {any} */ (useDocument());
  doc.addEventListener = () => {};
  const p = await listParts();
  const [row] = p.rowsOf({ handles: [handle] });
  /** @type {string[]} */
  const asked = [];
  const list = {
    page: async () => null,
    list: async () => ({ favorites: null, all: { rows: [row], total: 1 }, count: 1 }),
    search: async () => ({ rows: [], total: 0 }),
    item: async () => structuredClone(view),
    copy: async () => ({ ok: true }),
    openSite: async () => ({ ok: true }),
    itemCode: async () => ({ ok: false, reason: "not_found" }),
    fill: async () => ({ ok: false, reason: "not_offered" }),
  };
  const request = async (/** @type {string} */ type) => {
    asked.push(type);
    return { ok: false, reason: "internal" };
  };
  const vault = p.createVaultList({
    texts: p.texts, list, tabId: null, onFilled: () => {}, onGrant: () => {},
    edit: { createForm: () => null, ui: { request }, options: { load: async () => ({}) }, serverHost: "vault.example.com", openWebVault: () => {} },
  });
  await vault.reload();
  return { vault, row, asked, el: (/** @type {string} */ role) => /** @type {any} */ (one(vault.root, role)) };
}

const SHARED_HANDLE = Object.freeze({ ref: "r".repeat(32), name: "Family Netflix", username: "family", favorite: false, type: "login", site: true, has_totp: true, shared_by: SHARER });

test("the_popup_list_marks_shared_by", async () => {
  const p = await listParts();
  // The flow keeps the mark of a handle, and nothing for an own one.
  assert.equal(p.rowsOf({ handles: [SHARED_HANDLE] })[0].sharedBy, SHARER);
  assert.equal("sharedBy" in p.rowsOf({ handles: [{ ...SHARED_HANDLE, shared_by: undefined }] })[0], false);
  const w = await popupWith({ ok: true, name: "Family Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], editable: false, edit_reason: "shared", shared_by: SHARER }, SHARED_HANDLE);
  // The row says who shares it.
  assert.equal(w.el("shared-by").textContent, `Shared by ${SHARER}`);
  // So does the item's view.
  await click(w.el("menu-view"));
  await settle();
  assert.equal(w.el("item-view") !== null, true);
  assert.equal(w.el("shared-by").textContent, `Shared by ${SHARER}`);
  // The text is in both languages.
  const { dir } = await pkg();
  const nb = JSON.parse(readFileSync(join(dir, "locales.nb.json"), "utf8"));
  assert.equal(nb["popup.item.shared_by"], "Delt av {email}");
});

test("a_shared_item_offers_no_edit_or_delete", async () => {
  // The popup's view: no Edit, the reason instead, and the row's menu has nothing that writes.
  const w = await popupWith({ ok: true, name: "Family Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], editable: false, edit_reason: "shared", shared_by: SHARER }, SHARED_HANDLE);
  const menu = w.el("row-menu");
  assert.deepEqual(menu.childNodes.map((/** @type {any} */ n) => n.getAttribute("data-role")).filter((/** @type {any} */ r) => /edit|delete|remove|move|favorite/.test(String(r))), []);
  await click(w.el("menu-view"));
  await settle();
  assert.equal(w.el("item-edit"), null, "no Edit");
  assert.equal(w.el("item-delete"), null, "no Delete");
  assert.equal(w.el("item-edit-reason").getAttribute("data-reason"), "shared");
  assert.equal(w.el("item-edit-reason").textContent.startsWith("This item is shared with you. Only the person who shares it can edit it."), true);
  assert.deepEqual(w.asked.filter((t) => t.startsWith("item_")), [], "the popup asked for no edit");

  // The background's view says so too (the edit form's one gate on the merged list's summary).
  const world = await itemWorld({ items: [...ITEMS, SHARED_LOGIN], frames: [{ frameId: 0, documentId: "doc-1", url: LOGIN_URL, origin: LOGIN_ORIGIN, itemIds: [SHARED_ID] }], shared: { [SHARED_ID]: SHARER }, gate: true });
  await world.open();
  const popup = world.popup();
  const [row] = /** @type {any} */ (await popup.list.page(TAB)).rows;
  const view = /** @type {any} */ (await popup.list.item(row.ref));
  assert.equal(view.editable, false);
  assert.equal(view.edit_reason, "shared");
  const ownView = /** @type {any} */ (await popup.list.item((await popup.list.search({ query: "bank" })).rows[0].ref));
  assert.equal(ownView.editable, true);

  // The edit writer refuses every write of a shared item, whatever the page sends (open shows it closed, with the reason).
  const { createItemWriter, editReasonOf, editableBy } = await (await pkg()).load("background/itemWrite.mjs");
  const engine = { list: () => [], open: async () => assert.fail("a shared item is never opened for editing"), create: async () => assert.fail("create"), update: async () => assert.fail("update"), remove: async () => assert.fail("remove"), on: () => () => {}, restoreFromTrash: async () => assert.fail("restore") };
  const writer = createItemWriter({ engine: /** @type {any} */ (engine), liveClient: { vault: {} }, language: "en", shared: { list: () => [sharedSummary(SHARE)] } });
  const opened = await writer.open(SHARE);
  assert.equal(opened.editable, false);
  assert.equal(opened.editReason, "shared");
  for (const [what, run] of /** @type {Array<[string, () => Promise<unknown>]>} */ ([
    ["save", () => writer.save({ itemId: SHARE, rev: 1 }, { type: "login", name: "Mine now" })],
    ["remove", () => writer.remove({ itemId: SHARE, rev: 1 })],
    ["undo", () => writer.undo(SHARE)],
    ["save by the sharer's item id", () => writer.save({ itemId: SHARED_ITEM, rev: 1 }, { type: "login", name: "Mine now" })],
  ])) {
    await assert.rejects(run(), (e) => /** @type {any} */ (e).code === "shared_read_only", what);
  }
  assert.equal(editableBy(sharedSummary(SHARE)), false);
  assert.equal(editReasonOf(sharedSummary(SHARE)), "shared");

  // The sync's writes: an offer's "Update", "Keep mine" and "Discard the draft" for a shared id.
  const feeds = fakeFeeds();
  const engines = fakeEngines();
  const server = deviceServer({ "/api/sharing/keys/self": () => answer(200, KEYS_SELF) });
  const sync = await syncWorld({ engines, feeds, server, client: coreClient(sharingCore(feeds.calls)) });
  feeds.server.inbox.set(SHARE, sharedSummary(SHARE));
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the feed's first round");
  const request = sync.world.page("pages/popup.html").request;
  // (The core op itself: this world's router has no offer handler, which passes the reason on as it is.)
  const session = "5e".repeat(16);
  assert.deepEqual(await sync.world.coreHost.call("offer_update", { session, offer_id: "0f".repeat(16), id: SHARE, rev: 1 }), { ok: false, reason: "shared_read_only" });
  assert.deepEqual(await sync.world.coreHost.call("offer_update", { session, offer_id: "0f".repeat(16), id: SHARED_ITEM, rev: 1 }), { ok: false, reason: "shared_read_only" });
  const { reasonOf: offerReason } = await (await pkg()).load("background/handlers/offer.handler.mjs");
  assert.equal(offerReason("shared_read_only"), "shared_read_only", "the offer handler passes the reason on");
  // A reference the page held for an item that is a shared one now: refused before the engine is asked.
  const [engine2] = engines.made;
  engine2.items = [{ id: SHARE, name: "Netflix", username: "", pending: true, blocked: true, blockedReason: "conflict", conflict: true }];
  const ref = (await request("sync_items", {})).items[0].ref;
  engine2.items = [];
  assert.deepEqual(await request("item_resolve", { ref, choice: "mine" }), { ok: false, reason: "shared_read_only" });
  assert.deepEqual(await request("item_discard", { ref }), { ok: false, reason: "shared_read_only" });
  assert.deepEqual(engine2.resolved, []);
  assert.deepEqual(engine2.discarded, []);
});

test("a_shared_item_is_never_a_create_target_or_an_update_target", async () => {
  /**
   * The offer writer over own items and one shared item (`theirs`), the shared one from the feed's list only.
   * @param {any[]} own @param {any} theirs
   */
  const writerOf = (own, theirs) => {
    const fake = fakeVault([...own, theirs]);
    const engine = { ...fake.engine, list: () => fake.engine.list().filter((s) => s.id !== theirs.id) };
    const shared = {
      list: () => fake.engine.list().filter((s) => s.id === theirs.id).map((s) => ({ ...s, source: "shared", shared: { by: SHARER, verified: true }, itemId: SHARED_ITEM })),
      open: (/** @type {string} */ id) => fake.engine.open(id),
    };
    return { writer: createOfferWriter({ engine: /** @type {any} */ (engine), liveClient: { vault: fake.vault }, shared }), fake };
  };
  // The page's password is already in the shared item, with this user name: nothing to save.
  const same = writerOf([], item(9, { username: "ola", password: NEW }));
  assert.equal((await same.writer.classify(capture())).action, "none");
  // Another password: a new login of the user's own, never an update of the shared one.
  const other = writerOf([], item(9, { username: "ola", password: OLD }));
  const saved = await other.writer.classify(capture());
  assert.equal(saved.action, "save");
  assert.deepEqual(saved.targets, []);
  assert.deepEqual(saved.domainOnly, []);
  // With an own item of the same user name beside it, only the own one is a target.
  const both = writerOf([item(1, { username: "ola", password: OLD })], item(9, { username: "ola", password: OLD }));
  const update = await both.writer.classify(capture());
  assert.equal(update.action, "update");
  assert.deepEqual(update.targets.map((t) => t.id), [item(1).id]);
  // A change form whose current password is the shared item's: never a target, so a new login.
  const change = writerOf([], item(9, { username: "ola", password: OLD }));
  const changed = await change.writer.classify(capture({ kind: "change", currentPassword: OLD }));
  assert.equal(changed.action, "save");
  assert.equal(changed.targets.length, 0);
  // An update the page names anyway is refused, and nothing is written.
  await assert.rejects(other.writer.update(capture(), { id: item(9).id, rev: 1 }), (e) => /** @type {any} */ (e).code === "shared_read_only");
  assert.deepEqual(other.fake.writes, []);
  // A new login is made as the user's own (the shared item is not touched).
  await other.writer.save(capture(), { name: "", username: "ola", folder: null });
  assert.deepEqual(other.fake.writes.map((w) => w.op), ["create"]);
});

test("a_locked_extension_drops_a_stopped_share_at_its_next_sync", async () => {
  const feeds = fakeFeeds();
  const engines = fakeEngines();
  const server = deviceServer({ "/api/sharing/keys/self": () => answer(200, KEYS_SELF) });
  const sync = await syncWorld({ engines, feeds, server, client: coreClient(sharingCore(feeds.calls)) });
  feeds.server.inbox.set(SHARE, sharedSummary(SHARE));
  feeds.server.inbox.set(OTHER_SHARE, sharedSummary(OTHER_SHARE, { name: "Bank of Ada", itemId: "5e".repeat(16) }));
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the first round");
  // The keys open before the kept shares, and those before the round with the server.
  assert.deepEqual(feeds.calls, ["start", "keys", "reopen", "refresh"]);
  const names = () => (sync.world.syncHost.items()?.list() ?? []).filter((/** @type {any} */ s) => s.source === "shared").map((/** @type {any} */ s) => s.id).sort();
  assert.deepEqual(names(), [SHARE, OTHER_SHARE].sort(), "the shared items are in the merged list");
  // The merged list is the engine's reading part and the feed's, own first: an own id routes to the engine.
  assert.deepEqual(Object.keys(/** @type {any} */ (sync.world.syncHost.items())).sort(), ["list", "open"]);
  assert.equal((await sync.world.syncHost.items().open(SHARE)).view.shared, true);

  // A lock: the feed stops with the engine, and nothing shared is listed.
  await sync.world.coreHost.lock("manual");
  assert.equal(feeds.made[0].running(), false);
  assert.equal(sync.world.syncHost.items(), null);
  // While the extension is locked, the sharer stops one share.
  feeds.server.inbox.delete(OTHER_SHARE);
  assert.ok(feeds.kept.has(OTHER_SHARE), "the store still keeps it");

  // The next unlock: a new feed, the keys, the kept shares, and the first round drops the stopped one from the list and the store.
  feeds.calls.length = 0;
  assert.deepEqual((await sync.popup.unlock({ password: MP })).result, { ok: true });
  await until(() => feeds.calls.includes("refresh"), "the round after the unlock");
  assert.deepEqual(feeds.calls.slice(0, 4), ["start", "keys", "reopen", "refresh"]);
  assert.deepEqual(names(), [SHARE]);
  assert.equal(feeds.kept.has(OTHER_SHARE), false, "the stopped share left the store");
  assert.equal(feeds.made.length, 2, "one feed per unlock");

  // The stream's `shared` event asks the feed for a round.
  const before = feeds.calls.filter((c) => c === "refresh").length;
  const channel = /** @type {any} */ (sync.channels).made.at(-1);
  channel.options.onShared();
  assert.equal(feeds.calls.filter((c) => c === "refresh").length, before + 1);
});

test("keys_opened_offline_are_read_again_at_the_first_round_that_reaches_the_server_and_for_a_newer_grant", async () => {
  const feeds = fakeFeeds();
  feeds.server.inbox.set(SHARE, sharedSummary(SHARE));
  /** What the key reads answer, in turn: the kept copy (no server), then the server's newer keys, then a newer still. */
  const answers = [
    { code: "11111 22222 33333 44444 55555 66666", offline: true, keyGeneration: 1 },
    { code: "22222 33333 44444 55555 66666 77777", offline: false, keyGeneration: 2 },
    { code: "33333 44444 55555 66666 77777 88888", offline: false, keyGeneration: 3 },
    { code: "44444 55555 66666 77777 88888 99999", offline: false, keyGeneration: 4 },
  ];
  /** @type {any[]} */
  const reads = [];
  const openKeys = async (/** @type {any} */ env) => {
    reads.push(env);
    return answers[Math.min(reads.length - 1, answers.length - 1)];
  };
  const sync = await syncWorld({ engines: fakeEngines(), feeds, openKeys });
  await sync.signIn();
  // The first round reached the server: the keys from the copy are read again, fresh.
  await until(() => reads.length >= 2, "a fresh read after the round");
  const codes = async () => /** @type {any} */ (await sync.world.coreHost.call("sharing_codes", {}));
  await until(async () => (await codes()).own === answers[1].code, "the fresh keys in use");
  const feed = feeds.made[0];
  assert.equal(feed.options.ownGeneration(), 2, "the feed knows the generation that is open");
  // A grant sealed to a newer generation: one more fresh read (once per generation), never a dropped share.
  feed.options.onNewerKeys(3);
  feed.options.onNewerKeys(3);
  await until(() => reads.length >= 3, "a fresh read for the newer grant");
  await until(async () => (await codes()).own === answers[2].code, "the newer keys in use");
  // A read starts in the same turn as the claim (the opening calls the read before its first wait), so a claim that starts
  // none is seen at once, without waiting for a timer.
  feed.options.onNewerKeys(3);
  assert.equal(reads.length, 3, "a generation already read is not read again");
  // Positive control of the check above: a claim above the open generation starts a read in that same turn.
  feed.options.onNewerKeys(4);
  assert.equal(reads.length, 4, "a newer claim reads at once");
  await until(async () => (await codes()).own === answers[3].code, "the read is done");
  // The server's keys were no newer: a made-up generation is taken as one above the open one, and reads again, never more.
  feed.options.onNewerKeys(4_294_967_295);
  assert.equal(reads.length, 5, "a claim far above is read as the next generation");
  feed.options.onNewerKeys(4_294_967_295);
  assert.equal(reads.length, 5, "not again while that read runs");
  await new Promise((r) => setImmediate(r));
  assert.ok(feeds.kept.has(SHARE), `the share is kept (${feeds.calls.join(" ")}; ${[...feeds.kept.keys()].join(" ")})`);
  // The share waiting for the fresh read is opened as fresh: the feed refuses a claim the server's keys do not hold.
  assert.ok(feed.reopens.some((/** @type {any} */ how) => how?.fresh === true), "the waiting shares open as fresh after the read");
});

test("a_fresh_read_that_fails_is_tried_again_at_the_next_claim", async () => {
  const feeds = fakeFeeds();
  /** @type {any[]} */
  const reads = [];
  /** The second read (the fresh one) fails for want of the network; the third reaches the server. */
  const openKeys = async (/** @type {any} */ env) => {
    reads.push(env);
    if (reads.length === 2) throw Object.assign(new Error("network"), { code: "network", status: 0 });
    return { code: reads.length === 1 ? "11111 22222 33333 44444 55555 66666" : "22222 33333 44444 55555 66666 77777", offline: false, keyGeneration: reads.length === 1 ? 1 : 2 };
  };
  const sync = await syncWorld({ engines: fakeEngines(), feeds, openKeys });
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the first round");
  const feed = feeds.made[0];
  const codes = async () => /** @type {any} */ (await sync.world.coreHost.call("sharing_codes", {}));
  await until(async () => (await codes()).own !== null, "the keys open");
  const reopened = feed.reopens.length;
  feed.options.onNewerKeys(2);
  assert.equal(reads.length, 2);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal((await codes()).own, "11111 22222 33333 44444 55555 66666", "the open keys stay while the server cannot be reached");
  assert.equal(feed.reopens.length, reopened, "a failed read opens nothing (a waiting share is not refused for it)");
  feed.options.onNewerKeys(2);
  assert.equal(reads.length, 3, "tried again at the next claim");
  await until(async () => (await codes()).own === "22222 33333 44444 55555 66666 77777", "the newer keys open");
});

test("opening_items_builds_no_list_of_them", async () => {
  const engines = fakeEngines();
  const feeds = fakeFeeds();
  feeds.server.inbox.set(SHARE, sharedSummary(SHARE));
  const server = deviceServer({ "/api/sharing/keys/self": () => answer(200, KEYS_SELF) });
  const sync = await syncWorld({ engines, feeds, server, client: coreClient(sharingCore(feeds.calls)) });
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the first round");
  const [engine] = engines.made;
  const ids = Array.from({ length: 200 }, (_, n) => n.toString(16).padStart(32, "0"));
  engine.items = ids.map((id) => ({ id, name: id, username: "", pending: false, blocked: false, conflict: false }));
  let lists = 0;
  const list = engine.list;
  engine.list = () => (lists += 1, list());
  let opened = 0;
  engine.open = async (/** @type {string} */ id) => {
    if (!ids.includes(id)) throw Object.assign(new Error("not_found"), { code: "not_found" });
    opened += 1;
    return { handle: 1, view: { name: id }, close: async () => {} };
  };
  const items = /** @type {any} */ (sync.world.syncHost.items());
  // As the page matching does: one list, then every item opened.
  const all = items.list();
  assert.equal(all.length, 201, "own and shared");
  for (const s of all) await items.open(s.id);
  assert.equal(opened, 200);
  assert.ok(lists <= 2, `the list was built ${lists} times for 201 opens`);
  // A shared id opens from the feed.
  assert.equal((await items.open(SHARE)).view.shared, true);
});

test("signing_out_and_forgetting_the_server_drop_the_kept_keys", async () => {
  const { load } = await pkg();
  const { removeOfAccount } = await load("shared/store/shared.mjs");
  const ACC = "ac".repeat(16);
  const SRV = "https://vault.example";
  /** A table of the store `shared`, as IndexedDB answers it (each request settles on a later turn). */
  const rows = new Map([
    [JSON.stringify([SRV, ACC, "_meta"]), { serverUrl: SRV, accountId: ACC, shareId: "_meta", contactsRevMax: 3, restoreEpoch: 2, rekeyEpoch: 2, book: null, floors: {}, ownKeys: { ...KEYS_SELF } }],
    [JSON.stringify([SRV, ACC, "_record"]), { serverUrl: SRV, accountId: ACC, shareId: "_record", sealed: new Uint8Array([1]) }],
  ]);
  const request = (/** @type {() => any} */ fn) => {
    const r = /** @type {any} */ ({ result: undefined, onsuccess: null, onerror: null });
    setTimeout(() => {
      r.result = fn();
      r.onsuccess?.();
    }, 0);
    return r;
  };
  const table = {
    getAllKeys: () => request(() => [...rows.keys()].map((k) => JSON.parse(k))),
    get: (/** @type {any} */ key) => request(() => rows.get(JSON.stringify(key))),
    put: (/** @type {any} */ value) => request(() => void rows.set(JSON.stringify([value.serverUrl, value.accountId, value.shareId]), value)),
    delete: (/** @type {any} */ key) => request(() => void rows.delete(JSON.stringify(key))),
  };
  // Signing out keeps the meta record's two restore epochs only: no copy of the keys.
  await removeOfAccount(table, ACC);
  const meta = rows.get(JSON.stringify([SRV, ACC, "_meta"]));
  assert.equal(meta.ownKeys, undefined);
  assert.equal(meta.restoreEpoch, 2);
  // Forgetting the server takes the rest.
  await removeOfAccount(table, ACC, { server: SRV, all: true });
  assert.equal(rows.size, 0);
});
