// Shared items in the vault's screens (spec Fase 1 § 8.9 "What the recipient sees", "The recipient never writes", "Pause and
// resume"): a received item says "Shared by <e-mail>" in the list and on its page and offers no Edit, Delete, Move,
// Favourite, folders or earlier passwords; the edit address of a shared id goes back to its view; an own item that is
// shared says "Shared with N"; the side menu has "Shared with me"; and a restore that paused shares has a banner that
// leads to the Sharing page.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { createI18n } from "../../src/i18n.mjs";
import { autoLockFor } from "../../src/lock.mjs";
import editRoute from "../../src/routes/edit.route.mjs";
import sharedRoute from "../../src/routes/shared.route.mjs";
import { itemView } from "../../src/views/item.mjs";
import { listView } from "../../src/views/list.mjs";
import { applyFilters, menuPathOf, parseListQuery } from "../../src/views/listModel.mjs";
import { sharedSourceOf, withShared } from "../../src/views/sharedSource.mjs";
import { countItems, sidebarModel } from "../../src/views/sidebarModel.mjs";
import { syncBanner } from "../../src/views/syncBanner.mjs";
import { web } from "./helpers.mjs";
import { all, click, fakeClient, fakeEngine, fakeSession, find, settle, textOf, withDom } from "./vaultHelpers.mjs";

function catalog(lang) {
  const dir = join(web, "src", "locales", lang);
  const out = {};
  for (const name of readdirSync(dir)) Object.assign(out, JSON.parse(readFileSync(join(dir, name), "utf8")));
  return out;
}
const t = createI18n({ en: catalog("en") }, "en").t;

const OWN_ID = "11".repeat(16);
const SHARE_ID = "5a".repeat(16);
const BASE = {
  pending: false, damaged: false, quarantined: false, missingOnServer: false, blocked: false, blockedReason: null, conflict: false,
  urls: [], username: "", modified: 1, hasTotp: false, passkeySite: null, folders: [],
};
const OWN = { ...BASE, id: OWN_ID, name: "Bank", type: "login", favorite: false, rev: 3, readOnly: false };
const SHARED = {
  ...BASE, id: SHARE_ID, itemId: "77".repeat(16), sharerId: "88".repeat(16), name: "Netflix", type: "login", favorite: false, rev: 9,
  readOnly: true, shared: { by: "ingrid@example.test", verified: true }, source: "shared", passkeySite: "netflix.com",
};
/** What the core shows of the shared item: it carries folders and earlier passwords, which the page must not show. */
const SHARED_VIEW = {
  item_type: "login", name: "Netflix", fields: [{ id: "username", label: "User name", value: "ingrid" }, { id: "password", label: "Password" }],
  urls: [{ url: "https://netflix.com" }], has_notes: true, favorite: false, read_only: true, shared: true,
  folders: ["Streaming"], password_history: [{ until: 1_790_000_000_000 }],
  passkey: { rp_id: "netflix.com", user_name: "ingrid", created: 1_790_000_000_000 },
};
const OWN_VIEW = { item_type: "login", name: "Bank", fields: [], urls: [], has_notes: false, favorite: false, read_only: false, folders: [] };

/** A sync service with a feed of one shared item and the outgoing list of the own one. */
function fakeSync({ outgoing = [{ shareId: "0f".repeat(16), itemId: OWN_ID, recipient: { accountId: "99".repeat(16), email: "kari@example.test", keyGeneration: 1 }, paused: false, createdAt: 1 }] } = {}) {
  const feedListeners = new Set();
  const sharingListeners = new Set();
  const feed = {
    items: [SHARED],
    list: () => feed.items,
    open: async (id) => {
      if (!feed.items.some((i) => i.id === id)) throw Object.assign(new Error("not_found"), { code: "not_found" });
      return { handle: 900, view: SHARED_VIEW, close: async () => {} };
    },
    onChange: (fn) => {
      feedListeners.add(fn);
      return () => feedListeners.delete(fn);
    },
    health: () => ({ waiting: [], refused: [] }),
    emit: () => [...feedListeners].forEach((fn) => fn()),
  };
  const sync = {
    feed,
    out: outgoing,
    sharedFeed: () => feed,
    onFeed: () => () => {},
    outgoing: () => sync.out,
    onSharing: (fn) => {
      sharingListeners.add(fn);
      return () => sharingListeners.delete(fn);
    },
    emitSharing: () => [...sharingListeners].forEach((fn) => fn()),
  };
  return sync;
}

test("a_shared_item_shows_shared_by_and_no_edit_delete_move_favorite_folders_or_history", async () => {
  await withDom(async () => {
    const engine = fakeEngine({ items: [OWN], views: { [OWN_ID]: OWN_VIEW } });
    const sync = fakeSync();
    const reader = withShared(engine, sharedSourceOf(sync));
    const moves = [];
    const root = await itemView({
      engine: reader, sync: { discard: async () => {}, discardMissing: async () => {} }, client: fakeClient(engine), id: SHARE_ID, t,
      moveToFolder: (id) => moves.push(id), folderChip: (label) => label, locale: "en",
      sharing: { available: () => true, online: () => true, own: () => null, recipients: () => [], lookup: async () => ({}), confirm: async () => {}, share: async () => {}, stop: async () => ({ ended: [] }) },
    });
    const text = textOf(root);
    assert.ok(text.includes("Shared by ingrid@example.test"), "the mark names the sharer from the contact book");
    assert.ok(text.includes("ingrid@example.test shares this item with you."));
    assert.ok(!text.includes("Read only"), "not the mark of an item of a newer version");
    for (const role of ["edit", "delete", "more", "favorite", "move", "share", "remove-passkey", "stop-share"]) assert.equal(find(root, role), null, role);
    assert.equal(find(root, "folder-chip"), null, "no folders");
    assert.equal(all(root, "item-card").filter((c) => c.getAttribute("data-card") === "history").length, 0, "no earlier passwords");
    // What she can use stays: the sign-in fields, the address, the notes and the passkey (without Remove).
    assert.ok(find(root, "reveal", "f1"), "the password can be shown");
    assert.ok(all(root, "item-card").some((c) => c.getAttribute("data-card") === "passkey"));
    assert.deepEqual(moves, []);
    assert.deepEqual(engine.calls.filter(([kind]) => kind !== "open"), [], "nothing is written");

    // The own item that is shared: "Shared with 1", Share, and the person with "Stop sharing".
    const own = await itemView({
      engine: reader, sync: { discard: async () => {}, discardMissing: async () => {} }, client: fakeClient(engine), id: OWN_ID, t, locale: "en",
      sharing: {
        available: () => true, online: () => true, own: () => null, recipients: (id) => (id === OWN_ID ? sync.out : []),
        lookup: async () => ({}), confirm: async () => {}, share: async () => {}, stop: async () => ({ ended: [] }),
      },
    });
    assert.ok(textOf(own).includes("Shared with 1"));
    assert.ok(find(own, "share"));
    assert.ok(find(own, "edit"));
    assert.ok(textOf(find(own, "recipient")).includes("kari@example.test"));
    assert.ok(find(own, "stop-share"));

    // The list: the shared row says who shares it and offers only "View"; it is never selected with the others.
    const list = listView({ engine: reader, router: { go() {} }, t, locale: "en", prefs: { shows: () => true, setShown() {} } });
    const rows = all(list, "item");
    assert.deepEqual(rows.map((r) => r.getAttribute("data-id")), [OWN_ID, SHARE_ID]);
    const sharedRow = rows[1];
    assert.ok(textOf(sharedRow).includes("Shared by ingrid@example.test"));
    assert.equal(find(sharedRow, "select").hidden, true);
    assert.ok(textOf(rows[0]).includes("Shared with 1"));
    await click(find(sharedRow, "row-menu"));
    await settle();
    const menu = find(sharedRow, "row-menu-list");
    assert.deepEqual(all(menu, "row-view").length, 1);
    for (const role of ["row-edit", "row-delete", "row-favorite", "row-move"]) assert.equal(find(menu, role), null, role);
    // Select all takes the own items only.
    const selectAll = find(list, "select-all");
    selectAll.checked = true;
    for (const [type, fn] of selectAll.listeners) if (type === "change") await fn({});
    assert.equal(find(list, "bulk").hidden, false);
    assert.ok(textOf(find(list, "bulk-count")).includes("1"));

    // A share that ends leaves the list at once.
    sync.feed.items = [];
    sync.feed.emit();
    await settle();
    assert.deepEqual(all(list, "item").map((r) => r.getAttribute("data-id")), [OWN_ID]);
  });
});

test("shared_with_me_is_a_filter_of_the_list_and_an_entry_of_the_menu", () => withDom(() => {
  assert.equal(menuPathOf("/items", "sh=1"), "/shared");
  const state = parseListQuery("sh=1");
  assert.equal(state.shared, true);
  assert.deepEqual(applyFilters([OWN, SHARED], state).map((i) => i.id), [SHARE_ID]);
  assert.deepEqual(countItems([OWN, SHARED]), { all: 2, favorites: 0, shared: 1 });
  const entries = sidebarModel({ routes: [sharedRoute], counts: { all: 2, favorites: 0, shared: 1 } }).flatMap((s) => s.entries);
  assert.equal(entries[0].href, "#/shared");
  assert.equal(entries[0].count, 1);
  assert.equal(t(sharedRoute.title), "Shared with me");
  const replaced = [];
  sharedRoute.load({ replace: (path) => replaced.push(path) });
  assert.deepEqual(replaced, ["/items?sh=1"]);
}));

test("the_edit_route_refuses_a_shared_id", async () => {
  await withDom(async () => {
    const engine = fakeEngine({ items: [OWN], views: { [OWN_ID]: OWN_VIEW } });
    const client = fakeClient(engine);
    const session = fakeSession({ client });
    const shared = fakeSync();
    const sync = {
      ...shared, current: () => engine, start: async () => engine, stop: () => engine.stop(), discard: engine.discard, discardMissing: engine.discardMissing,
    };
    const replaced = [];
    const ctx = (params, query = "") => ({
      params, path: `/items/${params.id}/edit`, query, i18n: { t, lang: "en", missing: [] }, client, services: { crypto: session, sync },
      go: () => {}, replace: (path) => replaced.push(path),
    });
    try {
      const node = await editRoute.load(ctx({ id: SHARE_ID }));
      assert.deepEqual(replaced, [`/items/${SHARE_ID}`], "the edit address of a shared item goes back to its view");
      assert.equal(find(node, "edit"), null);
      assert.ok(!engine.calls.some(([kind]) => kind === "open"), "nothing of it is opened for editing");
      // An own item opens its form as before.
      const form = await editRoute.load(ctx({ id: OWN_ID }));
      assert.ok(find(form, "edit"));
      assert.deepEqual(replaced, [`/items/${SHARE_ID}`]);
    } finally {
      autoLockFor(session, sync).stop();
    }
  });
});

test("the_paused_banner_links_to_sharing", async () => {
  await withDom(async () => {
    const engine = { ...fakeEngine(), health: () => ({ halted: null, warnings: [] }), verifyNow: async () => "ok", resumeAfterHalt: async () => {} };
    const sync = fakeSync({ outgoing: [] });
    const root = syncBanner({ engine, router: { go() {} }, t, sharing: sharedSourceOf(sync) });
    const region = find(root, "sharing-paused-region");
    assert.equal(region.getAttribute("role"), "status", "a live region, on the page from the start");
    assert.equal(find(root, "sharing-paused"), null, "nothing paused: no banner");

    const share = (id, paused) => ({ shareId: id, itemId: OWN_ID, recipient: { accountId: "99".repeat(16), email: "kari@example.test", keyGeneration: 1 }, paused, createdAt: 1 });
    sync.out = [share("01".repeat(16), true), share("02".repeat(16), true), share("03".repeat(16), true), share("04".repeat(16), false)];
    sync.emitSharing();
    const banner = find(root, "sharing-paused");
    assert.equal(textOf(banner).replace(/\s+/g, " ").trim(), "The server was restored. 3 shares wait: review them");
    assert.equal(find(banner, "sharing-paused-link").getAttribute("href"), "#/sharing");
    assert.equal(find(root, "sharing-paused-region"), region, "the same live region holds it");

    sync.out = [share("04".repeat(16), false)];
    sync.emitSharing();
    assert.equal(find(root, "sharing-paused"), null, "it goes once no share waits");
  });
});
