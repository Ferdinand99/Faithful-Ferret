// What the end-to-end specs of editing in the extension share (53-edit, 82-u6-end-to-end): a signed-in Firefox with the web
// vault of the same account open in a tab of its own (the world of adversary.mjs, with the vault kept open), items made with
// the test build's probe, the real popup in a window of its own driven as a person drives it (the search, the row's menu, "Edit",
// "+ New", the fields typed with real keys, Save, "Move to trash" and "Undo"), and the web vault's item page read as a person
// reads it (the fields, "Show", the addresses, the folders, the notes, the one-time code, the trash). Not a spec (run.sh picks
// up *.spec.mjs only).
import assert from "node:assert/strict";
import { world } from "./adversary.mjs";
import { POPUP_URL, SLOW } from "./e2e.mjs";

export const sleep = (/** @type {number} */ ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** What the web vault shows for a value it hides until "Show". */
export const DOTS = "••••••••";

/** @typedef {Awaited<ReturnType<typeof world>>} World */

/**
 * A world for the edit specs: signed in, no entries of the test sites, the vault kept open for a day.
 * @param {"release" | "esr"} channel @param {Record<string, string | number | boolean>} [prefs]
 * @returns {Promise<World>}
 */
export async function editWorld(channel, prefs = {}) {
  const w = await world(channel, { entries: {}, prefs });
  await w.ui.open();
  try {
    await w.ui.body("settings", { lock_seconds: 86_400 });
  } finally {
    await w.ui.close();
  }
  return w;
}

/**
 * Makes an item with the test build's probe (through the extension's sync engine) and waits until the server has it.
 * @param {World} w @param {Record<string, unknown>} spec the probe's arguments
 * @returns {Promise<string>} the item's id
 */
export async function makeItem(w, spec) {
  const { id } = await w.core("item_probe", spec);
  assert.match(id, /^[0-9a-f]{32}$/);
  await serverAt(w, id, 1);
  return id;
}

/**
 * Whether the server's feed has the item at `rev` or above, read in the web vault's tab with its session (the tab is selected
 * again afterwards).
 * @param {World} w @param {string} id @param {number} rev
 */
export async function serverHas(w, id, rev) {
  const back = await w.session.windowHandle();
  await w.session.switchTo(w.vaultTab);
  try {
    return await w.session.content(async (/** @type {string} */ wanted, /** @type {number} */ atLeast) => {
      let since = 0;
      for (let page = 0; page < 50; page += 1) {
        const response = await fetch(`/api/sync/changes?since=${since}&limit=500`, { headers: { "Ferret-Protocol": "1" }, cache: "no-store" });
        if (!response.ok) return false;
        const feed = await response.json();
        if (feed.changes.some((/** @type {any} */ c) => c.id === wanted && c.rev >= atLeast)) return true;
        if (!feed.has_more || feed.changes.length === 0) return false;
        since = feed.changes[feed.changes.length - 1].seq;
      }
      return false;
    }, id, rev);
  } finally {
    await w.session.switchTo(back);
  }
}

/** Waits until the server has the item at `rev` or above. @param {World} w @param {string} id @param {number} rev @param {number} [ms] */
export const serverAt = (w, id, rev, ms = SLOW) => w.session.waitFor(() => serverHas(w, id, rev), ms, `the server has ${id} at revision ${rev}`);

// ------------------------------------------------------------ the popup

/**
 * The real popup in a window of its own (about a tab when `tabId` is given, as a popped-out popup is), once its list is built.
 * @param {World} w @param {number | null} [tabId]
 */
export async function openPopup(w, tabId = null) {
  const handle = await w.session.newWindow();
  await w.session.switchTo(handle);
  await w.session.navigate(tabId === null ? POPUP_URL : `${POPUP_URL}?tab=${tabId}`);
  await w.page.ready();
  await w.page.waitVisible('[data-role="unlocked-view"]', SLOW);
  await w.page.waitVisible('[data-role="vault-new"]', SLOW);
  let open = true;
  return {
    handle,
    /** Closes the popup's window (its port, and so its session, ends) and selects the page's tab; a second call does nothing. */
    close: async () => {
      if (!open) return;
      open = false;
      await w.session.switchTo(handle);
      await w.session.closeTab().catch(() => {});
      await w.session.switchTo(w.pageTab);
    },
  };
}

/**
 * In the popup: the item's view of the item named `name` (found with the search, opened from its row's menu).
 * @param {World} w @param {string} name
 */
export async function showItem(w, name) {
  const search = await one(w, '[data-role="search"]');
  await w.session.content(() => {
    const input = /** @type {HTMLInputElement} */ (document.querySelector('[data-role="search"]'));
    if (input.value !== "") {
      input.value = "";
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
  });
  await w.session.type(search, name);
  // The list searches 150 ms after the last key, and the row can show for an earlier part of the name already. It is opened at
  // once, with no wait for the last search: opening the row's menu drops the search that still waits, so no list is built again
  // under the menu or in the view's place. A search that landed before the menu opened (the row was built again between the find
  // and the click) is what a person sees too: the row is found again.
  for (let attempt = 1; ; attempt += 1) {
    await w.session.waitFor(
      () => w.session.content((/** @type {string} */ wanted) => {
        for (const old of document.querySelectorAll("[data-e2e-row]")) old.removeAttribute("data-e2e-row");
        const row = [...document.querySelectorAll('[data-role="item-row"]')].find((r) => r.querySelector('[data-role="row-name"]')?.textContent?.replace(" ★", "").trim() === wanted);
        if (!row) return false;
        row.setAttribute("data-e2e-row", "1");
        return true;
      }, name),
      SLOW,
      `the row of ${name} in the popup`,
    );
    const [more] = await w.session.findAll('[data-e2e-row] [data-role="more"]');
    try {
      assert.ok(more, `the menu button of ${name}'s row`);
      await w.session.click(more);
      break;
    } catch (error) {
      if (attempt >= 3) throw error;
    }
  }
  // The menu is open: from here no search builds the list again, so its entry is clicked with no second find.
  await w.page.click('[data-e2e-row] [data-role="menu-view"]');
  await w.page.waitVisible('[data-role="item-name"]', SLOW);
}

/**
 * In the popup: the edit form of the item named `name` ("Edit" in its view).
 * @param {World} w @param {string} name
 */
export async function openEdit(w, name) {
  await showItem(w, name);
  await w.page.waitVisible('[data-role="item-edit"]', SLOW);
  await w.page.click('[data-role="item-edit"]');
  const shown = await w.session
    .waitFor(() => w.session.content(() => {
      if (document.querySelector('[data-role="edit-form"]') !== null) return "form";
      if (document.querySelector('[data-role="item-edit-error"], [data-role="item-edit-reason"]') !== null) return "refused";
      return null;
    }), 30_000, "the edit form")
    .catch(() => "nothing");
  if (shown !== "form") {
    const text = await w.session.content(() => (document.querySelector('[data-role="list"]')?.textContent ?? "").replace(/\s+/g, " ").slice(0, 400));
    throw new Error(`"Edit" on ${name} opened no form (${shown}): ${text}`);
  }
}

/** The one element of `css`. @param {World} w @param {string} css */
export async function one(w, css) {
  const [element] = await w.session.findAll(css);
  assert.ok(element, css);
  return element;
}

/**
 * Empties a field of the form and types `text` into it with real keys, as a person does.
 * @param {World} w @param {string} role the field's data-role @param {string} text
 */
export async function typeInto(w, role, text) {
  const css = `[data-role="${role}"]`;
  await w.session.content((/** @type {string} */ selector) => {
    const input = /** @type {HTMLInputElement} */ (document.querySelector(selector));
    input.value = "";
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, css);
  if (text !== "") await w.session.type(await one(w, css), text);
  const now = await w.session.content((/** @type {string} */ selector) => /** @type {HTMLInputElement} */ (document.querySelector(selector)).value, css);
  assert.equal(now, text, `${role} holds what was typed`);
}

/** The value a field of the form shows. @param {World} w @param {string} role */
export const valueOf = (w, role) => w.session.content((/** @type {string} */ r) => /** @type {HTMLInputElement} */ (document.querySelector(`[data-role="${r}"]`))?.value ?? null, role);

/** The saved notes the popup can say after a save. */
export const SAVED = Object.freeze(["Saved.", "Saved. Waiting for sync."]);

/**
 * Clicks Save in the form and waits for the list's note that says it was saved; returns that note.
 * @param {World} w
 */
export async function save(w) {
  // A note of an earlier save may still be on show.
  await w.session.content(() => {
    const toast = document.querySelector('[data-role="toast"]');
    if (toast) toast.textContent = "";
  });
  await w.page.click('[data-role="edit-save"]');
  // (waitFor takes a throw for "not yet": a refusal is returned, and thrown here.)
  const said = await w.session.waitFor(async () => {
    for (const role of ["edit-error", "edit-changed"]) {
      if (await w.page.visible(`[data-role="${role}"]`)) return { refused: await w.page.text(`[data-role="${role}"]`) };
    }
    const text = await w.page.text('[data-role="toast"]');
    return SAVED.includes(text) ? { text } : null;
  }, SLOW, "the note that the item was saved");
  if ("refused" in said) throw new Error(`the save was refused: ${said.refused}`);
  return said.text;
}

/**
 * In the popup: "+ New", the type chosen, once the form is there (a new login's password is generated as it opens).
 * @param {World} w @param {"login" | "note" | "card"} type
 */
export async function openNew(w, type) {
  await w.page.click('[data-role="vault-new"]');
  await w.page.waitVisible('[data-role="edit-form"]', SLOW);
  if (type === "login") {
    await w.session.waitFor(async () => ((await valueOf(w, "edit-password")) ?? "") !== "", 20_000, "the generated password");
    return;
  }
  await w.page.click(`[data-role="edit-type-${type}"]`);
  await w.page.waitVisible(`[data-role="edit-part-${type}"]`);
}

// ------------------------------------------------------------ the web vault

/**
 * The web vault's tab at the item's page (the list first, so the page is built from what the vault has now).
 * @param {World} w @param {string} id
 */
export async function vaultItem(w, id) {
  await w.session.switchTo(w.vaultTab);
  const base = (await w.session.currentUrl()).split("#")[0];
  await w.session.navigate(`${base}#/items`);
  await w.page.waitVisible('[data-role="list"]', SLOW);
  await w.session.waitFor(() => w.session.content((/** @type {string} */ wanted) => document.querySelector(`[data-role="list"] a[href="#/items/${wanted}"]`) !== null, id), SLOW, `the item ${id} in the web vault's list`);
  await w.session.navigate(`${base}#/items/${id}`);
  await w.page.waitVisible('[data-role="item"] h1', SLOW);
}

/**
 * The fields the web vault's item page shows: key, label and what the value shows (DOTS for a hidden one).
 * @param {World} w
 * @returns {Promise<Array<{ key: string, label: string, value: string }>>}
 */
export const vaultFields = (w) =>
  w.session.content(() =>
    [...document.querySelectorAll('[data-role="item"] [data-role="field"]')].map((row) => ({
      key: row.getAttribute("data-key") ?? "",
      label: (row.querySelector(".label")?.textContent ?? "").trim(),
      value: (row.querySelector('[data-role="value"]')?.textContent ?? "").trim(),
    })),
  );

/** The value the web vault shows for the field with this label, or null. @param {World} w @param {string} label */
export async function shownField(w, label) {
  return (await vaultFields(w)).find((f) => f.label === label)?.value ?? null;
}

/**
 * "Show" on a hidden value of the web vault's item page (a field's key, `notes`, or a history entry's `h<n>`): returns what it
 * shows, and hides it again.
 * @param {World} w @param {string} key
 */
export async function reveal(w, key) {
  const css = `[data-role="reveal"][data-key="${key}"]`;
  await w.page.waitVisible(css, SLOW);
  await w.page.click(css);
  const shown = await w.session.waitFor(async () => {
    const text = await w.page.text(`[data-role="value"][data-key="${key}"]`);
    return text !== "" && text !== DOTS ? text : null;
  }, 20_000, `the shown value of ${key}`);
  await w.page.click(css);
  return shown;
}

/** The key of the field the web vault's item page shows with this label. @param {World} w @param {string} label */
export async function keyOf(w, label) {
  const field = (await vaultFields(w)).find((f) => f.label === label);
  assert.ok(field, `the web vault shows a field "${label}" (${JSON.stringify(await vaultFields(w))})`);
  return field.key;
}

/** The text of every node under `css` in the selected tab's page. @param {World} w @param {string} css */
export const allText = (w, css) => w.session.content((/** @type {string} */ selector) => [...document.querySelectorAll(selector)].map((n) => (n.textContent ?? "").trim()), css);

/**
 * Waits until the web vault's item page (the tab shows it) says `check` holds, reading the page again each time.
 * @param {World} w @param {string} id @param {() => Promise<boolean>} check @param {string} what
 */
export async function vaultShows(w, id, check, what) {
  await w.session.waitFor(async () => {
    await vaultItem(w, id);
    return (await check()) ? true : null;
  }, SLOW, what);
}

/**
 * The id of the item named `name` in the web vault's list, once it is there.
 * @param {World} w @param {string} name
 */
export async function vaultIdOf(w, name) {
  await w.session.switchTo(w.vaultTab);
  const base = (await w.session.currentUrl()).split("#")[0];
  await w.session.navigate(`${base}#/items`);
  await w.page.waitVisible('[data-role="list"]', SLOW);
  const href = await w.session.waitFor(
    () => w.session.content((/** @type {string} */ wanted) => [...document.querySelectorAll('[data-role="list"] a[href^="#/items/"]')].find((a) => (a.textContent ?? "").includes(wanted))?.getAttribute("href") ?? null, name),
    SLOW,
    `the item ${name} in the web vault's list`,
  );
  const id = /^#\/items\/([0-9a-f]{32})$/.exec(String(href))?.[1];
  assert.ok(id, `the web vault's link names the item (${href})`);
  return id;
}

/**
 * Whether the web vault's trash lists the item (read again until it does, or `want` is false and it does not).
 * @param {World} w @param {string} id
 */
export async function vaultTrashHas(w, id) {
  await w.session.switchTo(w.vaultTab);
  const base = (await w.session.currentUrl()).split("#")[0];
  await w.session.navigate(`${base}#/trash`);
  await w.page.waitVisible('[data-role="trash"]', SLOW);
  await w.page.waitAny(['[data-role="trash-item"]', '[data-role="trash-empty"]'], SLOW);
  return w.session.content((/** @type {string} */ wanted) => document.querySelector(`[data-role="trash-item"][data-id="${wanted}"]`) !== null, id);
}
