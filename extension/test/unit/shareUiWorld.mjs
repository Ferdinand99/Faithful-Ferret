// A world for the tests of sharing on the extension's pages (sharingManage, shareDialog; L2 task EXT-b): the built package's
// Sharing page and popup list over a stand-in DOM, talking to the share world's real flow of the background (shareWorld.mjs)
// through a port that checks every request and every reply against the protocol, as the router does. Not a test file (the
// runner picks up *.test.mjs only).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { byRole, one, textsOf, useDocument } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";
import { OWN_CODE, codeOf, shareWorld } from "./shareWorld.mjs";

/**
 * @param {{ lang?: string, world?: any }} [o]
 */
export async function uiWorld({ lang = "en", world } = {}) {
  const doc = /** @type {any} */ (useDocument());
  /** The document's listeners (the options page looks again when it is shown). @type {Array<[string, () => void]>} */
  const docListeners = [];
  doc.addEventListener = (/** @type {string} */ type, /** @type {() => void} */ fn) => void docListeners.push([type, fn]);
  const { dir, load } = await pkg();
  const catalog = JSON.parse(readFileSync(join(dir, `locales.${lang}.json`), "utf8"));
  const texts = textsOf(catalog, lang);
  const w = world ?? (await shareWorld());
  const [protocol, { createSettingsFlow }, { createSharingSection }, { createSharingFlow }, { createVaultList }, { rowsOf }] = await Promise.all([
    load("shared/protocol.mjs"), load("pages/settingsFlow.mjs"), load("pages/sharingView.mjs"), load("pages/sharingFlow.mjs"), load("pages/popupList.mjs"),
    load("pages/popupFlow.mjs"),
  ]);
  /** Every request the pages sent, and every reply they got. @type {Array<[string, any]>} */
  const asked = [];
  /** @type {any[]} */
  const replies = [];
  const state = { locked: false, editOpen: /** @type {any} */ (null), rewrite: /** @type {((type: string, reply: any) => any) | null} */ (null) };
  /** The own code and the contacts' codes, as the sync's `sharing_codes` answers them. */
  const codes = () => ({
    ok: true, own: OWN_CODE, own_state: "open",
    contacts: [...w.core.book.entries()].map(([id, c]) => ({ email: c.email, sharing_code: codeOf(id, c.keys), state: c.refused ? "refused" : c.here ? "here" : "elsewhere" })),
  });
  const id = "a".repeat(16);
  /** The page's port: the request and the reply pass the protocol's checks (as the router's codec does). @param {string} type @param {any} body */
  const request = async (type, body) => {
    protocol.decode(protocol.encode(type, body, { id }), protocol.UI_TYPES);
    asked.push([type, structuredClone(body)]);
    if (state.locked) throw Object.assign(new Error("vault_locked"), { code: "vault_locked" });
    /** @type {any} */
    let reply;
    if (type === "sharing_codes") reply = codes();
    else if (type === "item_edit_open") reply = state.editOpen ?? { ok: false, reason: "not_found" };
    else if (type === "generate") reply = { ok: true, generation_id: "g".repeat(32), value: "Generated-New-Password-7", kind: "password", bits: 120, expires_at: 1 };
    else reply = await w.call(type, body);
    if (state.rewrite !== null) reply = state.rewrite(type, reply);
    protocol.decode(protocol.encode(type, reply, { id, reply: true }), protocol.UI_TYPES, { reply: true });
    replies.push(reply);
    return reply;
  };

  /** A shell like the settings view's: the page's heading and the page, in a body. @param {any} node */
  const shellOf = (node) => {
    const body = doc.createElement("body");
    const shell = doc.createElement("section");
    const title = doc.createElement("h2");
    title.setAttribute("data-role", "settings-page-title");
    title.setAttribute("tabindex", "-1");
    const other = doc.createElement("nav");
    other.setAttribute("data-role", "outside");
    shell.append(title, node);
    body.append(other, shell);
    return { body, shell, title, other };
  };

  /** The Sharing page. @param {any} [options] */
  const sharingPage = async (options = {}) => {
    const section = createSharingSection(createSettingsFlow(request), texts, options);
    const node = /** @type {any} */ (section.pages[0].node);
    const shell = shellOf(node);
    await section.refresh();
    return { section, node, ...shell, el: (/** @type {string} */ role) => /** @type {any} */ (one(shell.body, role)), all: (/** @type {string} */ role) => /** @type {any[]} */ (byRole(shell.body, role)) };
  };

  /**
   * The popup's list with one own item (the share world's "Netflix", reference `h1`) and its view.
   * @param {any} view what `item` answers @param {{ edit?: any, openWebVault?: (() => void) | null }} [o]
   */
  const popup = async (view, { edit = null, openWebVault = null } = {}) => {
    const [row] = rowsOf({ handles: [{ ref: "h1", name: "Netflix", username: "family", favorite: false, type: "login", site: false, has_totp: false }] });
    const list = {
      page: async () => null,
      list: async () => ({ favorites: null, all: { rows: [row], total: 1 }, count: 1 }),
      search: async () => ({ rows: [], total: 0 }),
      item: async () => structuredClone(typeof view === "function" ? await view() : view),
      copy: async () => ({ ok: true }),
      openSite: async () => ({ ok: true }),
      itemCode: async () => ({ ok: false, reason: "not_found" }),
      fill: async () => ({ ok: false, reason: "not_offered" }),
    };
    const vault = createVaultList({
      texts, list, tabId: null, onFilled: () => {}, onGrant: () => {}, edit, share: { flow: createSharingFlow(request), openWebVault },
    });
    const body = doc.createElement("body");
    body.append(vault.root);
    await vault.reload();
    return { vault, body, row, el: (/** @type {string} */ role) => /** @type {any} */ (one(body, role)), all: (/** @type {string} */ role) => /** @type {any[]} */ (byRole(body, role)) };
  };

  /** Fires the document's listeners of `type`. @param {string} type */
  const fireDoc = (type) => {
    for (const [t, fn] of docListeners) if (t === type) fn();
  };
  return { doc, w, texts, catalog, request, asked, replies, state, sharingPage, popup, load, fireDoc };
}

/** Every element below `root` that is marked inert. @param {any} root @returns {any[]} */
export function inertBelow(root) {
  /** @type {any[]} */
  const out = [];
  const walk = (/** @type {any} */ n) => {
    if (n.nodeType === 1 && n.hasAttribute("inert")) out.push(n);
    for (const c of n.childNodes) walk(c);
  };
  walk(root);
  return out;
}

/** The ancestors of `node`, nearest first. @param {any} node @returns {any[]} */
export function ancestorsOf(node) {
  /** @type {any[]} */
  const out = [];
  for (let at = node.parentNode; at; at = at.parentNode) out.push(at);
  return out;
}

/** A key pressed on `target` (its own listeners, as the browser gives it). @param {any} target @param {string} key @param {{ shiftKey?: boolean }} [o] */
export function press(target, key, { shiftKey = false } = {}) {
  const event = { type: "keydown", key, shiftKey, target, defaultPrevented: false, preventDefault() { event.defaultPrevented = true; } };
  for (const [type, fn] of target.listeners) if (type === "keydown") fn(event);
  return event;
}
