// The list of the vault in the popup's unlocked view (the approved layout):
// the vault and its count, the search and the filter by type, the chip of the
// filter that is on, and the sections "Suggestions for this page" (the
// candidates of the page, with "Fill" and "Copy password"), "Favourites" and
// "All items" (open the site, the copy menu with "Copy user name" or "Copy
// e-mail" and "Copy password", and a menu with "View", "Copy user name", "Copy
// password" and "Open the site"). "View" shows one item; an item with a one-time
// code shows the live code there (codeCard.mjs), and under a suggestion whose
// sign-in Ferret filled in this tab a short while ago.
//
// The popup builds everything with `el()` from what the background answered:
// names, user names, marks and references. A password never reaches this page,
// and a one-time code only in the live code card (the item's view and the
// suggestion after a sign-in; it changes every 30 seconds and is made in the core).
// A copy is written to the clipboard by the background, and a fill is done by the
// background in the page's frame; the popup only learns whether it worked.
//
// In a build with the `edit` feature on, the item's view has "Edit" at the top when the background says the item can be
// edited here (`editable`), and says why not otherwise, with the way to the web vault where that helps. "Edit" opens the
// edit form (itemForm.mjs, which the popup hands in through the generated pages/edit.gen.mjs) in place of the view; a
// list that is built again by itself never replaces an open form. "+ New" at the top of the vault opens the form for a
// new item, filled in from the tab the popup is about (`item_new_prefill`, by the tab's id: the background reads the
// address itself). After "Move to trash" the list is back at once with the line over it (trashToast.mjs, handed in the
// same way): the name, the 30 days and "Undo". The line goes when the vault locks and when a form opens (it would cover
// the form's foot); an Undo that waits then still goes on in the background, and the list shows the item when it is read
// again.
//
// Sharing (L2 task EXT-b): an own item the background says can be shared (`shareable`) has "Share" next to "Edit", and the
// view says how many people it is shared with (`shared_out`, from the sharer's side, FE7: the person who shares keeps "Edit").
// "Share" opens the share dialog (shareDialog.mjs) over the popup; an item someone else shares with the user has neither.
// After a stop, "Change password now" opens the edit form of the item with a new generated password in it (FE8); the
// stored password never comes to the popup. The lock closes the dialog.

import { el, mount } from "../shared/dom.mjs";
import { FEATURES } from "../shared/features.mjs";
import { EDIT_LIMITS, EDIT_REASONS } from "../shared/protocol.mjs";
import { createCodeCard } from "./codeCard.mjs";
import { createCopyMenu } from "./copyMenu.mjs";
import { COPY_FIELDS, FILTER_TYPES, actionErrorKey } from "./popupFlow.mjs";
import { closeDialogsIn, openShareDialog } from "./shareDialog.mjs";

/** @typedef {import("./page.mjs").Texts} Texts */
/** @typedef {import("./popupFlow.mjs").Row} Row */
/** @typedef {ReturnType<typeof import("./popupFlow.mjs").createListFlow>} ListFlow */

/** How long a typed search waits for the next key before it asks. */
const SEARCH_DELAY_MS = 150;
/** How long a note under the list stays. */
const TOAST_MS = 4000;
/** The tints of the item tiles (popup.css, `.ff-tint-<n>`). */
const TINTS = 6;

/** The icons of the layout (popup.css draws each one as a mask in the text colour). */
const ICONS = Object.freeze(["vault", "search", "filter", "copy", "open", "back", "more", "edit", "share"]);

/**
 * The item types the popup's edit form edits (itemFormFlow.mjs `EDIT_TYPES`, which this file cannot import: it is a file
 * of the `edit` feature). Any other type (an identity, another one) gets the way to the web vault, not a form.
 */
const FORM_TYPES = Object.freeze(["login", "note", "card"]);

/**
 * What the form shows of an item in the answer of `item_edit_open`, with its limit (EDIT_LIMITS). The background refuses
 * an item with a value over its limit (`too_long`); an answer that holds one anyway gets no form either, because a field
 * would clip it and a save would write the clipped value back.
 */
const SHOWN_LIMITS = Object.freeze(/** @type {Array<[string, keyof typeof EDIT_LIMITS]>} */ ([
  ["name", "name"], ["email", "email"], ["username", "username"], ["url", "url"], ["notes", "notes"],
  ["card_holder", "card"], ["card_brand", "card"], ["card_exp_month", "card"], ["card_exp_year", "card"],
]));

/** Whether the answer of `item_edit_open` holds a value over its limit. @param {any} reply */
const overLimits = (reply) => SHOWN_LIMITS.some(([key, limit]) => typeof reply?.[key] === "string" && reply[key].length > EDIT_LIMITS[limit]);

/** The reasons not to edit an item here for which the web vault is the way on (the item can be changed there). */
const WEB_VAULT_REASONS = Object.freeze(["read_only", "web_only", "too_long"]);

/** The refusals of "Edit" that have a text of their own (`edit.error.<reason>`); any other gets the general one. */
const OPEN_ERRORS = Object.freeze(["not_found", "vault_locked", "not_available", "too_long", "not_editable"]);

/**
 * The address of the web vault, from the server address the background holds: only http and https, without a user,
 * a query or a fragment. Null for anything else.
 * @param {unknown} server @returns {string | null}
 */
export function webVaultUrl(server) {
  if (typeof server !== "string") return null;
  let parsed;
  try {
    parsed = new URL(server);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}/`;
}

/** One icon of the layout: an empty element whose class names the drawing. @param {string} name */
function icon(name) {
  if (!ICONS.includes(name)) throw new TypeError(`popup: no icon ${name}`);
  return el("span", { class: `ff-ico ff-ico-${name}`, "aria-hidden": "true" });
}

/** The tint of an item's tile, the same for the same name. @param {string} name */
function tintOf(name) {
  let n = 0;
  for (const ch of name) n = (n * 31 + (ch.codePointAt(0) ?? 0)) % 9973;
  return `ff-tint-${n % TINTS}`;
}

/** A row that names an item only by a reference (the edit form a stop opens): nothing else of it is known here. @param {string} ref @returns {Row} */
const refRow = (ref) => ({ ref, name: "", username: "", favorite: false, type: "login", site: false, hasTotp: false, insecure: false, frameId: null });

/** The first letter of a name, for its tile. @param {string} name */
const initialOf = (name) => ([...name.trim()][0] ?? "?").toLocaleUpperCase();

/**
 * @typedef {{
 *   createForm: typeof import("./itemForm.mjs").createItemForm,
 *   createToast?: typeof import("./trashToast.mjs").createTrashToast | null,
 *   ui: { request: import("./ui.mjs").Request },
 *   options: { load(): Promise<any> },
 *   serverHost?: string,
 *   openWebVault?: (() => void) | null,
 * }} EditParts what the item's view needs for "Edit" and the vault for "+ New" (a build with the `edit` feature): the
 *   form, the line after a deletion, the port, the generator's options, the host of the signed-in server, and the way to
 *   the web vault
 * @typedef {{ flow: import("./sharingFlow.mjs").SharingFlow, openWebVault?: (() => void) | null }} ShareParts what the item's view
 *   needs for "Share": the steps of sharing over the popup's port, and the way to the web vault (after a stop, without the edit form)
 */

/**
 * @param {{
 *   texts: Texts,
 *   list: ListFlow,
 *   tabId: number | null,
 *   onFilled: () => void,
 *   onGrant: (origin: string) => void,
 *   edit?: EditParts | null,
 *   share?: ShareParts | null,
 *   timers?: { setTimeout(fn: () => void, ms: number): unknown, clearTimeout(id: any): void },
 * }} options `tabId` is the tab whose page the popup is about (null: none); `onFilled` runs after a fill worked;
 *   `onGrant` opens the tab that asks for a frame's host permission; `edit`: null in a build without the feature;
 *   `share`: the share dialog's parts (null: no "Share"); `timers`: the clock of the search's delay (a test's own)
 */
export function createVaultList({ texts, list, tabId, onFilled, onGrant, edit = null, share = null, timers = globalThis }) {
  const t = texts.t;
  /** The filter by type that is on, or null. @type {string | null} */
  let type = null;
  let query = "";
  /** Counts the loads: an answer to an older load is dropped. */
  let generation = 0;
  /** The search that waits for the typing to stop (SEARCH_DELAY_MS), if one does. @type {unknown} */
  let searchTimer = null;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let toastTimer = null;
  /** The row menu that is open: its button and its close. @type {{ button: HTMLElement, close: () => void } | null} */
  let openMenu = null;
  /** How many rows each section showed (after "Show more"), so a reload of the popup's own keeps them. @type {Map<string, number>} */
  const shownOf = new Map();
  /** Whether the list that is built now is a read the popup made by itself (the sync changed something), not an action of the user. */
  let quietBuild = false;
  /** The live codes on show: each one's timer ends when the list is built again or an item's view opens. @type {Array<{ stop: () => void }>} */
  let cards = [];
  /** The edit form on show, if any. @type {{ wipe(): void } | null} */
  let form = null;
  /** What the list's place shows: the list, an item's view or a form. @type {"list" | "item" | "form"} */
  let showing = "list";
  /** Whether the item's view may offer "Edit" (a build with the feature, and the parts it needs). */
  const canEdit = FEATURES.edit && edit !== null && typeof edit.createForm === "function";

  /** Ends the timers of the codes on show. */
  function stopCards() {
    for (const card of cards) card.stop();
    cards = [];
  }

  const count = el("span", { class: "ff-count", "data-role": "item-count" });
  /** "+ New" at the top of the vault (a build with the `edit` feature). */
  const newButton = canEdit ? el("button", { type: "button", class: "ff-edit-new", "data-role": "vault-new", "data-feature": "edit" }, t("edit.new")) : null;
  newButton?.addEventListener("click", () => void openNew());
  const picker = el(
    "div",
    { class: "ff-picker-row" },
    el("span", { class: "ff-picker", "data-role": "vault-name" }, icon("vault"), t("popup.vault.all")),
    el("span", { class: "ff-picker-end" }, count, newButton),
  );

  const input = /** @type {HTMLInputElement} */ (
    el("input", { type: "search", id: "search", class: "ff-search-input", "data-role": "search", autocomplete: "off", placeholder: t("popup.search.placeholder") })
  );
  const badge = el("span", { class: "ff-badge", "data-role": "filter-badge", hidden: true }, "1");
  const filterButton = el(
    "button",
    { type: "button", class: "ff-filter", "data-role": "filter", "aria-haspopup": "menu", "aria-expanded": "false", "aria-label": t("popup.filter.label"), title: t("popup.filter.label") },
    icon("filter"),
    badge,
  );
  const filterMenu = el("div", { class: "ff-menu ff-filter-menu", role: "menu", "data-role": "filter-menu", hidden: true });
  const searchRow = el(
    "div",
    { class: "ff-search-row" },
    el("label", { class: "ff-search", for: "search" }, icon("search"), el("span", { class: "ff-sr" }, t("popup.search.label")), input),
    el("div", { class: "ff-filter-wrap" }, filterButton, filterMenu),
  );
  const chips = el("div", { class: "ff-chips", "data-role": "filter-chips", hidden: true });
  const body = el("div", { class: "ff-list", "data-role": "list" });
  const toast = el("p", { class: "ff-toast", role: "status", "data-role": "toast", hidden: true });
  /** The line after "Move to trash", with "Undo" (a build with the `edit` feature). */
  const trash =
    canEdit && edit !== null && typeof edit.createToast === "function"
      ? edit.createToast({
          texts,
          ui: edit.ui,
          onUndone: ({ name }) => {
            // The row is back: the list shows it, unless the user is somewhere else by now (an item's view, a form).
            const shown = name === "" ? t("popup.item.unnamed") : name;
            if (showing !== "list") {
              say("edit.undone", { name: shown });
              return;
            }
            void reload().then(() => say("edit.undone", { name: shown }));
          },
        })
      : null;
  /** Where the share dialog opens, over the popup. */
  const dialogHost = el("div", { class: "ff-sharing-host", "data-role": "share-dialog-host" });
  /** The share dialog that is open, if one is. @type {{ isOpen(): boolean } | null} */
  let shareDialog = null;
  const root = el("div", { class: "ff-vault", "data-role": "vault" }, picker, searchRow, chips, body, trash?.root ?? null, toast, dialogHost);

  /**
   * The search that still waits for the typing to stop is not made: the user picked from the list on show (a row's menu,
   * an item's view, a form), and a list built under that choice would take the menu, the view or the form away. The text
   * in the box is the query all the same, so the list that is built next (back from the item, the sync) searches for it.
   */
  function settleSearch() {
    if (searchTimer === null) return;
    timers.clearTimeout(searchTimer);
    searchTimer = null;
    query = input.value;
  }

  /** Empties and drops the edit form on show (before anything else is shown, and when the vault locks). */
  function endForm() {
    form?.wipe();
    form = null;
    body.removeAttribute("data-editing");
  }

  /** @param {string} key @param {Record<string, string | number>} [vars] @param {boolean} [bad] */
  function say(key, vars, bad = false) {
    if (toastTimer !== null) clearTimeout(toastTimer);
    toast.textContent = t(key, vars);
    toast.classList.toggle("ff-toast-bad", bad);
    toast.hidden = false;
    toastTimer = setTimeout(() => {
      toast.hidden = true;
      toastTimer = null;
    }, TOAST_MS);
  }

  function closeMenus() {
    openMenu?.close();
    openMenu = null;
    filterMenu.hidden = true;
    filterButton.setAttribute("aria-expanded", "false");
  }

  // A click outside a menu, or Escape, closes it.
  document.addEventListener("click", (event) => {
    const target = /** @type {Node | null} */ (event.target);
    if (openMenu !== null && target !== null && !openMenu.button.parentElement?.contains(target)) closeMenus();
    if (!filterMenu.hidden && target !== null && !filterMenu.parentElement?.contains(target)) closeMenus();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || (openMenu === null && filterMenu.hidden)) return;
    const back = openMenu?.button ?? filterButton;
    closeMenus();
    event.preventDefault();
    back.focus();
  });

  /**
   * Runs an action of the background and says how it went.
   * @param {() => Promise<{ ok: boolean, reason?: string }>} action @param {string} done the i18n key when it worked
   * @param {Record<string, string>} [texts] the i18n key to say for a reason instead of the usual one
   */
  async function act(action, done, texts = {}) {
    /** @param {unknown} reason */
    const refused = (reason) => say(typeof reason === "string" && Object.hasOwn(texts, reason) ? texts[reason] : actionErrorKey(reason), undefined, true);
    try {
      const result = await action();
      if (result?.ok) {
        say(done);
        return true;
      }
      refused(result?.reason);
    } catch (error) {
      refused(/** @type {any} */ (error)?.code);
    }
    return false;
  }

  /** @param {string} ref @param {string} field @param {string} [done] the i18n key of the note when it worked */
  const copy = (ref, field, done = `popup.copied.${field}`) => act(() => list.copy(ref, field), done);
  /** @param {string} ref */
  const openSite = (ref) => act(() => list.openSite(ref), "popup.opened");

  /**
   * The live code of an item, with "Copy" and, where the popup is about a page and the page is encrypted, "Fill the
   * code" into the page's one-time code field. A page without such a field gets its own text.
   * @param {Row} row @param {boolean} [emphasis] the page may ask for this code now
   * @param {boolean} [quiet] the card is built by the popup itself, not by an action of the user
   */
  function codeCard(row, emphasis = false, quiet = false) {
    const fillable = tabId !== null && row.frameId !== null && !row.insecure;
    const card = createCodeCard({
      t,
      emphasis,
      quiet,
      fetchCode: (automatic) => list.itemCode(row.ref, automatic),
      copy: () => copy(row.ref, "totp"),
      fill: fillable ? () => act(() => list.fill(row, /** @type {number} */ (tabId), { only: "totp" }), "popup.filled_totp", { no_fields: "popup.error.no_code_field" }).then((ok) => ok && onFilled()) : null,
      onRefused: (reason) => say(actionErrorKey(reason), undefined, true),
    });
    cards.push(card);
    return card.root;
  }

  /** An icon button of a row. @param {string} role @param {string} label @param {string} name */
  const iconButton = (role, label, name) =>
    el("button", { type: "button", class: "ff-row-icon", "data-role": role, "aria-label": label, title: label }, icon(name));

  /** The tile and the two lines of a row. @param {Row} row */
  function rowText(row) {
    const name = row.name === "" ? t("popup.item.unnamed") : row.name;
    return [
      el("span", { class: `ff-tile ${tintOf(name)}`, "aria-hidden": "true" }, initialOf(name)),
      el(
        "span",
        { class: "ff-row-text" },
        el("span", { class: "ff-row-name", "data-role": "row-name" }, name, row.favorite ? el("span", { class: "ff-star", role: "img", "aria-label": t("popup.item.favorite") }, " ★") : null),
        row.username !== "" ? el("span", { class: "ff-row-user", "data-role": "row-user" }, row.username) : null,
        sharedMark(row.sharedBy),
      ),
    ];
  }

  /**
   * "Shared by <e-mail>" on a row or an item another account shares with the user (read only), or nothing for an own item.
   * @param {unknown} by
   */
  function sharedMark(by) {
    if (typeof by !== "string" || by === "") return null;
    return el("span", { class: "ff-row-shared", "data-role": "shared-by", dir: "auto" }, t("popup.item.shared_by", { email: by }));
  }

  /**
   * The menu of a row: only what works in this version.
   * @param {Row} row
   */
  function rowMenu(row) {
    const button = iconButton("more", t("popup.row.more"), "more");
    button.setAttribute("aria-haspopup", "menu");
    button.setAttribute("aria-expanded", "false");
    const menu = el("div", { class: "ff-menu ff-row-menu", role: "menu", "data-role": "row-menu", hidden: true });
    /** @param {string} role @param {string} label @param {() => unknown} run */
    const entry = (role, label, run) => {
      const item = el("button", { type: "button", role: "menuitem", class: "ff-menu-item", "data-role": role }, label);
      item.addEventListener("click", () => {
        closeMenus();
        void run();
      });
      return item;
    };
    menu.append(
      entry("menu-view", t("popup.row.view"), () => showItem(row)),
      entry("menu-copy-username", t("popup.row.copy_username"), () => copy(row.ref, "username")),
      entry("menu-copy-password", t("popup.row.copy_password"), () => copy(row.ref, "password")),
    );
    if (row.site) menu.append(entry("menu-open-site", t("popup.row.open_site"), () => openSite(row.ref)));
    button.addEventListener("click", () => {
      const wasOpen = openMenu?.button === button;
      closeMenus();
      if (wasOpen) return;
      settleSearch();
      menu.hidden = false;
      button.setAttribute("aria-expanded", "true");
      openMenu = {
        button,
        close: () => {
          menu.hidden = true;
          button.setAttribute("aria-expanded", "false");
        },
      };
      /** @type {HTMLElement | null} */ (menu.querySelector('[role="menuitem"]'))?.focus();
    });
    return el("span", { class: "ff-row-more" }, button, menu);
  }

  /**
   * A candidate of the page: "Fill" and the copy menu. An item on an unencrypted page needs one click more.
   * @param {Row} row
   */
  function suggestionRow(row) {
    const fill = el("button", { type: "button", class: "ff-fill", "data-role": "fill" }, t("popup.row.fill"));
    const warning = row.insecure ? el("span", { class: "ff-insecure", "data-role": "insecure" }, t("popup.row.insecure")) : null;
    let confirmed = !row.insecure;
    fill.addEventListener("click", async () => {
      if (tabId === null) return;
      if (!confirmed) {
        confirmed = true;
        fill.textContent = t("popup.row.fill_anyway");
        return;
      }
      fill.setAttribute("disabled", "");
      const ok = await act(() => list.fill(row, /** @type {number} */ (tabId)), "popup.filled");
      fill.removeAttribute("disabled");
      if (ok) onFilled();
    });
    const text = rowText(row);
    if (warning) /** @type {HTMLElement} */ (text[1]).append(warning);
    const line = el(
      "div",
      { class: "ff-row", "data-role": "suggestion", "data-ref": row.ref },
      ...text,
      fill,
      copyMenu(row),
      rowMenu(row),
    );
    // The page that follows a sign-in may ask for the code: the code is there to fill or copy.
    return row.next === true ? el("div", { class: "ff-suggest", "data-role": "suggestion-next" }, line, codeCard(row, true, quietBuild)) : line;
  }

  /**
   * The copy button of a row: a menu of the values the row's item can be asked to copy. Like the row's other menu,
   * it closes the other menus when it opens, and a click elsewhere or Escape closes it.
   * @param {Row} row
   */
  function copyMenu(row) {
    /** @type {HTMLElement | null} */
    let button = null;
    const menu = createCopyMenu({
      row,
      t,
      copy: (field, done) => copy(row.ref, field, done),
      onOpen: (close) => {
        closeMenus();
        settleSearch();
        openMenu = { button: /** @type {HTMLElement} */ (button), close };
      },
      onClose: () => {
        if (openMenu?.button === button) openMenu = null;
      },
    });
    button = menu.button;
    return menu.root;
  }

  /**
   * An item of the vault (a favourite, or in all items): open the site, the copy menu and the menu. It is never
   * filled from here.
   * @param {Row} row
   */
  function itemRow(row) {
    /** @type {HTMLElement | null} */
    let site = null;
    if (row.site) {
      site = iconButton("open-site", t("popup.row.open_site"), "open");
      site.addEventListener("click", () => void openSite(row.ref));
    }
    return el("div", { class: "ff-row", "data-role": "item-row", "data-ref": row.ref }, ...rowText(row), site, copyMenu(row), rowMenu(row));
  }

  /** @param {string} title @param {number} total @param {string} role */
  const heading = (title, total, role) =>
    el("div", { class: "ff-section-head" }, el("h2", { class: "ff-section-title" }, title), el("span", { class: "ff-count", "data-role": `${role}-count` }, String(total)));

  /**
   * A section of rows, with "Show more" when the vault holds more than one page.
   * @param {{
   *   role: string,
   *   title: string,
   *   section: import("./popupFlow.mjs").Section,
   *   more?: (offset: number, automatic: boolean) => Promise<import("./popupFlow.mjs").Section>,
   *   keep?: number,
   *   automatic?: boolean,
   * }} o `keep`: the rows to show again (a reload of the popup's own keeps what "Show more" showed)
   * @returns {Promise<HTMLElement>}
   */
  async function section({ role, title, section: part, more, keep = 0, automatic = false }) {
    const rows = el("div", { class: "ff-rows", "data-role": `${role}-rows` }, ...part.rows.map(itemRow));
    const box = el("section", { class: "ff-section", "data-role": role }, heading(title, part.total, role), rows);
    let shown = part.rows.length;
    let total = part.total;
    /** @param {boolean} quiet */
    const next = async (quiet) => {
      if (!more) return false;
      const page = await more(shown, quiet);
      rows.append(...page.rows.map(itemRow));
      shown += page.rows.length;
      total = page.total;
      shownOf.set(role, shown);
      return page.rows.length > 0;
    };
    // The pages the user had opened, read again (a few at most).
    for (let pages = 0; more && shown < Math.min(keep, total) && pages < 10; pages += 1) {
      if (!(await next(automatic).catch(() => false))) break;
    }
    if (more && shown < total) {
      const button = el("button", { type: "button", class: "ff-more", "data-role": `${role}-more` }, t("popup.list.more"));
      button.addEventListener("click", async () => {
        button.setAttribute("disabled", "");
        try {
          await next(false);
          if (shown >= total) button.remove();
        } catch {
          say("popup.error.unknown", undefined, true);
        }
        button.removeAttribute("disabled");
      });
      box.append(button);
    }
    return box;
  }

  /**
   * The frames of the page's site that wait for their host permission: each opens the tab that asks for it.
   * @param {import("./popupFlow.mjs").Grant[]} grants
   */
  function grantSection(grants) {
    return el(
      "section",
      { class: "ff-section", "data-role": "grant" },
      el("div", { class: "ff-section-head" }, el("h2", { class: "ff-section-title" }, t("popup.grant.title"))),
      el("p", { class: "ff-grant-hint" }, t("popup.grant.hint")),
      ...grants.map((g) => {
        const open = el("button", { type: "button", class: "ff-fill", "data-role": "grant-open", "data-origin": g.origin }, t("popup.grant.open"));
        open.addEventListener("click", () => onGrant(g.origin));
        return el("div", { class: "ff-row", "data-role": "grant-row" }, el("span", { class: "ff-row-text" }, el("span", { class: "ff-row-name ff-host", dir: "ltr" }, g.host)), open);
      }),
    );
  }

  /**
   * Builds the list again from the background's answers.
   * @param {{ automatic?: boolean }} [o] `automatic`: the popup reloads by itself (the sync changed something), which is not
   *   activity of the user and must not keep the vault open
   */
  async function reload({ automatic = false } = {}) {
    // A read the popup makes by itself (the sync, an answered offer) never takes an open edit form away, nor one that is
    // still being opened (the answer of "Edit" or of the tab's values is on its way): that would lose the click and leave
    // the list without its search and "+ New".
    if (automatic && (form !== null || showing === "form")) return;
    generation += 1;
    const mine = generation;
    quietBuild = automatic;
    stopCards();
    closeMenus();
    endForm();
    const searching = query.trim() !== "";
    const [page, found] = await Promise.all([
      searching ? Promise.resolve(null) : list.page(tabId, { automatic }),
      list.list({ query, type, automatic }),
    ]);
    if (mine !== generation) return;
    count.textContent = t("popup.vault.count", { count: found.count });
    // A reload by the user (a new search, a filter, back from an item) starts from the first page again.
    if (!automatic) shownOf.clear();
    /** @type {HTMLElement[]} */
    const parts = [];
    if (page !== null && page.rows.length > 0) {
      parts.push(
        el(
          "section",
          { class: "ff-section", "data-role": "suggestions" },
          heading(t("popup.section.suggestions"), page.rows.length, "suggestions"),
          page.host !== "" ? el("p", { class: "ff-page-host ff-host", dir: "ltr", "data-role": "page-host" }, page.host) : null,
          el("div", { class: "ff-rows" }, ...page.rows.map(suggestionRow)),
        ),
      );
    }
    if (page !== null && page.grant.length > 0) parts.push(grantSection(page.grant));
    if (found.favorites !== null && found.favorites.rows.length > 0) {
      parts.push(
        await section({
          role: "favorites",
          title: t("popup.section.favorites"),
          section: found.favorites,
          more: (offset, quiet) => list.search({ favorites: true, type, offset, automatic: quiet }),
          keep: shownOf.get("favorites") ?? 0,
          automatic,
        }),
      );
    }
    const role = searching ? "results" : "all";
    parts.push(
      await section({
        role,
        title: t(searching ? "popup.section.results" : "popup.section.all"),
        section: found.all,
        more: (offset, quiet) => list.search({ query, type, offset, automatic: quiet }),
        keep: shownOf.get(role) ?? 0,
        automatic,
      }),
    );
    if (mine !== generation) return;
    if (found.all.rows.length === 0) parts.push(el("p", { class: "ff-empty", "data-role": "empty" }, t(searching || type !== null ? "popup.list.none_found" : "popup.list.empty")));
    mount(body, ...parts);
    showing = "list";
  }

  /** Shows one item: its name, user name and addresses, and what can be copied. Never a value that is secret. @param {Row} row */
  async function showItem(row) {
    settleSearch();
    generation += 1;
    const mine = generation;
    showing = "item";
    stopCards();
    endForm();
    const back = el("button", { type: "button", class: "ff-back", "data-role": "back" }, icon("back"), t("popup.item.back"));
    back.addEventListener("click", backToList);
    searchRow.hidden = true;
    picker.hidden = true;
    chips.hidden = true;
    mount(body, el("section", { class: "ff-item", "data-role": "item-view" }, back, el("p", { class: "ff-hint" }, t("popup.item.loading"))));
    back.focus();
    /** @type {any} */
    let view;
    try {
      view = await list.item(row.ref);
    } catch {
      view = { ok: false, reason: "unknown" };
    }
    if (mine !== generation) return;
    if (!view?.ok) {
      mount(body, el("section", { class: "ff-item", "data-role": "item-view" }, back, el("p", { class: "ff-error", role: "alert" }, t(actionErrorKey(view?.reason)))));
      return;
    }
    const copyable = Array.isArray(view.copyable) ? view.copyable.filter((/** @type {string} */ f) => COPY_FIELDS.includes(f)) : [];
    /** @param {string} field @param {string} shown */
    const valueRow = (field, shown) => {
      const button = el("button", { type: "button", class: "ff-row-icon", "data-role": `copy-${field}`, "aria-label": t(`popup.row.copy_${field}`), title: t(`popup.row.copy_${field}`) }, icon("copy"));
      button.addEventListener("click", () => void copy(row.ref, field));
      return el(
        "div",
        { class: "ff-value-row", "data-role": `value-${field}` },
        el("span", { class: "ff-value-label" }, t(`popup.item.${field}`)),
        el("span", { class: "ff-value" }, shown),
        button,
      );
    };
    const name = typeof view.name === "string" && view.name !== "" ? view.name : t("popup.item.unnamed");
    /** @type {string[]} */
    const urls = Array.isArray(view.urls) ? view.urls : [];
    /** @type {HTMLElement | null} */
    let site = null;
    if (row.site) {
      site = el("button", { type: "button", class: "ff-button", "data-role": "item-open-site" }, t("popup.row.open_site"));
      site.addEventListener("click", () => void openSite(row.ref));
    }
    mount(
      body,
      el(
        "section",
        { class: "ff-item", "data-role": "item-view" },
        el("div", { class: "ff-item-top" }, back, el("span", { class: "ff-item-actions" }, shareButton(row, view), editButton(row, view))),
        sharedMark(typeof view.shared_by === "string" ? view.shared_by : row.sharedBy),
        sharedOut(view),
        ...keyWarnings(view),
        editReason(view),
        el("div", { class: "ff-item-head" }, el("span", { class: `ff-tile ${tintOf(name)}`, "aria-hidden": "true" }, initialOf(name)), el("h2", { class: "ff-item-name", "data-role": "item-name" }, name, view.favorite ? el("span", { class: "ff-star", role: "img", "aria-label": t("popup.item.favorite") }, " ★") : null)),
        copyable.includes("username") ? valueRow("username", typeof view.username === "string" ? view.username : "") : null,
        // A password is never shown: the popup does not have it. The one-time code is: it is made for the minute.
        copyable.includes("password") ? valueRow("password", "••••••••") : null,
        copyable.includes("totp") ? codeCard(row) : null,
        urls.length > 0 ? el("ul", { class: "ff-urls", "data-role": "item-urls" }, ...urls.map((u) => el("li", { class: "ff-host", dir: "ltr" }, u))) : null,
        site,
      ),
    );
  }

  /** Back from an item's view or the edit form to the list. */
  function backToList() {
    endForm();
    searchRow.hidden = false;
    picker.hidden = false;
    chips.hidden = type === null;
    const read = reload();
    // The load this read is (reload counts it before it waits).
    const mine = generation;
    read.then(
      () => input.focus(),
      () => {
        // The list could not be read (the background went away for a moment): the form is gone all the same, so it no
        // longer holds the list's place, and the next read the popup makes by itself (the sync) builds the list again.
        if (mine === generation && form === null && showing === "form") showing = "list";
      },
    );
  }

  /**
   * "Edit" at the top of an item's view, when the background says the item can be edited here (never in a build without
   * the feature, whose answer has no `editable`).
   * @param {Row} row @param {any} view
   */
  function editButton(row, view) {
    if (!canEdit || view?.editable !== true || !FORM_TYPES.includes(view?.type)) return null;
    const button = el("button", { type: "button", class: "ff-edit-open", "data-role": "item-edit", "data-feature": "edit" }, icon("edit"), t("edit.open"));
    button.addEventListener("click", () => void openForm(row));
    return button;
  }

  /**
   * "Share" at the top of an own item's view, when the background says it can be shared (never on an item someone else shares
   * with the user). It opens the share dialog over the popup; after a share or a stop the view is read again when the dialog
   * closes (its count of people).
   * @param {Row} row @param {any} view
   */
  function shareButton(row, view) {
    if (share === null || view?.shareable !== true) return null;
    const button = el("button", { type: "button", class: "ff-edit-open ff-share-open", "data-role": "item-share" }, icon("share"), t("sharing.item.share"));
    button.addEventListener("click", () => {
      closeDialogsIn(dialogHost);
      let changed = false;
      shareDialog = openShareDialog({
        t, host: dialogHost, flow: share.flow, ref: row.ref, opener: button,
        changePassword: canEdit ? (editRef) => void openForm(refRow(editRef), { generate: true }) : null,
        openWebVault: share.openWebVault ?? null,
        onChanged: () => {
          changed = true;
        },
        onClose: () => {
          shareDialog = null;
          if (changed && showing === "item" && form === null) void showItem(row);
        },
      });
    });
    return button;
  }

  /** "Shared with N people" on an own item that is shared (`shared_out`), or nothing. @param {any} view */
  function sharedOut(view) {
    const count = view?.shared_out;
    if (typeof count !== "number" || count < 1) return null;
    return el("p", { class: "ff-hint ff-item-shared-out", "data-role": "item-shared-out" }, t(count === 1 ? "sharing.item.shared_with_one" : "sharing.item.shared_with_many", { count }));
  }

  /**
   * A key that changed, on the item, both ways (`key_warnings`): on an own item, each person it is shared with whose key
   * changed or is refused, or who is no longer a contact (the next stop or share of the item ends their share); on an item
   * shared with the user, the person who shares it (compare the codes again on the Sharing page), and whether the item shows
   * its last good copy because what the server shows now did not check out.
   * @param {any} view
   */
  function keyWarnings(view) {
    const own = typeof view?.shared_by !== "string";
    const whys = own ? ["changed", "refused", "unverified"] : ["changed", "refused", "kept"];
    const list = Array.isArray(view?.key_warnings) ? view.key_warnings.slice(0, 10) : [];
    return list
      .filter((/** @type {any} */ w) => typeof w?.email === "string" && whys.includes(w.why))
      .map((/** @type {any} */ w) => el("p", { class: "ff-sharing-warn", "data-role": "item-key-warning", "data-why": w.why },
        t(`sharing.item.key_${w.why}_${own ? "out" : "in"}`, { email: w.email })));
  }

  /**
   * Why an item cannot be edited here, when the background says so (or the item is of a type the popup's form does not
   * edit yet), and the way to the web vault where the item can be changed there. A refusal without a reason gets the
   * plain "cannot be edited here".
   * @param {any} view
   */
  function editReason(view) {
    if (!canEdit || typeof view?.editable !== "boolean") return null;
    if (view.editable === true && FORM_TYPES.includes(view.type)) return null;
    /** @type {string | null} */
    let reason = null;
    if (view.editable === true) reason = "web_only";
    else if (typeof view.edit_reason === "string" && EDIT_REASONS.includes(view.edit_reason)) reason = view.edit_reason;
    const open = reason !== null && typeof edit?.openWebVault === "function" && WEB_VAULT_REASONS.includes(reason) ? edit.openWebVault : null;
    /** @type {HTMLElement | null} */
    let link = null;
    if (open !== null) {
      link = el("button", { type: "button", class: "ff-edit-link", "data-role": "item-edit-web-vault", "data-feature": "edit" }, t("edit.web_vault_open"));
      link.addEventListener("click", () => open());
    }
    const text = reason === null ? t("edit.error.not_editable") : t(`edit.reason.${reason}`);
    return el("p", { class: "ff-hint ff-edit-reason", "data-role": "item-edit-reason", "data-reason": reason ?? "not_editable" }, text, link !== null ? " " : null, link);
  }

  /**
   * The edit form of an item in place of its view: asked for with the row's reference, which the background turns into an
   * edit reference bound to the item and the revision it has now. `generate`: a login's password field gets a new generated
   * password as the form opens ("Change password now" after a stop; the stored one never comes here).
   * @param {Row} row @param {{ generate?: boolean }} [how]
   */
  async function openForm(row, { generate = false } = {}) {
    if (!canEdit || edit === null) return;
    settleSearch();
    generation += 1;
    const mine = generation;
    showing = "form";
    stopCards();
    endForm();
    // A form takes the user elsewhere: the line of an earlier deletion would cover its foot.
    trash?.hide();
    const back = el("button", { type: "button", class: "ff-back", "data-role": "back" }, icon("back"), t("popup.item.back"));
    back.addEventListener("click", () => void showItem(row));
    mount(body, el("section", { class: "ff-item", "data-role": "item-view" }, back, el("p", { class: "ff-hint" }, t("popup.item.loading"))));
    /** @type {any} */
    let reply;
    try {
      reply = await edit.ui.request("item_edit_open", { ref: row.ref });
    } catch (failure) {
      reply = { ok: false, reason: /** @type {any} */ (failure)?.code };
    }
    if (mine !== generation) return;
    if (reply?.ok === true && reply.editable === true && overLimits(reply)) reply = { ok: true, type: reply.type, editable: false, edit_reason: "too_long" };
    if (reply?.ok !== true || reply.editable !== true || !FORM_TYPES.includes(reply.type)) {
      const reason = reply?.reason;
      const why = reply?.ok === true
        ? editReason(reply)
        : el("p", { class: "ff-error", role: "alert", "data-role": "item-edit-error" }, t(`edit.error.${typeof reason === "string" && OPEN_ERRORS.includes(reason) ? reason : "internal"}`));
      mount(body, el("section", { class: "ff-item", "data-role": "item-view" }, back, why));
      back.focus();
      return;
    }
    const made = edit.createForm({
      texts,
      ui: edit.ui,
      mode: "edit",
      start: reply,
      options: edit.options,
      serverHost: edit.serverHost ?? "",
      generate,
      onCancel: () => void showItem(row),
      onReopen: () => void openForm(row),
      onSaved: ({ pending }) => {
        backToList();
        say(pending ? "edit.saved_pending" : "edit.saved");
      },
      onDeleted: ({ name, undoId, hasPasskey }) => {
        backToList();
        // The line with "Undo" over the list; a build without it says what happened in the list's own note.
        if (trash !== null) trash.show({ name, undoId, hasPasskey });
        else say("edit.trashed", { name: name === "" ? t("popup.item.unnamed") : name });
      },
    });
    form = made;
    body.setAttribute("data-editing", "1");
    mount(body, made.root);
    made.focus();
  }

  /**
   * The form for a new item in the list's place, filled in from the tab the popup is about: the background is asked by
   * the tab's id and reads the address itself. A popup that is about no tab, or a tab the background fills nothing in
   * from, gets an empty form.
   */
  async function openNew() {
    if (!canEdit || edit === null) return;
    settleSearch();
    generation += 1;
    const mine = generation;
    showing = "form";
    stopCards();
    closeMenus();
    endForm();
    trash?.hide();
    searchRow.hidden = true;
    picker.hidden = true;
    chips.hidden = true;
    mount(body, el("p", { class: "ff-hint", "data-role": "new-loading" }, t("popup.item.loading")));
    /** @type {any} */
    let prefill = {};
    if (tabId !== null) {
      try {
        const reply = await edit.ui.request("item_new_prefill", { tab_id: tabId });
        if (reply?.ok === true) prefill = reply;
      } catch {
        prefill = {};
      }
    }
    if (mine !== generation) return;
    const made = edit.createForm({
      texts,
      ui: edit.ui,
      mode: "new",
      start: prefill,
      options: edit.options,
      serverHost: edit.serverHost ?? "",
      onCancel: backToList,
      onSaved: ({ pending }) => {
        backToList();
        say(pending ? "edit.saved_pending" : "edit.saved");
      },
      onDeleted: () => {},
    });
    form = made;
    body.setAttribute("data-editing", "1");
    mount(body, made.root);
    made.focus();
  }

  /** The chip of the filter that is on, and the badge on the filter button. */
  function showFilter() {
    badge.hidden = type === null;
    filterButton.setAttribute("aria-label", type === null ? t("popup.filter.label") : t("popup.filter.label_on", { count: 1 }));
    if (type === null) {
      mount(chips);
      chips.hidden = true;
      return;
    }
    const chip = el("button", { type: "button", class: "ff-chip", "data-role": "filter-chip", "aria-label": t("popup.filter.clear") }, t("popup.filter.chip", { type: t(`popup.type.${type}`) }), " ✕");
    chip.addEventListener("click", () => {
      type = null;
      showFilter();
      void reload();
      input.focus();
    });
    mount(chips, chip);
    chips.hidden = false;
  }

  for (const choice of [null, ...FILTER_TYPES]) {
    const item = el(
      "button",
      { type: "button", role: "menuitemradio", class: "ff-menu-item", "data-role": "filter-type", "data-type": choice ?? "all" },
      t(choice === null ? "popup.type.all" : `popup.type.${choice}`),
    );
    item.addEventListener("click", () => {
      type = choice;
      for (const other of filterMenu.querySelectorAll('[role="menuitemradio"]')) {
        other.setAttribute("aria-checked", String(other.getAttribute("data-type") === (type ?? "all")));
      }
      closeMenus();
      showFilter();
      void reload();
    });
    item.setAttribute("aria-checked", String(choice === null));
    filterMenu.append(item);
  }
  filterButton.addEventListener("click", () => {
    const wasOpen = !filterMenu.hidden;
    closeMenus();
    if (wasOpen) return;
    filterMenu.hidden = false;
    filterButton.setAttribute("aria-expanded", "true");
    /** @type {HTMLElement | null} */ (filterMenu.querySelector('[aria-checked="true"]'))?.focus();
  });

  input.addEventListener("input", () => {
    if (searchTimer !== null) timers.clearTimeout(searchTimer);
    searchTimer = timers.setTimeout(() => {
      searchTimer = null;
      query = input.value;
      void reload();
    }, SEARCH_DELAY_MS);
  });

  return {
    root,
    reload,
    focus: () => input.focus(),
    /** Whether the user is in the middle of something the list must not be built again under (the edit form among them). */
    busy: () =>
      form !== null || showing === "form" || openMenu !== null || !filterMenu.hidden || shareDialog?.isOpen() === true || body.querySelector('[data-role="item-view"]') !== null,
    /**
     * "Change password now" after a stop on the Sharing page: the edit form of the item the stop named (`editRef`, a reference of
     * this popup's session), with a new generated password in it.
     * @param {string} editRef
     */
    changePassword: (editRef) => {
      if (!canEdit) return;
      closeDialogsIn(dialogHost);
      void openForm(refRow(editRef), { generate: true });
    },
    /** Empties the edit form, if one is open, and hides the line after a deletion (the vault locked, another view is shown, the popup closes). */
    wipe: () => {
      // An answer to "Edit" that is still on its way builds nothing after this.
      generation += 1;
      endForm();
      trash?.hide();
      // The share dialog: its e-mails, codes and references go with the lock.
      closeDialogsIn(dialogHost);
      shareDialog = null;
    },
  };
}
