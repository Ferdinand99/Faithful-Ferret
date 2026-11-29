// The popup's edit form with a canned background (test build only): the form (itemForm.mjs) as the Firefox specs and the
// screenshots see it, laid out in the popup's own frame (the header, the bottom bar and the foot) without a vault, a
// sync engine or a core. The scenario is in the address (`?s=edit&theme=dark`). The form's requests are answered here and
// written to the body's data-calls (the type and the names of the keys, never a value); what the form ended with (saved,
// cancelled, deleted) goes to data-done.
//
// Scenarios: edit (a login with a password, a one-time code, a passkey and notes), plain (nothing stored but the name),
// long (a long name, long notes and a passkey: the form scrolls), changed (Save answers `item_changed`), rewritten (stored
// values a field cannot show as they are: CR LF notes, line breaks in the name, user name and address, a space after the
// e-mail; a save's record says whether the name went up as stored), new (a new item filled in from a tab, with the type
// choice), trash (the list's place with the line after "Move to trash", for an item with a passkey and a long name), note
// (a note and its text), note-long (a note with a long text and a long name) and card (a card with its number and security
// code stored, which the form never gets).
import { el, mount } from "../../shared/dom.mjs";
import { readOptions } from "../generatorView.mjs";
import { createItemForm } from "../itemForm.mjs";
import { loadTexts, translateStatic } from "../page.mjs";
import { createPopupTabs } from "../popupTabs.mjs";
import { createTrashToast } from "../trashToast.mjs";

/** @param {Record<string, unknown>} over */
const login = (over) => ({
  ok: true,
  edit_id: "e".repeat(32),
  type: "login",
  editable: true,
  name: "Example",
  email: "anna@example.com",
  username: "anna",
  url: "https://login.example.com",
  notes: "",
  has_password: true,
  has_totp: true,
  ...over,
});

/** @type {Record<string, Record<string, unknown>>} */
const SCENARIOS = {
  edit: login({ passkey_site: "login.example.com", notes: "Recovery codes are in the safe." }),
  plain: login({ email: "", has_password: false, has_totp: false, notes: "" }),
  long: login({
    name: `Example ${"with a very long name ".repeat(8)}`,
    passkey_site: "login.example.com",
    notes: Array.from({ length: 40 }, (_, i) => `Line ${i + 1} of the notes of this item.`).join("\n"),
  }),
  changed: login({}),
  rewritten: login({ name: "Example\nline", email: "anna@example.com ", username: "an\rna", url: "https://login.example.com\n", notes: "a\r\nb\rc" }),
  // What `item_new_prefill` answers for a tab on a web page.
  new: { ok: true, name: "example.com", url: "https://www.example.com", host: "www.example.com" },
  trash: login({ name: `Example ${"with a very long name ".repeat(4)}` }),
  note: { ok: true, edit_id: "e".repeat(32), type: "note", editable: true, name: "Recovery codes", notes: "one\ntwo\nthree" },
  "note-long": {
    ok: true,
    edit_id: "e".repeat(32),
    type: "note",
    editable: true,
    name: `Notes ${"with a very long name ".repeat(8)}`,
    notes: Array.from({ length: 200 }, (_, i) => `Line ${i + 1} of a long note, ${"with words ".repeat(i % 7)}to the end.`).join("\n"),
  },
  card: {
    ok: true, edit_id: "e".repeat(32), type: "card", editable: true, name: "Visa", card_holder: "Anna Example", card_brand: "Visa",
    card_exp_month: "08", card_exp_year: "2029", has_card_number: true, has_card_code: true,
  },
};

async function main() {
  const root = /** @type {HTMLElement} */ (document.getElementById("root"));
  const params = new URLSearchParams(location.search);
  const scenario = Object.hasOwn(SCENARIOS, params.get("s") ?? "") ? /** @type {string} */ (params.get("s")) : "edit";
  if (params.get("theme") === "dark" || params.get("theme") === "light") document.documentElement.style.setProperty("color-scheme", /** @type {string} */ (params.get("theme")));
  const texts = await loadTexts();
  translateStatic(document, texts);
  /** @type {{ calls: Array<{ type: string, keys: string[], nameAsStored?: boolean }>, done: string }} */
  const probe = { calls: [], done: "" };
  // What the specs read, as JSON on the body (the page's own variables are not visible to a script that a driver runs).
  const publish = () => {
    document.body.dataset.calls = JSON.stringify(probe.calls);
    document.body.dataset.done = probe.done;
  };
  publish();
  /** @param {string} type @param {Record<string, unknown>} body */
  const request = async (type, body) => {
    probe.calls.push({ type, keys: Object.keys(body).sort(), ...(type === "item_save" ? { nameAsStored: body.name === SCENARIOS[scenario].name } : {}) });
    publish();
    if (type === "item_save") return scenario === "changed" ? { ok: false, reason: "item_changed" } : { ok: true, pending: true };
    if (type === "item_delete") return { ok: true, undo_id: "u".repeat(32), pending: true, has_passkey: false };
    if (type === "item_undo") return { ok: false, reason: "undo_offline" };
    if (type === "totp_preview") {
      return { ok: true, issuer: "Example", label: "anna@example.com", digits: 6, period: 30, algorithm: "SHA1", code: "482913", seconds_left: 21, own_host: false };
    }
    if (type === "generate") return { ok: true, generation_id: "g".repeat(32), value: "Generated-Test-Value-1", kind: "password", bits: 120, expires_at: 0 };
    return { ok: false, reason: "internal" };
  };
  /** @param {string} done */
  const end = (done) => () => {
    probe.done = done;
    publish();
  };
  const form = createItemForm({
    texts,
    ui: { request },
    mode: scenario === "new" ? "new" : "edit",
    start: SCENARIOS[scenario],
    options: { load: async () => readOptions(null) },
    serverHost: "vault.example.com",
    // A saved form leaves the page, as the popup's list takes its place again (the browser's password manager also looks
    // at a form that goes away).
    onSaved: () => {
      form.root.remove();
      end("saved")();
    },
    onCancel: end("cancelled"),
    onDeleted: end("deleted"),
    onReopen: end("reopened"),
  });
  // The frame of the open vault in the popup: the vault's part holds the list, here with the form in its place, or (trash)
  // a few rows with the line after a deletion over them.
  const trash = scenario === "trash" ? createTrashToast({ texts, ui: { request }, onUndone: end("undone") }) : null;
  const rows = ["Mail", "Bank", "Shop", "Forum", "News"].map((row) => el("div", { class: "ff-row", "data-role": "item-row" }, el("span", { class: "ff-row-text" }, el("span", { class: "ff-row-name" }, row))));
  const list = trash === null
    ? el("div", { class: "ff-list", "data-role": "list", "data-editing": "1" }, form.root)
    : el("div", { class: "ff-list", "data-role": "list" }, ...rows);
  const vault = el("div", { class: "ff-vault", "data-role": "vault" }, list, trash?.root ?? null);
  trash?.show({ name: String(SCENARIOS.trash.name), undoId: "u".repeat(32), hasPasskey: true });
  const tabs = createPopupTabs({ texts, vault, makeGenerator: () => null, makeSettings: () => null });
  mount(
    root,
    el(
      "section",
      { class: "ff-panel ff-unlocked", "data-role": "unlocked-view" },
      tabs.root,
      el("footer", { class: "ff-foot" }, el("div", { class: "ff-where" }, el("span", { class: "ff-where-account" }, "anna@example.com"), el("span", { class: "ff-where-host ff-host", dir: "ltr" }, "vault.example.com"))),
    ),
  );
  form.focus();
  document.body.dataset.ready = "1";
}

main().catch(() => {});
