// The cases of the end-to-end specs of editing in the extension (53-edit*.e2e): each one a function of a world (one browser per
// channel and spec file, editWorld.mjs) and its channel, and `editSuite`, which runs some of them in one suite with one world. The
// cases are split over four spec files because the runner gives each file at most ten minutes. What each case shows is said in
// 53-edit.e2e.spec.mjs. Not a spec (run.sh picks up *.spec.mjs only).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { SLOW, VAULT_HOST, pace } from "./e2e.mjs";
import { channels } from "./harness.mjs";
import { CONSOLE_PREFS, consoleFindings, messageFindings, networkFindings, watchMessages, watchNetwork } from "./passkeyLeak.mjs";
import { chromiumBrowser, feedIds, theTwoAccounts, vaultOf } from "./secondAccount.mjs";
import { base32, recentCodes } from "./totp.mjs";
import { SENTINEL_PREFIX, scanFolder, setOffline } from "./unlock.mjs";
import {
  allText, editWorld, keyOf, makeItem, one, openEdit, openNew, openPopup, reveal, save, serverAt, serverHas, shownField, showItem, sleep, typeInto,
  valueOf, vaultFields, vaultIdOf, vaultItem, vaultShows, vaultTrashHas,
} from "./editWorld.mjs";


/** The labels the probe gives a login's fields, and the card's (the importer's). */
const LABEL = Object.freeze({ username: "Username", email: "E-mail", password: "Password" });
const CARD_LABEL = Object.freeze({ holder: "Cardholder name", brand: "Brand", number: "Card number", month: "Expiry month", year: "Expiry year", code: "Security code" });

/** A random text of this run. @param {number} [n] */
const hex = (n = 4) => randomBytes(n).toString("hex");
/** A run of random digits. @param {number} n */
const digits = (n) => Array.from(randomBytes(n), (b) => String(b % 10)).join("");

/**
 * Switches the malicious server of the stack to a mode (web/test/e2e-stack/evil/modes.mjs).
 * @param {string} mode @param {Record<string, unknown>} [params]
 */
async function evil(mode, params = {}) {
  const base = process.env.FERRET_E2E_EVIL_URL ?? "";
  assert.ok(base, "FERRET_E2E_EVIL_URL is not set (run the specs in the e2e mode of the Firefox runner)");
  const response = await fetch(`${base}/mode`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ...params, mode }) });
  assert.equal(response.ok, true, `the malicious server answered ${response.status} for ${mode}: ${await response.text()}`);
}

/** A card's fields for the probe. @param {{ holder: string, number: string, code: string }} c */
const cardFields = ({ holder, number, code }) => [
  { id: "cardholder_name", label: CARD_LABEL.holder, kind: "text", value: holder },
  { id: "brand", label: CARD_LABEL.brand, kind: "text", value: "Visa" },
  { id: "number", label: CARD_LABEL.number, kind: "hidden", value: number },
  { id: "exp_month", label: CARD_LABEL.month, kind: "text", value: "08" },
  { id: "exp_year", label: CARD_LABEL.year, kind: "text", value: "2029" },
  { id: "code", label: CARD_LABEL.code, kind: "hidden", value: code },
];

/**
 * Which of `needles` the extension's own storage holds as readable text: every IndexedDB database and store, and
 * `storage.local` and `storage.session`, read in an extension page (as 31-sync-write does). `control` says whether `known`
 * (something stored in the clear: the server's host) was found.
 * @param {import("./driver.mjs").Session} session @param {string[]} needles @param {string} known
 * @returns {Promise<{ found: string[], control: boolean, stores: string[] }>}
 */
function storedText(session, needles, known) {
  return session.content(async (/** @type {string[]} */ wanted, /** @type {string} */ control) => {
    const decoder = new TextDecoder("utf-8", { fatal: false });
    /** @type {string[]} */
    const texts = [];
    const seen = new Set();
    /** @param {unknown} value */
    const walk = (value) => {
      if (value === null || value === undefined) return;
      if (typeof value === "string") texts.push(value);
      else if (value instanceof ArrayBuffer) texts.push(decoder.decode(new Uint8Array(value)));
      else if (ArrayBuffer.isView(value)) texts.push(decoder.decode(new Uint8Array(value.buffer, value.byteOffset, value.byteLength)));
      else if (typeof value === "object") {
        if (seen.has(value)) return;
        seen.add(value);
        for (const [key, inner] of Object.entries(value)) {
          texts.push(key);
          walk(inner);
        }
      }
    };
    /** @type {string[]} */
    const stores = [];
    for (const info of await indexedDB.databases()) {
      if (!info.name) continue;
      const db = await new Promise((resolve, reject) => {
        const open = indexedDB.open(info.name);
        open.onerror = () => reject(open.error);
        open.onsuccess = () => resolve(open.result);
      });
      for (const store of /** @type {IDBDatabase} */ (db).objectStoreNames) {
        stores.push(`${info.name}/${store}`);
        const all = await new Promise((resolve, reject) => {
          const request = /** @type {IDBDatabase} */ (db).transaction([store], "readonly").objectStore(store).getAll();
          request.onerror = () => reject(request.error);
          request.onsuccess = () => resolve(request.result);
        });
        walk(all);
      }
      /** @type {IDBDatabase} */ (db).close();
    }
    walk(await browser.storage.local.get(null));
    walk(await browser.storage.session.get(null));
    const all = texts.join(" | ");
    return { found: wanted.filter((needle) => all.includes(needle)), control: all.includes(control), stores };
  }, needles, known);
}

/**
 * The session store's state of the whole browser (every window, the closed ones too), as it would write it now: each window's tabs
 * are flushed first, so form data that a tab collected is in it. Chrome context; the text is JSON, not the compressed file.
 * @param {import("./driver.mjs").Session} session
 * @returns {Promise<string>}
 */
function sessionState(session) {
  return session.chrome(async () => {
    const g = /** @type {any} */ (globalThis);
    // The browser window's own getters first (a chrome script runs with the window as its global), the modules second.
    const load = (/** @type {string} */ name) => {
      if (g[name]) return g[name];
      for (const url of [`resource:///modules/sessionstore/${name}.sys.mjs`, `resource:///modules/${name}.sys.mjs`]) {
        try {
          return g.ChromeUtils.importESModule(url)[name];
        } catch {
          // the next place
        }
      }
      return null;
    };
    const store = load("SessionStore");
    if (!store) throw new Error("the session store's module was not found");
    const flusher = load("TabStateFlusher");
    if (flusher) for (const win of g.Services.wm.getEnumerator("navigator:browser")) await flusher.flushWindow(win);
    return String(store.getBrowserState());
  });
}

/** The cases, by the name of their test. @type {Readonly<Record<string, (w: import("./editWorld.mjs").World, channel: "release" | "esr") => Promise<void>>>} */
export const CASES = Object.freeze({
  async an_edit_in_the_extension_shows_in_the_web_vault_within_two_seconds(w, channel) {
    const tag = hex();
    const name = `U6-test seen ${tag}`;
    const id = await makeItem(w, { name, url: "https://seen.example.org/", matching: "host", username: `before-${tag}`, email: `before-${tag}@example.org`, password: `Pw-${hex(6)}` });
    // The web vault shows the item's page, as it stays open beside the popup.
    await vaultShows(w, id, async () => (await shownField(w, LABEL.username)) === `before-${tag}`, "the item in the web vault");
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      assert.equal(await valueOf(w, "edit-username"), `before-${tag}`, channel);
      assert.equal(await valueOf(w, "edit-email"), `before-${tag}@example.org`, channel);
      assert.equal(await valueOf(w, "edit-password"), "", `${channel}: the stored password is never in the form`);
      await typeInto(w, "edit-username", `after-${tag}`);
      await typeInto(w, "edit-email", `after-${tag}@example.org`);
      await w.page.click('[data-role="edit-save"]');
      const saved = Date.now();
      // The web vault's open page, read until it shows the change.
      await w.session.switchTo(w.vaultTab);
      await w.session.waitFor(async () => (await shownField(w, LABEL.username)) === `after-${tag}`, 30_000, "the change on the web vault's page");
      const took = Date.now() - saved;
      assert.equal(await shownField(w, LABEL.email), `after-${tag}@example.org`, channel);
      assert.ok(took <= 2000, `${channel}: the web vault showed the edit ${took} ms after Save (at most 2000 ms)`);
      await serverAt(w, id, 2);
    } finally {
      await popup.close();
    }
  },

  async the_old_password_shows_under_previous_passwords_in_the_web_vault(w, channel) {
    const tag = hex();
    const name = `U6-test history ${tag}`;
    const old = `Old-pw-${hex(6)}`;
    const next = `New-pw-${hex(6)}`;
    const id = await makeItem(w, { name, url: "https://history.example.org/", matching: "host", username: `hist-${tag}`, password: old });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      assert.equal(await w.page.text('[data-role="edit-password-history"]'), "The old password goes to the item's history when you save.", channel);
      await typeInto(w, "edit-password", next);
      await save(w);
    } finally {
      await popup.close();
    }
    await serverAt(w, id, 2);
    await vaultShows(w, id, () => w.page.visible('[data-card="history"]'), "the previous passwords card");
    assert.equal(await reveal(w, await keyOf(w, LABEL.password)), next, `${channel}: the new password is the item's`);
    const [historyKey] = await w.session.content(() => [...document.querySelectorAll('[data-card="history"] [data-role="reveal"]')].map((b) => b.getAttribute("data-key")));
    assert.ok(historyKey, `${channel}: an earlier password can be shown`);
    assert.equal(await reveal(w, String(historyKey)), old, `${channel}: the old password is under Previous passwords`);
    assert.equal((await allText(w, '[data-card="history"] [data-role="reveal"]')).length, 1, `${channel}: one earlier password`);
  },

  async an_edit_keeps_what_the_web_vault_shows_and_the_form_does_not(w, channel) {
    const tag = hex();
    const name = `U6-test keep ${tag}`;
    const folder = `U6-test folder ${tag}`;
    const notes = `Notes of ${tag}\nsecond line`;
    const custom = `ACC-${tag}`;
    const id = await makeItem(w, {
      name, url: "https://keep-one.example.org/", matching: "host", more_urls: [{ url: "https://keep-two.example.org/", matching: "domain" }],
      username: `keep-${tag}`, password: `Pw-${hex(6)}`, notes, folders: [folder], favorite: true,
      fields: [{ id: "custom-1", label: "Account number", kind: "text", value: custom }],
    });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      assert.equal(await valueOf(w, "edit-url"), "https://keep-one.example.org/", `${channel}: the first address is in the form`);
      await typeInto(w, "edit-username", `kept-${tag}`);
      await typeInto(w, "edit-url", "https://keep-new.example.org/");
      await save(w);
    } finally {
      await popup.close();
    }
    await serverAt(w, id, 2);
    await vaultShows(w, id, async () => (await shownField(w, LABEL.username)) === `kept-${tag}`, "the edit in the web vault");
    assert.deepEqual(await allText(w, '[data-role="url"]'), ["https://keep-new.example.org/", "https://keep-two.example.org/"], `${channel}: the first address changed, the second is kept`);
    assert.deepEqual(await allText(w, '[data-role="folder-chip"]'), [folder], `${channel}: the folder is kept`);
    assert.equal(await shownField(w, "Account number"), custom, `${channel}: the custom field is kept`);
    assert.equal(await w.page.visible('[data-role="item"] h1 .star'), true, `${channel}: the favourite mark is kept`);
    assert.equal(await reveal(w, "notes"), notes, `${channel}: the notes are kept`);
    // The item's fields (the notes are a row of their own): the user name, the password and the custom field, no more and no fewer.
    assert.deepEqual((await vaultFields(w)).filter((f) => f.key !== "notes").map((f) => f.label), [LABEL.username, LABEL.password, "Account number"], `${channel}: no field went or came`);
  },

  async a_totp_added_in_the_extension_gives_the_same_code_in_both(w, channel) {
    const tag = hex();
    const name = `U6-test code ${tag}`;
    const secret = base32(randomBytes(20));
    const id = await makeItem(w, { name, url: "https://code.example.org/", matching: "host", username: `code-${tag}`, password: `Pw-${hex(6)}` });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      await typeInto(w, "edit-totp", secret);
      const preview = await w.session.waitFor(async () => /^Preview: ([0-9]{3}) ([0-9]{3})$/.exec(await w.page.text('[data-role="edit-totp-preview"]')), 20_000, "the preview");
      assert.ok(recentCodes(secret).includes(`${preview[1]}${preview[2]}`), `${channel}: the preview is the code of the secret`);
      assert.match(await w.page.text('[data-role="edit-totp-facts"]'), /^6 digits, a new code every 30 seconds, SHA-?1$/i, channel);
      await save(w);
      // The popup's own view of the item shows the code.
      await showItem(w, name);
      await w.page.waitVisible('[data-role="totp-card"]', SLOW);
      const popupCode = await w.session.waitFor(async () => {
        const text = (await w.page.text('[data-role="totp-code"]')).replace(/\s/g, "");
        return /^[0-9]{6}$/.test(text) ? text : null;
      }, 20_000, "the popup's code");
      assert.ok(recentCodes(secret).includes(popupCode), `${channel}: the popup shows the code of the secret`);
      assert.equal((await w.session.content(() => document.documentElement.outerHTML)).includes(secret), false, `${channel}: the popup does not hold the secret`);
    } finally {
      await popup.close();
    }
    await serverAt(w, id, 2);
    await vaultShows(w, id, () => w.page.visible('[data-role="totp-code"]'), "the web vault's code card");
    const webCode = await w.session.waitFor(async () => {
      const text = (await w.page.text('[data-role="totp-code"]')).replace(/\s/g, "");
      return /^[0-9]{6}$/.test(text) ? text : null;
    }, 20_000, "the web vault's code");
    assert.ok(recentCodes(secret).includes(webCode), `${channel}: the web vault shows the same code of the secret`);
  },

  async a_new_login_card_and_note_show_in_the_web_vault(w, channel) {
    const tag = hex();
    // The page the popup is about: the background reads the tab's address itself (the real "+ New" path).
    const tabId = await w.visit(w.server.siteUrl("login"));
    const host = new URL(w.server.siteUrl("login")).host;
    const popup = await openPopup(w, tabId);
    /** @type {string} */
    let generated;
    const cardNumber = `4${digits(15)}`;
    const cardCode = digits(3);
    try {
      await openNew(w, "login");
      assert.equal(await w.page.text('[data-role="edit-prefill"]'), `Filled in from the open tab: ${host}`, channel);
      assert.equal(await valueOf(w, "edit-name"), host.replace(/^www\./, ""), `${channel}: the name is the tab's host`);
      assert.equal(await valueOf(w, "edit-url"), `https://${host}`, `${channel}: the address is the tab's origin`);
      generated = /** @type {string} */ (await valueOf(w, "edit-password"));
      assert.ok(generated.length >= 12, `${channel}: a generated password`);
      await typeInto(w, "edit-name", `U6-test new login ${tag}`);
      await typeInto(w, "edit-username", `new-${tag}@example.org`);
      await save(w);

      await openNew(w, "note");
      await typeInto(w, "edit-name", `U6-test new note ${tag}`);
      await typeInto(w, "edit-notes", `The note of ${tag}`);
      await save(w);

      await openNew(w, "card");
      await typeInto(w, "edit-name", `U6-test new card ${tag}`);
      await typeInto(w, "edit-card-holder", "Anna Example");
      await typeInto(w, "edit-card-brand", "Visa");
      await typeInto(w, "edit-card-number", cardNumber);
      await typeInto(w, "edit-card-exp-month", "11");
      await typeInto(w, "edit-card-exp-year", "2031");
      await typeInto(w, "edit-card-code", cardCode);
      await save(w);
    } finally {
      await popup.close();
    }

    const loginId = await vaultIdOf(w, `U6-test new login ${tag}`);
    await vaultItem(w, loginId);
    assert.equal(await shownField(w, "User name"), `new-${tag}@example.org`, `${channel}: the user name`);
    assert.deepEqual(await allText(w, '[data-role="url"]'), [`https://${host}`], `${channel}: the tab's address`);
    assert.equal(await reveal(w, await keyOf(w, "Password")), generated, `${channel}: the generated password`);

    const noteId = await vaultIdOf(w, `U6-test new note ${tag}`);
    await vaultItem(w, noteId);
    assert.equal(await w.page.text('[data-role="type"]'), "Note", channel);
    assert.equal(await reveal(w, "notes"), `The note of ${tag}`, `${channel}: the note's text`);

    const cardId = await vaultIdOf(w, `U6-test new card ${tag}`);
    await vaultItem(w, cardId);
    assert.equal(await w.page.text('[data-role="type"]'), "Card", channel);
    assert.equal(await shownField(w, "Cardholder name"), "Anna Example", channel);
    assert.equal(await shownField(w, "Brand"), "Visa", channel);
    assert.equal(await shownField(w, "Expiry month"), "11", channel);
    assert.equal(await shownField(w, "Expiry year"), "2031", channel);
    assert.equal(await reveal(w, await keyOf(w, "Card number")), cardNumber, `${channel}: the card number`);
    assert.equal(await reveal(w, await keyOf(w, "Security code")), cardCode, `${channel}: the security code`);
  },

  async a_note_and_a_card_edited_in_the_extension_show_in_the_web_vault(w, channel) {
    const tag = hex();
    const noteName = `U6-test note ${tag}`;
    const cardName = `U6-test card ${tag}`;
    const noteId = await makeItem(w, { item_type: "note", name: noteName, notes: `First text of ${tag}` });
    const cardId = await makeItem(w, { item_type: "card", name: cardName, fields: cardFields({ holder: "Ola Normann", number: `5${digits(15)}`, code: digits(3) }) });
    const popup = await openPopup(w);
    try {
      await openEdit(w, noteName);
      assert.equal(await valueOf(w, "edit-notes"), `First text of ${tag}`, `${channel}: the note's text is in the form`);
      await typeInto(w, "edit-notes", `New text of ${tag}\nwith a second line`);
      await save(w);
      await openEdit(w, cardName);
      assert.deepEqual([await valueOf(w, "edit-card-holder"), await valueOf(w, "edit-card-brand"), await valueOf(w, "edit-card-exp-month"), await valueOf(w, "edit-card-exp-year")], ["Ola Normann", "Visa", "08", "2029"], `${channel}: the card's facts`);
      await typeInto(w, "edit-card-holder", "Kari Normann");
      await typeInto(w, "edit-card-exp-year", "2032");
      await save(w);
    } finally {
      await popup.close();
    }
    await serverAt(w, noteId, 2);
    await serverAt(w, cardId, 2);
    await vaultItem(w, noteId);
    assert.equal(await reveal(w, "notes"), `New text of ${tag}\nwith a second line`, `${channel}: the note's new text`);
    await vaultShows(w, cardId, async () => (await shownField(w, CARD_LABEL.holder)) === "Kari Normann", "the card's new holder");
    assert.equal(await shownField(w, CARD_LABEL.year), "2032", `${channel}: the new expiry year`);
    assert.equal(await shownField(w, CARD_LABEL.month), "08", `${channel}: the month is kept`);
  },

  async a_card_edit_keeps_number_and_code(w, channel) {
    const tag = hex();
    const cardName = `U6-test card keep ${tag}`;
    const number = `4${digits(15)}`;
    const code = digits(4);
    const cardId = await makeItem(w, { item_type: "card", name: cardName, fields: cardFields({ holder: "Ola Normann", number, code }) });
    const popup = await openPopup(w);
    const next = `5${digits(15)}`;
    try {
      // The number and the code are empty in the form and say "Unchanged"; a save of the holder alone keeps both.
      await openEdit(w, cardName);
      for (const role of ["edit-card-number", "edit-card-code"]) {
        assert.equal(await valueOf(w, role), "", `${channel}: ${role} is empty`);
        assert.equal(await w.session.content((/** @type {string} */ r) => document.querySelector(`[data-role="${r}"]`)?.getAttribute("placeholder"), role), "Unchanged", `${channel}: ${role}`);
      }
      await typeInto(w, "edit-card-holder", "Kari Normann");
      // A number of only spaces is no number.
      await typeInto(w, "edit-card-number", "   ");
      await save(w);
      // A typed number replaces the stored one; the code, left empty, stays.
      await openEdit(w, cardName);
      await typeInto(w, "edit-card-number", next);
      await save(w);
    } finally {
      await popup.close();
    }
    await serverAt(w, cardId, 3);
    await vaultShows(w, cardId, async () => (await shownField(w, CARD_LABEL.holder)) === "Kari Normann", "the card's new holder");
    assert.equal(await reveal(w, await keyOf(w, CARD_LABEL.number)), next, `${channel}: the typed number replaced the stored one`);
    assert.equal(await reveal(w, await keyOf(w, CARD_LABEL.code)), code, `${channel}: the security code is kept`);
  },

  async undo_right_after_delete_brings_the_item_back(w, channel) {
    const tag = hex();
    const name = `U6-test undo ${tag}`;
    const id = await makeItem(w, { name, url: "https://undo.example.org/", matching: "host", username: `undo-${tag}`, password: `Pw-${hex(6)}` });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      await w.page.click('[data-role="edit-trash"]');
      await w.page.waitVisible('[data-role="trash-line"]', SLOW);
      assert.equal(await w.page.text('[data-role="trash-title"]'), `${name} moved to trash`, channel);
      assert.equal(await w.page.text('[data-role="trash-body"]'), "It stays in the trash for 30 days.", channel);
      await w.page.click('[data-role="trash-undo"]');
      await w.session.waitFor(async () => (await w.page.text('[data-role="toast"]')) === `${name} is back.`, 30_000, "the note that the item is back");
      assert.equal(await w.page.visible('[data-role="trash-line"]'), false, `${channel}: the line is gone`);
      // In the popup's list again.
      await showItem(w, name);
    } finally {
      await popup.close();
    }
    // The server took the deletion and the restore (each a revision), and the web vault has the item in its list, not in its trash.
    await serverAt(w, id, 3);
    await vaultItem(w, id);
    assert.equal(await vaultTrashHas(w, id), false, `${channel}: not in the web vault's trash`);
  },

  async delete_offline_then_online_puts_the_item_in_the_web_vault_trash(w, channel) {
    const tag = hex();
    const name = `U6-test offline delete ${tag}`;
    const id = await makeItem(w, { name, url: "https://offline-delete.example.org/", matching: "host", username: `off-${tag}`, password: `Pw-${hex(6)}` });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      await setOffline(w.session, true);
      await w.page.click('[data-role="edit-trash"]');
      await w.page.waitVisible('[data-role="trash-line"]', SLOW);
      await w.page.click('[data-role="trash-undo"]');
      // The background waits for the server for at most 15 seconds, then says it cannot.
      await w.session.waitFor(
        async () => (await w.page.text('[data-role="trash-status"]')) === "Can't undo without a network. The item is in the trash of the web vault for 30 days once the deletion is sent.",
        40_000,
        "the note that Undo needs a network",
      );
    } finally {
      await popup.close();
      await setOffline(w.session, false);
    }
    // With the network back the deletion goes out, and the item is in the web vault's trash.
    await w.ui.open();
    try {
      await w.ui.ask("sync_retry", {}).catch(() => null);
    } finally {
      await w.ui.close();
    }
    await serverAt(w, id, 2);
    await w.session.waitFor(() => vaultTrashHas(w, id), SLOW, `${channel}: the item in the web vault's trash`);
  },

  async an_edit_offline_waits_and_goes_out_after_unlock(w, channel) {
    const tag = hex();
    const name = `U6-test offline edit ${tag}`;
    const id = await makeItem(w, { name, url: "https://offline-edit.example.org/", matching: "host", username: `before-${tag}`, password: `Pw-${hex(6)}` });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      await setOffline(w.session, true);
      await typeInto(w, "edit-username", `offline-${tag}`);
      assert.equal(await save(w), "Saved. Waiting for sync.", `${channel}: the save says it waits`);
      await popup.close();
      // A lock does not lose it, and nothing goes out while the vault is locked.
      await w.ui.open();
      try {
        assert.equal((await w.ui.ask("lock", {})).type, "lock", `${channel}: lock`);
      } finally {
        await w.ui.close();
      }
    } finally {
      // The network comes back whatever failed, so the next cases of the file do not fail for this one.
      await popup.close();
      await setOffline(w.session, false);
    }
    await sleep(5000);
    assert.equal(await serverHas(w, id, 2), false, `${channel}: nothing went out while the vault was locked`);
    await w.ui.open();
    try {
      await pace();
      const unlocked = await w.ui.ask("unlock", { mp: w.account.password });
      assert.equal(unlocked.body?.ok, true, `${channel}: ${JSON.stringify(unlocked.body)}`);
    } finally {
      await w.ui.close();
    }
    await serverAt(w, id, 2);
    await vaultShows(w, id, async () => (await shownField(w, LABEL.username)) === `offline-${tag}`, "the offline edit in the web vault");
  },

  async an_edit_against_a_web_vault_edit_shows_the_conflict_card_and_loses_nothing(w, channel) {
    const tag = hex();
    const first = `U6-test conflict ${tag}`;
    const theirs = `${first}-web`;
    const mine = `${first}-here`;
    const id = await makeItem(w, { name: first, url: "https://conflict.example.org/", matching: "host", username: `conf-${tag}`, password: `Pw-${hex(6)}` });
    // The extension stops seeing the server's changes: it is locked while the web vault renames the item, and its sync stops on
    // its unlock (the malicious server reports a lower position than the device has seen).
    await w.ui.open();
    try {
      assert.equal((await w.ui.ask("lock", {})).type, "lock", `${channel}: lock`);
    } finally {
      await w.ui.close();
    }
    await vaultItem(w, id);
    await w.page.click('[data-role="edit"]');
    await w.page.waitVisible('[data-role="edit-form"]');
    await w.page.paste('[data-role="name"]', theirs);
    await w.page.click('[data-role="save"]');
    await w.session.waitFor(async () => (await w.page.text('[data-role="item"] h1')).includes(theirs), 30_000, "the web vault's rename");
    await serverAt(w, id, 2);
    try {
      await evil("seq_lie", { latest_seq: 1 });
      await w.ui.open();
      try {
        await pace();
        const unlocked = await w.ui.ask("unlock", { mp: w.account.password });
        assert.equal(unlocked.body?.ok, true, `${channel}: ${JSON.stringify(unlocked.body)}`);
      } finally {
        await w.ui.close();
      }
      // The popup edits the version it has (revision 1): the save is made and waits.
      const popup = await openPopup(w);
      try {
        await w.page.waitVisible('[data-role="sync-stop"]', SLOW);
        await openEdit(w, first);
        await typeInto(w, "edit-name", mine);
        await save(w);
      } finally {
        await popup.close();
      }
    } finally {
      await evil("honest");
    }
    // The sync goes on: the change was made over an older version, so it becomes a conflict, and the popup shows both.
    const popup = await openPopup(w);
    try {
      await w.page.click('[data-role="sync-action"][data-action="try_again"]');
      await w.page.waitVisible('[data-role="sync-review"]', SLOW);
      await w.page.click('[data-role="sync-review"]');
      await w.page.waitVisible('[data-role="sync-item"][data-state="conflict"]', SLOW);
      await w.page.click('[data-role="sync-item"][data-state="conflict"] [data-role="sync-item-resolve"]');
      await w.page.waitVisible('[data-role="conflict-card"] [data-role="keep-mine"]', SLOW);
      assert.deepEqual(await allText(w, '[data-role="conflict-name"]'), [mine, theirs], `${channel}: both versions are shown`);
      // Nothing is lost while the user decides: the server keeps the web vault's version.
      assert.equal(await serverHas(w, id, 3), false, `${channel}: nothing was written over the web vault's change`);
      // "Keep mine" (two clicks) writes this device's version on top.
      await w.page.click('[data-role="keep-mine"]');
      await sleep(600);
      await w.page.click('[data-role="keep-mine"]');
      await w.page.waitAny(['[data-role="sync-items-none"]', '[data-role="sync-item-list"]'], SLOW);
    } finally {
      await popup.close();
    }
    await serverAt(w, id, 3);
    // The extension holds the version kept, and the other is gone. (The web vault's own sync went through the same lying server
    // and stands still until the page is loaded again, so its list is not looked at, as in 31-sync-write.)
    await w.ui.open();
    try {
      await w.session.waitFor(async () => {
        const found = (await w.ui.body("search", { query: first })).handles.map((/** @type {{ name: string }} */ h) => h.name);
        return found.length === 1 && found[0] === mine;
      }, SLOW, `${channel}: the extension's vault has the version kept, and only it`);
    } finally {
      await w.ui.close();
    }
  },

  async a_second_account_in_the_web_vault_never_sees_the_edit(w, channel) {
    const { second } = await theTwoAccounts(channel);
    const tag = hex();
    const name = `U6-test first only ${tag}`;
    const renamed = `${name} edited`;
    const id = await makeItem(w, { name, url: "https://first-only.example.org/", matching: "host", username: `first-${tag}`, password: `Pw-${hex(6)}` });
    const popup = await openPopup(w);
    try {
      await openEdit(w, name);
      await typeInto(w, "edit-name", renamed);
      await typeInto(w, "edit-username", `first-edited-${tag}`);
      await save(w);
    } finally {
      await popup.close();
    }
    await serverAt(w, id, 2);
    const browser = await chromiumBrowser();
    try {
      const context = await browser.newContext();
      const page = await vaultOf(context, second);
      assert.equal((await feedIds(page)).includes(id), false, `${channel}: the second account's feed has no row of the edited item`);
      const listed = (await page.locator('[data-role="list"]').textContent()) ?? "";
      assert.equal(listed.includes(tag), false, `${channel}: the second account's list has nothing of it`);
      await context.close();
    } finally {
      await browser.close().catch(() => {});
    }
  },

  async leak_tap_finds_no_typed_secret_after_an_edit(w, channel) {
    const tag = hex(8);
    // What is typed: each one a needle (at most 512 characters, as the watch takes them), and unlike anything stored.
    const password = `${SENTINEL_PREFIX}u6-password-${tag}`;
    const secret = base32(randomBytes(20));
    const number = `4${digits(15)}`;
    const code = digits(8);
    const note = `${SENTINEL_PREFIX}u6-note-${tag}`;
    const needles = [password, secret, number, code, note];
    assert.ok(needles.every((n) => n.length >= 8 && n.length <= 512), "the needles fit the watch");
    const loginName = `U6-test leak login ${tag}`;
    const cardName = `U6-test leak card ${tag}`;
    const noteName = `U6-test leak note ${tag}`;
    const loginId = await makeItem(w, { name: loginName, url: "https://leak.example.org/", matching: "host", username: `leak-${tag}`, password: `Stored-${hex(6)}` });
    const cardId = await makeItem(w, { item_type: "card", name: cardName, fields: cardFields({ holder: "Ola Normann", number: `5${digits(15)}`, code: digits(3) }) });
    const noteId = await makeItem(w, { item_type: "note", name: noteName, notes: `Stored text ${tag}` });

    // The network scan's own control first: a request whose address and body hold a control text must be found, so a scan that
    // finds nothing below can find something.
    const netControl = `ferret-net-control-${tag}`;
    await watchNetwork(w.session, [netControl], []);
    await w.session.switchTo(w.vaultTab);
    await w.session.content(async (/** @type {string} */ text) => {
      await fetch(`/api/ferret-leak-control?c=${text}`, { method: "POST", headers: { "Ferret-Protocol": "1", "content-type": "text/plain" }, body: `control ${text}` }).catch(() => null);
    }, netControl);
    const netSeen = await networkFindings(w.session);
    assert.deepEqual([...new Set(netSeen.hits.map((h) => h.split(" of a request")[0]))].sort(), ["address", "body"], `${channel}: the network scan finds a control in an address and a body (${JSON.stringify(netSeen)})`);

    // The session store's control: a plain text field of a web page, typed into, is in the state the browser would write.
    const sessionControl = `ferret-session-control-${tag}`;
    await w.session.switchTo(w.pageTab);
    await w.session.navigate(w.server.siteUrl("login"));
    await w.session.waitFor(() => w.session.content(() => document.readyState === "complete"), 15_000, "the login page");
    await w.session.type(await one(w, "#login-user"), sessionControl);
    await w.session.waitFor(async () => (await sessionState(w.session)).includes(sessionControl), 20_000, `${channel}: the session store keeps a typed text field (its control)`);
    /** The needles the session store holds now (the state it would write, every window flushed first). */
    const inSession = async () => {
      await sleep(1500);
      const state = await sessionState(w.session);
      assert.ok(state.includes(sessionControl), `${channel}: the session store's state still holds its control`);
      return needles.filter((n) => state.includes(n));
    };

    // From here on every message of the background, every request of the browser and every console line is watched.
    await w.fromBridge(() => watchMessages(w.session, needles));
    await watchNetwork(w.session, needles, []);
    const popup = await openPopup(w);
    /** What the session store held of the typed values while each form held them, before its Save. @type {string[]} */
    const sessionHeld = [];
    try {
      await openEdit(w, loginName);
      await typeInto(w, "edit-password", password);
      await typeInto(w, "edit-totp", secret);
      await w.session.waitFor(async () => /^Preview: /.test(await w.page.text('[data-role="edit-totp-preview"]')), 20_000, "the preview");
      sessionHeld.push(...(await inSession()));
      await save(w);
      await openEdit(w, cardName);
      await typeInto(w, "edit-card-number", number);
      await typeInto(w, "edit-card-code", code);
      sessionHeld.push(...(await inSession()));
      await save(w);
      await openEdit(w, noteName);
      await typeInto(w, "edit-notes", note);
      sessionHeld.push(...(await inSession()));
      await save(w);
      // The popup holds none of it any more: the form is gone and no field or text has it.
      const page = await w.session.content(() => [document.documentElement.outerHTML, ...[...document.querySelectorAll("input, textarea")].map((i) => /** @type {HTMLInputElement} */ (i).value)].join("\n"));
      assert.deepEqual(needles.filter((n) => page.includes(n)), [], `${channel}: the popup's page holds a typed value after the saves`);
    } finally {
      await popup.close();
    }
    await serverAt(w, loginId, 2);
    await serverAt(w, cardId, 2);
    await serverAt(w, noteId, 2);

    const messages = await w.fromBridge(() => messageFindings(w.session));
    const network = await networkFindings(w.session);
    // A control line in the console of a page (a script of its own): the scan must find it, or it proves nothing.
    await w.session.switchTo(w.pageTab);
    await w.session.content(() => {
      const script = document.createElement("script");
      script.textContent = 'console.log("ferret-leak-control")';
      document.head.append(script);
    });
    await sleep(1000);
    const consoleSeen = await consoleFindings(w.session, needles);
    const stored = await w.fromBridge(() => storedText(w.session, needles, VAULT_HOST));
    // The session store once the popup's window is closed (a closed window is kept in it with what it last held).
    const sessionAfter = await inSession();
    // A lock, and the session store's next write, so whatever the browser keeps of the pages is written. The files are searched
    // as raw bytes: the session store's own files are compressed (mozLz4), which the checks of its state above cover.
    await w.ui.open();
    try {
      await w.ui.ask("lock", {});
    } finally {
      await w.ui.close();
    }
    await sleep(16_000);
    const files = scanFolder(w.session.profileDir, needles);
    // The file scan's control: a folder with the needles in two of the forms it looks for.
    const control = mkdtempSync(join(tmpdir(), "ferret-u6-scan-control-"));
    try {
      writeFileSync(join(control, "raw.bin"), Buffer.from(`xx${password}yy`, "utf8"));
      writeFileSync(join(control, "utf16.bin"), Buffer.from(`xx${number}yy`, "utf16le"));
      const seen = scanFolder(control, needles);
      assert.deepEqual([...new Set(seen.map((hit) => `${hit.file}:${hit.needle}`))].sort(), ["raw.bin:0", "utf16.bin:2"], `${channel}: the file scan finds a needle in the forms it looks for`);
    } finally {
      rmSync(control, { recursive: true, force: true });
    }

    // The controls: each scan saw what it reads.
    assert.ok(messages.portMessages > 0, `${channel}: the message watch saw no port message at all`);
    assert.deepEqual(messages.controls, { runtime: true, port: true }, `${channel}: the message watch did not find its own controls`);
    assert.ok(messages.hits.includes("received on ferret-ui (item_save)"), `${channel}: the watch finds the typed values where they belong (${JSON.stringify(messages.hits)})`);
    assert.ok(network.requests > 0 && network.bodies > 0, `${channel}: the network watch saw no request body (${JSON.stringify(network)})`);
    assert.ok(consoleSeen.control, `${channel}: the console scan did not find its own control line (${consoleSeen.messages} messages)`);
    assert.ok(stored.control, `${channel}: the storage scan sees what is stored (${stored.stores.join(", ")})`);
    // What was typed goes up in the popup's two requests that carry it, and nowhere else.
    const allowed = ["received on ferret-ui (item_save)", "received on ferret-ui (totp_preview)"];
    assert.deepEqual(messages.hits.filter((h) => !allowed.includes(h)), [], `${channel}: a message of the background holds a typed value`);
    assert.deepEqual(network.hits, [], `${channel}: a request holds a typed value`);
    assert.deepEqual(consoleSeen.hits, [], `${channel}: the console holds a typed value`);
    assert.deepEqual(stored.found, [], `${channel}: the extension's storage holds a typed value`);
    assert.deepEqual([...new Set(sessionHeld)], [], `${channel}: the session store held a typed value while the form was open`);
    assert.deepEqual(sessionAfter, [], `${channel}: the session store holds a typed value after the popup closed`);
    assert.deepEqual(files, [], `${channel}: a file of the profile holds a typed value`);

    // Unlocked again for whatever runs after.
    await w.ui.open();
    try {
      await pace();
      const unlocked = await w.ui.ask("unlock", { mp: w.account.password });
      assert.equal(unlocked.body?.ok, true, `${channel}: ${JSON.stringify(unlocked.body)}`);
    } finally {
      await w.ui.close();
    }
  },
});

/**
 * Runs the named cases in one suite per channel (its title holds `edit`, so `--grep edit` runs it), in one browser signed in to
 * the stack with the web vault beside it, in the order given.
 * @param {string} title @param {string[]} names
 */
export function editSuite(title, names) {
  for (const channel of channels()) {
    describe(`${title}_${channel}`, () => {
      /** @type {import("./editWorld.mjs").World} */
      let w;
      before(async () => {
        w = await editWorld(channel, CONSOLE_PREFS);
      }, { timeout: 4 * SLOW });
      after(async () => {
        if (!w) return;
        await setOffline(w.session, false).catch(() => {});
        await evil("honest").catch(() => {});
        await w.quit();
      });
      for (const name of names) {
        const run = CASES[name];
        if (!run) throw new Error(`editCases: no case ${name}`);
        test(name, () => run(w, channel));
      }
    });
  }
}
