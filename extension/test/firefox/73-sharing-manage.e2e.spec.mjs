// Sharing from the extension, against the end-to-end stack (L2 task EXT; spec Fase 1 § 8.9 "The browser extension"): the
// background's flows over the UI port of an extension page, with the real core of the extension and the real server. A third
// account of the stack (C) is made for it and used in the extension only (its web vault is never opened in the Firefox
// profile), so the extension is the account's first client; the first account (A) uses the web vault in the stack's Chromium.
//
// - the_extension_makes_its_user_keys_with_its_device_token: C has no user keys after joining; the extension's unlock makes
//   them (the signed `PUT /api/sharing/keys/self` with the device's token), and C's web vault shows the same own code.
// - both_confirm_codes_in_the_extension_and_the_first_share_arrives: C looks A up in the extension; the code the extension's
//   core shows is the one A's web vault shows as its own; C confirms ("match"), shares an item with A from the extension; A
//   confirms C in the web vault and sees the item.
// - not_matching_in_the_extension_adds_no_contact: C looks up the second account and answers "no match": no contact is
//   added, and the share dialog does not offer it.
// - stop_from_the_extension_removes_the_item_at_the_recipient_and_offers_a_new_password: the stop's preview, the stop, the
//   offer of a new password with an edit reference, and A's web vault no longer lists the item.
// - sharing_offline_in_the_extension_says_so: without the server a look-up says `offline`.
// - no_reply_carries_key_material: no answer of these flows carries A's public keys or C's sealed seeds.
//
// The pages (L2 task EXT-b), driven as a person drives them: the Sharing page on the add-on's options page and the share dialog
// in the real popup. A fourth account (D) is made for them in the web vault, so the tests above are left as they were.
//
// - the_extension_and_the_web_vault_show_the_same_codes_for_both: C adds D on the Sharing page; the comparison shows the code D's
//   web vault shows as its own and C's own code as C's web vault shows it; "All 30 digits match"; C shares an item with D from
//   the popup's dialog; D confirms C in the web vault and sees the item. Screenshots of the page, the comparison and the dialog,
//   light and dark.
// - not_matching_in_the_extension_adds_no_contact_and_sharing_is_refused: C looks the second account up on the Sharing page and
//   answers "They don't match": no contact; the dialog offers no Share for it, and a comparison in the dialog stores nothing.
//   Without the server, "Look up" on the page says sharing needs a connection.
// - a_share_made_in_the_extension_stops_in_the_web_vault_and_the_other_way: a share made in the popup is stopped in C's web
//   vault; a share made in C's web vault is stopped in the popup's dialog, which offers "Change password now": the edit form
//   opens with a new generated password. D's web vault loses the item both times.
// - leak_tap_finds_no_item_password_after_the_sharing_flows (the brief's leak tap): during the flows above, the background's messages, the
//   browser's requests, the console, storage.local, storage.session and IndexedDB were watched for the item's password: never
//   found (each scan with its control). The seeds and item keys never leave the extension's core and cannot be named from
//   here; the unit tests' canaries cover them (shareFlow.test.mjs).
// - remove_and_compare_again_after_older_keys: D rotates the sharing keys in the web vault; C confirms D's new keys; then the
//   stack's lying server shows D's first keys (`older_user_keys`: a restore of D's account that only C sees); the Sharing page
//   refuses them (contact_key_older), offers no comparison, and offers "Remove on this device"; after it, the comparison of
//   all 30 digits takes the first keys.
//
// The lying server (L2 task 11, web/test/e2e-stack/evil/sharing.mjs) against the extension:
//
// - a_swapped_key_shows_another_code_in_the_extension_too: the server shows keys it made for D (`swap_user_keys`); the
//   comparison on C's Sharing page shows a code that is not D's own; "They don't match" keeps D's confirmed keys and code.
// - a_rolled_back_contact_book_never_confirms_again_in_the_extension: C removes D, and the server answers with C's book from
//   before the removal (`rollback_contacts`): the extension refuses the older book, and D stays removed.
// - replace_my_sharing_keys_in_the_extension_and_the_contact_compares_again: C shares an item with D, then replaces the sharing
//   keys on the extension's Sharing page (asked first); D's web vault shows C's share waiting with a changed key, the comparison
//   shows C's new code, and once D confirms it the share opens again (re-keyed and signed with C's new keys).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { SETTINGS_URL, SLOW, VAULT_HOST } from "./e2e.mjs";
import { ENTRIES, shotPath, world } from "./adversary.mjs";
import { openPopup, showItem } from "./editWorld.mjs";
import { channels, stopFixtures } from "./harness.mjs";
import { CONSOLE_PREFS, consoleFindings, messageFindings, networkFindings, watchMessages, watchNetwork } from "./passkeyLeak.mjs";
import { apiGet, chromiumBrowser, makeAccount, sleep, theTwoAccounts, vaultOf } from "./secondAccount.mjs";
import { setOffline } from "./unlock.mjs";

after(() => stopFixtures());

/** The third account of the stack, kept for the next channel's process. */
const THIRD_FILE = join(tmpdir(), "ferret-ext-e2e-third-account.json");

/** Every reply of the flows of sharing this spec got, for the check that none carries key material. @type {any[]} */
const replies = [];

/** What each channel shared, for the stop. @type {Map<string, { name: string }>} */
const shared = new Map();

/** The third account: made once per stack (the status of its keys right after joining is kept with it). */
/** @param {string} channel */
async function thirdAccount(channel) {
  const { first } = await theTwoAccounts(/** @type {any} */ (channel));
  if (existsSync(THIRD_FILE)) return { account: JSON.parse(readFileSync(THIRD_FILE, "utf8")), keysSelf: null };
  // The joining page may not make the user keys (the web vault would, as soon as its vault runs): the extension is to.
  const { person, keysSelf } = await makeAccount(first, { file: THIRD_FILE, prefix: "third", noKeys: true });
  return { account: person, keysSelf };
}

/** Goes to a screen of the open web vault without loading the page again. @param {any} page @param {string} path */
const goTo = (page, path) => page.evaluate((/** @type {string} */ hash) => {
  window.location.hash = hash;
}, `#${path}`);

/** The own code a web vault shows on its Sharing page. @param {any} page */
async function codeOn(page) {
  await goTo(page, "/sharing");
  const code = page.locator('[data-role="own-code"][data-code]');
  await code.waitFor({ timeout: 60_000 });
  return /** @type {string} */ (await code.getAttribute("data-code"));
}

/**
 * The extension's world of C, with one login made in the extension, and C's own code once the keys are open.
 * @param {string} channel @param {Record<string, unknown>} [prefs]
 */
async function worldOfC(channel, prefs = {}) {
  const { account, keysSelf } = await thirdAccount(channel);
  const w = await world(/** @type {any} */ (channel), { account, entries: { host: ENTRIES.host }, webVault: false, prefs });
  await w.ui.open();
  const codes = await w.session.waitFor(async () => {
    const reply = await w.ui.body("sharing_codes", {});
    return reply.ok === true && reply.own !== null ? reply : null;
  }, SLOW, "the extension's own sharing code");
  await w.ui.close();
  return { w, account, keysSelf, own: codes.own };
}

/** One request of the flows of sharing on the open UI port, kept for the leak check. @param {any} w @param {string} type @param {any} body */
async function ask(w, type, body) {
  const reply = await w.ui.body(type, body);
  replies.push(reply);
  return reply;
}

test("the_extension_makes_its_user_keys_with_its_device_token", async () => {
  for (const channel of channels()) {
    const fresh = !existsSync(THIRD_FILE);
    const { w, account, keysSelf, own } = await worldOfC(channel);
    try {
      // Right after joining, the account had no user keys: the extension, its only client, made them.
      if (fresh) assert.equal(keysSelf, 404, `${channel}: no user keys before the extension's unlock`);
      assert.match(own, /^[0-9]{5}( [0-9]{5}){5}$/);
      // The web vault of the same account opens the same keys: the same own code.
      const browser = await chromiumBrowser();
      try {
        const page = await vaultOf(await browser.newContext(), account);
        assert.equal(await codeOn(page), own, `${channel}: the web vault shows the code of the keys the extension made`);
      } finally {
        await browser.close().catch(() => {});
      }
    } finally {
      await w.quit();
    }
  }
});

test("both_confirm_codes_in_the_extension_and_the_first_share_arrives", async () => {
  for (const channel of channels()) {
    const { first } = await theTwoAccounts(channel);
    const { w, account } = await worldOfC(channel);
    const browser = await chromiumBrowser();
    try {
      const aVault = await vaultOf(await browser.newContext(), first);
      const codeA = await codeOn(aVault);
      await w.ui.open();
      // C looks A up: the extension's core makes the code of the keys the server shows for A, which is A's own code.
      const found = await ask(w, "sharing_lookup", { email: first.email });
      assert.equal(found.ok, true, `${channel}: ${found.reason}`);
      assert.equal(found.sharing_code, codeA, `${channel}: the extension and A's web vault show the same code`);
      if (found.state !== "verified" || found.here !== true) {
        assert.deepEqual(await ask(w, "sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: true, added: true });
      }
      // The item C made in the extension, shared with A from the extension.
      const name = /** @type {string} */ (w.named.host);
      const { handles } = await ask(w, "search", { query: name });
      const handle = handles.find((/** @type {any} */ h) => h.name === name);
      assert.ok(handle, `${channel}: the item is in the extension's list`);
      const dialog = await ask(w, "share_open", { ref: handle.ref });
      assert.equal(dialog.ok, true, `${channel}: ${dialog.reason}`);
      const contactA = dialog.contacts.find((/** @type {any} */ c) => c.email === first.email);
      assert.equal(contactA?.state, "here", `${channel}: A is confirmed on this device`);
      const made = await ask(w, "share_create", { dialog_id: dialog.dialog_id, contact_id: contactA.contact_id });
      assert.equal(made.ok, true, `${channel}: ${made.reason}`);
      assert.deepEqual(made.recipients.map((/** @type {any} */ r) => r.email), [first.email]);
      // The item view says it is shared with one person, and still offers Share (C's own item stays editable).
      // ("Shared with N" comes from the outgoing list the sharer's side reads after the share.)
      const view = await w.session.waitFor(async () => {
        const got = await w.ui.body("item", { ref: handle.ref });
        return got.shared_out === 1 ? got : null;
      }, SLOW, "the item view's count of people");
      assert.equal(view.shareable, true, `${channel}: Share is still offered on the own item`);
      assert.equal(view.editable, true, `${channel}: the sharer keeps Edit`);
      await w.ui.close();
      shared.set(channel, { name });
      // A confirms C on her Sharing page (the share waits there), and the item arrives in her list.
      await goTo(aVault, "/sharing");
      const waiting = aVault.locator('[data-role="waiting-share"]', { hasText: account.email });
      await waiting.first().waitFor({ timeout: SLOW });
      await waiting.first().locator('[data-role="waiting-confirm"]').click();
      await aVault.locator('[data-role="compare-step"] [data-role="compare-match"]').click({ timeout: 20_000 });
      await aVault.locator('[data-role="sharing-message"]', { hasText: `${account.email} is confirmed.` }).waitFor({ timeout: 30_000 });
      await goTo(aVault, "/items");
      await aVault.locator('[data-role="list"]', { hasText: name }).waitFor({ timeout: SLOW });
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

test("not_matching_in_the_extension_adds_no_contact", async () => {
  for (const channel of channels()) {
    const { second } = await theTwoAccounts(channel);
    // The second account opens its vault once, so it has user keys to be looked up by (a lookup of an account without them
    // is `no_sharing_keys`).
    const browser = await chromiumBrowser();
    try {
      await codeOn(await vaultOf(await browser.newContext(), second));
    } finally {
      await browser.close().catch(() => {});
    }
    const { w } = await worldOfC(channel);
    try {
      await w.ui.open();
      const before = await w.ui.body("sharing_codes", {});
      const found = await ask(w, "sharing_lookup", { email: second.email });
      assert.equal(found.ok, true, `${channel}: ${found.reason}`);
      if (before.contacts.some((/** @type {any} */ c) => c.email === second.email)) continue; // confirmed in an earlier run
      assert.equal(found.state, "unknown");
      assert.deepEqual(await ask(w, "sharing_confirm", { candidate_id: found.candidate_id, verdict: "no_match" }), { ok: true, added: false });
      const after = await w.ui.body("sharing_codes", {});
      assert.deepEqual(after.contacts.map((/** @type {any} */ c) => c.email), before.contacts.map((/** @type {any} */ c) => c.email), `${channel}: no contact added`);
      // The candidate is gone, and the dialog does not offer the person.
      assert.deepEqual(await ask(w, "sharing_confirm", { candidate_id: found.candidate_id, verdict: "match" }), { ok: false, reason: "candidate_gone" });
      const { handles } = await w.ui.body("search", { query: w.named.host });
      const dialog = await ask(w, "share_open", { ref: handles[0].ref });
      assert.equal(dialog.contacts.some((/** @type {any} */ c) => c.email === second.email), false);
    } finally {
      await w.ui.close().catch(() => {});
      await w.quit();
    }
  }
});

test("stop_from_the_extension_removes_the_item_at_the_recipient_and_offers_a_new_password", async () => {
  for (const channel of channels()) {
    const item = shared.get(channel);
    assert.ok(item, "the share test of this file ran first");
    const { first } = await theTwoAccounts(channel);
    const { w } = await worldOfC(channel);
    const browser = await chromiumBrowser();
    try {
      await w.ui.open();
      const listed = await w.session.waitFor(async () => {
        const reply = await ask(w, "share_outgoing", {});
        return reply.ok === true && reply.shares.some((/** @type {any} */ s) => s.email === first.email) ? reply : null;
      }, SLOW, "the share in the list of the user's shares");
      const share = listed.shares.find((/** @type {any} */ s) => s.email === first.email);
      // The item names the shares by a hidden name: a stop of a share of another session is nothing.
      const preview = await ask(w, "share_stop_preview", { share_refs: [share.share_ref] });
      assert.equal(preview.ok, true, `${channel}: ${preview.reason}`);
      assert.deepEqual(preview.stopping, [first.email]);
      assert.deepEqual(preview.also_ends, []);
      const stopped = await ask(w, "share_stop", { stop_id: preview.stop_id });
      assert.equal(stopped.ok, true, `${channel}: ${stopped.reason}`);
      assert.deepEqual(stopped.ended, [first.email]);
      assert.equal(stopped.offer_change, true, `${channel}: a new password is offered`);
      assert.match(stopped.edit_ref ?? "", /^[0-9a-f]{32}$/, `${channel}: with the edit form's reference`);
      // The edit form opens with that reference, with the password field empty (the stored one is never sent).
      const form = await w.ui.body("item_edit_open", { ref: stopped.edit_ref });
      assert.equal(form.ok, true, `${channel}: ${form.reason}`);
      assert.equal(form.has_password, true);
      await w.ui.close();
      // A's web vault drops the item.
      const aVault = await vaultOf(await browser.newContext(), first);
      for (let n = 0; n < 60; n += 1) {
        await goTo(aVault, "/items");
        await sleep(1_000);
        if ((await aVault.locator('[data-role="list"]', { hasText: item.name }).count()) === 0) break;
      }
      assert.equal(await aVault.locator('[data-role="list"]', { hasText: item.name }).count(), 0, `${channel}: A no longer has the item`);
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

test("sharing_offline_in_the_extension_says_so", async () => {
  for (const channel of channels()) {
    const { w } = await worldOfC(channel);
    try {
      await setOffline(w.session, true);
      await w.ui.open();
      const reply = await w.session.waitFor(async () => {
        const got = await ask(w, "sharing_lookup", { email: `nobody-${randomBytes(3).toString("hex")}@example.test` });
        return got.ok === false ? got : null;
      }, SLOW, "a refusal");
      assert.equal(reply.reason, "offline", channel);
      assert.deepEqual(await ask(w, "share_outgoing", {}), { ok: false, reason: "offline" });
    } finally {
      await w.ui.close().catch(() => {});
      await setOffline(w.session, false).catch(() => {});
      await w.quit();
    }
  }
});

test("no_reply_carries_key_material", async () => {
  const [channel] = channels();
  const { first } = await theTwoAccounts(/** @type {any} */ (channel));
  const { account } = await thirdAccount(channel);
  const browser = await chromiumBrowser();
  /** @type {string[]} */
  const canaries = [];
  try {
    for (const who of [first, account]) {
      const page = await vaultOf(await browser.newContext(), who);
      const keys = JSON.parse((await apiGet(page, "/api/sharing/keys/self")).body);
      for (const name of ["sign_public", "seal_public", "self_sig", "keys_wrap"]) if (typeof keys[name] === "string") canaries.push(keys[name]);
    }
  } finally {
    await browser.close().catch(() => {});
  }
  assert.ok(canaries.length >= 6, "the canaries were read");
  assert.ok(replies.length >= 8, `the replies of the flows were kept (${replies.length})`);
  const text = JSON.stringify(replies);
  for (const canary of canaries) assert.equal(text.includes(canary), false, "a reply carries key material");
  for (const name of ["ik_seal", "grant_sig", "keys_wrap", "seed_s", "seed_x", "sign_public", "seal_public", "account_id", "share_id", "item_id"]) {
    assert.equal(text.includes(`"${name}"`), false, name);
  }
  // Positive control.
  assert.ok(JSON.stringify([...replies, { x: canaries[0] }]).includes(canaries[0]));
});

// ------------------------------------------------------------------------------------------------ the pages (L2 task EXT-b)

/** The fourth account (D): made once per stack in the web vault, with its user keys, and its own code at its first keys. */
const FOURTH_FILE = join(tmpdir(), "ferret-ext-e2e-fourth-account.json");

/** The extension's English texts of sharing, as the pages show them. */
const TEXT = Object.freeze({
  ...JSON.parse(readFileSync(new URL("../../src/locales/en/sharing.json", import.meta.url), "utf8")),
  ...JSON.parse(readFileSync(new URL("../../src/locales/en/settings.json", import.meta.url), "utf8")),
});
/** @param {string} key @param {Record<string, string>} [vars] */
const say = (key, vars = {}) => String(TEXT[key]).replace(/\{(\w+)\}/g, (all, name) => vars[name] ?? all);

/** What the leak scans of the cross-client stop saw, for the leak test after it. @type {Map<string, any>} */
const leaks = new Map();

/**
 * D: made once per stack (the web vault makes its keys); `firstCode` is D's own code at its first keys, `firstLookup` the real
 * server's answer to a look-up of D at them (the look-up also lets the stack's lying server see D's first keys, which
 * `older_user_keys` serves later), `rotated` whether D replaced its keys since.
 * @param {string} channel
 */
async function fourthAccount(channel) {
  if (existsSync(FOURTH_FILE)) {
    const kept = JSON.parse(readFileSync(FOURTH_FILE, "utf8"));
    if (typeof kept.firstCode === "string") return kept;
  }
  const { first } = await theTwoAccounts(/** @type {any} */ (channel));
  const { person } = await makeAccount(first, { file: FOURTH_FILE, prefix: "fourth" });
  const browser = await chromiumBrowser();
  try {
    const page = await vaultOf(await browser.newContext(), person);
    const firstCode = await codeOn(page);
    const aPage = await vaultOf(await browser.newContext(), first);
    const firstLookup = await lookupAs(aPage, person.email);
    const kept = { ...person, firstCode, firstLookup, rotated: false };
    writeFileSync(FOURTH_FILE, JSON.stringify(kept));
    return kept;
  } finally {
    await browser.close().catch(() => {});
  }
}

/** The real server's answer to a look-up of `email` by the account of `page` (its body, as sent). @param {any} page @param {string} email */
const lookupAs = (page, email) => page.evaluate(async (/** @type {string} */ wanted) => {
  const response = await fetch("/api/sharing/lookup", {
    method: "POST", headers: { "Ferret-Protocol": "1", "Content-Type": "application/json", Accept: "application/json" }, cache: "no-store", body: JSON.stringify({ email: wanted }),
  });
  if (!response.ok) throw new Error(`lookup ${response.status}`);
  return response.text();
}, email);

/** The add-on's options page, on its Sharing page, in a tab of its own. @param {any} w */
async function sharingPage(w) {
  const handle = await w.session.newTab();
  await w.session.switchTo(handle);
  await w.session.navigate(SETTINGS_URL);
  await w.page.ready();
  await w.page.click('[data-role="settings-row-sharing"]');
  await w.page.waitVisible('[data-role="sharing-own-code"]', SLOW);
  return {
    handle,
    close: async () => {
      await w.session.switchTo(handle);
      await w.session.closeTab().catch(() => {});
      await w.session.switchTo(w.pageTab);
    },
  };
}

/** An attribute of the first element of `css` in the selected tab. @param {any} w @param {string} css @param {string} name */
const attr = (w, css, name) => w.session.content((/** @type {string} */ s, /** @type {string} */ n) => document.querySelector(s)?.getAttribute(n) ?? null, css, name);

/** Empties a field and types `text` into it with real keys. @param {any} w @param {string} css @param {string} text */
async function typeInto(w, css, text) {
  await w.session.content((/** @type {string} */ s) => {
    const input = /** @type {HTMLInputElement} */ (document.querySelector(s));
    input.value = "";
  }, css);
  await w.page.type(css, text);
}

/** "Add contact" on the Sharing page: the e-mail, then "Look up". @param {any} w @param {string} email */
async function addContact(w, email) {
  await typeInto(w, '[data-role="add-email"]', email);
  await w.page.click('[data-role="add-lookup"]');
}

/** The light or the dark theme for the pages (the content's colour scheme). @param {any} w @param {"light" | "dark"} theme */
const theme = (w, theme) => w.session.chrome((/** @type {number} */ value) => {
  /** @type {any} */ (globalThis).Services.prefs.setIntPref("layout.css.prefers-color-scheme.content-override", value);
}, theme === "dark" ? 0 : 1);

/** A screenshot in both themes. @param {any} w @param {string} channel @param {string} name */
async function shots(w, channel, name) {
  for (const which of /** @type {const} */ (["light", "dark"])) {
    await theme(w, which);
    await sleep(300);
    await w.session.screenshot(shotPath(channel, `73-${name}-${which}`));
  }
  await theme(w, "light");
}

/**
 * In D's web vault: the item named `name` in the list, after a confirmation of `sharer` on the Sharing page when the share
 * waits for one. @param {any} page @param {string} sharer @param {string} name
 */
async function confirmAndSee(page, sharer, name) {
  const until = Date.now() + SLOW;
  while (Date.now() < until) {
    await goTo(page, "/items");
    await sleep(1_000);
    if ((await page.locator('[data-role="list"]', { hasText: name }).count()) > 0) return;
    await goTo(page, "/sharing");
    await sleep(1_000);
    const confirm = page.locator('[data-role="waiting-share"]', { hasText: sharer }).locator('[data-role="waiting-confirm"]');
    if ((await confirm.count()) > 0) {
      await confirm.first().click();
      await page.locator('[data-role="compare-step"] [data-role="compare-match"]').click({ timeout: 20_000 });
      await page.locator('[data-role="sharing-message"]', { hasText: `${sharer} is confirmed.` }).waitFor({ timeout: 30_000 });
    }
  }
  assert.fail(`${name} did not arrive in the web vault`);
}

/** Waits until the web vault of `page` no longer lists `name`. @param {any} page @param {string} name @param {string} what */
async function gone(page, name, what) {
  for (let n = 0; n < 60; n += 1) {
    await goTo(page, "/items");
    await sleep(1_000);
    if ((await page.locator('[data-role="list"]', { hasText: name }).count()) === 0) return;
  }
  assert.fail(`${what}: the item is still listed`);
}

/** The popup in a window of its own, on the item's view of `name`, with the share dialog open. @param {any} w @param {string} name */
async function shareDialogOf(w, name) {
  const popup = await openPopup(w);
  await showItem(w, name);
  await w.page.waitVisible('[data-role="item-share"]', SLOW);
  await w.page.click('[data-role="item-share"]');
  await w.page.waitVisible('[data-role="share-dialog"] [data-role="share-everything"]', SLOW);
  return popup;
}

/** In the open share dialog: "Share" on the contact `email`, then "Share" once more. @param {any} w @param {string} email */
async function shareWith(w, email) {
  await w.session.waitFor(() => w.session.content((/** @type {string} */ tail) => {
    const button = [...document.querySelectorAll('[data-role="contact-share"]')].find((b) => (b.getAttribute("aria-label") ?? "").endsWith(tail));
    if (!button) return false;
    button.setAttribute("data-e2e-share", "1");
    return true;
  }, ` with ${email}`), SLOW, `"Share" for ${email}`);
  await w.page.click('[data-e2e-share="1"]');
  await w.page.waitVisible('[data-role="share-confirm"]', 20_000);
  await w.page.click('[data-role="share-confirm"]');
  await w.session.waitFor(async () => (await w.page.text('[data-role="share-status"]')).includes(`is shared with ${email}.`), SLOW, `the share with ${email}`);
}

test("the_extension_and_the_web_vault_show_the_same_codes_for_both", async () => {
  for (const channel of channels()) {
    const d = await fourthAccount(channel);
    const { w, account, own } = await worldOfC(channel);
    const browser = await chromiumBrowser();
    try {
      const dVault = await vaultOf(await browser.newContext(), d);
      const codeD = await codeOn(dVault);
      const page = await sharingPage(w);
      // The extension's own code is C's code in C's web vault (spec 73's first test), and the page shows it.
      assert.equal(await attr(w, '[data-role="sharing-own-code"]', "data-code"), own);
      await shots(w, channel, "sharing-page");
      await addContact(w, d.email);
      await w.page.waitVisible('[data-role="compare-step"]', SLOW);
      // The comparison: D's code as the extension's core computed it is D's own code in D's web vault, and C's own code.
      assert.equal(await attr(w, '[data-role="compare-theirs"]', "data-code"), codeD, `${channel}: the extension and D's web vault show the same code for D`);
      assert.equal(await attr(w, '[data-role="compare-own"]', "data-code"), own);
      // Neither answer has the focus when the step opens: the step's heading has.
      assert.equal(await w.session.content(() => document.activeElement?.getAttribute("data-role") ?? ""), "compare-heading");
      await shots(w, channel, "compare-step");
      await w.page.click('[data-role="compare-match"]');
      await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === `${d.email} is confirmed.`, 30_000, "the confirmation");
      // The message comes first; the list is read again right after it.
      const row = await w.session.waitFor(() => w.session.content((/** @type {string} */ email) => {
        const li = [...document.querySelectorAll('[data-role="sharing-contact"]')].find((n) => n.textContent?.includes(email));
        return li ? { state: li.getAttribute("data-state"), code: li.querySelector('[data-role="sharing-contact-code"]')?.getAttribute("data-code") } : null;
      }, d.email), 30_000, "the contact in the list");
      assert.deepEqual(row, { state: "here", code: codeD });
      await page.close();
      // C shares the item from the popup's dialog.
      const name = /** @type {string} */ (w.named.host);
      const popup = await shareDialogOf(w, name);
      try {
        assert.equal(await w.page.text('[data-role="share-everything"]'), say("sharing.dialog.everything"));
        await shots(w, channel, "share-dialog");
        await shareWith(w, d.email);
        await shots(w, channel, "share-dialog-shared");
      } finally {
        await popup.close();
      }
      // D confirms C in the web vault (both directions compared) and sees the item.
      await confirmAndSee(dVault, account.email, name);
      shared.set(`${channel} d`, { name });
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

test("not_matching_in_the_extension_adds_no_contact_and_sharing_is_refused", async () => {
  for (const channel of channels()) {
    const { second } = await theTwoAccounts(channel);
    // The second account has user keys (it opened its vault in the protocol test above, or does so now).
    const browser = await chromiumBrowser();
    try {
      await codeOn(await vaultOf(await browser.newContext(), second));
    } finally {
      await browser.close().catch(() => {});
    }
    const { w } = await worldOfC(channel);
    try {
      const page = await sharingPage(w);
      const known = await w.session.content((/** @type {string} */ email) => document.body.textContent?.includes(email) ?? false, second.email);
      if (!known) {
        await addContact(w, second.email);
        await w.page.waitVisible('[data-role="compare-step"]', SLOW);
        await w.page.click('[data-role="compare-no-match"]');
        await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === say("sharing.compare.not_confirmed"), 20_000, "the answer");
        const contacts = await w.session.content(() => [...document.querySelectorAll('[data-role="sharing-contact-email"]')].map((n) => n.textContent));
        assert.equal(contacts.includes(second.email), false, `${channel}: no contact added`);
      }
      // Without the server: the page says sharing needs a connection.
      await setOffline(w.session, true);
      try {
        const offline = say("sharing.error.offline");
        await w.session.waitFor(async () => {
          await addContact(w, `nobody-${randomBytes(3).toString("hex")}@example.test`);
          await sleep(500);
          return (await w.page.text('[data-role="sharing-error"]')) === offline;
        }, SLOW, "the offline refusal on the page");
        assert.equal(await w.page.visible('[data-role="compare-step"]'), false);
      } finally {
        await setOffline(w.session, false);
      }
      await page.close();
      // The dialog offers no "Share" for the second account; a comparison in it that does not match stores nothing either.
      const name = /** @type {string} */ (w.named.host);
      const popup = await shareDialogOf(w, name);
      try {
        const offered = await w.session.content((/** @type {string} */ email) => [...document.querySelectorAll('[data-role="contact-share"]')].some((b) => (b.getAttribute("aria-label") ?? "").includes(email)), second.email);
        assert.equal(offered, known, `${channel}: Share is offered only for a confirmed contact`);
        if (!known) {
          await typeInto(w, '[data-role="share-email"]', second.email);
          await w.page.click('[data-role="share-lookup"]');
          await w.page.waitVisible('[data-role="share-dialog"] [data-role="compare-step"]', SLOW);
          await w.page.click('[data-role="compare-no-match"]');
          await w.session.waitFor(async () => (await w.page.text('[data-role="share-status"]')) === say("sharing.compare.not_confirmed"), 20_000, "the answer");
          const after = await w.session.content((/** @type {string} */ email) => [...document.querySelectorAll('[data-role="contact-share"]')].some((b) => (b.getAttribute("aria-label") ?? "").includes(email)), second.email);
          assert.equal(after, false, `${channel}: still no Share`);
        }
      } finally {
        await popup.close();
      }
    } finally {
      await w.quit();
    }
  }
});

/** D's row on the Sharing page (its state and code), or null. @param {any} w @param {string} email */
const contactRow = (w, email) => w.session.content((/** @type {string} */ wanted) => {
  const li = [...document.querySelectorAll('[data-role="sharing-contact"]')].find((n) => n.textContent?.includes(wanted));
  return li ? { state: li.getAttribute("data-state"), code: li.querySelector('[data-role="sharing-contact-code"]')?.getAttribute("data-code") ?? null } : null;
}, email);

test("a_swapped_key_shows_another_code_in_the_extension_too", async () => {
  for (const channel of channels()) {
    const d = await fourthAccount(channel);
    const browser = await chromiumBrowser();
    let codeD = "";
    try {
      codeD = await codeOn(await vaultOf(await browser.newContext(), d));
    } finally {
      await browser.close().catch(() => {});
    }
    const { w } = await worldOfC(channel);
    try {
      const page = await sharingPage(w);
      // C confirmed D in the first test of the pages: D is listed with D's own code.
      const before = await w.session.waitFor(() => contactRow(w, d.email), 30_000, "D in C's contacts");
      assert.equal(before.code, codeD);
      // The server shows keys it made for D, at a higher generation (as after a rotation): the comparison shows a code D
      // does not have.
      const lied = await lieCounts();
      await evil("swap_user_keys", { email: d.email, bump: 1 });
      try {
        await addContact(w, d.email);
        await w.page.waitVisible('[data-role="compare-step"]', SLOW);
        const shown = await attr(w, '[data-role="compare-theirs"]', "data-code");
        assert.match(String(shown), /^[0-9]{5}( [0-9]{5}){5}$/);
        assert.notEqual(shown, codeD, `${channel}: the code of the keys the server made is not D's`);
        await shots(w, channel, "swapped-key-compare");
        // "They don't match": nothing is stored; D keeps the confirmed keys and their code.
        await w.page.click('[data-role="compare-no-match"]');
        await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === say("sharing.compare.not_confirmed"), 20_000, "the answer");
        const after = await w.session.waitFor(() => contactRow(w, d.email), 30_000, "D in C's contacts");
        assert.equal(after.code, codeD, `${channel}: the confirmed code stays`);
        await assertLied(lied, "swap_user_keys", channel);
      } finally {
        await evil("honest");
      }
      await page.close();
    } finally {
      await w.quit();
    }
  }
});

/**
 * Which of `needles` the extension's own storage holds as readable text: every IndexedDB database and store, storage.local and
 * storage.session, read in an extension page. `control` says whether `known` (stored in the clear: the server's host) was found.
 * @param {any} session @param {string[]} needles @param {string} known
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
      const db = /** @type {IDBDatabase} */ (await new Promise((resolve, reject) => {
        const open = indexedDB.open(/** @type {string} */ (info.name));
        open.onerror = () => reject(open.error);
        open.onsuccess = () => resolve(open.result);
      }));
      for (const store of db.objectStoreNames) {
        stores.push(`${info.name}/${store}`);
        walk(await new Promise((resolve, reject) => {
          const request = db.transaction([store], "readonly").objectStore(store).getAll();
          request.onerror = () => reject(request.error);
          request.onsuccess = () => resolve(request.result);
        }));
      }
      db.close();
    }
    walk(await browser.storage.local.get(null));
    walk(await browser.storage.session.get(null));
    const all = texts.join(" | ");
    return { found: wanted.filter((needle) => all.includes(needle)), control: all.includes(control), stores };
  }, needles, known);
}

test("a_share_made_in_the_extension_stops_in_the_web_vault_and_the_other_way", async () => {
  for (const channel of channels()) {
    const d = await fourthAccount(channel);
    const { w, account } = await worldOfC(channel, CONSOLE_PREFS);
    const name = /** @type {string} */ (w.named.host);
    const password = /** @type {string} */ (w.passwords.host);
    const needles = [password];
    const browser = await chromiumBrowser();
    try {
      // Every message of the background, every request of the browser and every console line is watched from here on.
      await w.fromBridge(() => watchMessages(w.session, needles));
      await watchNetwork(w.session, needles, []);
      const dVault = await vaultOf(await browser.newContext(), d);
      const cVault = await vaultOf(await browser.newContext(), account);
      // 1. A share made in the popup is stopped in C's web vault.
      const popup = await shareDialogOf(w, name);
      try {
        await shareWith(w, d.email);
      } finally {
        await popup.close();
      }
      await confirmAndSee(dVault, account.email, name);
      await goTo(cVault, "/sharing");
      // (C shares more than one item with D in this stack: the row of this item.)
      const row = cVault.locator('[data-role="outgoing-item"]', { hasText: name }).locator('[data-role="outgoing-share"]', { hasText: d.email });
      await row.first().waitFor({ timeout: SLOW });
      await row.first().locator('[data-role="outgoing-stop"]').click();
      await cVault.locator('[data-role="dialog-confirm"]').click({ timeout: 20_000 });
      await cVault.locator('[data-role="stop-done"]').waitFor({ timeout: SLOW });
      await gone(dVault, name, `${channel}: stopped in the web vault`);
      // The extension's pages follow: the dialog no longer lists D among the people it is shared with.
      const again = await shareDialogOf(w, name);
      try {
        await w.session.waitFor(() => w.session.content((/** @type {string} */ email) => ![...document.querySelectorAll('[data-role="recipient"]')].some((r) => r.textContent?.includes(email)), d.email), SLOW, "the stop in the dialog");
      } finally {
        await again.close();
      }
      // 2. A share made in C's web vault is stopped in the popup's dialog.
      await goTo(cVault, "/items");
      await cVault.locator('[data-role="search"]').fill(name);
      await cVault.locator('[data-role="item"]', { hasText: name }).locator('[data-role="item-link"]').first().click();
      await cVault.locator('[data-role="share"]').click();
      const webDialog = cVault.locator('[data-role="share-dialog"]');
      await webDialog.locator('[data-role="share-email"]').fill(d.email);
      await webDialog.locator('[data-role="share-next"]').click();
      await webDialog.locator('[data-role="share-confirm"]').click({ timeout: 30_000 });
      await webDialog.locator('[data-role="share-done"]').waitFor({ timeout: 30_000 });
      await confirmAndSee(dVault, account.email, name);
      const last = await shareDialogOf(w, name);
      try {
        await w.session.waitFor(() => w.session.content((/** @type {string} */ email) => [...document.querySelectorAll('[data-role="recipient"]')].some((r) => r.textContent?.includes(email)), d.email), SLOW, "the web vault's share in the dialog");
        await w.page.click('[data-role="recipient-stop"]');
        await w.page.waitVisible('[data-role="stop-dialog"] [data-role="stop-confirm"]', SLOW);
        assert.equal(await w.session.content(() => document.activeElement?.getAttribute("data-role") ?? ""), "dialog-title", `${channel}: the question has the focus, not "Stop sharing"`);
        await shots(w, channel, "stop-dialog");
        await w.page.click('[data-role="stop-confirm"]');
        await w.page.waitVisible('[data-role="stop-change-password"]', SLOW);
        assert.equal(await w.page.text('[data-role="stop-done"]'), say("sharing.stop.done", { email: d.email }));
        await shots(w, channel, "stop-done");
        await w.page.click('[data-role="stop-change-password"]');
        // The edit form of the item, with a new generated password: never the stored one.
        await w.page.waitVisible('[data-role="edit-form"]', SLOW);
        const generated = await w.session.waitFor(async () => {
          const value = await w.session.content(() => /** @type {HTMLInputElement | null} */ (document.querySelector('[data-role="edit-password"]'))?.value ?? "");
          return value.length >= 12 ? value : null;
        }, 20_000, "the generated password");
        assert.notEqual(generated, password, `${channel}: the field holds a new password, not the stored one`);
        await shots(w, channel, "change-password-form");
        await w.page.click('[data-role="edit-cancel"]').catch(() => {});
      } finally {
        await last.close();
      }
      await gone(dVault, name, `${channel}: stopped in the extension`);

      // The scans, each with its control (asserted by the leak test after this one).
      const messages = await w.fromBridge(() => messageFindings(w.session));
      const network = await networkFindings(w.session);
      await w.session.switchTo(w.pageTab);
      await w.session.content(() => {
        const script = document.createElement("script");
        script.textContent = 'console.log("ferret-leak-control")';
        document.head.append(script);
      }).catch(() => {});
      await sleep(1000);
      const consoleSeen = await consoleFindings(w.session, needles);
      const stored = await w.fromBridge(() => storedText(w.session, needles, VAULT_HOST));
      leaks.set(channel, { messages, network, consoleSeen, stored });
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

test("leak_tap_finds_no_item_password_after_the_sharing_flows", () => {
  for (const channel of channels()) {
    const seen = leaks.get(channel);
    assert.ok(seen, `${channel}: the cross-client stop ran first`);
    const { messages, network, consoleSeen, stored } = seen;
    // The controls: each scan saw what it reads.
    assert.ok(messages.portMessages > 0, `${channel}: the message watch saw no port message`);
    assert.deepEqual(messages.controls, { runtime: true, port: true }, `${channel}: the message watch did not find its own controls`);
    assert.ok(network.requests > 0, `${channel}: the network watch saw no request`);
    assert.ok(consoleSeen.control, `${channel}: the console scan did not find its own control line`);
    assert.ok(stored.control, `${channel}: the storage scan sees what is stored (${stored.stores.join(", ")})`);
    // The item's password: in no message of the background, no request, no console line, no storage of the extension.
    assert.deepEqual(messages.hits, [], `${channel}: a message holds the password`);
    assert.deepEqual(network.hits, [], `${channel}: a request holds the password`);
    assert.deepEqual(consoleSeen.hits, [], `${channel}: the console holds the password`);
    assert.deepEqual(stored.found, [], `${channel}: the extension's storage holds the password`);
  }
});

/**
 * Switches the stack's lying server to a mode (web/test/e2e-stack/evil/sharing.mjs for the modes about sharing).
 * @param {string} mode @param {Record<string, unknown>} [params]
 */
async function evil(mode, params = {}) {
  const base = process.env.FERRET_E2E_EVIL_URL ?? "";
  assert.ok(base, "FERRET_E2E_EVIL_URL is not set (run the specs in the e2e mode of the Firefox runner)");
  const response = await fetch(`${base}/mode`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ...params, mode }) });
  assert.equal(response.ok, true, `the lying server answered ${response.status} for ${mode}: ${await response.text()}`);
}

/** How many answers each mode of the lying server reshaped, and could not tell its lie in. */
async function lieCounts() {
  const response = await fetch(`${process.env.FERRET_E2E_EVIL_URL ?? ""}/recorded`);
  const body = await response.json();
  return { reshaped: /** @type {Record<string, number>} */ (body.reshaped ?? {}), unserved: /** @type {Record<string, number>} */ (body.unserved ?? {}) };
}

/**
 * The lie `mode` was told since `before`: at least one answer reshaped, none left untold. Without it a test whose lie never
 * reached the extension would pass on the honest state alone.
 * @param {Awaited<ReturnType<typeof lieCounts>>} before @param {string} mode @param {string} channel
 */
async function assertLied(before, mode, channel) {
  const after = await lieCounts();
  assert.ok((after.reshaped[mode] ?? 0) > (before.reshaped[mode] ?? 0), `${channel}: the lying server told its ${mode} lie`);
  assert.equal(after.unserved[mode] ?? 0, before.unserved[mode] ?? 0, `${channel}: ${mode} never failed to tell its lie`);
}

/** Marks the Remove button of `email`'s row on the Sharing page and clicks it. @param {any} w @param {string} email */
async function removeContactOf(w, email) {
  await w.session.content((/** @type {string} */ wanted) => {
    const li = [...document.querySelectorAll('[data-role="sharing-contact"]')].find((n) => n.textContent?.includes(wanted));
    li?.querySelector('[data-role="contact-remove"]')?.setAttribute("data-e2e-remove", "1");
  }, email);
  await w.page.click('[data-e2e-remove="1"]');
}

test("remove_and_compare_again_after_older_keys", async () => {
  for (const channel of channels()) {
    const d = await fourthAccount(channel);
    const browser = await chromiumBrowser();
    try {
      // D replaces the sharing keys in the web vault (once per stack): a second generation, another code.
      const dVault = await vaultOf(await browser.newContext(), d);
      if (!d.rotated) {
        await goTo(dVault, "/sharing");
        await dVault.locator('[data-role="rotate-keys"]').click();
        await dVault.locator('[data-role="dialog-confirm"]').click();
        await dVault.locator('[data-role="sharing-message"]', { hasText: "Your sharing keys were replaced" }).waitFor({ timeout: SLOW });
        writeFileSync(FOURTH_FILE, JSON.stringify({ ...d, rotated: true }));
      }
      const secondCode = await codeOn(dVault);
      assert.notEqual(secondCode, d.firstCode);
      const { w } = await worldOfC(channel);
      try {
        const page = await sharingPage(w);
        // C confirms D's new keys.
        await addContact(w, d.email);
        await w.page.waitVisible('[data-role="compare-step"]', SLOW);
        assert.equal(await attr(w, '[data-role="compare-theirs"]', "data-code"), secondCode);
        await w.page.click('[data-role="compare-match"]');
        await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === `${d.email} is confirmed.`, 30_000, "the confirmation of the new keys");
        // The server now shows D's first keys (as after a restore of D's account that only C sees): the lying server serves
        // the oldest keys of D it saw. Refused, never offered for a comparison, with the way out.
        const lied = await lieCounts();
        await evil("older_user_keys", { email: d.email });
        try {
          await addContact(w, d.email);
          await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-error"]')) === say("sharing.error.contact_key_older", { email: d.email }), SLOW, "the refusal of older keys");
          assert.equal(await w.page.visible('[data-role="compare-step"]'), false, `${channel}: older keys are never offered for a comparison`);
          // The refusal offers "Remove on this device", with the way back after a restore.
          await w.page.waitVisible('[data-role="contact-forget"]', 20_000);
          assert.ok((await w.page.text('[data-role="contact-forget"]')).includes(say("sharing.contacts.forget_here", { email: d.email })));
          await shots(w, channel, "older-keys-refused");
          await assertLied(lied, "older_user_keys", channel);
          // "Remove on this device": asked first, with the restore explained; then the comparison of all 30 digits takes the first keys.
          await w.page.click('[data-role="contact-forget-here"]');
          await w.page.waitVisible('[data-role="confirm-dialog"]', 20_000);
          assert.ok((await w.page.text('[data-role="confirm-dialog"]')).includes(say("sharing.contacts.forget_here", { email: d.email })));
          await shots(w, channel, "remove-contact");
          await w.page.click('[data-role="confirm-yes"]');
          await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === say("sharing.contacts.forget_here_done", { email: d.email }), 30_000, "the removal");
          await addContact(w, d.email);
          await w.page.waitVisible('[data-role="compare-step"]', SLOW);
          assert.equal(await attr(w, '[data-role="compare-theirs"]', "data-code"), d.firstCode, `${channel}: the comparison shows the code of D's first keys`);
          await w.page.click('[data-role="compare-match"]');
          await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === `${d.email} is confirmed.`, 30_000, "the confirmation of the first keys");
          const row = await w.session.waitFor(() => contactRow(w, d.email), 30_000, "the contact in the list");
          assert.equal(row.code, d.firstCode);
        } finally {
          await evil("honest");
        }
        await page.close();
      } finally {
        await w.quit();
      }
    } finally {
      await browser.close().catch(() => {});
    }
  }
});

test("a_rolled_back_contact_book_never_confirms_again_in_the_extension", async () => {
  for (const channel of channels()) {
    const d = await fourthAccount(channel);
    const { w, account } = await worldOfC(channel);
    try {
      // The revision of C's book now, in which D is confirmed (the test before confirmed D's first keys).
      const browser = await chromiumBrowser();
      let before = 0;
      try {
        const cVault = await vaultOf(await browser.newContext(), account);
        before = JSON.parse((await apiGet(cVault, "/api/sharing/contacts")).body).rev;
      } finally {
        await browser.close().catch(() => {});
      }
      assert.ok(Number.isSafeInteger(before) && before >= 1, `${channel}: C has a book`);
      const page = await sharingPage(w);
      await w.session.waitFor(() => contactRow(w, d.email), 30_000, "D in C's contacts");
      // From now on the server answers C's book with that revision. C removes D: the book C wrote is newer than the one the
      // server shows, so the extension refuses it, and D is not confirmed again by it.
      const lied = await lieCounts();
      await evil("rollback_contacts", { rev: before });
      try {
        await removeContactOf(w, d.email);
        await w.page.waitVisible('[data-role="confirm-dialog"]', 20_000);
        await w.page.click('[data-role="confirm-yes"]');
        await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === `${d.email} was removed from your contacts.`, 30_000, "the removal");
        await page.close();
        // The page read again (the extension read the book after the removal, and got the older one): D stays removed.
        for (let n = 0; n < 3; n += 1) {
          const again = await sharingPage(w);
          await sleep(2_000);
          assert.equal(await contactRow(w, d.email), null, `${channel}: the older book does not confirm D again`);
          await again.close();
        }
        // The extension was shown the older book and refused it, so D's absence is the refusal's doing (the Sharing page says so with
        // its `book_older` note, tested in shareFlow.test.mjs and sharingView).
        await assertLied(lied, "rollback_contacts", channel);
      } finally {
        await evil("honest");
      }
    } finally {
      await w.quit();
    }
  }
});

test("replace_my_sharing_keys_in_the_extension_and_the_contact_compares_again", async () => {
  for (const channel of channels()) {
    const d = await fourthAccount(channel);
    const { w, account, own } = await worldOfC(channel);
    const browser = await chromiumBrowser();
    try {
      const dVault = await vaultOf(await browser.newContext(), d);
      const codeD = await codeOn(dVault);
      const name = /** @type {string} */ (w.named.host);
      // C has D confirmed (the test before removed D: compare again when needed) and shares the item with D, who sees it.
      const page = await sharingPage(w);
      if ((await contactRow(w, d.email)) === null) {
        await addContact(w, d.email);
        await w.page.waitVisible('[data-role="compare-step"]', SLOW);
        assert.equal(await attr(w, '[data-role="compare-theirs"]', "data-code"), codeD);
        await w.page.click('[data-role="compare-match"]');
        await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')) === `${d.email} is confirmed.`, 30_000, "the confirmation of D");
      }
      await page.close();
      const popup = await shareDialogOf(w, name);
      try {
        await shareWith(w, d.email);
      } finally {
        await popup.close();
      }
      await confirmAndSee(dVault, account.email, name);

      // C replaces the sharing keys on the extension's Sharing page: asked first, then a new own code.
      const again = await sharingPage(w);
      await w.page.click('[data-role="rotate-keys"]');
      await w.page.waitVisible('[data-role="confirm-dialog"]', 20_000);
      await shots(w, channel, "rotate-dialog");
      await w.page.click('[data-role="confirm-yes"]');
      await w.session.waitFor(async () => (await w.page.text('[data-role="sharing-message"]')).startsWith(say("sharing.rotate.done")), SLOW, "the rotation");
      const newCode = await w.session.waitFor(async () => {
        const code = await attr(w, '[data-role="sharing-own-code"]', "data-code");
        return code && code !== own ? code : null;
      }, SLOW, "the new own code");
      await again.close();

      // D's web vault: C's key changed, so C's share waits for a new comparison, which shows C's new code.
      let compared = false;
      const until = Date.now() + SLOW;
      while (!compared && Date.now() < until) {
        await goTo(dVault, "/sharing");
        await sleep(1_500);
        const waiting = dVault.locator('[data-role="waiting-share"]', { hasText: account.email }).locator('[data-role="waiting-confirm"]');
        if ((await waiting.count()) === 0) continue;
        await waiting.first().click();
        const theirs = dVault.locator('[data-role="compare-step"] [data-role="compare-theirs"]');
        await theirs.waitFor({ timeout: 20_000 });
        assert.equal(await theirs.getAttribute("data-code"), newCode, `${channel}: D compares C's new code`);
        await dVault.locator('[data-role="compare-step"] [data-role="compare-match"]').click();
        await dVault.locator('[data-role="sharing-message"]', { hasText: `${account.email} is confirmed.` }).waitFor({ timeout: 30_000 });
        compared = true;
      }
      assert.ok(compared, `${channel}: D was asked to compare C's new code`);
      // The share still opens: the item was re-keyed and signed with C's new keys.
      await confirmAndSee(dVault, account.email, name);
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});
