// Items another account shares with the user, in the extension, against the end-to-end stack (L2 task 10; spec Fase 1 § 8.9):
// the first account of the stack (A) shares an item from the web vault (Chromium, through the stack's browser server) with
// the second (B), who uses the extension in a Firefox profile of her own.
//
// - the_recipient_fills_password_and_totp_from_a_shared_item: A makes a login with a one-time code for the test site and
//   shares it; B confirms A in her web vault; the extension offers the item on the site's sign-in page marked "Shared by
//   <A>", fills the user name and the password, and fills the one-time code (the RFC 6238 code of A's secret) on the code page.
// - offline_with_pin_the_shared_item_still_fills: with a PIN set, locked and with the server out of reach (the test site still
//   loads), the PIN opens the vault, the user keys open from the device's kept copy, and the kept share fills.
// - a_made_up_share_or_a_forged_row_never_fills: the stack's lying server adds a share it made up to B's inbox, from A with A's
//   real keys (`inject_share`): the extension offers nothing new on the site and fills only the real item. Then A changes the
//   password while the server flips a byte of the real share's new row signature (`forge_row`): the row is refused, and the
//   last version that checked out still fills, with the old password; honest again, the new one fills. Each lie is checked
//   to have been told.
// - a_stopped_share_disappears_from_the_popup_and_storage: A stops the share; the extension's popup no longer offers it and
//   the extension's IndexedDB store `shared` no longer holds it.
// - both_people_sign_in_with_the_same_passkey (needs the passkey fixture: `--passkey-rp`): A makes a passkey at the fixture's
//   relying party with Ferret and signs in with it (with PRF), shares its item, and B's profile (another virtual authenticator)
//   signs in at the same relying party with it through Ferret's window, with the same PRF output.
//
// Screenshots of the popup with the shared item are left as in the other specs.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, test } from "node:test";
import { SLOW, paceRoom } from "./e2e.mjs";
import { POPUP_TEXT, shotPath, world } from "./adversary.mjs";
import { TEST_ADDON_ID, channels, stopFixtures } from "./harness.mjs";
import { launchMatrixBrowser, pressInChooser, turnOnFerret } from "./passkeyMatrix.mjs";
import { coreOp } from "./passkeyDrive.mjs";
import { chromiumBrowser, makeLogin, sleep, theTwoAccounts, vaultOf } from "./secondAccount.mjs";
import { base32, recentCodes } from "./totp.mjs";
import { ask, setPin } from "./unlock.mjs";

after(() => stopFixtures());

/** What test 1 of a channel made: the item A shares, its secret values, and where it fills. @type {Map<string, { id: string, name: string, username: string, password: string, secret: string }>} */
const made = new Map();

/** Goes to a screen of the open web vault without loading the page again. @param {any} page @param {string} path */
const goTo = (page, path) => page.evaluate((/** @type {string} */ hash) => {
  window.location.hash = hash;
}, `#${path}`);

/** A's item page in her web vault. @param {any} page @param {string} id */
async function openItem(page, id) {
  await goTo(page, `/items/${id}`);
  await page.locator('[data-role="item"] h1').waitFor({ timeout: 30_000 });
}

/**
 * A shares the item with `email` from its page: the e-mail, the comparison of the codes when the vault asks for it, and the
 * share. @param {any} page @param {string} id @param {string} email
 */
async function shareWith(page, id, email) {
  await openItem(page, id);
  await page.locator('[data-role="share"]').click({ timeout: 60_000 });
  const dialog = page.locator('[data-role="share-dialog"]');
  await dialog.locator('[data-role="share-email"]').fill(email);
  await dialog.locator('[data-role="share-next"]').click();
  const match = dialog.locator('[data-role="compare-match"]');
  const confirm = dialog.locator('[data-role="share-confirm"]');
  await match.or(confirm).first().waitFor({ timeout: 30_000 });
  if (await match.isVisible()) await match.click();
  await confirm.click({ timeout: 30_000 });
  await dialog.locator('[data-role="share-done"]').waitFor({ timeout: 30_000 });
  await dialog.locator('[data-role="share-done-close"]').click();
  await page.locator('[data-role="recipient"]', { hasText: email }).waitFor({ timeout: 30_000 });
}

/** B confirms A on her Sharing page, when a share from A waits there for it. @param {any} page @param {string} email */
async function confirmSender(page, email) {
  await goTo(page, "/sharing");
  await page.locator('[data-role="own-code"][data-code]').waitFor({ timeout: 60_000 });
  const waiting = page.locator('[data-role="waiting-share"]', { hasText: email });
  for (let n = 0; n < 15 && (await waiting.count()) === 0; n += 1) await sleep(1_000);
  if ((await waiting.count()) === 0) return; // confirmed before (an earlier channel of this run)
  await waiting.locator('[data-role="waiting-confirm"]').click();
  await page.locator('[data-role="compare-step"] [data-role="compare-match"]').click({ timeout: 20_000 });
  await page.locator('[data-role="sharing-message"]', { hasText: `${email} is confirmed.` }).waitFor({ timeout: 30_000 });
}

/** A changes the item's password (a write, which the server announces to the recipient's stream). @param {any} page @param {string} id @param {string} password */
async function changePassword(page, id, password) {
  await openItem(page, id);
  await page.locator('[data-role="edit"]').click();
  await page.locator('[data-role="password"]').fill(password);
  await page.locator('[data-role="save"]').click();
  await page.locator('[data-role="item"] h1').waitFor({ timeout: 30_000 });
  await page.locator('[data-role="edit-form"]').waitFor({ state: "detached", timeout: 30_000 });
}

/** A adds a one-time code to the item (a write, which the server announces to the recipient's stream). @param {any} page @param {string} id @param {string} secret */
async function addTotp(page, id, secret) {
  await openItem(page, id);
  await page.locator('[data-role="edit"]').click();
  await page.locator('[data-role="totp"]').fill(secret);
  await page.locator('[data-role="save"]').click();
  await page.locator('[data-role="item-card"][data-card="totp"]').waitFor({ timeout: 30_000 });
}

/**
 * The shares the extension's IndexedDB store `shared` holds (their share ids), read from an extension page.
 * @param {any} w the world
 */
const keptShares = (w) => w.fromBridge(() => w.session.content(() => new Promise((resolve, reject) => {
  const open = indexedDB.open("ferret");
  open.onupgradeneeded = () => open.transaction?.abort();
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const db = open.result;
    if (!db.objectStoreNames.contains("shared")) {
      db.close();
      resolve([]);
      return;
    }
    const all = db.transaction(["shared"], "readonly").objectStore("shared").getAll();
    all.onerror = () => reject(all.error);
    all.onsuccess = () => {
      resolve(all.result.map((r) => String(r.shareId)).filter((id) => /^[0-9a-f]{32}$/.test(id)));
      db.close();
    };
  };
})));

/**
 * The popup's candidates for a tab, as the background gives them, with the mark of a shared item, until `wanted` is (or is not)
 * among them. A reference is good only in the UI session that got it: when `wanted` is found, that session stays open for the
 * caller (who closes it with `w.ui.close()`); otherwise every session is closed.
 * @param {any} w @param {number} tabId @param {string} wanted @param {boolean} [present]
 */
async function candidatesUntil(w, tabId, wanted, present = true) {
  return w.session.waitFor(async () => {
    await w.ui.open();
    let keep = false;
    try {
      const reply = await w.ui.body("candidates", { tab_id: tabId });
      const found = reply.handles.find((/** @type {any} */ h) => h.name === wanted) ?? null;
      if (!present) return found === null ? { gone: true } : null;
      keep = found !== null;
      return found;
    } finally {
      if (!keep) await w.ui.close();
    }
  }, SLOW, `${wanted} ${present ? "offered" : "no longer offered"} to tab ${tabId}`);
}

/**
 * Takes the server away from the browser, but not the test site: every request goes to a proxy that nothing listens on,
 * except to the fixture's hosts (unlock.mjs `setOffline` takes every host away).
 * @param {any} session @param {boolean} offline @param {string[]} hosts
 */
async function serverAway(session, offline, hosts) {
  await session.chrome((/** @type {boolean} */ value, /** @type {string} */ except) => {
    const prefs = /** @type {any} */ (globalThis).Services.prefs;
    if (value) {
      prefs.setStringPref("network.proxy.http", "127.0.0.1");
      prefs.setIntPref("network.proxy.http_port", 9);
      prefs.setStringPref("network.proxy.ssl", "127.0.0.1");
      prefs.setIntPref("network.proxy.ssl_port", 9);
      prefs.setStringPref("network.proxy.no_proxies_on", except);
      prefs.setBoolPref("network.proxy.allow_hijacking_localhost", true);
      prefs.setIntPref("network.proxy.type", 1);
    } else {
      prefs.setIntPref("network.proxy.type", 0);
    }
  }, offline, hosts.join(","));
}

test("the_recipient_fills_password_and_totp_from_a_shared_item", async () => {
  for (const channel of channels()) {
    const { first, second } = await theTwoAccounts(channel);
    const w = await world(channel, { entries: {}, account: second });
    const browser = await chromiumBrowser();
    try {
      const host = w.server.hosts[0];
      const tag = randomBytes(4).toString("hex");
      const item = {
        name: `Shared-${channel}-${tag}`, username: `family-${tag}@fixture.example`, password: `Shared-pw-${tag}-correct-horse`, secret: base32(randomBytes(20)), id: "",
      };
      // A makes the login and shares it; B confirms A (once per run); A adds the one-time code, a write B's stream hears.
      const aContext = await browser.newContext();
      const aVault = await vaultOf(aContext, first);
      item.id = await makeLogin(aVault, { name: item.name, username: item.username, password: item.password, url: w.server.url(host, "/") });
      await shareWith(aVault, item.id, second.email);
      const bContext = await browser.newContext();
      const bVault = await vaultOf(bContext, second);
      await confirmSender(bVault, first.email);
      await addTotp(aVault, item.id, item.secret);
      made.set(channel, item);
      // The codes each web vault shows, made by the web vault's core.
      const codeOn = async (/** @type {any} */ page) => {
        await goTo(page, "/sharing");
        const code = page.locator('[data-role="own-code"][data-code]');
        await code.waitFor({ timeout: 60_000 });
        return /** @type {string} */ (await code.getAttribute("data-code"));
      };
      const codeA = await codeOn(aVault);
      const codeB = await codeOn(bVault);

      // The sign-in page: the shared item is offered, marked, and fills.
      const loginUrl = w.server.url(host, "/static/login.html");
      const tabId = await w.visit(loginUrl);
      const offered = await candidatesUntil(w, tabId, item.name);
      await w.ui.close();
      assert.equal(offered.shared_by, first.email, `${channel}: the candidate names who shares it`);
      const view = await w.popup(tabId);
      try {
        await w.session.waitFor(() => w.session.content((/** @type {string} */ wanted) => [...document.querySelectorAll('[data-role="suggestion"]')]
          .some((row) => row.querySelector('[data-role="row-name"]')?.textContent?.trim() === wanted && (row.querySelector('[data-role="shared-by"]')?.textContent ?? "").length > 0), item.name), SLOW, "the marked row");
        const mark = await w.session.content((/** @type {string} */ wanted) => [...document.querySelectorAll('[data-role="suggestion"]')]
          .find((row) => row.querySelector('[data-role="row-name"]')?.textContent?.trim() === wanted)?.querySelector('[data-role="shared-by"]')?.textContent ?? "", item.name);
        assert.equal(mark, `Shared by ${first.email}`, channel);
        await view.shot("74-popup-shared-item");
        assert.equal(await view.fill(item.name), POPUP_TEXT["popup.filled"], channel);
      } finally {
        await view.close();
      }
      const value = (/** @type {string} */ id) => w.session.content((/** @type {string} */ field) => /** @type {HTMLInputElement} */ (document.getElementById(field)).value, id);
      assert.equal(await value("username"), item.username, channel);
      assert.equal(await value("password"), item.password, channel);

      // The one-time code: the RFC 6238 code of A's secret, filled into the code page.
      const codeTab = await w.visit(w.server.url(host, "/otp-single-de/"));
      const onCode = await candidatesUntil(w, codeTab, item.name);
      try {
        // The version with the code arrives once A's client has signed it (the server announces the signature too).
        const code = await w.session.waitFor(async () => {
          const reply = await w.ui.body("item_code", { ref: onCode.ref });
          return reply.ok === true ? reply : null;
        }, SLOW, "the one-time code of the shared item");
        assert.ok(recentCodes(item.secret).includes(code.code), `${channel}: the code of the shared secret`);
        const filled = await w.ui.body("fill", { ref: onCode.ref, tab_id: codeTab, only: "totp" });
        assert.deepEqual(filled, { ok: true }, channel);
      } finally {
        await w.ui.close();
      }
      await w.session.switchTo(w.pageTab);
      assert.ok(recentCodes(item.secret).includes(await value("code")), `${channel}: the field got the code`);
      // The extension holds the share in its store, and nothing of it changed there for A.
      assert.ok((await keptShares(w)).length >= 1, `${channel}: the share is kept for offline use`);
      await w.session.screenshot(shotPath(channel, "74-shared-filled"));
      // The extension's Sharing page: its own core makes the same codes from the same keys (the own one and A's in the book).
      await w.ui.open();
      try {
        const codes = await w.session.waitFor(async () => {
          const reply = await w.ui.body("sharing_codes", {});
          return reply.ok === true && reply.own !== null ? reply : null;
        }, SLOW, "the extension's sharing codes");
        assert.equal(codes.own, codeB, `${channel}: the own code is the one B's web vault shows`);
        assert.equal(codes.contacts.find((/** @type {any} */ c) => c.email === first.email)?.sharing_code, codeA, `${channel}: A's code is the one A's web vault shows`);
      } finally {
        await w.ui.close();
      }
      await aContext.close();
      await bContext.close();
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

test("offline_with_pin_the_shared_item_still_fills", async () => {
  for (const channel of channels()) {
    const item = made.get(channel);
    assert.ok(item, "the first test of this file shares the item");
    const { second } = await theTwoAccounts(channel);
    const w = await world(channel, { entries: {}, account: second });
    try {
      const host = w.server.hosts[0];
      const loginUrl = w.server.url(host, "/static/login.html");
      // Online first: the share and the keys reach this device and are kept.
      const tabId = await w.visit(loginUrl);
      await candidatesUntil(w, tabId, item.name);
      await w.ui.close();
      // A PIN, a lock, and no server.
      await w.fromBridge(() => setPin(w.session, second, "482915"));
      await w.fromBridge(() => ask(w.session, "lock", {}));
      await serverAway(w.session, true, w.server.hosts);
      try {
        const opened = await w.fromBridge(() => ask(w.session, "pin_unlock", { pin: "482915" }));
        assert.equal(opened.ok, true, `${channel}: the PIN opens the vault offline: ${JSON.stringify(opened)}`);
        const offlineTab = await w.visit(loginUrl);
        const offered = await candidatesUntil(w, offlineTab, item.name);
        assert.ok(offered.shared_by, `${channel}: still marked`);
        try {
          assert.deepEqual(await w.ui.body("fill", { ref: offered.ref, tab_id: offlineTab }), { ok: true }, channel);
        } finally {
          await w.ui.close();
        }
        await w.session.switchTo(w.pageTab);
        const value = (/** @type {string} */ id) => w.session.content((/** @type {string} */ field) => /** @type {HTMLInputElement} */ (document.getElementById(field)).value, id);
        assert.equal(await value("password"), item.password, `${channel}: filled with no server`);
      } finally {
        await serverAway(w.session, false, []);
      }
    } finally {
      await w.quit();
    }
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
 * The lie `mode` was told since `before`: at least one answer reshaped, none left untold.
 * @param {Awaited<ReturnType<typeof lieCounts>>} before @param {string} mode @param {string} channel
 */
async function assertLied(before, mode, channel) {
  const now = await lieCounts();
  assert.ok((now.reshaped[mode] ?? 0) > (before.reshaped[mode] ?? 0), `${channel}: the lying server told its ${mode} lie`);
  assert.equal(now.unserved[mode] ?? 0, before.unserved[mode] ?? 0, `${channel}: ${mode} never failed to tell its lie`);
}

/** The names of the popup's candidates for a tab, as the background gives them. @param {any} w @param {number} tabId */
async function candidateNames(w, tabId) {
  await w.ui.open();
  try {
    const reply = await w.ui.body("candidates", { tab_id: tabId });
    return reply.handles.map((/** @type {any} */ h) => String(h.name)).sort();
  } finally {
    await w.ui.close();
  }
}

/** Fills the shared item on the sign-in page and gives what the password field holds. @param {any} w @param {number} tabId @param {string} name */
async function fillsWith(w, tabId, name) {
  const offered = await candidatesUntil(w, tabId, name);
  try {
    assert.deepEqual(await w.ui.body("fill", { ref: offered.ref, tab_id: tabId }), { ok: true });
  } finally {
    await w.ui.close();
  }
  await w.session.switchTo(w.pageTab);
  return w.session.content(() => /** @type {HTMLInputElement} */ (document.getElementById("password")).value);
}

test("a_made_up_share_or_a_forged_row_never_fills", async () => {
  for (const channel of channels()) {
    const item = made.get(channel);
    assert.ok(item, "the first test of this file shares the item");
    const { first, second } = await theTwoAccounts(channel);
    const host = (/** @type {any} */ w) => w.server.hosts[0];

    // Honest first: what the site is offered, and the share's id in the extension's store.
    let honestNames = /** @type {string[]} */ ([]);
    let shareId = "";
    {
      const w = await world(channel, { entries: {}, account: second });
      try {
        const tabId = await w.visit(w.server.url(host(w), "/static/login.html"));
        await candidatesUntil(w, tabId, item.name);
        await w.ui.close();
        honestNames = await candidateNames(w, tabId);
        const kept = await keptShares(w);
        assert.ok(kept.length >= 1, `${channel}: the share is kept`);
        shareId = kept[0];
      } finally {
        await w.quit();
      }
    }

    // A share the server made up, from A with A's real keys, of an item and an item key of its own: the extension's feed reads
    // its inbox at the start of the unlock, refuses the grant, and offers nothing new; the real item still fills.
    let lied = await lieCounts();
    await evil("inject_share", { email: first.email });
    try {
      const w = await world(channel, { entries: {}, account: second });
      try {
        const tabId = await w.visit(w.server.url(host(w), "/static/login.html"));
        await candidatesUntil(w, tabId, item.name);
        await w.ui.close();
        await assertLied(lied, "inject_share", channel);
        await sleep(3_000);
        assert.deepEqual(await candidateNames(w, tabId), honestNames, `${channel}: nothing made up is offered`);
        assert.equal(await fillsWith(w, tabId, item.name), item.password, `${channel}: the real item fills`);
      } finally {
        await w.quit();
      }
    } finally {
      await evil("honest");
    }

    // The real share's newest row with one byte of its signature flipped: A changes the password in the web vault, B's extension
    // hears the write, gets the forged row, refuses it, and keeps filling the last version that checked out.
    const browser = await chromiumBrowser();
    const changed = `${item.password}-changed`;
    try {
      const w = await world(channel, { entries: {}, account: second });
      try {
        const tabId = await w.visit(w.server.url(host(w), "/static/login.html"));
        assert.equal(await fillsWith(w, tabId, item.name), item.password, `${channel}: honest first, and kept`);
        lied = await lieCounts();
        await evil("forge_row", { share: shareId, field: "row_sig" });
        try {
          const aContext = await browser.newContext();
          const aVault = await vaultOf(aContext, first);
          await changePassword(aVault, item.id, changed);
          await w.session.waitFor(async () => {
            const now = await lieCounts();
            return (now.reshaped.forge_row ?? 0) > (lied.reshaped.forge_row ?? 0) ? true : null;
          }, SLOW, "the forged row served to the extension");
          await assertLied(lied, "forge_row", channel);
          await sleep(3_000);
          assert.equal(await fillsWith(w, tabId, item.name), item.password, `${channel}: the last version that checked out fills`);
          assert.deepEqual(await candidateNames(w, tabId), honestNames, `${channel}: nothing else is offered`);
          await aContext.close();
        } finally {
          await evil("honest");
        }
      } finally {
        await w.quit();
      }
      // Honest again (a fresh profile reads the newest row): the new version checks out and fills.
      const w2 = await world(channel, { entries: {}, account: second });
      try {
        const tabId = await w2.visit(w2.server.url(host(w2), "/static/login.html"));
        await w2.session.waitFor(async () => ((await fillsWith(w2, tabId, item.name)) === changed ? true : null), SLOW, "the new version fills");
        item.password = changed;
      } finally {
        await w2.quit();
      }
    } finally {
      await browser.close().catch(() => {});
    }
  }
});

test("a_stopped_share_disappears_from_the_popup_and_storage", async () => {
  for (const channel of channels()) {
    const item = made.get(channel);
    assert.ok(item, "the first test of this file shares the item");
    const { first, second } = await theTwoAccounts(channel);
    const w = await world(channel, { entries: {}, account: second });
    const browser = await chromiumBrowser();
    try {
      const host = w.server.hosts[0];
      const loginUrl = w.server.url(host, "/static/login.html");
      const tabId = await w.visit(loginUrl);
      await candidatesUntil(w, tabId, item.name);
      await w.ui.close();
      const before = await keptShares(w);
      assert.ok(before.length >= 1, `${channel}: kept before the stop`);
      // A stops the share in her web vault.
      const aContext = await browser.newContext();
      const aVault = await vaultOf(aContext, first);
      await openItem(aVault, item.id);
      await aVault.locator('[data-role="recipient"]', { hasText: second.email }).locator('[data-role="stop-share"]').click();
      await aVault.locator('[data-role="dialog-confirm"]').click();
      await aVault.locator('[data-role="stop-done"]').waitFor({ timeout: 30_000 });
      // The extension hears it (the stream's `shared`), and the item goes from the popup and the store.
      await candidatesUntil(w, tabId, item.name, false);
      const view = await w.popup(tabId);
      try {
        const names = (await view.suggestions()).map((s) => s.name);
        assert.equal(names.includes(item.name), false, `${channel}: no longer offered (${names.join(", ")})`);
      } finally {
        await view.close();
      }
      await w.session.waitFor(async () => (await keptShares(w)).length < before.length, 30_000, "the share gone from the store");
      await aContext.close();
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

/**
 * One ceremony on the fixture page from a real click, with Ferret's window answered as a person would (the master password when
 * it asks to verify). Returns what the page reported and what was pressed.
 * @param {any} session @param {string} pageTab
 * @param {{ sid: string, steps: string[], name: string | null, user: string, password: string, salt: string }} o
 */
async function ceremony(session, pageTab, { sid, steps, name, user, password, salt }) {
  const run = `e2e-${Math.random().toString(16).slice(2, 10)}`;
  const spec = {
    run, sid, lib: "rs", client: "manual", steps, user: { name: user, displayName: user },
    create: { userVerification: "preferred", residentKey: "required", attestation: "none", extensions: { prf: {} } },
    get: { userVerification: "preferred", allow: "all", extensions: { prf: { eval: { first: salt } } } },
  };
  await session.switchTo(pageTab);
  await session.navigate(`https://rp-a.test/ceremony.html?spec=${Buffer.from(JSON.stringify(spec), "utf8").toString("base64url")}`);
  await session.waitFor(() => session.content(() => document.documentElement.dataset.ready === "1"), 20_000, "the ceremony page");
  const baseline = new Set(await session.windowHandles());
  const [go] = await session.findAll("#go");
  assert.ok(go, "the page's button");
  // The page's steps run from this one click: its `get` after `create` gets Ferret's window only while the click's transient
  // activation lasts (five seconds in Firefox). The master password that verifies the `create` is a sign-in start, so a wait for
  // the server's sign-in limit has to come before the click (both accounts were just made and signed in), not in the middle.
  await paceRoom();
  await session.click(go);
  /** @type {Set<string>} */
  const pressed = new Set();
  /** @type {Array<{ kind: string, role: string }>} */
  const presses = [];
  const result = await session.waitFor(async () => {
    presses.push(...(await pressInChooser(session, baseline, pressed, pageTab, { name, password })));
    await session.switchTo(pageTab);
    const state = await session.content(() => document.getElementById("result")?.dataset.state ?? "");
    return state === "ok" || state === "failed" ? session.content(() => /** @type {any} */ (window).__result) : null;
  }, 120_000, "the ceremony's end");
  await session.waitFor(async () => (await session.windowHandles()).every((h) => baseline.has(h)), 20_000, "Ferret's window closed");
  return { result, presses };
}

/** The PRF output of the last step of a ceremony (base64url), or null. @param {any} result */
const prfOf = (result) => result?.steps?.at(-1)?.credential?.extensions?.prf?.results?.first ?? null;

test("both_people_sign_in_with_the_same_passkey", async () => {
  assert.ok(process.env.FERRET_PASSKEY_CA_PEM, "FERRET_PASSKEY_CA_PEM is not set (run through scripts/lanbox-ext.sh e2e --passkey-rp)");
  for (const channel of channels()) {
    const { first, second } = await theTwoAccounts(channel);
    const tag = Math.random().toString(16).slice(2, 8);
    const name = `Shared passkey ${channel} ${tag}`;
    const sid = `e2e-${Math.random().toString(16).slice(2, 12)}`;
    const salt = Buffer.alloc(32, 0x5a).toString("base64url");
    let itemId = "";
    let prfA = null;

    // A: a passkey made with Ferret in her profile (its own virtual authenticator), and a sign-in with it.
    const a = await launchMatrixBrowser({ channel });
    try {
      await a.waitFor(() => a.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
      const { tab: extTab } = await turnOnFerret(a, channel, { revoke: false });
      const pageTab = await a.newTab();
      const done = await ceremony(a, pageTab, { sid, steps: ["create", "get"], name, user: "anna", password: first.password, salt });
      assert.equal(done.result?.ok, true, `${channel}: A makes and uses it: ${JSON.stringify(done.result?.steps?.map((/** @type {any} */ s) => s.error))}`);
      prfA = prfOf(done.result);
      assert.ok(prfA, `${channel}: A's sign-in gave a PRF output`);
      await a.switchTo(extTab);
      const found = await a.waitFor(async () => {
        await ask(a, "sync_retry", {}).catch(() => null);
        const probe = await coreOp(a, "item_find_probe", { name });
        return probe?.ok === true && probe.value?.item ? probe.value.item : null;
      }, 60_000, "the passkey's item");
      itemId = found.id;
    } finally {
      await a.quit();
    }

    // A shares the item from her web vault; B confirms A where a share waits for it.
    const browser = await chromiumBrowser();
    try {
      const aContext = await browser.newContext();
      const aVault = await vaultOf(aContext, first);
      await aVault.locator('[data-role="list"]').waitFor({ timeout: SLOW });
      for (let n = 0; n < 60; n += 1) {
        await goTo(aVault, `/items/${itemId}`);
        if ((await aVault.locator('[data-role="item"] h1').count()) > 0) break;
        await sleep(1_000);
      }
      // B opens her web vault once before A shares: the join made her account but not always her sharing keys, and until she
      // has them A's share dialog says she has none yet (when this test runs alone on a fresh stack, nothing else opened it).
      const bFirst = await browser.newContext();
      const bOnce = await vaultOf(bFirst, second);
      await goTo(bOnce, "/sharing");
      await bOnce.locator('[data-role="own-code"][data-code]').waitFor({ timeout: 60_000 });
      await bFirst.close();
      await shareWith(aVault, itemId, second.email);
      const bContext = await browser.newContext();
      await confirmSender(await vaultOf(bContext, second), first.email);
      await aContext.close();
      await bContext.close();
    } finally {
      await browser.close().catch(() => {});
    }

    // B: her own profile and virtual authenticator, the extension signed in as B, and the same relying party.
    const b = await launchMatrixBrowser({ channel });
    try {
      await b.waitFor(() => b.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
      const { tab: extTab } = await turnOnFerret(b, channel, { revoke: false, account: second });
      // The feed brings the shared item (the popup's search marks it).
      await b.switchTo(extTab);
      const shared = await b.waitFor(async () => {
        const reply = await ask(b, "search", { query: name }).catch(() => null);
        return reply?.handles?.find((/** @type {any} */ h) => h.name === name && h.shared_by === first.email) ?? null;
      }, SLOW, "the shared passkey's item in B's extension");
      assert.equal(shared.shared_by, first.email);
      const pageTab = await b.newTab();
      const signed = await ceremony(b, pageTab, { sid, steps: ["get"], name: null, user: "anna", password: second.password, salt });
      assert.equal(signed.result?.ok, true, `${channel}: B signs in with A's passkey: ${JSON.stringify(signed.result?.steps?.map((/** @type {any} */ s) => s.error))}`);
      assert.equal(signed.presses.some((p) => p.role === "passkey-candidate"), true, `${channel}: signed by Ferret, with the shared passkey`);
      assert.equal(prfOf(signed.result), prfA, `${channel}: the same PRF output as A's`);
    } finally {
      await b.quit();
    }
  }
});
