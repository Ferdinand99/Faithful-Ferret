// A second account (invited by the first) uses the extension against the end-to-end stack (run by the e2e mode of the
// Firefox runner), with nothing of the extension changed: one account per browser profile, as before.
//
// - The first account (the administrator of the stack) makes an invitation on the Users page and a second person
//   joins with it, in Chromium (Playwright, through the stack's browser server). The administrator's fresh password
//   check goes through the vault's re-authentication page there.
// - In a Firefox profile of its own the second account signs in to the web vault and to the extension, its entry for
//   the test site is filled in on the sign-in page, and a login it makes in the web vault reaches the extension. A
//   login the first account makes for the same page is never offered, and no row of the first account is in the
//   extension.
// - The extension's device is listed for the second account only: the first account's list of devices does not have
//   it.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { after, test } from "node:test";
import { DEVICE_NAME, POPUP_URL, SLOW } from "./e2e.mjs";
import { ENTRIES, POPUP_TEXT, USERNAME, shotPath, world } from "./adversary.mjs";
import { channels, stopFixtures } from "./harness.mjs";
import { DEVICE_FILE, apiGet, chromiumBrowser, feedIds, makeLogin, sleep, theTwoAccounts, vaultOf } from "./secondAccount.mjs";

after(() => stopFixtures());

test("a_second_account_signs_in_syncs_and_fills_in_its_own_profile", async () => {
  for (const channel of channels()) {
    const { first, second } = await theTwoAccounts(channel);
    // A profile of the second account: the web vault and the extension signed in with it, its entry for the test site.
    const w = await world(channel, { entries: { host: ENTRIES.host }, account: second });
    const browser = await chromiumBrowser();
    try {
      assert.equal(w.account.email, second.email);
      const tag = randomBytes(4).toString("hex");
      const loginUrl = w.server.siteUrl("login");

      // The first account makes a login for the same page, in its own vault.
      const firstContext = await browser.newContext();
      const firstVault = await vaultOf(firstContext, first);
      const firstName = `First-${channel}-${tag}`;
      const firstId = await makeLogin(firstVault, { name: firstName, username: `first-${tag}`, password: `First-pw-${tag}`, url: loginUrl });

      // The second account makes a login in its web vault: it reaches the extension.
      const secondContext = await browser.newContext();
      const secondVault = await vaultOf(secondContext, second);
      const secondName = `Second-${channel}-${tag}`;
      const secondPassword = `Second-pw-${tag}`;
      const secondId = await makeLogin(secondVault, { name: secondName, username: `second-${tag}`, password: secondPassword, url: loginUrl });
      assert.equal((await feedIds(secondVault)).includes(firstId), false, `${channel}: the second account's feed has no row of the first`);
      assert.equal((await feedIds(firstVault)).includes(secondId), false, `${channel}: the first account's feed has no row of the second`);
      const ext = await w.session.newTab();
      await w.session.switchTo(ext);
      await w.session.waitFor(async () => {
        await w.session.navigate(POPUP_URL);
        await w.page.ready();
        await w.page.waitVisible('[data-role="unlocked-view"]', SLOW);
        await w.page.type('[data-role="search"]', secondName);
        await sleep(1_500);
        return w.session.content((/** @type {string} */ wanted) => [...document.querySelectorAll('[data-role="row-name"]')].some((n) => n.textContent?.trim() === wanted), secondName);
      }, SLOW, `${channel}: the second account's login in the extension's list`);
      assert.equal(await w.page.text('[data-role="account"]'), second.email, `${channel}: the extension is the second account's`);

      // On the test site's page: the second account's entries are offered, the first account's login never is.
      const tabId = await w.visit(loginUrl);
      const view = await w.popup(tabId);
      try {
        const names = (await view.suggestions()).map((s) => s.name);
        assert.ok(names.includes(w.named.host), `${channel}: the entry is offered (${names.join(", ")})`);
        assert.ok(names.includes(secondName), `${channel}: the web vault's login is offered (${names.join(", ")})`);
        assert.equal(names.includes(firstName), false, `${channel}: the first account's login is not offered`);
        await view.shot("76-popup-of-the-second-account");
        assert.equal(await view.fill(w.named.host), POPUP_TEXT["popup.filled"], channel);
      } finally {
        await view.close();
      }
      const values = await w.session.content(() => ({
        user: /** @type {HTMLInputElement} */ (document.getElementById("login-user")).value,
        pass: /** @type {HTMLInputElement} */ (document.getElementById("login-pass")).value,
      }));
      assert.deepEqual(values, { user: USERNAME, pass: w.passwords.host }, channel);

      // The extension holds rows of the second account only.
      const held = await w.fromBridge(() => w.session.content(() => new Promise((resolve, reject) => {
        const open = indexedDB.open("ferret");
        open.onupgradeneeded = () => open.transaction?.abort();
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const db = open.result;
          const all = db.transaction(["rows"], "readonly").objectStore("rows").getAllKeys();
          all.onerror = () => reject(all.error);
          all.onsuccess = () => {
            resolve(all.result.map((key) => (Array.isArray(key) ? key.map(String) : [String(key)])));
            db.close();
          };
        };
      })));
      const keys = /** @type {string[][]} */ (held);
      assert.ok(keys.some((key) => key.includes(secondId)), `${channel}: the extension holds the second account's login`);
      assert.equal(keys.some((key) => key.includes(firstId)), false, `${channel}: no row of the first account`);

      // The device the extension signed in as, for the next test.
      const listed = JSON.parse((await apiGet(secondVault, "/api/auth/devices")).body).devices;
      const ours = listed.filter((/** @type {any} */ d) => d.kind === "device" && d.name === DEVICE_NAME);
      assert.equal(ours.length, 1, `${channel}: one device of the extension (${JSON.stringify(listed)})`);
      writeFileSync(DEVICE_FILE, JSON.stringify({ id: ours[0].id }));
      await w.session.screenshot(shotPath(channel, "76-second-account-filled"));
      await firstContext.close();
      await secondContext.close();
    } finally {
      await browser.close().catch(() => {});
      await w.quit();
    }
  }
});

test("its_device_is_listed_for_it_only", async () => {
  for (const channel of channels()) {
    const { first, second } = await theTwoAccounts(channel);
    assert.ok(existsSync(DEVICE_FILE), "the first test of this file signed the extension in as the second account");
    const { id } = JSON.parse(readFileSync(DEVICE_FILE, "utf8"));
    const browser = await chromiumBrowser();
    try {
      const secondContext = await browser.newContext();
      const secondVault = await vaultOf(secondContext, second);
      const own = await apiGet(secondVault, "/api/auth/devices");
      assert.equal(own.status, 200, own.body);
      assert.ok(JSON.parse(own.body).devices.some((/** @type {any} */ d) => d.id === id && d.kind === "device"), `${channel}: the second account lists its extension`);
      // The web vault's page of devices shows it too.
      await secondVault.evaluate(() => { location.hash = "#/devices"; });
      await secondVault.locator('[data-role="devices-row"][data-kind="device"]', { hasText: DEVICE_NAME }).first().waitFor({ timeout: 30_000 });

      const firstContext = await browser.newContext();
      const firstVault = await vaultOf(firstContext, first);
      const theirs = await apiGet(firstVault, "/api/auth/devices");
      assert.equal(theirs.status, 200, theirs.body);
      assert.equal(theirs.body.includes(id), false, `${channel}: the first account's list does not have the second account's device`);
      // Nor can the first account revoke it.
      const revoke = await firstVault.evaluate(async (/** @type {string} */ device) => {
        const response = await fetch(`/api/auth/devices/${device}`, { method: "DELETE", headers: { "Ferret-Protocol": "1" } });
        return response.status;
      }, id);
      assert.equal(revoke, 404, `${channel}: another account's device is unknown`);
      const still = await apiGet(secondVault, "/api/auth/devices");
      assert.ok(JSON.parse(still.body).devices.some((/** @type {any} */ d) => d.id === id), `${channel}: the device is still the second account's`);
      await firstContext.close();
      await secondContext.close();
    } finally {
      await browser.close().catch(() => {});
    }
  }
});
