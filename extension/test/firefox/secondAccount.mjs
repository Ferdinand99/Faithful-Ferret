// What the specs of a second account share (76-second-account, 53-edit): the stack's second account, invited by the first on
// the Users page and joined in Chromium (Playwright, through the stack's browser server), kept in a file for the next
// channel's process as e2e.mjs keeps the first; the web vault of an account in a Chromium page; the ids of an account's feed;
// and a login made in the web vault. Not a spec (run.sh picks up *.spec.mjs only).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ADMIN_URL, SLOW, VAULT_URL, knownAccount, pace, start, webVaultAccount } from "./e2e.mjs";

const ACCOUNTS = "/settings/accounts";
/** The second account of the stack, kept for the next channel's process (as e2e.mjs keeps the first). */
export const SECOND_FILE = join(tmpdir(), "ferret-ext-e2e-second-account.json");
/** The extension's device id of the second account in the last run, for the list of devices. */
export const DEVICE_FILE = join(tmpdir(), "ferret-ext-e2e-second-device.json");

/** @param {number} ms */
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** @typedef {{ email: string, password: string, secretKey: string, qrText: string }} Account */

/** The stack's browser server (Chromium), through the client in the stack's volume. */
export async function chromiumBrowser() {
  const ws = process.env.FERRET_E2E_CHROMIUM_WS ?? "";
  assert.ok(ws, "FERRET_E2E_CHROMIUM_WS is not set (scripts/lanbox-ext.sh e2e starts the stack's Chromium)");
  const { chromium } = await import("/pw/node_modules/playwright-core/index.mjs");
  return chromium.connect(ws, { timeout: 60_000 });
}

/**
 * Fills the vault's sign-in form that `page` shows (a browser that has not seen the account), and sends it.
 * @param {any} page @param {Account} account
 */
export async function fillSignIn(page, account) {
  const credentials = page.locator('[data-role="credentials"]');
  await credentials.waitFor({ timeout: 30_000 });
  await page.locator('[data-role="email"]').fill(account.email);
  await page.locator('[data-role="password"]').click();
  await page.locator('[data-role="password"]').fill(account.password);
  await page.locator('[data-role="sk-question"]').waitFor({ timeout: 30_000 });
  await page.locator('[data-role="sk-yes"]').click();
  await page.locator('[data-role="sk-code"]').fill(account.secretKey);
  await pace();
  await page.locator('[data-role="credentials"] [data-role="submit"]').click();
}

/** The web vault of `account` in a new page of `context`, signed in, on its list. @param {any} context @param {Account} account */
export async function vaultOf(context, account) {
  const page = await context.newPage();
  await page.goto(`${VAULT_URL}/vault/login`);
  await fillSignIn(page, account);
  await page.locator('[data-role="list"]').waitFor({ timeout: SLOW });
  return page;
}

/**
 * The first account makes an invitation on the Users page (signing in through the hand-over and confirming its
 * password, as the page asks) and the second person joins with it, each in a context of its own. Kept in a file.
 * @param {Account} admin
 * @returns {Promise<Account>}
 */
export async function makeSecondAccount(admin) {
  return (await makeAccount(admin, { file: SECOND_FILE, prefix: "second" })).person;
}

/**
 * The first account invites one more person, who joins in Chromium and is kept in `file`. The joining page runs the web
 * vault only as far as the join takes it (it makes the account and, unless `noKeys`, may make the account's user keys); the
 * sheet is confirmed and "Open the vault" is not pressed. `keysSelf` is the status of `GET
 * /api/sharing/keys/self` with the session the join left (404: the account has no user keys yet). `noKeys`: the joining page
 * may not upload user keys (its `PUT /api/sharing/keys/self` is refused in the browser), so another client makes the first ones.
 * @param {Account} admin @param {{ file: string, prefix: string, noKeys?: boolean }} where
 * @returns {Promise<{ person: Account, keysSelf: number }>}
 */
export async function makeAccount(admin, { file, prefix, noKeys = false }) {
  const browser = await chromiumBrowser();
  try {
    const adminContext = await browser.newContext();
    const users = await adminContext.newPage();
    await users.goto(`${ADMIN_URL}${ACCOUNTS}`);
    await fillSignIn(users, admin);
    const atUsers = (/** @type {URL} */ url) => url.origin === ADMIN_URL && url.pathname === ACCOUNTS;
    await users.waitForURL(atUsers, { timeout: SLOW });
    const make = users.locator('form[action="/settings/accounts/invites"] button[type="submit"]');
    if ((await make.count()) === 0) {
      await users.locator('a[href^="/vault/reauth"]').first().click();
      const credentials = users.locator('[data-role="credentials"]');
      await credentials.waitFor({ timeout: 30_000 });
      await credentials.locator('[data-role="password"]').fill(admin.password);
      await pace();
      await credentials.locator('[data-role="submit"]').click();
      await users.waitForURL(atUsers, { timeout: SLOW });
    }
    await make.click();
    const link = ((await users.locator("#created-invite").textContent({ timeout: 30_000 })) ?? "").trim();
    assert.match(link, /^https:\/\/[^/]+\/vault\/setup#invite=[0-9A-Za-z]{43}$/, "the link the page shows");
    await adminContext.close();

    const tag = randomBytes(5).toString("hex");
    const person = { email: `${prefix}-${tag}@e2e.example.test`, password: `Second-${tag}-horse-battery`, secretKey: "", qrText: "" };
    const joinContext = await browser.newContext();
    if (noKeys) {
      await joinContext.route("**/api/sharing/keys/self", (/** @type {any} */ route) => (route.request().method() === "PUT" ? route.abort() : route.continue()));
    }
    const page = await joinContext.newPage();
    await page.goto(link);
    await page.locator('[data-role="setup-form"]').waitFor({ timeout: 30_000 });
    assert.equal(await page.locator('[data-role="setup-token"]').count(), 0, "the join form has no setup-token field");
    await page.locator('[data-role="email"]').fill(person.email);
    await page.locator('[data-role="password"]').fill(person.password);
    await page.locator('[data-role="password-repeat"]').fill(person.password);
    await page.locator('[data-role="setup-form"] [data-role="submit"]').click();
    await page.locator('[data-role="sheet-page"]').waitFor({ timeout: SLOW });
    const recoveryKey = ((await page.locator('[data-role="sheet-recovery-key"]').textContent()) ?? "").trim();
    person.secretKey = ((await page.locator('[data-role="sheet-secret-key"]').textContent()) ?? "").trim();
    person.qrText = ((await page.locator('[data-role="sheet-qr"]').textContent()) ?? "").trim();
    assert.ok(recoveryKey.length > 10 && person.secretKey.length > 10 && person.qrText.startsWith("ferret-setup:"), "the sheet");
    await page.locator('[data-role="rk-typed"]').fill(recoveryKey);
    await page.locator('[data-role="sk-typed"]').fill(person.secretKey);
    await page.locator('[data-role="confirm"]').click();
    await page.locator('[data-role="open-vault"]').waitFor({ timeout: SLOW });
    const keysSelf = (await apiGet(page, "/api/sharing/keys/self")).status;
    await joinContext.close();
    writeFileSync(file, JSON.stringify(person));
    return { person, keysSelf };
  } finally {
    await browser.close().catch(() => {});
  }
}

/** The first account of the stack (made in a profile of its own when no spec made it yet) and the second. @param {"release" | "esr"} channel */
export async function theTwoAccounts(channel) {
  let first = knownAccount();
  if (first === null) {
    const session = await start(channel);
    try {
      first = await webVaultAccount(session, channel);
    } finally {
      await session.quit();
    }
  }
  const admin = /** @type {Account} */ (first);
  /** @type {Account} */
  const second = existsSync(SECOND_FILE) ? JSON.parse(readFileSync(SECOND_FILE, "utf8")) : await makeSecondAccount(admin);
  return { first: admin, second };
}

/** A page's answer to a GET of the vault's API with its own session. @param {any} page @param {string} path */
export const apiGet = (page, path) => page.evaluate(async (/** @type {string} */ p) => {
  const response = await fetch(p, { headers: { "Ferret-Protocol": "1" }, cache: "no-store" });
  return { status: response.status, body: await response.text() };
}, path);

/** Every id in the feed of the page's session. @param {any} page */
export const feedIds = (page) => page.evaluate(async () => {
  const ids = [];
  let since = 0;
  for (let n = 0; n < 50; n += 1) {
    const response = await fetch(`/api/sync/changes?since=${since}&limit=500`, { headers: { "Ferret-Protocol": "1" }, cache: "no-store" });
    const feed = await response.json();
    ids.push(...feed.changes.map((/** @type {any} */ c) => c.id));
    if (!feed.has_more || feed.changes.length === 0) break;
    since = feed.changes[feed.changes.length - 1].seq;
  }
  return ids;
});

/**
 * Makes a login in the web vault of `page` and returns its id.
 * @param {any} page @param {{ name: string, username: string, password: string, url: string }} login
 */
export async function makeLogin(page, login) {
  await page.locator('[data-role="nav-items"]').click();
  await page.locator('[data-role="new-item"]').click();
  await page.locator('[data-role="edit-form"]').waitFor();
  await page.locator('[data-role="name"]').fill(login.name);
  await page.locator('[data-role="username"]').fill(login.username);
  await page.locator('[data-role="password"]').fill(login.password);
  await page.locator('[data-role="url"]').fill(login.url);
  await page.locator('[data-role="save"]').click();
  await page.locator('[data-role="item"] h1', { hasText: login.name }).waitFor({ timeout: 30_000 });
  const id = /#\/items\/([0-9a-f]{32})/.exec(page.url())?.[1];
  assert.ok(id, `the web vault names the item (${page.url()})`);
  // On the server.
  for (let n = 0; n < 60 && !(await feedIds(page)).includes(id); n += 1) await sleep(1_000);
  assert.ok((await feedIds(page)).includes(id), "the server has the login");
  return id;
}
