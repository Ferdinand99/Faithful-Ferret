// The second half of the upgrade drill (scripts/lanbox-ferret-test.sh upgrade-drill <tag>), on the candidate build that
// replaced the release on the same data. phase-upgrade-before.spec.mjs made two accounts there (the administrator and a
// person they invited), checked the devices and the passkey method over the swap, made the first share right after it and
// let the release's clients edit and delete the shared item. In fresh browsers: both accounts sign in and find everything
// the release held (and nothing of the share that the release's client ended), each has the sharing keys its first unlock
// after the upgrade made and no other, the PIN rule is the one the administrator set, and the administrator can invite a
// third person at once, who gets an account and an empty vault of their own.
import { accountRow, joinedPerson, openUsersPage } from "./accounts.mjs";
import {
  adminUrl, API_HEADERS, expect, feedOf, findRows, freshContext, leave, newDevice, noViolations, openItem, openList, secrets, signInOn, test,
  totpReference, useAccount, vaultUrl,
} from "./support.mjs";

test.skip(process.env.FERRET_E2E_PHASE !== "upgrade-after", "run by scripts/lanbox-ferret-test.sh upgrade-drill");
test.describe.configure({ mode: "serial" });
noViolations();

/** The id of the vault's manifest in the change feed (it is not an item). */
const MANIFEST_ID = "0".repeat(32);

/**
 * What the first half left about the two accounts.
 * @returns {{
 *   names: { folder: string, totp: string, trashed: string, passkey: string, shared: string },
 *   totpSecret: string,
 *   rule: { allowed: boolean, after_restart: boolean, min_length: number },
 *   second: { email: string, password: string, secretKey: string, recoveryKey: string, item: string },
 *   keys: { first: string, second: string },
 * }}
 */
const upgrade = () => /** @type {any} */ (secrets).upgrade;

/** The browsers of the first test, open for the second. @type {{ context: import("@playwright/test").BrowserContext, page: import("@playwright/test").Page }[]} */
const opened = [];

test.beforeAll(() => {
  useAccount();
  const state = upgrade();
  if (!state) throw new Error("the state of phase-upgrade-before.spec.mjs has no upgrade part");
  if (!state.second || !state.keys) throw new Error("the state of phase-upgrade-before.spec.mjs has no second account or no sharing keys");
});

test.afterAll(async () => {
  for (const { context } of opened) await context.close().catch(() => {});
});

/** The live items of a change feed (not the manifest) and its tombstones. @param {{ changes: { id: string, deleted: boolean }[] }} feed */
const countsOf = (feed) => ({
  live: feed.changes.filter((c) => !c.deleted && c.id !== MANIFEST_ID).length,
  deleted: feed.changes.filter((c) => c.deleted).length,
});

/**
 * The user keys the server holds for the account of the page's session, read by the page itself (a same-origin request,
 * as the vault sends it).
 * @param {import("@playwright/test").Page} page
 * @returns {Promise<{ status: number, body: any }>}
 */
const ownKeys = (page) =>
  page.evaluate(async () => {
    const answer = await fetch("/api/sharing/keys/self", { headers: { "Ferret-Protocol": "1" }, credentials: "same-origin" });
    return { status: answer.status, body: answer.status === 200 ? await answer.json() : null };
  });

test("after_the_upgrade_both_accounts_unlock_with_everything_there", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(900_000);
  const { names, totpSecret, second } = upgrade();

  // The administrator, in a browser that has never seen the account: the e-mail, the master password and the secret key.
  const first = await newDevice(browser);
  opened.push(first);
  const { context, page } = first;
  // The login item, whole, in its folder.
  await openItem(page, secrets.itemTitle);
  const item = page.locator('[data-role="item"]');
  await expect(item).toContainText(secrets.itemUsername);
  await expect(item).toContainText(new URL(secrets.itemUrl).host);
  await expect(page.locator('[data-role="folder-chip"]', { hasText: names.folder })).toBeVisible();
  // The one-time password gives the code of the reference.
  await openItem(page, names.totp);
  const code = page.locator('[data-role="totp-code"]');
  await expect
    .poll(async () => (await code.innerText()).replace(/\s/g, "") === totpReference(totpSecret, Math.floor((await page.evaluate(() => Date.now())) / 1000)), { timeout: 30_000 })
    .toBe(true);
  // The item in the trash and the shared item that the release's client deleted are not in the list. (The trash is kept by each
  // browser that saw the item before it was deleted, so this new one has none.)
  await openList(page);
  await expect(await findRows(page, names.trashed)).toHaveCount(0);
  await expect(await findRows(page, names.shared)).toHaveCount(0);
  // The server holds two live items, the tombstones of the two deleted ones, and the passkey method beside the password and the
  // recovery key.
  expect(countsOf(await feedOf(context))).toEqual({ live: 2, deleted: 2 });
  const methods = await context.request.get(`${vaultUrl}/api/vault/unlock-methods`, { headers: { "Ferret-Protocol": "1" } });
  expect(methods.status()).toBe(200);
  expect(/** @type {any[]} */ ((await methods.json()).methods).filter((m) => m.method_type === 3)).toHaveLength(1);

  // The invited person, made on the release, in a browser of their own: their own item, and nothing shared with them any more.
  const secondContext = await freshContext(browser);
  const secondPage = await secondContext.newPage();
  opened.push({ context: secondContext, page: secondPage });
  await signInOn(secondPage, { account: second });
  await expect(await findRows(secondPage, second.item)).toHaveCount(1, { timeout: 30_000 });
  await expect(await findRows(secondPage, secrets.itemTitle)).toHaveCount(0);
  await secondPage.evaluate(() => {
    window.location.hash = "#/items?sh=1";
  });
  await expect(secondPage.locator('[data-role="list"]').or(secondPage.locator('[data-role="list-empty"]')).first()).toBeVisible({ timeout: 30_000 });
  await expect(await findRows(secondPage, names.shared)).toHaveCount(0);
  expect(countsOf(await feedOf(secondContext))).toEqual({ live: 1, deleted: 0 });
});

test("the_first_unlock_creates_user_keys_once_per_account", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(300_000);
  const { keys } = upgrade();
  expect(opened, "the first test opened both vaults").toHaveLength(2);
  // The first half read each account's keys right after its first unlock on the candidate (and none before it). A second unlock
  // in a browser that has never seen the account finds those keys and makes none: the same public key, still the first
  // generation.
  for (const [index, expected] of [keys.first, keys.second].entries()) {
    const { page } = opened[index];
    await expect.poll(async () => (await ownKeys(page)).status, { timeout: 30_000 }).toBe(200);
    const { body } = await ownKeys(page);
    expect(body.key_generation, `the generation of account ${index + 1}`).toBe(1);
    expect(body.sign_public, `the signing key of account ${index + 1}`).toBe(expected);
  }
});

test("the_pin_rule_is_kept", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(600_000);
  const { rule } = upgrade();
  const context = await freshContext(browser);
  try {
    const page = await context.newPage();
    // The administrator's Unlock tab shows the rule, through the hand-over from the vault's sign-in.
    await openUsersPage(page);
    await page.goto(`${adminUrl}/settings/unlock`);
    await expect(page.locator('input[name="min_length"]')).toHaveValue(String(rule.min_length), { timeout: 20_000 });
    await expect(page.locator('input[name="pin_after_restart"]')).not.toBeChecked();
    await expect(page.locator('input[name="pin_allowed"]')).toBeChecked();
    // And every client reads it.
    const policy = await context.request.get(`${vaultUrl}/api/vault/policy`, { headers: API_HEADERS });
    expect(policy.status()).toBe(200);
    expect((await policy.json()).pin).toEqual(rule);
  } finally {
    await context.close();
  }
});

test("the_first_account_can_invite_at_once", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(900_000);
  // An invitation from the Users page, the join, an open vault of their own with nothing of the first account in it.
  const { person, context, page } = await joinedPerson(browser, "upgraded");
  try {
    await expect(page.locator('[data-role="list-empty"]')).toBeVisible({ timeout: 30_000 });
    await expect(await findRows(page, secrets.itemTitle)).toHaveCount(0);
  } finally {
    await context.close();
  }
  // The Users page lists the three accounts: the first one as the administrator.
  const admin = await freshContext(browser);
  try {
    const usersPage = await admin.newPage();
    await openUsersPage(usersPage);
    await expect(accountRow(usersPage, secrets.email)).toBeVisible({ timeout: 20_000 });
    await expect(accountRow(usersPage, upgrade().second.email)).toBeVisible({ timeout: 20_000 });
    await expect(accountRow(usersPage, person.email)).toBeVisible({ timeout: 20_000 });
  } finally {
    await admin.close();
  }
  leave("upgrade-after", { invited: "joined" });
});
