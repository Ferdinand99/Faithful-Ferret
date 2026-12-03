// The first half of the upgrade drill (scripts/lanbox-ferret-test.sh upgrade-drill <tag>). The stack runs the published
// image of the release before (by digest), and this file gives it two accounts with everything such accounts hold: the
// administrator with their secret key, a login item, a folder, an item with a one-time password, an item in the trash, an
// item they will share after the upgrade, a changed PIN rule, a device with tokens (the extension's sign-in, through
// deviceClient.mjs) and a passkey unlock method made with a virtual authenticator; and a person they invite, with an item
// of their own and a device with tokens. The administrator also keeps a tab of the release's web vault open. Then the host
// makes a backup set with that release and swaps the server's image for the candidate build of this branch on the same
// data volume, while the browsers, the tab and the devices stay open, as a person's browser and extension stay open while
// the server is upgraded. What only they can prove is checked after the swap, here: both devices renew their tokens
// without a new sign-in and read the PIN rule, the passkey method still opens the vault, the two share an item at once,
// the recipient's device runs the release's own transport and event channel and sees nothing wrong, and the tab of the
// release (a client of the person who shares that knows nothing of sharing) edits and deletes the shared item without
// breaking the share. phase-upgrade-after.spec.mjs follows in a fresh browser.
//
// The browser and the devices live through the upgrade in this one run because none of them can be carried to another run:
// Chromium's virtual authenticator keeps the PRF key of a passkey in memory only (the DevTools credential has no field for
// it, so a passkey put back in another browser gives no PRF output), a device's DPoP key is a non-extractable key, and the
// release's web vault is only in a tab that loaded it before the swap.
//
// The release's client code comes from the tag itself: the drill puts web/src of the tag in FERRET_E2E_RELEASE_SRC (the
// extension is built from the same shared modules), and the recipient's device reads its feed and holds its event stream
// with the release's api.mjs and sync/events.mjs.
//
// Chromium only: the other browsers have no virtual authenticator that a test can drive.
import { joinedPerson } from "./accounts.mjs";
import { changes, closeDevice, holdStream, signInDevice } from "./deviceClient.mjs";
import {
  adminUrl, API_HEADERS, createItem, editItem, expect, findings, findRows, freshContext, hostStep, leave, noViolations, openItem, openList,
  pace, readStores, secrets, setUpAccount, signInHere, signInOn, SLOW, synced, test, totpReference, unlockWith, vaultUrl,
} from "./support.mjs";

test.skip(process.env.FERRET_E2E_PHASE !== "upgrade-before", "run by scripts/lanbox-ferret-test.sh upgrade-drill");
test.describe.configure({ mode: "serial" });
noViolations();

/** The secret of the one-time password (RFC 6238, appendix B). */
const TOTP_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/** The PIN rule the administrator sets on the release: a stricter one than the default (6 characters, after a restart). */
const RULE = { allowed: true, after_restart: false, min_length: 8 };
/** The id of the vault's manifest in the change feed (it is not an item). */
const MANIFEST_ID = "0".repeat(32);
/** Where the drill put web/src of the release. */
const RELEASE_SRC = process.env.FERRET_E2E_RELEASE_SRC ?? "";

const tag = secrets.itemTitle.split("-")[1] ?? "run";
/** The names of what the account holds besides the login item of the run. */
const names = {
  folder: `Folder-${tag}-upgrade`,
  totp: `Totp-${tag}-upgrade`,
  trashed: `Trashed-${tag}-upgrade`,
  passkey: `Passkey-${tag}-upgrade`,
  shared: `Shared-${tag}-upgrade`,
};
/** The user names the shared item has in turn: made on the release, edited by the new web vault, then by the release's tab. */
const USERS = { made: "ingrid", edited: "ingrid-new-client", old: "ingrid-release-client" };

/** @typedef {{ context: import("@playwright/test").BrowserContext, page: import("@playwright/test").Page }} Open */
/** The administrator's browser that makes the passkey method and stays open over the upgrade (the new web vault after it). @type {Open} */
let kept;
/** The administrator's tab of the release's web vault, never loaded again. @type {Open} */
let releaseTab;
/** The invited person's browser after the upgrade. @type {Open} */
let recipient;
/** The invited person: made on the release. @type {ReturnType<typeof import("./accounts.mjs").invitee> & { item: string }} */
let second;
/** The devices with tokens, open over the upgrade too. @type {import("./deviceClient.mjs").Device} */
let device;
/** @type {import("./deviceClient.mjs").Device} */
let secondDevice;
/** The item ids each device read before the upgrade. */
const saw = { first: /** @type {string[]} */ ([]), second: /** @type {string[]} */ ([]) };
/** The signing key each account had right after its first unlock on the candidate. */
const keys = { first: "", second: "" };
/** The id of the shared item in the recipient's list. */
let shareId = "";
/** The id of the shared item in the administrator's vault. */
let sharedId = "";

test.afterAll(async () => {
  if (device) closeDevice(device);
  if (secondDevice) closeDevice(secondDevice);
  for (const open of [kept, releaseTab, recipient]) await open?.context.close().catch(() => {});
});

/** @param {import("@playwright/test").Page} page */
const sessionUnlock = (page) => page.locator('[data-role="unlock"][data-mode="session"]');
/** @param {import("@playwright/test").Page} page */
const passkeyButton = (page) => page.locator('[data-role="passkey-unlock"]');

/** What the run keeps for the second half. */
function leaveState() {
  leave("state", { ...secrets, upgrade: { names, totpSecret: TOTP_SECRET, rule: RULE, second, keys } });
}

/**
 * Answers the master password dialog of the vault when it opens.
 * @param {import("@playwright/test").Page} page
 */
async function answerReauth(page) {
  const dialog = page.locator('[data-role="reauth-dialog"]');
  await expect(dialog).toBeVisible({ timeout: 30_000 });
  await dialog.locator('[data-role="reauth-password"]').fill(secrets.password);
  await pace();
  await dialog.locator('[data-role="reauth-confirm"]').click();
  await expect(dialog).toHaveCount(0, { timeout: SLOW });
}

/** The passkey methods the server lists, from the page's own session. @param {import("@playwright/test").Page} page */
async function serverPasskeys(page) {
  const answer = await page.request.get(`${vaultUrl}/api/vault/unlock-methods`);
  expect(answer.status()).toBe(200);
  return /** @type {any[]} */ ((await answer.json()).methods).filter((method) => method.method_type === 3);
}

/** The ids of the live items in a device's change feed (not the manifest, whose id is all zeros). @param {any} feed */
const liveIds = (feed) => /** @type {any[]} */ (feed.changes).filter((c) => !c.deleted && c.id !== MANIFEST_ID).map((c) => c.id).sort();

/**
 * A same-origin request of the vault page, as the vault sends it (the sharing routes refuse a cookie request whose
 * fetch metadata is not same-origin).
 * @param {import("@playwright/test").Page} page @param {string} path
 * @returns {Promise<{ status: number, body: any }>}
 */
const pageGet = (page, path) =>
  page.evaluate(async (target) => {
    const answer = await fetch(target, { headers: { "Ferret-Protocol": "1" }, credentials: "same-origin" });
    return { status: answer.status, body: answer.status === 200 ? await answer.json() : null };
  }, path);

/** Goes to a screen of the open vault without loading the page again (a reload would lock it). @param {import("@playwright/test").Page} page @param {string} path */
async function goTo(page, path) {
  await page.evaluate((hash) => {
    window.location.hash = hash;
  }, `#${path}`);
}

/** The own sharing code on the Sharing page, once the keys are open. @param {import("@playwright/test").Page} page */
async function ownCode(page) {
  await goTo(page, "/sharing");
  const code = page.locator('[data-role="own-code"]');
  await expect(code).toHaveAttribute("data-code", /^\d{5}( \d{5}){5}$/, { timeout: 60_000 });
  return /** @type {string} */ (await code.getAttribute("data-code"));
}

/** The recipient's rows of the shared item ("Shared with me"). */
async function sharedRows() {
  await goTo(recipient.page, "/items?sh=1");
  await expect(recipient.page.locator('[data-role="list"]').or(recipient.page.locator('[data-role="list-empty"]')).first()).toBeVisible({ timeout: 30_000 });
  return findRows(recipient.page, names.shared);
}

/** The user name the recipient sees in the shared item. */
async function recipientSeesUser() {
  await goTo(recipient.page, `/items/${shareId}`);
  return recipient.page.locator('[data-role="field"][data-key="f0"] [data-role="value"]');
}

/** The administrator's shares of the shared item on the server, and its row of signatures, read by the new web vault. */
async function outgoingOfShared() {
  const { status, body } = await pageGet(kept.page, "/api/sharing/outgoing");
  expect(status).toBe(200);
  return {
    shares: /** @type {any[]} */ (body.shares).filter((s) => s.item_id === sharedId),
    item: /** @type {any[]} */ (body.items).find((i) => i.item_id === sharedId) ?? null,
  };
}

/** The release's tab, open on its list; unlocked again with the password if it locked itself while it waited. */
async function releaseTabReady() {
  const { page } = releaseTab;
  if (await sessionUnlock(page).isVisible()) {
    await unlockWith(page, secrets.password);
    await expect(sessionUnlock(page)).toHaveCount(0, { timeout: SLOW });
  }
  await openList(page);
  // Still the release's code: no page of the new build ran in this tab (it would have raised the database).
  expect(await vaultDatabase(page), "the release's tab still runs the release's web vault").toEqual(releaseDatabase);
}

/**
 * The vault's IndexedDB as the page has it: its version and whether it has the store `shared`. Every vault page of the
 * build with sharing raises the database to version 4 with that store when it loads; the release's pages never do.
 * @param {import("@playwright/test").Page} page
 * @returns {Promise<{ version: number, shared: boolean } | null>}
 */
const vaultDatabase = (page) =>
  page.evaluate(async () => {
    if (!(await indexedDB.databases()).some((d) => d.name === "ferret")) return null;
    return new Promise((resolve, reject) => {
      const open = indexedDB.open("ferret");
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const out = { version: db.version, shared: db.objectStoreNames.contains("shared") };
        db.close();
        resolve(out);
      };
    });
  });
/** The release tab's database when it was opened on the release. @type {{ version: number, shared: boolean } | null} */
let releaseDatabase = null;

/** The release's client modules (web/src of the tag), which the extension of the release is built from. */
async function releaseClient() {
  if (RELEASE_SRC === "") throw new Error("FERRET_E2E_RELEASE_SRC is not set: the drill hands the tests web/src of the release");
  const [api, events] = await Promise.all([import(`${RELEASE_SRC}/api.mjs`), import(`${RELEASE_SRC}/sync/events.mjs`)]);
  return { createApi: api.createApi, createLiveChannel: events.createLiveChannel };
}

test("the_release_gets_an_account_with_everything_in_it", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium (its virtual authenticator)");
  test.setTimeout(900_000);
  const context = await freshContext(browser);
  const page = await context.newPage();
  kept = { context, page };
  await setUpAccount(page);

  // A login item, the item the other scenarios know by the run's title, in a folder.
  await createItem(page, { name: secrets.itemTitle, username: secrets.itemUsername, password: secrets.itemPassword, url: secrets.itemUrl, notes: secrets.itemNotes });
  await page.locator('[data-role="edit"]').click();
  await expect(page.locator('[data-role="edit-form"]')).toBeVisible();
  await page.locator('[data-role="folder-input"]').fill(names.folder);
  await page.locator('[data-role="folder-input"]').press("Enter");
  await expect(page.locator('[data-role="folder-picked-chip"]', { hasText: names.folder })).toBeVisible();
  await page.locator('[data-role="save"]').click();
  await expect(page.locator('[data-role="folder-chip"]', { hasText: names.folder })).toBeVisible({ timeout: 30_000 });

  // An item with a one-time password.
  await createItem(page, { name: names.totp, username: "totp-user" });
  await page.locator('[data-role="edit"]').click();
  await expect(page.locator('[data-role="edit-form"]')).toBeVisible();
  await page.locator('[data-role="totp"]').fill(TOTP_SECRET);
  await page.locator('[data-role="save"]').click();
  await expect(page.locator('[data-role="item"] h1')).toContainText(names.totp, { timeout: 30_000 });
  await expect(page.locator('[data-role="item-card"][data-card="totp"]')).toBeVisible();

  // The item the administrator shares after the upgrade: made on the release, like any item of a vault that is upgraded.
  await createItem(page, { name: names.shared, username: USERS.made, password: `Pw-${tag}-shared`, url: "https://streaming.example.test" });

  // An item in the trash.
  await createItem(page, { name: names.trashed, username: "trash-user" });
  await openItem(page, names.trashed);
  await page.locator('[data-role="delete"]').click();
  await page.locator('[data-role="dialog-confirm"]').click();
  await expect(page.locator('[data-role="list"]')).toBeVisible({ timeout: 30_000 });
  await expect(await findRows(page, names.trashed)).toHaveCount(0);
  await openList(page);
  await page.locator('[data-role="trash-link"]').click();
  await expect(page.locator('[data-role="trash-item"]', { hasText: names.trashed })).toHaveCount(1, { timeout: 30_000 });
  await openList(page);
  await synced(page);
  sharedId = /** @type {string} */ (await (await findRows(page, names.shared)).first().getAttribute("data-id"));
  expect(sharedId).toMatch(/^[0-9a-f]{32}$/);

  leaveState();
});

test("the_release_gets_a_stricter_pin_rule_on_the_admin_pages", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(600_000);
  const context = await freshContext(browser);
  try {
    const page = await context.newPage();
    await page.goto(`${adminUrl}/settings/unlock`);
    if (new URL(page.url()).origin !== adminUrl) {
      await signInHere(page, { expectList: false });
      await page.waitForURL((url) => url.origin === adminUrl && url.pathname === "/settings/unlock", { timeout: SLOW });
    }
    const form = page.locator('form[method="post"]').filter({ has: page.locator('input[name="min_length"]') });
    await expect(form).toBeVisible({ timeout: 20_000 });
    await form.locator('input[name="pin_after_restart"]').uncheck({ force: true });
    await form.locator('input[name="min_length"]').fill(String(RULE.min_length));
    await form.locator('button[type="submit"]').click();
    // A stricter rule is announced first and saved when it is sent again with the confirmation in it.
    await expect(form.locator('input[name="confirm"]')).toHaveCount(1, { timeout: 20_000 });
    await form.locator('button[type="submit"]').click();
    await expect(form.locator('input[name="confirm"]')).toHaveCount(0, { timeout: 20_000 });
    const policy = await context.request.get(`${vaultUrl}/api/vault/policy`, { headers: API_HEADERS });
    expect(policy.status()).toBe(200);
    expect((await policy.json()).pin).toEqual(RULE);
  } finally {
    await context.close();
  }
});

test("the_release_gets_a_second_account_with_an_item_and_a_device", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(900_000);
  // The administrator invites a person on the release, who joins and makes an item of their own.
  const joined = await joinedPerson(browser, "second");
  try {
    second = { ...joined.person, item: `Own-${tag}-second` };
    await createItem(joined.page, { name: second.item, username: "own-user", password: `Pw-${tag}-own` });
    await synced(joined.page);
  } finally {
    await joined.context.close();
  }
  leaveState();
  // Their device: the extension's sign-in with their e-mail, master password and secret key, as on any release.
  secondDevice = await signInDevice({ vaultUrl, email: second.email, password: second.password, secretKey: second.secretKey });
  saw.second = liveIds(await changes(secondDevice));
  expect(saw.second).toHaveLength(1);
});

test("the_release_gets_a_device_with_tokens_and_a_passkey_method", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium (its virtual authenticator)");
  test.setTimeout(900_000);
  // The device: the extension's sign-in with the e-mail, the master password and the secret key.
  device = await signInDevice({ vaultUrl, email: secrets.email, password: secrets.password, secretKey: secrets.secretKey });
  saw.first = liveIds(await changes(device));
  expect(saw.first).toHaveLength(3);

  // The passkey method, on the methods page of the browser that stays open.
  const { context, page } = kept;
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
    },
  });
  await page.evaluate(() => {
    location.hash = "#/unlock-methods";
  });
  await expect(page.locator('[data-role="methods-page"]')).toBeVisible({ timeout: 30_000 });
  await pace();
  await page.locator('[data-role="methods-add"]').click();
  await answerReauth(page);
  const form = page.locator('[data-role="methods-name-form"]');
  await expect(form).toBeVisible({ timeout: 30_000 });
  await form.locator('[data-role="methods-name-input"]').fill(names.passkey);
  await form.locator('[data-role="methods-create"]').click();
  await expect(page.locator('[data-role="methods-confirm"]')).toBeVisible({ timeout: 30_000 });
  await page.locator('[data-role="methods-confirm"]').click();
  await expect(page.locator('[data-role="methods-done"]')).toBeVisible({ timeout: SLOW });
  expect(await serverPasskeys(page)).toHaveLength(1);

  // It opens the vault on the release: reload, one click, no password sign-in.
  await page.reload();
  await expect(passkeyButton(page)).toBeVisible({ timeout: 30_000 });
  await passkeyButton(page).click();
  await expect(sessionUnlock(page)).toHaveCount(0, { timeout: SLOW });
  await openList(page);
  await expect(await findRows(page, secrets.itemTitle)).toHaveCount(1, { timeout: 30_000 });
});

test("the_release_gets_a_tab_of_its_web_vault_that_stays_open", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(600_000);
  // A second browser of the administrator, on the release's web vault, signed in and open on its list. It is never loaded
  // again: after the swap it is a client of the administrator's that knows nothing of sharing, as an open tab or an extension not yet
  // updated is.
  const context = await freshContext(browser);
  const page = await context.newPage();
  releaseTab = { context, page };
  await signInOn(page);
  await expect(await findRows(page, names.shared)).toHaveCount(1, { timeout: 30_000 });
  await openList(page);
  // The release's database: a version below the one with sharing, and no store `shared` (checked again after the swap).
  releaseDatabase = await vaultDatabase(page);
  expect(releaseDatabase).not.toBeNull();
  expect(releaseDatabase?.shared).toBe(false);
  expect(releaseDatabase?.version).toBeLessThan(4);
});

test("the_host_makes_a_backup_with_the_release_and_upgrades_the_server", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(900_000);
  // A backup set of the release, as a server at home has before an upgrade.
  const set = await hostStep("backup");
  expect(set).toMatch(/^\d{8}T\d{6}Z$/);
  leave("backup", { set });
  // The image is swapped for the candidate on the same data; the browsers, the tab and the devices stay open.
  await hostStep("upgrade");
  // The vault sessions of the open browsers are still there on the new build.
  for (const { context } of [kept, releaseTab]) {
    await expect
      .poll(async () => (await context.request.get(`${vaultUrl}/api/auth/session`, { headers: { "Ferret-Protocol": "1" } })).status(), { timeout: 60_000 })
      .toBe(200);
  }
});

test("device_tokens_renew_and_the_pin_rule_is_kept", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(300_000);
  for (const [one, ids] of /** @type {const} */ ([[device, saw.first], [secondDevice, saw.second]])) {
    const refusedBefore = one.answers.length;
    // A renewal with the refresh token of the release, and a read with the new access token.
    await one.auth.refresh();
    expect(one.auth.state).toBe("ok");
    expect(liveIds(await changes(one))).toEqual(ids);
    // The rule the administrator set on the release, as the device reads it.
    expect((await one.api.get("/api/vault/policy")).pin).toEqual(RULE);
    expect(one.auth.state).toBe("ok");
    expect(one.answers.slice(refusedBefore), "nothing was refused").toEqual([]);
    // The upgrade made no sharing keys: a client that knows sharing makes them at its first unlock.
    await expect(one.api.get("/api/sharing/keys/self")).rejects.toMatchObject({ status: 404 });
  }
});

test("its_passkey_method_still_unlocks", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium (its virtual authenticator)");
  test.setTimeout(600_000);
  const { page } = kept;
  /** @type {string[]} */
  const requests = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/api/")) requests.push(`${request.method()} ${url.pathname}`);
  });
  // A reload loads the web vault of the new build; the session of the release is still good, so it offers the passkey.
  await page.reload();
  await expect(sessionUnlock(page)).toBeVisible({ timeout: 30_000 });
  await expect(passkeyButton(page)).toBeVisible({ timeout: 30_000 });
  await passkeyButton(page).click();
  await expect(sessionUnlock(page)).toHaveCount(0, { timeout: SLOW });
  expect(requests.filter((r) => r.includes("/opaque/")), "no password sign-in ran").toEqual([]);
  await openList(page);
  await expect(await findRows(page, secrets.itemTitle)).toHaveCount(1, { timeout: 30_000 });
  // The one-time password is the one of the reference at the page's clock.
  await openItem(page, names.totp);
  const code = page.locator('[data-role="totp-code"]');
  await expect
    .poll(async () => (await code.innerText()).replace(/\s/g, "") === totpReference(TOTP_SECRET, Math.floor((await page.evaluate(() => Date.now())) / 1000)), { timeout: 30_000 })
    .toBe(true);
  expect(await serverPasskeys(page)).toHaveLength(1);
  // This browser's trash, which the new web vault reads from what the old one left, still has the deleted item.
  await openList(page);
  await page.locator('[data-role="trash-link"]').click();
  await expect(page.locator('[data-role="trash-item"]', { hasText: names.trashed })).toHaveCount(1, { timeout: 30_000 });
  await openList(page);
  // The first unlock on the new build made the account's sharing keys.
  await ownCode(page);
  const own = await pageGet(page, "/api/sharing/keys/self");
  expect(own.status).toBe(200);
  expect(own.body.key_generation).toBe(1);
  keys.first = own.body.sign_public;
  leaveState();
});

test("they_share_at_once_after_the_upgrade", async ({ browser, browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(900_000);
  // The invited person opens their vault in the new web vault: their first unlock there makes their sharing keys.
  const context = await freshContext(browser);
  const page = await context.newPage();
  recipient = { context, page };
  await signInOn(page, { account: second });
  await expect(await findRows(page, second.item)).toHaveCount(1, { timeout: 30_000 });
  const codeB = await ownCode(page);
  const own = await pageGet(page, "/api/sharing/keys/self");
  expect(own.status).toBe(200);
  expect(own.body.key_generation).toBe(1);
  keys.second = own.body.sign_public;
  leaveState();

  // The administrator shares the item they made on the release: the e-mail, the comparison of the codes, the share.
  const codeA = await ownCode(kept.page);
  expect(codeA).not.toBe(codeB);
  await openItem(kept.page, names.shared);
  await kept.page.locator('[data-role="share"]').click();
  const dialog = kept.page.locator('[data-role="share-dialog"]');
  await dialog.locator('[data-role="share-email"]').fill(second.email);
  await dialog.locator('[data-role="share-next"]').click();
  await expect(dialog.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", codeB, { timeout: 20_000 });
  await dialog.locator('[data-role="compare-match"]').click();
  await dialog.locator('[data-role="share-confirm"]').click();
  await expect(dialog.locator('[data-role="share-done"]')).toContainText(`“${names.shared}” is shared with ${second.email}.`, { timeout: 30_000 });
  await dialog.locator('[data-role="share-done-close"]').click();
  await expect(kept.page.locator('[data-role="item-head"]')).toContainText("Shared with 1", { timeout: 20_000 });

  // The invited person confirms the administrator with the comparison, and the item arrives, read only.
  await goTo(page, "/sharing");
  const waiting = page.locator('[data-role="waiting-share"]', { hasText: secrets.email });
  await expect(waiting).toContainText(`Confirm ${secrets.email} to see 1 shared item`, { timeout: 30_000 });
  await waiting.locator('[data-role="waiting-confirm"]').click();
  const step = page.locator('[data-role="compare-step"]');
  await expect(step.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", codeA, { timeout: 20_000 });
  await step.locator('[data-role="compare-match"]').click();
  await expect(page.locator('[data-role="sharing-message"]')).toContainText(`${secrets.email} is confirmed.`);
  const rows = await sharedRows();
  await expect(rows).toHaveCount(1, { timeout: 30_000 });
  await expect(rows.first()).toContainText(`Shared by ${secrets.email}`);
  shareId = /** @type {string} */ (await rows.first().getAttribute("data-id"));
  expect(shareId).toMatch(/^[0-9a-f]{32}$/);
  await expect(await recipientSeesUser()).toHaveText(USERS.made, { timeout: 30_000 });
  for (const role of ["edit", "delete"]) await expect(page.locator(`[data-role="item"] [data-role="${role}"]`)).toHaveCount(0);
});

test("a_release_extension_of_the_recipient_shows_nothing_wrong", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(600_000);
  // Their device, signed in on the release, with the release's own transport and event channel (what its extension runs).
  const { createApi, createLiveChannel } = await releaseClient();
  const api = createApi({ base: vaultUrl, fetchImpl: secondDevice.fetchImpl, auth: secondDevice.auth });
  const refusedBefore = secondDevice.answers.length;
  const feed = await api.get("/api/sync/changes?since=0&limit=500", { shape: "changes_res" });
  /** @type {(number | null)[]} */
  const hints = [];
  /** @type {string[]} */
  const states = [];
  const channel = createLiveChannel({ api, onHint: (seq) => hints.push(seq), onState: (state) => states.push(state), win: new EventTarget() });
  // The raw stream beside it, to see that the server does tell their device of the share (the event the release ignores).
  const raw = await holdStream(secondDevice);
  channel.start();
  try {
    await expect.poll(() => channel.state(), { timeout: 30_000, message: "the release's channel goes live" }).toBe("live");
    // The administrator edits the shared item in the new web vault: the recipient's new web vault shows the edit, and their
    // device hears `shared`.
    await editItem(kept.page, names.shared, { username: USERS.edited });
    await expect(await recipientSeesUser()).toHaveText(USERS.edited, { timeout: 30_000 });
    await expect.poll(() => raw.seen.filter((f) => f.event === "shared").length, { timeout: 30_000 }).toBeGreaterThan(0);
    await new Promise((resolve) => setTimeout(resolve, 3_000));
    expect(channel.state(), "the release's channel is still live").toBe("live");
  } finally {
    channel.stop();
    raw.close();
  }
  // The channel never failed, and every hint is the sequence of their own vault, which nothing changed: nothing to sync.
  expect(states.filter((s) => s !== "connecting" && s !== "live"), "the release's channel only connected and went live").toEqual([]);
  expect(hints.length).toBeGreaterThan(0);
  expect(hints.every((seq) => seq === feed.latest_seq), `hints ${JSON.stringify(hints)} are the vault's own sequence ${feed.latest_seq}`).toBe(true);
  // Their feed is their own item as before: no shared item, nothing of the administrator's vault.
  const after = await api.get("/api/sync/changes?since=0&limit=500", { shape: "changes_res" });
  expect(liveIds(after)).toEqual(saw.second);
  expect(after.latest_seq).toBe(feed.latest_seq);
  expect(secondDevice.answers.slice(refusedBefore), "nothing was refused").toEqual([]);
  expect(secondDevice.auth.state).toBe("ok");
});

test("a_release_client_of_the_sharer_edits_and_deletes_a_shared_item_without_breaking_the_share", async ({ browserName }) => {
  test.skip(browserName !== "chromium", "the drill runs in Chromium");
  test.setTimeout(900_000);
  const { page } = releaseTab;
  const errorsBefore = findings.consoleErrors.length;
  await releaseTabReady();
  // The release's tab has the edit of the new web vault (its sync runs on the new server as before).
  await openItem(page, names.shared);
  await expect(page.locator('[data-role="item"]')).toContainText(USERS.edited, { timeout: 60_000 });

  // It edits the shared item as any item: a plain write under the same item key, with no signature for the recipients.
  await editItem(page, names.shared, { username: USERS.old });
  await synced(page);
  // The recipient gets it once a client of the administrator that knows sharing has signed the new version: their new web
  // vault, which is open, signs it at its next sync.
  await expect(await recipientSeesUser()).toHaveText(USERS.old, { timeout: 120_000 });
  // The share stands: it is still on the administrator's Sharing page, not paused, and the server's newest signed revision
  // is the release client's write.
  const { shares, item } = await outgoingOfShared();
  expect(shares.map((s) => ({ email: s.recipient_email, paused: s.paused }))).toEqual([{ email: second.email, paused: false }]);
  const feed = await kept.context.request.get(`${vaultUrl}/api/sync/changes?since=0&limit=500`, { headers: { "Ferret-Protocol": "1" } });
  const current = /** @type {any[]} */ ((await feed.json()).changes).find((c) => c.id === sharedId);
  expect(item?.signed_rev).toBe(current.rev);
  await goTo(kept.page, "/sharing");
  await expect(kept.page.locator('[data-role="outgoing-share"]', { hasText: second.email })).toHaveCount(1, { timeout: 20_000 });

  // It deletes the shared item: the deletion ends the share.
  await releaseTabReady();
  await openItem(page, names.shared);
  await page.locator('[data-role="delete"]').click();
  await page.locator('[data-role="dialog-confirm"]').click();
  await expect(page.locator('[data-role="list"]')).toBeVisible({ timeout: 30_000 });
  await synced(page);
  // The item leaves the recipient's list and their browser store.
  await expect(await sharedRows()).toHaveCount(0, { timeout: 60_000 });
  await expect.poll(async () => JSON.stringify((await readStores(recipient.page)).shared.keys).includes(shareId), { timeout: 30_000 }).toBe(false);
  // No share of it is left on the server, and the administrator's Sharing page, still open from the check above, drops it
  // without being opened again (it follows what the sharer's side reads at the sync of the deletion).
  expect((await outgoingOfShared()).shares).toEqual([]);
  await expect(kept.page.locator('[data-role="outgoing-share"]', { hasText: second.email })).toHaveCount(0, { timeout: 30_000 });
  // The release's tab showed nothing wrong: no console error, and its sync is up to date or at work (not failed, halted,
  // offline, retrying or signed out). It ran the release's code to the end.
  expect(findings.consoleErrors.slice(errorsBefore), "console errors of the release's tab and the other pages").toEqual([]);
  await expect(page.locator('[data-role="sync-status"]')).toHaveAttribute("data-state", /^(idle|syncing)$/, { timeout: 30_000 });
  expect(await vaultDatabase(page), "the release's tab still runs the release's web vault").toEqual(releaseDatabase);
  leave("upgrade-before", { passkey: "unlocked", devices: "renewed", shared: "edited and ended by the release's client" });
});
