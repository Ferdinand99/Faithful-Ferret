// Sharing an item between two accounts of the server, with the real server, the real core and two browser contexts (spec
// Fase 1 § 8.9): the administrator of the run (A) shares an item with a person they invite (B). Both compare the 30-digit
// sharing codes, A shares, B confirms A and the item arrives in B's list as "Shared by <A>", read only. An edit of A reaches
// B within five seconds; B can use the password and the one-time code of the item; a share from a sender B has not
// confirmed waits under "Waiting for you"; and a stop removes the item from B's list and from B's browser store. When B
// replaces their keys, A's Sharing page says "Key changed" for B; when A then replaces their own, the re-key cannot seal to B
// any more, B's share ends, and the page names it.
//
// Screenshots of the Sharing page, the share dialog and the shared item are left at desktop and phone width.
import { randomBytes, createHmac } from "node:crypto";
import { joinedPerson } from "./accounts.mjs";
import {
  createItem, editItem, expect, findRows, freshContext, noViolations, openItem, openList, readStores, requireAccount, secrets, shot, signInOn, synced,
  test,
} from "./support.mjs";

test.describe.configure({ mode: "serial" });
// A step that waits for something that never comes fails with its own name and line, not with the test's timeout.
test.use({ actionTimeout: 60_000 });
noViolations();

const tag = randomBytes(4).toString("hex");
const NAME = `Netflix-${tag}`;
const PASSWORD = `pw-${tag}-shared-correct`;
const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/** Within five seconds, as the design says an edit reaches a recipient. */
const FIVE_SECONDS = 5_000;

/** The two people of the file, each in a browser context of their own. @type {{ page: import("@playwright/test").Page, context: import("@playwright/test").BrowserContext, email: string } | null} */
let a = null;
/** @type {{ page: import("@playwright/test").Page, context: import("@playwright/test").BrowserContext, email: string } | null} */
let b = null;
/** B's id of the share (the id the shared item has in B's list). */
let shareId = "";

const people = () => {
  if (a === null || b === null) throw new Error("the first test of this file signs both people in");
  return { a, b };
};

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
  await expect(code).toHaveAttribute("data-code", /^\d{5}( \d{5}){5}$/, { timeout: 30_000 });
  return /** @type {string} */ (await code.getAttribute("data-code"));
}

/** A screenshot at desktop width and one at phone width. @param {import("@playwright/test").Page} page @param {string} name */
async function shots(page, name) {
  await shot(page, `${name}-desktop`);
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  // Nothing may be wider than the phone's screen.
  expect.soft(await page.evaluate(() => document.documentElement.scrollWidth), `${name}: no sideways scroll on a phone`).toBeLessThanOrEqual(390);
  await shot(page, `${name}-phone`);
  if (size) await page.setViewportSize(size);
}

/** RFC 6238 (SHA-1, 6 digits, 30 seconds), written from the RFC so that it shares no code with the core. @param {string} secret @param {number} seconds */
function reference(secret, seconds) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secret) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) key.push(Number.parseInt(bits.slice(i, i + 8), 2));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(seconds / 30)));
  const mac = createHmac("sha1", Buffer.from(key)).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const number = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(number % 1_000_000).padStart(6, "0");
}

/** B's row of the shared item in the list ("Shared with me"). */
async function sharedRow() {
  const { b: bee } = people();
  await goTo(bee.page, "/items?sh=1");
  await expect(bee.page.locator('[data-role="list"]')).toBeVisible();
  return findRows(bee.page, NAME);
}

/** Compares the codes on B's side for A and answers "All 30 digits match". @param {string} codeA */
async function confirmOnB(codeA) {
  const { a: ay, b: bee } = people();
  await goTo(bee.page, "/sharing");
  const waiting = bee.page.locator('[data-role="waiting-share"]', { hasText: ay.email });
  await expect(waiting).toContainText(`Confirm ${ay.email} to see 1 shared item`, { timeout: 30_000 });
  await waiting.locator('[data-role="waiting-confirm"]').click();
  const step = bee.page.locator('[data-role="compare-step"]');
  await expect(step.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", codeA, { timeout: 20_000 });
  // Neither answer has the focus when the step opens.
  await expect(step.locator('[data-role="compare-match"]')).not.toBeFocused();
  await expect(step.locator('[data-role="compare-no-match"]')).not.toBeFocused();
  await step.locator('[data-role="compare-match"]').click();
  await expect(bee.page.locator('[data-role="sharing-message"]')).toContainText(`${ay.email} is confirmed.`);
}

test.afterAll(async () => {
  await a?.context.close().catch(() => {});
  await b?.context.close().catch(() => {});
});

test("both_compare_codes_and_the_first_share_arrives", async ({ browser }) => {
  test.setTimeout(900_000);
  requireAccount();
  const contextA = await freshContext(browser);
  const pageA = await contextA.newPage();
  await signInOn(pageA);
  a = { context: contextA, page: pageA, email: secrets.email };
  const joined = await joinedPerson(browser, "sharee");
  b = { context: joined.context, page: joined.page, email: joined.person.email };

  await createItem(pageA, { name: NAME, username: "ingrid", password: PASSWORD, url: "https://netflix.example.test" });
  await synced(pageA);

  // Each reads their own code on their Sharing page.
  const codeB = await ownCode(b.page);
  const codeA = await ownCode(pageA);
  expect(codeA).not.toBe(codeB);
  await shots(pageA, "sharing-page");

  // A shares: the e-mail, then the comparison (the code A's vault shows for B is the one B reads on their screen).
  await openItem(pageA, NAME);
  await pageA.locator('[data-role="share"]').click();
  const dialog = pageA.locator('[data-role="share-dialog"]');
  await expect(dialog).toHaveAttribute("role", "dialog");
  await expect(dialog.locator('[data-role="share-email"]')).toBeFocused();
  await dialog.locator('[data-role="share-email"]').fill(b.email);
  await dialog.locator('[data-role="share-next"]').click();
  await expect(dialog.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", codeB, { timeout: 20_000 });
  await expect(dialog.locator('[data-role="compare-own"]')).toHaveAttribute("data-code", codeA);
  await expect(dialog.locator('[data-role="compare-match"]')).not.toBeFocused();
  await shots(pageA, "share-dialog-compare");
  await dialog.locator('[data-role="compare-match"]').click();
  await expect(dialog.locator('[data-role="share-summary"]')).toContainText(`Share “${NAME}” with ${b.email}: they can see and use the password`);
  await dialog.locator('[data-role="share-confirm"]').click();
  await expect(dialog.locator('[data-role="share-done"]')).toContainText(`“${NAME}” is shared with ${b.email}.`, { timeout: 30_000 });
  await dialog.locator('[data-role="share-done-close"]').click();
  await expect(pageA.locator('[data-role="recipient"]')).toContainText(b.email, { timeout: 20_000 });
  await expect(pageA.locator('[data-role="item-head"]')).toContainText("Shared with 1");

  // B confirms A (the share waits until B does), and the item arrives, read only.
  await confirmOnB(codeA);
  const rows = await sharedRow();
  await expect(rows).toHaveCount(1, { timeout: 30_000 });
  await expect(rows.first()).toContainText(`Shared by ${a.email}`);
  shareId = /** @type {string} */ (await rows.first().getAttribute("data-id"));
  expect(shareId).toMatch(/^[0-9a-f]{32}$/);
  await rows.first().locator('[data-role="item-link"]').click();
  const item = b.page.locator('[data-role="item"]');
  await expect(item.locator("h1")).toContainText(NAME);
  await expect(item.locator('[data-notice="shared"]')).toContainText(`${a.email} shares this item with you.`);
  for (const role of ["edit", "delete", "more", "share"]) await expect(item.locator(`[data-role="${role}"]`)).toHaveCount(0);
  await shots(b.page, "shared-item");
  // The edit address of the shared item goes back to its view.
  await goTo(b.page, `/items/${shareId}/edit`);
  await expect(b.page).toHaveURL(new RegExp(`#/items/${shareId}$`));
  await expect(b.page.locator('[data-role="edit-form"]')).toHaveCount(0);
});

test("an_edit_by_the_sharer_reaches_the_recipient_within_five_seconds", async () => {
  test.setTimeout(300_000);
  const { a: ay, b: bee } = people();
  await goTo(bee.page, `/items/${shareId}`);
  const user = bee.page.locator('[data-role="field"][data-key="f0"] [data-role="value"]');
  await expect(user).toHaveText("ingrid", { timeout: 20_000 });
  await editItem(ay.page, NAME, { username: "ingrid-2" });
  await expect(user).toHaveText("ingrid-2", { timeout: FIVE_SECONDS });
});

test("the_recipient_signs_in_with_password_and_totp_of_the_shared_item", async () => {
  test.setTimeout(300_000);
  const { a: ay, b: bee } = people();
  // A adds a one-time password to the item.
  await openItem(ay.page, NAME);
  await ay.page.locator('[data-role="edit"]').click();
  await ay.page.locator('[data-role="totp"]').fill(SECRET);
  await ay.page.locator('[data-role="save"]').click();
  await expect(ay.page.locator('[data-role="item-card"][data-card="totp"]')).toBeVisible({ timeout: 30_000 });

  // B has what a sign-in at the service needs: the password and the current code.
  await goTo(bee.page, `/items/${shareId}`);
  const code = bee.page.locator('[data-role="totp-code"]');
  await expect(code).toHaveText(/^\d{3} \d{3}$/, { timeout: 30_000 });
  await expect.poll(async () => {
    const shown = (await code.innerText()).replace(/\s/g, "");
    const now = Math.floor(Date.now() / 1000);
    return [now - 30, now, now + 30].map((s) => reference(SECRET, s)).includes(shown);
  }, { timeout: 35_000, message: "the code B sees is the code of the secret A stored" }).toBe(true);
  await bee.page.locator('[data-role="reveal"][data-key="f1"]').click();
  await expect(bee.page.locator('[data-role="value"][data-key="f1"]')).toHaveText(PASSWORD);
  await bee.page.locator('[data-role="reveal"][data-key="f1"]').click();
});

test("a_share_from_an_unverified_sender_waits_on_the_sharing_page", async () => {
  test.setTimeout(300_000);
  const { a: ay, b: bee } = people();
  // B removes A from their contacts: A's share waits for a new comparison, and the item leaves B's list.
  await goTo(bee.page, "/sharing");
  const contact = bee.page.locator('[data-role="contact"]', { hasText: ay.email });
  await contact.locator('[data-role="contact-remove"]').click();
  await bee.page.locator('[data-role="dialog-confirm"]').click();
  await expect(bee.page.locator('[data-role="waiting-share"]', { hasText: ay.email })).toContainText(`Confirm ${ay.email} to see 1 shared item`, { timeout: 30_000 });
  await shots(bee.page, "sharing-waiting");
  await expect(await sharedRow()).toHaveCount(0, { timeout: 20_000 });

  // "Confirm" with the comparison brings it back.
  const codeA = await ownCode(ay.page);
  await confirmOnB(codeA);
  await expect(await sharedRow()).toHaveCount(1, { timeout: 30_000 });
});

test("keep_mine_on_another_device_of_the_sharer_keeps_the_share_and_the_recipient_sees_the_kept_version", async ({ browser }) => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  // A second device of A holds the shared item, changes it offline while A's first device changes it too, and keeps its own
  // version in the conflict: the version goes up under a fresh item key, and B's share goes with it.
  const context = await freshContext(browser);
  try {
    const page = await context.newPage();
    await signInOn(page);
    await openList(page);
    await expect(await findRows(page, NAME)).toHaveCount(1, { timeout: 30_000 });
    await synced(page);
    await context.setOffline(true);
    await editItem(page, NAME, { username: "ingrid-kept" });
    await editItem(ay.page, NAME, { username: "ingrid-server" });
    await synced(ay.page);
    await context.setOffline(false);
    await openList(page);
    await expect(page.locator('[data-role="conflict-note"]')).toBeVisible({ timeout: 60_000 });
    await page.locator('[data-role="first-conflict"]').click();
    await page.locator('[data-role="keep-mine"]').click();
    await page.locator('[data-role="dialog-confirm"]').click();
    await synced(page);
    // B reads the kept version with the key the re-key sealed to B.
    await goTo(bee.page, `/items/${shareId}`);
    const user = bee.page.locator('[data-role="field"][data-key="f0"] [data-role="value"]');
    await expect(user).toHaveText("ingrid-kept", { timeout: 120_000 });
    // The share is still A's, on both devices, and no note says it ended.
    for (const p of [page, ay.page]) {
      await goTo(p, "/sharing");
      await expect(p.locator('[data-role="outgoing-share"]', { hasText: bee.email })).toHaveCount(1, { timeout: 30_000 });
      await expect(p.locator('[data-role="sharing-note"]', { hasText: bee.email })).toHaveCount(0);
    }
  } finally {
    await context.close().catch(() => {});
  }
});

test("stop_sharing_removes_it_from_the_recipients_list_and_storage", async () => {
  test.setTimeout(300_000);
  const { a: ay, b: bee } = people();
  await expect(await sharedRow()).toHaveCount(1, { timeout: 30_000 });
  const before = await readStores(bee.page);
  expect(JSON.stringify(before.shared.keys)).toContain(shareId);

  // A stops: the question, then "has seen the password", with "Change password now".
  await openItem(ay.page, NAME);
  await ay.page.locator('[data-role="recipient"]', { hasText: bee.email }).locator('[data-role="stop-share"]').click();
  await ay.page.locator('[data-role="dialog-confirm"]').click();
  const done = ay.page.locator('[data-role="stop-done"]');
  await expect(done).toHaveText(`${bee.email} has seen the password. Change it at the service.`, { timeout: 30_000 });
  await shots(ay.page, "stop-done");
  await ay.page.locator('[data-role="stop-change-password"]').click();
  await expect(ay.page.locator('[data-role="edit-form"]')).toBeVisible();
  await expect(ay.page.locator('[data-role="password"]')).not.toHaveValue("", { timeout: 10_000 });
  await expect(ay.page.locator('[data-role="password"]')).toHaveAttribute("type", "text");
  await ay.page.locator('[data-role="save"]').click();
  await expect(ay.page.locator('[data-role="item"] h1')).toContainText(NAME, { timeout: 30_000 });
  await expect(ay.page.locator('[data-role="recipient"]')).toHaveCount(0);

  // B: the item leaves the list, and nothing of the share stays in B's browser store.
  await expect(await sharedRow()).toHaveCount(0, { timeout: 30_000 });
  await expect.poll(async () => JSON.stringify((await readStores(bee.page)).shared.keys).includes(shareId), { timeout: 20_000 }).toBe(false);
});

test("new_keys_show_as_key_changed_and_a_share_the_re_key_ends_is_named", async () => {
  test.setTimeout(300_000);
  const { a: ay, b: bee } = people();
  // The new password of the stop above is on the server first: a share of an item with a change waiting is refused.
  await synced(ay.page);
  // A shares the item with B again: B is confirmed with these keys, so the dialog goes straight to what B gets.
  await openItem(ay.page, NAME);
  await ay.page.locator('[data-role="share"]').click();
  const dialog = ay.page.locator('[data-role="share-dialog"]');
  await dialog.locator('[data-role="share-email"]').fill(bee.email);
  await dialog.locator('[data-role="share-next"]').click();
  await dialog.locator('[data-role="share-confirm"]').click();
  await expect(dialog.locator('[data-role="share-done"]')).toBeVisible({ timeout: 30_000 });
  await dialog.locator('[data-role="share-done-close"]').click();
  await expect(await sharedRow()).toHaveCount(1, { timeout: 30_000 });

  // B replaces their sharing keys: a new code.
  const oldB = await ownCode(bee.page);
  await bee.page.locator('[data-role="rotate-keys"]').click();
  await bee.page.locator('[data-role="dialog-confirm"]').click();
  await expect(bee.page.locator('[data-role="sharing-message"]')).toContainText("Your sharing keys were replaced", { timeout: 30_000 });
  await expect(bee.page.locator('[data-role="own-code"]')).not.toHaveAttribute("data-code", oldB);

  // On A's Sharing page B is no longer "Confirmed": B's key changed, and the codes are to be compared again.
  await goTo(ay.page, "/sharing");
  const contact = ay.page.locator('[data-role="contact"]', { hasText: bee.email });
  await expect(contact).toHaveAttribute("data-state", "changed", { timeout: 30_000 });
  await expect(contact.locator('[data-role="contact-state"]')).toHaveText("Key changed");
  await expect(contact.locator('[data-role="contact-compare-again"]')).toHaveText("Compare codes again");

  // A replaces their own keys: every shared item is re-keyed, B can no longer be sealed to, and B's share ends, named.
  await ay.page.locator('[data-role="rotate-keys"]').click();
  await ay.page.locator('[data-role="dialog-confirm"]').click();
  await expect(ay.page.locator('[data-role="sharing-message"]')).toContainText(`The share with ${bee.email} ends too: their key has changed.`, { timeout: 30_000 });
  const note = ay.page.locator('[data-role="sharing-note"][data-note="ended"]');
  await expect(note).toContainText(`The share of “${NAME}” with ${bee.email} ended: their key has changed.`);
  await expect(ay.page.locator('[data-role="outgoing-share"]', { hasText: bee.email })).toHaveCount(0);
  await shots(ay.page, "sharing-ended");

  // B: the item leaves B's list. B's vault holds nothing else, so the list hides its search field as the item goes: the
  // helper's search tolerates that (it once waited for the field until the test's timeout, a flake in WebKit).
  await expect(await sharedRow()).toHaveCount(0, { timeout: 30_000 });
  // The note goes once A dismisses it.
  await note.locator('[data-role="ended-dismiss"]').click({ timeout: 20_000 });
  await expect(note).toHaveCount(0);
});
