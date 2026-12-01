// A lying server against sharing (spec Fase 1 § 8.9, § 4.5, § 8.8; the L2 plan's task 11): the malicious proxy of the stack
// (web/test/e2e-stack/evil/sharing.mjs) reshapes the answers of `/api/sharing/*` while the administrator of the run (A) and a
// person she invites (B) share in two browser contexts with the real server and the real core. What a lie may never do:
// make a code match that should not, open a grant or a row that does not check out, bring an older version, an older book
// or older keys back, or keep a stopped share's new versions readable. What it may do (the known limit of § 8.8): a server
// that hides a stop keeps the recipient's last version on her screen.
//
// Each lie is switched off again at the end of its test, and an honest round brings the right state back (the control that
// the lie, and nothing else, was the cause).
import { randomBytes } from "node:crypto";
import { joinedPerson } from "./accounts.mjs";
import {
  createItem, editItem, evil, evilSession, evilUrl, expect, findRows, freshContext, lockNow, noViolations, openItem, readStores, requireAccount,
  secrets, shot, signInHere, signInOn, test, unlockWith, vaultUrl,
} from "./support.mjs";

test.describe.configure({ mode: "serial" });
noViolations();

const tag = randomBytes(4).toString("hex");
const X = `Evil-X-${tag}`;
const Y = `Evil-Y-${tag}`;
const Z = `Evil-Z-${tag}`;
const CODE = /^\d{5}( \d{5}){5}$/;
/** How long a lie is given to take hold before the test says it did not (a round of the feed takes a second or two). */
const SETTLE = 8_000;

/** @typedef {{ page: import("@playwright/test").Page, context: import("@playwright/test").BrowserContext, email: string, password: string, secretKey: string }} Person */
/** @type {Person | null} */
let a = null;
/** @type {Person | null} */
let b = null;
/** The own codes, as each one's Sharing page shows them. */
const codes = { a: "", b: "" };
/** B's id of the share of X (the id the item has in B's list). */
let shareX = "";

const people = () => {
  if (a === null || b === null) throw new Error("the first test of this file signs both people in");
  return { a, b };
};

/** Goes to a screen of the open vault without loading the page again (a reload would lock it). @param {import("@playwright/test").Page} page @param {string} path */
const goTo = (page, path) => page.evaluate((hash) => {
  window.location.hash = hash;
}, `#${path}`);

/** A round of the feed now (the feed runs one on focus). @param {import("@playwright/test").Page} page */
const round = (page) => page.evaluate(() => window.dispatchEvent(new Event("focus")));

/** Waits `ms` (a lie must have had its chance before "it never shows" means anything). @param {number} ms */
const settle = (ms = SETTLE) => new Promise((resolve) => setTimeout(resolve, ms));

/** The own sharing code on the Sharing page, once the keys are open. @param {import("@playwright/test").Page} page */
async function ownCode(page) {
  await goTo(page, "/sharing");
  const code = page.locator('[data-role="own-code"]');
  await expect(code).toHaveAttribute("data-code", CODE, { timeout: 30_000 });
  return /** @type {string} */ (await code.getAttribute("data-code"));
}

/** What the malicious server recorded of sharing (ids of the shares made, counts). */
async function recorded() {
  const response = await fetch(`${evilUrl}/recorded`);
  return /** @type {{ shares_made: { share_id: string, item_id: string, recipient_id: string }[], key_writes: number }} */ ((await response.json()).sharing);
}

/** How many answers each mode reshaped so far, and how many it could not tell its lie in (the lying server's control port). */
async function counts() {
  const response = await fetch(`${evilUrl}/recorded`);
  const body = await response.json();
  return { reshaped: /** @type {Record<string, number>} */ (body.reshaped ?? {}), unserved: /** @type {Record<string, number>} */ (body.unserved ?? {}) };
}

/** The lie that is on, and the counts from the moment it was switched on. @type {{ mode: string, counts: Awaited<ReturnType<typeof counts>>, others?: boolean } | null} */
let lieOn = null;

/**
 * The lie that is on was told: at least one answer was reshaped while it was on, and none was left untold. Without this a
 * test whose lie never reached the client would pass on the honest state alone.
 */
async function checkLied() {
  if (lieOn === null) return;
  const { mode, counts: before, others } = lieOn;
  lieOn = null;
  const after = await counts();
  expect(after.reshaped[mode] ?? 0, `the lying server told its ${mode} lie at least once`).toBeGreaterThan(before.reshaped[mode] ?? 0);
  // A lie aimed at every reader may find one it cannot lie to (a book with no older revision): `others` allows that.
  if (!others) expect(after.unserved[mode] ?? 0, `${mode} never failed to tell its lie`).toBe(before.unserved[mode] ?? 0);
}

/**
 * Switches a lie on (after checking that the one before it was told). `others`: other readers may be ones the lie cannot be
 * told to. @param {string} mode @param {Record<string, unknown>} [params] @param {{ others?: boolean }} [how]
 */
async function liar(mode, params = {}, { others = false } = {}) {
  await checkLied();
  const before = await counts();
  const on = await evil(mode, params);
  lieOn = { mode, counts: before, others };
  return on;
}

/** Back to the honest server (after checking that the lie that was on was told). */
async function honest() {
  await checkLied();
  await evil("honest");
}

/** B's rows of shared items with this name ("Shared with me"). @param {string} name */
async function sharedRows(name) {
  const { b: bee } = people();
  await goTo(bee.page, "/items?sh=1");
  await expect(bee.page.locator('[data-role="list"]')).toBeVisible();
  return findRows(bee.page, name);
}

/** Whether B's list holds the item, after a round. @param {string} name @param {number} count @param {number} [timeout] */
async function expectShared(name, count, timeout = 30_000) {
  const { b: bee } = people();
  await expect.poll(async () => {
    await round(bee.page);
    return (await sharedRows(name)).count();
  }, { timeout, message: `${name} ${count === 0 ? "is not" : "is"} in B's list` }).toBe(count);
}

/** That B's list never shows the item while a lie is on: rounds during SETTLE, the count stays 0. @param {string} name */
async function neverShared(name) {
  const { b: bee } = people();
  const until = Date.now() + SETTLE;
  while (Date.now() < until) {
    await round(bee.page);
    await settle(1_000);
    expect(await (await sharedRows(name)).count(), `${name} must never be in B's list`).toBe(0);
  }
}

/** The user name B's view of a shared item shows. */
const userOnB = () => people().b.page.locator('[data-role="item"] [data-role="field"][data-key="f0"] [data-role="value"]');

/** A shares item `name` with `email`, who is confirmed already: the dialog goes straight to what she gets. @param {string} name @param {string} email */
async function shareConfirmed(name, email) {
  const { a: ay } = people();
  await openItem(ay.page, name);
  await ay.page.locator('[data-role="share"]').click();
  const dialog = ay.page.locator('[data-role="share-dialog"]');
  await dialog.locator('[data-role="share-email"]').fill(email);
  await dialog.locator('[data-role="share-next"]').click();
  await dialog.locator('[data-role="share-confirm"]').click({ timeout: 30_000 });
  await expect(dialog.locator('[data-role="share-done"]')).toBeVisible({ timeout: 30_000 });
  await dialog.locator('[data-role="share-done-close"]').click();
}

/** The share id the server made last for the item `name` of A (from what the malicious server recorded). @param {number} count how many shares were made before */
async function sharesAfter(count) {
  const made = (await recorded()).shares_made;
  return made.slice(count).map((m) => m.share_id);
}

/** A row of B's Sharing page "Waiting for you" for A in `state`. @param {string} state */
const waitingFromA = (state) => people().b.page.locator(`[data-role="waiting-share"][data-state="${state}"]`, { hasText: people().a.email });

test.afterAll(async () => {
  if (evilUrl !== "") await evil("honest").catch(() => {});
  await a?.context.close().catch(() => {});
  await b?.context.close().catch(() => {});
});

test("a_swapped_key_shows_another_code_and_sharing_stops_at_not_matching", async ({ browser }) => {
  test.setTimeout(900_000);
  requireAccount();
  await honest();
  const contextA = await freshContext(browser);
  const pageA = await contextA.newPage();
  await signInOn(pageA);
  a = { context: contextA, page: pageA, email: secrets.email, password: secrets.password, secretKey: secrets.secretKey };
  const joined = await joinedPerson(browser, "evil-recipient");
  b = { context: joined.context, page: joined.page, ...joined.person };
  await createItem(pageA, { name: X, username: "x-1", password: `pw-${tag}-x`, url: "https://x.example.test" });
  codes.b = await ownCode(b.page);
  codes.a = await ownCode(pageA);
  const before = (await recorded()).shares_made.length;

  // The server shows other keys for B: A's dialog shows a code that is not the one B reads on her screen.
  await liar("swap_user_keys", { email: b.email });
  await openItem(pageA, X);
  await pageA.locator('[data-role="share"]').click();
  const dialog = pageA.locator('[data-role="share-dialog"]');
  await dialog.locator('[data-role="share-email"]').fill(b.email);
  await dialog.locator('[data-role="share-next"]').click();
  const theirs = dialog.locator('[data-role="compare-theirs"]');
  await expect(theirs).toHaveAttribute("data-code", CODE, { timeout: 20_000 });
  const shown = await theirs.getAttribute("data-code");
  expect(shown, "the code of the keys the server made is not B's code").not.toBe(codes.b);
  await expect(dialog.locator('[data-role="compare-own"]')).toHaveAttribute("data-code", codes.a);
  await shot(pageA, "36-swapped-key-compare");
  // "They don't match": nothing is added, nothing is shared.
  await dialog.locator('[data-role="compare-no-match"]').click();
  await expect(dialog.locator('[data-role="share-error"]')).toContainText("Nothing was added.");
  await expect(dialog.locator('[data-role="share-confirm"]')).toHaveCount(0);
  await pageA.locator('[data-role="dialog-close"]').click();
  // The Sharing page says the same, and B is not a contact.
  await goTo(pageA, "/sharing");
  await pageA.locator('[data-role="add-email"]').fill(b.email);
  await pageA.locator('[data-role="add-lookup"]').click();
  const step = pageA.locator('[data-role="compare-step"]');
  await expect(step.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", /** @type {string} */ (shown), { timeout: 20_000 });
  await step.locator('[data-role="compare-no-match"]').click();
  await expect(pageA.locator('[data-role="sharing-message"]')).toContainText("Nothing was added.");
  await expect(pageA.locator('[data-role="contact"]', { hasText: b.email })).toHaveCount(0);
  expect((await recorded()).shares_made.length, "no share was made").toBe(before);
  await openItem(pageA, X);
  await expect(pageA.locator('[data-role="recipient"]')).toHaveCount(0);

  // Honest again: the code is B's own, and the share is made; B confirms A, and the item arrives.
  await honest();
  await pageA.locator('[data-role="share"]').click();
  await dialog.locator('[data-role="share-email"]').fill(b.email);
  await dialog.locator('[data-role="share-next"]').click();
  await expect(theirs).toHaveAttribute("data-code", codes.b, { timeout: 20_000 });
  await dialog.locator('[data-role="compare-match"]').click();
  await dialog.locator('[data-role="share-confirm"]').click();
  await expect(dialog.locator('[data-role="share-done"]')).toBeVisible({ timeout: 30_000 });
  await dialog.locator('[data-role="share-done-close"]').click();
  await goTo(b.page, "/sharing");
  const waiting = b.page.locator('[data-role="waiting-share"]', { hasText: a.email });
  await expect(waiting).toBeVisible({ timeout: 30_000 });
  await waiting.locator('[data-role="waiting-confirm"]').click();
  await expect(b.page.locator('[data-role="compare-step"] [data-role="compare-theirs"]')).toHaveAttribute("data-code", codes.a, { timeout: 20_000 });
  await b.page.locator('[data-role="compare-step"] [data-role="compare-match"]').click();
  await expect(b.page.locator('[data-role="sharing-message"]')).toContainText(`${a.email} is confirmed.`);
  await expectShared(X, 1);
  shareX = /** @type {string} */ (await (await sharedRows(X)).first().getAttribute("data-id"));
  expect(shareX).toMatch(/^[0-9a-f]{32}$/);
});

test("a_swapped_key_after_verification_says_key_changed_on_both_sides", async () => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  // The server shows B with a new generation of keys it made: on A's Sharing page B's key has changed, and a new comparison
  // shows a code B does not have.
  await liar("swap_user_keys", { email: bee.email, bump: 1 });
  await goTo(ay.page, "/items");
  await goTo(ay.page, "/sharing");
  const contactB = ay.page.locator('[data-role="contact"]', { hasText: bee.email });
  await expect(contactB).toHaveAttribute("data-state", "changed", { timeout: 30_000 });
  await expect(contactB.locator('[data-role="contact-state"]')).toHaveText("Key changed");
  await contactB.locator('[data-role="contact-compare-again"]').click();
  const step = contactB.locator('[data-role="compare-step"]');
  await expect(step.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", CODE, { timeout: 20_000 });
  expect(await step.locator('[data-role="compare-theirs"]').getAttribute("data-code")).not.toBe(codes.b);
  await step.locator('[data-role="compare-no-match"]').click();
  await shot(ay.page, "36-key-changed-sharer-side");

  // The other way: the server shows A with keys it made. B's share from A waits: A's key changed.
  await liar("swap_user_keys", { email: ay.email, bump: 1 });
  await goTo(bee.page, "/sharing");
  await expect.poll(async () => {
    await round(bee.page);
    return waitingFromA("key_changed").count();
  }, { timeout: 30_000, message: "B's Sharing page says A's key changed" }).toBe(1);
  await expect(waitingFromA("key_changed")).toContainText(`The key of ${ay.email} has changed.`);
  await shot(bee.page, "36-key-changed-recipient-side");

  // Honest again: A's contact B is confirmed, and B's share opens again.
  await honest();
  await expectShared(X, 1);
  await goTo(ay.page, "/items");
  await goTo(ay.page, "/sharing");
  await expect(ay.page.locator('[data-role="contact"]', { hasText: bee.email })).toHaveAttribute("data-state", "verified", { timeout: 30_000 });
});

test("a_forged_or_swapped_grant_never_opens", async () => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  // B's vault is locked while A shares two new items, so the first round B's feed has with them is under the lie.
  await lockNow(bee.page);
  await expect(bee.page.locator('[data-role="unlock-form"]')).toBeVisible({ timeout: 30_000 });
  await createItem(ay.page, { name: Y, username: "y-1", password: `pw-${tag}-y` });
  await createItem(ay.page, { name: Z, username: "z-1", password: `pw-${tag}-z` });
  const before = (await recorded()).shares_made.length;
  await shareConfirmed(Y, bee.email);
  await shareConfirmed(Z, bee.email);
  const [shareY, shareZ] = await sharesAfter(before);
  expect(shareY).toMatch(/^[0-9a-f]{32}$/);
  expect(shareZ).toMatch(/^[0-9a-f]{32}$/);

  // The seals of the two grants swapped: neither opens; both wait under Sharing as shares that do not check out.
  await liar("swap_seal", { a: shareY, b: shareZ });
  await unlockWith(bee.page, bee.password);
  // The vault opens where it was (the screen before the lock).
  await expect(bee.page.locator('[data-role="unlock-form"]')).toHaveCount(0, { timeout: 60_000 });
  await expectShared(X, 1);
  await neverShared(Y);
  await neverShared(Z);
  await goTo(bee.page, "/sharing");
  await expect(waitingFromA("refused")).toContainText(`A share from ${ay.email} could not be checked and stays hidden.`, { timeout: 30_000 });
  await shot(bee.page, "36-grant-refused");

  // One byte of Y's grant signature flipped: Y never opens, Z (honest now) does.
  await liar("forge_grant", { share: shareY });
  await expectShared(Z, 1);
  await neverShared(Y);

  // Honest again: Y opens too.
  await honest();
  await expectShared(Y, 1);
});

test("an_injected_share_never_reaches_the_list_or_autofill", async () => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  const sid = await evilSession(bee.context);
  /** The ids of the shares made up so far: each variant has its own. @type {string[]} */
  const made = [];
  for (const keys of ["sharer", "server"]) {
    const on = /** @type {any} */ (await liar("inject_share", { email: ay.email, keys, sid }));
    const injected = on.injected.share_id;
    expect(injected).toMatch(/^[0-9a-f]{32}$/);
    expect(made, "each variant makes up a share of its own").not.toContain(injected);
    made.push(injected);
    // A share the server made up, with A's real keys and a signature it cannot make, or with keys of its own: never in the
    // list (the web vault's list, search and item views are its "autofill"), never kept in the browser's store.
    const until = Date.now() + SETTLE;
    while (Date.now() < until) {
      await round(bee.page);
      await settle(1_000);
      await goTo(bee.page, "/items?sh=1");
      await expect(bee.page.locator(`[data-role="item"][data-id="${injected}"]`)).toHaveCount(0);
    }
    expect(JSON.stringify((await readStores(bee.page)).shared?.keys ?? []), `${keys}: the made-up share is not stored`).not.toContain(injected);
    await goTo(bee.page, `/items/${injected}`);
    await expect(bee.page.locator('[data-role="item"] [data-role="field"]')).toHaveCount(0);
    await goTo(bee.page, "/sharing");
    await expect(bee.page.locator('[data-role="waiting-share"]', { hasText: ay.email }).first()).toBeVisible({ timeout: 30_000 });
    // The real shares are untouched.
    for (const name of [X, Y, Z]) await expectShared(name, 1);
    if (keys === "sharer") await shot(bee.page, "36-injected-share");
    // Honest again: the made-up share's row on the Sharing page goes, so the next variant's row is its own.
    await honest();
    await goTo(bee.page, "/sharing");
    await expect.poll(async () => {
      await round(bee.page);
      return bee.page.locator('[data-role="waiting-share"]', { hasText: ay.email }).count();
    }, { timeout: 30_000, message: `${keys}: the made-up share is gone once the server is honest` }).toBe(0);
  }
});

test("an_old_revision_is_refused_and_the_newest_seen_stays", async () => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  // Two edits that B sees: the proxy has rows at revisions 1, 2 and 3 of X.
  await goTo(bee.page, `/items/${shareX}`);
  for (const user of ["x-2", "x-3"]) {
    await editItem(ay.page, X, { username: user });
    await expect.poll(async () => {
      await round(bee.page);
      return userOnB().textContent({ timeout: 5_000 }).catch(() => "");
    }, { timeout: 30_000 }).toBe(user);
  }

  // The server answers the newest revision's row with the oldest one: refused (below the floor); x-3 stays.
  await liar("replay_shared_old", { share: shareX });
  await editItem(ay.page, X, { username: "x-4" });
  await goTo(bee.page, `/items/${shareX}`);
  for (let n = 0; n < 6; n += 1) {
    await round(bee.page);
    await settle(1_000);
    await expect(userOnB()).toHaveText("x-3");
  }
  await goTo(bee.page, "/sharing");
  await expect(bee.page.locator('[data-role="sharing-note"]', { hasText: "A newer version of a shared item did not check out" })).toBeVisible({ timeout: 30_000 });
  await shot(bee.page, "36-old-revision-refused");

  // A row of the newest revision with a flipped item key commitment, or with the signature of an older row: refused as well.
  for (const field of ["ik_commit", "row_sig", "stale"]) {
    await liar("forge_row", { share: shareX, field });
    await goTo(bee.page, `/items/${shareX}`);
    for (let n = 0; n < 3; n += 1) {
      await round(bee.page);
      await settle(1_000);
      await expect(userOnB(), field).toHaveText("x-3");
    }
  }

  // The share disappears (X leaves B's list), then comes back with its oldest row: the floor stays, so it never opens at an
  // older revision than B saw.
  await liar("hide_share", { share: shareX });
  await expectShared(X, 0);
  await liar("replay_shared_old", { share: shareX });
  await neverShared(X);

  // Honest again: the newest revision.
  await honest();
  await expectShared(X, 1);
  await goTo(bee.page, `/items/${shareX}`);
  await expect.poll(async () => {
    await round(bee.page);
    return userOnB().textContent({ timeout: 5_000 }).catch(() => "");
  }, { timeout: 30_000 }).toBe("x-4");
});

test("a_hidden_stop_keeps_the_item_but_the_rekeyed_rows_do_not_open", async () => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  await goTo(bee.page, `/items/${shareX}`);
  await expect(userOnB()).toHaveText("x-4", { timeout: 30_000 });
  // The server will hide the stop from B.
  await liar("hide_stop", { share: shareX });
  await openItem(ay.page, X);
  await ay.page.locator('[data-role="recipient"]', { hasText: bee.email }).locator('[data-role="stop-share"]').click();
  await ay.page.locator('[data-role="dialog-confirm"]').click();
  await expect(ay.page.locator('[data-role="stop-done"]')).toBeVisible({ timeout: 30_000 });
  await ay.page.locator('[data-role="stop-later"]').click();
  await expect(ay.page.locator('[data-role="stop-done"]')).toHaveCount(0);
  // After the stop, X has a new item key; A edits it again.
  await editItem(ay.page, X, { username: "x-after-stop" });

  // The known limit: B keeps the version she had. The rows under the new item key never open for her.
  await goTo(bee.page, `/items/${shareX}`);
  for (let n = 0; n < 8; n += 1) {
    await round(bee.page);
    await settle(1_000);
    await expect(userOnB()).toHaveText("x-4");
  }
  await goTo(bee.page, "/sharing");
  await expect(bee.page.locator('[data-role="sharing-note"]', { hasText: "A newer version of a shared item did not check out" })).toBeVisible({ timeout: 30_000 });
  await shot(bee.page, "36-hidden-stop");

  // Honest again: the stop reaches B, and X leaves her list and her browser's store.
  await honest();
  await expectShared(X, 0);
  await expect.poll(async () => JSON.stringify((await readStores(bee.page)).shared?.keys ?? []).includes(shareX), { timeout: 20_000 }).toBe(false);
});

test("a_rolled_back_contact_book_unverifies_and_never_verifies", async ({ browser }) => {
  test.setTimeout(900_000);
  const { a: ay, b: bee } = people();
  // B removes A: A's shares (Y, Z) wait for a new comparison.
  await goTo(bee.page, "/sharing");
  await bee.page.locator('[data-role="contact"]', { hasText: ay.email }).locator('[data-role="contact-remove"]').click();
  await bee.page.locator('[data-role="dialog-confirm"]').click();
  await expect(bee.page.locator('[data-role="sharing-message"]')).toContainText(`${ay.email} was removed`, { timeout: 30_000 });
  await expectShared(Y, 0);
  // The revision of B's book now, read as the page reads it.
  const removedRev = /** @type {number} */ (await bee.page.evaluate(async () => {
    const response = await fetch("/api/sharing/contacts", { headers: { "Ferret-Protocol": "1" }, cache: "no-store" });
    return (await response.json()).rev;
  }));
  expect(removedRev).toBeGreaterThanOrEqual(2);

  // The server answers with the oldest book of B, in which A is confirmed: refused, and A is never confirmed by it.
  await liar("rollback_contacts", { sid: await evilSession(bee.context) });
  await goTo(bee.page, "/sharing");
  await expect.poll(async () => {
    await round(bee.page);
    return bee.page.locator('[data-role="sharing-note"]', { hasText: "The server shows an older contact book than this device has seen." }).count();
  }, { timeout: 30_000, message: "B's Sharing page says the older book was refused" }).toBe(1);
  await expect(bee.page.locator('[data-role="contact"]', { hasText: ay.email })).toHaveCount(0);
  await neverShared(Y);
  await shot(bee.page, "36-book-rolled-back");

  // Honest: B confirms A again (a newer book), and Y and Z open.
  await honest();
  await goTo(bee.page, "/sharing");
  const waiting = bee.page.locator('[data-role="waiting-share"]', { hasText: ay.email });
  await expect(waiting).toBeVisible({ timeout: 30_000 });
  await waiting.locator('[data-role="waiting-confirm"]').click();
  await bee.page.locator('[data-role="compare-step"] [data-role="compare-match"]').click({ timeout: 20_000 });
  await expect(bee.page.locator('[data-role="sharing-message"]')).toContainText(`${ay.email} is confirmed.`);
  await expectShared(Y, 1);

  // A device of B with no floor of its own (a fresh browser) shown the book of the moment A was removed: A is not confirmed
  // there, and A's shares wait. A rollback can take a confirmation away; it never adds one.
  // The fresh browser's session is not known before it signs in, so the lie is aimed at every reader. B's main page (whose
  // book is newer than that revision) is lied to as well, so the counter only shows that the lie was told to someone; that
  // the fresh browser got it is shown by what it says below: A not confirmed there, where the honest book has A confirmed. A
  // reader whose book is newer but has no older one of that revision would be unserved; `others` allows that.
  await liar("rollback_contacts", { rev: removedRev }, { others: true });
  const context = await freshContext(browser);
  try {
    const page = await context.newPage();
    await page.goto(`${vaultUrl}/vault/login`);
    await signInHere(page, { account: { email: bee.email, password: bee.password, secretKey: bee.secretKey } });
    await ownCode(page);
    await expect(page.locator('[data-role="contact"]', { hasText: ay.email })).toHaveCount(0, { timeout: 30_000 });
    await expect(page.locator('[data-role="waiting-share"][data-state="unverified"]', { hasText: ay.email })).toBeVisible({ timeout: 30_000 });
    await goTo(page, "/items?sh=1");
    await expect(page.locator('[data-role="list"]')).toBeVisible();
    await expect(await findRows(page, Y)).toHaveCount(0);
    await checkLied();
  } finally {
    lieOn = null;
    await evil("honest");
    await context.close().catch(() => {});
  }
});

test("older_keys_are_refused_and_never_offered_for_a_comparison", async () => {
  test.setTimeout(600_000);
  const { a: ay, b: bee } = people();
  // B replaces her keys; A compares the new code and confirms it.
  await goTo(bee.page, "/sharing");
  await bee.page.locator('[data-role="rotate-keys"]').click();
  await bee.page.locator('[data-role="dialog-confirm"]').click();
  await expect(bee.page.locator('[data-role="sharing-message"]')).toContainText("Your sharing keys were replaced", { timeout: 30_000 });
  const newB = await ownCode(bee.page);
  expect(newB).not.toBe(codes.b);
  await goTo(ay.page, "/items");
  await goTo(ay.page, "/sharing");
  const contactB = ay.page.locator('[data-role="contact"]', { hasText: bee.email });
  await expect(contactB).toHaveAttribute("data-state", "changed", { timeout: 30_000 });
  await contactB.locator('[data-role="contact-compare-again"]').click();
  await expect(contactB.locator('[data-role="compare-theirs"]')).toHaveAttribute("data-code", newB, { timeout: 20_000 });
  await contactB.locator('[data-role="compare-match"]').click();
  await expect(ay.page.locator('[data-role="sharing-message"]')).toContainText(`${bee.email} is confirmed.`);

  // The server shows B's first keys again (a restore that only A sees): refused, and never offered for a comparison.
  await liar("older_user_keys", { email: bee.email });
  await goTo(ay.page, "/items");
  await goTo(ay.page, "/sharing");
  await expect(ay.page.locator('[data-role="contact"]', { hasText: bee.email })).toHaveAttribute("data-state", "refused", { timeout: 30_000 });
  await ay.page.locator('[data-role="add-email"]').fill(bee.email);
  await ay.page.locator('[data-role="add-lookup"]').click();
  await expect(ay.page.locator('[data-role="sharing-message"]')).toContainText(`The server shows older keys for ${bee.email} than this device confirmed.`, { timeout: 20_000 });
  await expect(ay.page.locator('[data-role="compare-step"]')).toHaveCount(0);
  await shot(ay.page, "36-older-keys-refused");
  // In the share dialog too: no comparison, no Share.
  await openItem(ay.page, Y);
  await ay.page.locator('[data-role="share"]').click();
  const dialog = ay.page.locator('[data-role="share-dialog"]');
  await dialog.locator('[data-role="share-email"]').fill(bee.email);
  await dialog.locator('[data-role="share-next"]').click();
  await expect(dialog.locator('[data-role="share-error"]')).toContainText(`older keys for ${bee.email}`, { timeout: 20_000 });
  await expect(dialog.locator('[data-role="compare-step"]')).toHaveCount(0);
  await expect(dialog.locator('[data-role="share-confirm"]')).toHaveCount(0);
  await ay.page.locator('[data-role="dialog-close"]').click();

  await honest();
  await goTo(ay.page, "/items");
  await goTo(ay.page, "/sharing");
  await expect(ay.page.locator('[data-role="contact"]', { hasText: bee.email })).toHaveAttribute("data-state", "verified", { timeout: 30_000 });
});

test("a_fake_404_of_the_own_keys_makes_no_new_keys", async () => {
  test.setTimeout(600_000);
  const { a: ay } = people();
  const writes = (await recorded()).key_writes;
  // A's keys are pinned on this device: a server that says she has none is refused, and no new keys are made.
  await liar("hide_own_keys", { sid: await evilSession(ay.context) });
  await lockNow(ay.page);
  await expect(ay.page.locator('[data-role="unlock-form"]')).toBeVisible({ timeout: 30_000 });
  await unlockWith(ay.page, ay.password);
  // The vault opens where it was (the screen before the lock).
  await expect(ay.page.locator('[data-role="unlock-form"]')).toHaveCount(0, { timeout: 60_000 });
  await goTo(ay.page, "/sharing");
  await expect(ay.page.locator('[data-role="own-code-waiting"]')).toContainText("The server shows older or other sharing keys for you than this device knows", { timeout: 30_000 });
  await settle();
  expect((await recorded()).key_writes, "no keys were written").toBe(writes);
  await shot(ay.page, "36-own-keys-hidden");
  await honest();
  await lockNow(ay.page);
  await expect(ay.page.locator('[data-role="unlock-form"]')).toBeVisible({ timeout: 30_000 });
  await unlockWith(ay.page, ay.password);
  // The vault opens where it was (the screen before the lock).
  await expect(ay.page.locator('[data-role="unlock-form"]')).toHaveCount(0, { timeout: 60_000 });
  expect(await ownCode(ay.page)).toBe(codes.a);
});
