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
// The pages of these flows (the Sharing page's actions, the share dialog) are L2-EXT-b's; this spec drives the protocol.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { SLOW } from "./e2e.mjs";
import { ENTRIES, world } from "./adversary.mjs";
import { channels, stopFixtures } from "./harness.mjs";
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

/** The extension's world of C, with one login made in the extension, and C's own code once the keys are open. @param {string} channel */
async function worldOfC(channel) {
  const { account, keysSelf } = await thirdAccount(channel);
  const w = await world(/** @type {any} */ (channel), { account, entries: { host: ENTRIES.host }, webVault: false });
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
