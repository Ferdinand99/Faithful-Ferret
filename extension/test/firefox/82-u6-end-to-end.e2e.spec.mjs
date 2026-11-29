// The whole of "editing in the extension" (U6) end to end on the end-to-end stack, in one Firefox per channel: the extension is
// signed in to a real server and the web vault of the same account is open beside it in the same browser. In the order a person
// meets it, in one run:
//    1. "+ New" in the popup about a web page: a login filled in from the open tab, with a generated password, saved;
//    2. the web vault shows it: the name, the tab's address, the user name and the generated password;
//    3. "Edit" in the popup: the e-mail, a new password and a pasted one-time code, saved; the web vault shows them, the code is
//       the secret's, and the generated password is under "Previous passwords";
//    4. "Move to trash" and "Undo" at once: the item is back in the popup and the web vault;
//    5. "Move to trash" again and the line left alone: the web vault's trash has the item, and its "Restore" brings it back to the
//       popup's list.
// The popup is screenshotted at each step (FERRET_SHOTS_DIR, which the gate hands back).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, describe, test } from "node:test";
import { SLOW } from "./e2e.mjs";
import { shotPath } from "./adversary.mjs";
import { channels, stopFixtures } from "./harness.mjs";
import { base32, recentCodes } from "./totp.mjs";
import {
  allText, editWorld, keyOf, openEdit, openNew, openPopup, reveal, save, serverAt, shownField, showItem, typeInto, valueOf, vaultIdOf, vaultItem,
  vaultShows, vaultTrashHas,
} from "./editWorld.mjs";

after(() => stopFixtures());

describe("u6_edit_whole_flow", () => {
  test("full_u6_flow_end_to_end", async () => {
    for (const channel of channels()) {
      const w = await editWorld(channel);
      try {
        const tag = randomBytes(4).toString("hex");
        const name = `U6-test flow ${tag}`;
        const secret = base32(randomBytes(20));
        const next = `Flow-next-${randomBytes(6).toString("hex")}`;
        const loginUrl = w.server.siteUrl("login");
        const host = new URL(loginUrl).host;
        const shot = (/** @type {string} */ step) => w.session.screenshot(shotPath(channel, `82-u6-${step}`));

        // 1. "+ New" about the open page: filled in from the tab, a generated password; named and saved.
        const tabId = await w.visit(loginUrl);
        let popup = await openPopup(w, tabId);
        /** @type {string} */
        let generated;
        try {
          await openNew(w, "login");
          assert.equal(await w.page.text('[data-role="edit-prefill"]'), `Filled in from the open tab: ${host}`, channel);
          assert.equal(await valueOf(w, "edit-url"), `https://${host}`, channel);
          generated = /** @type {string} */ (await valueOf(w, "edit-password"));
          assert.ok(generated.length >= 12, `${channel}: a generated password`);
          await typeInto(w, "edit-name", name);
          await typeInto(w, "edit-username", `flow-${tag}`);
          await shot("1-new");
          await save(w);
        } finally {
          await popup.close();
        }

        // 2. The web vault shows it.
        const id = await vaultIdOf(w, name);
        await serverAt(w, id, 1);
        await vaultItem(w, id);
        assert.equal(await shownField(w, "User name"), `flow-${tag}`, channel);
        assert.deepEqual(await allText(w, '[data-role="url"]'), [`https://${host}`], channel);
        assert.equal(await reveal(w, await keyOf(w, "Password")), generated, `${channel}: the generated password`);

        // 3. "Edit": the e-mail, a new password and a pasted one-time code.
        popup = await openPopup(w);
        try {
          await openEdit(w, name);
          await shot("3-edit");
          await typeInto(w, "edit-email", `flow-${tag}@example.org`);
          await typeInto(w, "edit-password", next);
          await typeInto(w, "edit-totp", secret);
          await w.session.waitFor(async () => /^Preview: [0-9]{3} [0-9]{3}$/.test(await w.page.text('[data-role="edit-totp-preview"]')), 20_000, "the preview");
          await shot("3-edit-filled");
          await save(w);
        } finally {
          await popup.close();
        }
        await serverAt(w, id, 2);
        await vaultShows(w, id, async () => (await shownField(w, "E-mail")) === `flow-${tag}@example.org`, "the e-mail in the web vault");
        assert.equal(await reveal(w, await keyOf(w, "Password")), next, `${channel}: the new password`);
        const code = await w.session.waitFor(async () => {
          const text = (await w.page.text('[data-role="totp-code"]')).replace(/\s/g, "");
          return /^[0-9]{6}$/.test(text) ? text : null;
        }, 20_000, "the web vault's code");
        assert.ok(recentCodes(secret).includes(code), `${channel}: the code is the secret's`);
        const [historyKey] = await w.session.content(() => [...document.querySelectorAll('[data-card="history"] [data-role="reveal"]')].map((b) => b.getAttribute("data-key")));
        assert.equal(await reveal(w, String(historyKey)), generated, `${channel}: the generated password is under Previous passwords`);

        // 4. "Move to trash", then "Undo" at once.
        popup = await openPopup(w);
        try {
          await openEdit(w, name);
          await w.page.click('[data-role="edit-trash"]');
          await w.page.waitVisible('[data-role="trash-line"]', SLOW);
          await shot("4-trash-line");
          await w.page.click('[data-role="trash-undo"]');
          await w.session.waitFor(async () => (await w.page.text('[data-role="toast"]')) === `${name} is back.`, 30_000, "the note that the item is back");
          await showItem(w, name);
        } finally {
          await popup.close();
        }
        await serverAt(w, id, 4);
        await vaultItem(w, id);
        assert.equal(await vaultTrashHas(w, id), false, `${channel}: not in the trash`);

        // 5. "Move to trash" again, and the line left alone: the item is in the web vault's trash; "Restore" there brings it back.
        popup = await openPopup(w);
        try {
          await openEdit(w, name);
          await w.page.click('[data-role="edit-trash"]');
          await w.page.waitVisible('[data-role="trash-line"]', SLOW);
          // The line goes after 10 seconds.
          await w.session.waitFor(async () => !(await w.page.visible('[data-role="trash-line"]')), 30_000, "the line to go");
        } finally {
          await popup.close();
        }
        await serverAt(w, id, 5);
        await w.session.waitFor(() => vaultTrashHas(w, id), SLOW, "the item in the web vault's trash");
        await w.page.click(`[data-role="trash-item"][data-id="${id}"] [data-role="restore"]`);
        await serverAt(w, id, 6);
        popup = await openPopup(w);
        try {
          await showItem(w, name);
          await shot("5-restored");
        } finally {
          await popup.close();
        }
      } finally {
        await w.quit();
      }
    }
  }, { timeout: 8 * SLOW });
});
