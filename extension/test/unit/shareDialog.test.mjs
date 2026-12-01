// The popup's "Share" and its dialog (spec Fase 1 § 8.9 "Making a share", "Stopping a share"; L2 task EXT-b, FE3, FE7, FE8): the
// popup list of the built package over a stand-in DOM, talking to the background's real flow of sharing (shareWorld.mjs)
// through a port that checks every request and reply against the protocol. An own item offers "Share" and says how many people
// it is shared with, and the person who shares keeps "Edit"; an item someone else shares offers neither. The dialog lists the
// confirmed contacts with "Share" and the others with "Compare codes", says that everything in the item is shared, shares
// with a new person after the comparison, stops a share and opens the edit form with a new password; the lock closes it.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { click, settle, submit } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";
import { ITEM, OLA, PER, codeOf, keysOf } from "./shareWorld.mjs";
import { inertBelow, press, uiWorld } from "./shareUiWorld.mjs";

/** The view of the own item as the background answers `item`. */
const OWN_VIEW = Object.freeze({ ok: true, name: "Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], editable: true, shareable: true, shared_out: 0 });

/** The popup with the item's view open, and its share dialog. @param {any} u @param {any} [o] */
async function dialogOf(u, o = {}) {
  const popup = await u.popup(o.view ?? OWN_VIEW, o);
  await click(popup.el("menu-view"));
  await click(popup.el("item-share"));
  return popup;
}

test("the_share_dialog_lists_verified_contacts_and_offers_to_confirm_the_others", async () => {
  const u = await uiWorld();
  u.w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: false, refused: true });
  u.w.core.book.set(OLA, { email: "ola@example.test", keys: keysOf(OLA, 1), here: false });
  const popup = await dialogOf(u);
  const dialog = popup.el("share-dialog");
  // A modal dialog: named by its heading, which has the focus; the rest of the popup is inert.
  assert.equal(dialog.getAttribute("role"), "dialog");
  assert.equal(dialog.getAttribute("aria-modal"), "true");
  assert.equal(popup.el("dialog-title").textContent, "Share “Netflix”");
  assert.equal(dialog.getAttribute("aria-labelledby"), popup.el("dialog-title").getAttribute("id"));
  assert.equal(u.doc.activeElement, popup.el("dialog-title"));
  assert.ok(inertBelow(popup.body).length > 0);
  // Nobody yet; Kari (here) and Ola (confirmed on another device) can be shared with; Per's key is refused: compare first.
  assert.ok(popup.el("recipients-empty"));
  const rows = popup.all("dialog-contact");
  assert.deepEqual(rows.map((r) => [r.getAttribute("data-state"), r.textContent.includes("Share") && !r.textContent.includes("Compare")]), [["here", true], ["refused", false], ["elsewhere", true]]);
  assert.equal(popup.all("contact-share").length, 2);
  assert.equal(popup.el("contact-share").getAttribute("aria-label"), "Share “Netflix” with kari@example.test");
  assert.equal(popup.all("contact-compare-again").length, 1);
  // "Confirmed on another device" says to compare again here (the extension trusts only what it confirmed itself, § 2.4).
  assert.equal(rows[2].textContent.includes(u.texts.t("sharing.state.elsewhere")), true);
  assert.ok(u.texts.t("sharing.state.elsewhere").includes("compare again here"));
  assert.ok(popup.el("contact-warning").textContent.includes("per@example.test"));
  // "Compare codes" on Per: the comparison of the code the background computed, then confirmed: Per can be shared with.
  u.w.server.accounts.get("per@example.test").keys = keysOf(PER, 2);
  await click(popup.el("contact-compare-again"));
  assert.equal(popup.el("compare-theirs").getAttribute("data-code"), codeOf(PER, keysOf(PER, 2)));
  // Each code's label is read once: the visible label before it, and the hidden spoken form holds only the digits.
  const theirs = popup.el("compare-theirs");
  assert.equal(theirs.textContent.includes(u.texts.t("sharing.compare.theirs", { email: "per@example.test" })), false);
  assert.ok(theirs.textContent.startsWith([...codeOf(PER, keysOf(PER, 2)).slice(0, 5)].join(" ")));
  assert.equal(u.doc.activeElement, popup.el("compare-heading"));
  await click(popup.el("compare-match"));
  assert.equal(popup.el("share-status").textContent, "per@example.test is confirmed. You can share with them now.");
  assert.equal(popup.all("contact-share").length, 3);
  assert.equal(u.doc.activeElement?.getAttribute("aria-label"), "Share “Netflix” with per@example.test");
  // Share with Kari: what Kari gets, then "Share" once more.
  await click(popup.all("contact-share")[0]);
  assert.equal(popup.el("share-summary").textContent, u.texts.t("sharing.dialog.summary", { name: "Netflix", email: "kari@example.test" }));
  assert.equal(u.w.server.shares.length, 0, "nothing shared before the second Share");
  await click(popup.el("share-confirm"));
  assert.deepEqual(u.w.server.shares.map((/** @type {any} */ s) => s.recipient_email), ["kari@example.test"]);
  assert.equal(popup.el("share-status").textContent, "“Netflix” is shared with kari@example.test.");
  assert.deepEqual(popup.all("recipient").map((r) => r.textContent.includes("kari@example.test")), [true]);
});

test("the_share_dialog_says_everything_in_the_item_is_shared", async () => {
  const u = await uiWorld();
  const popup = await dialogOf(u);
  // The same words as the web vault's share dialog (FB13), in both languages.
  const text = popup.el("share-everything").textContent;
  assert.equal(text, u.texts.t("sharing.dialog.everything"));
  assert.ok(text.includes("Everything in the item is shared, also notes and earlier passwords."));
  const { dir } = await pkg();
  const nb = JSON.parse(readFileSync(join(dir, "locales.nb.json"), "utf8"));
  assert.ok(nb["sharing.dialog.everything"].includes("Alt i elementet deles, også notater og tidligere passord."));
  const web = JSON.parse(readFileSync(new URL("../../../web/src/locales/en/sharing.json", import.meta.url), "utf8"));
  assert.ok(web["sharing.dialog.summary"].endsWith("Everything in the item is shared, also notes and earlier passwords."));
});

test("someone_new_is_compared_then_shared_with", async () => {
  const u = await uiWorld();
  const popup = await dialogOf(u);
  popup.el("share-email").value = "per@example.test";
  await submit(popup.el("share-new-form"));
  assert.equal(popup.el("compare-theirs").getAttribute("data-code"), codeOf(PER, keysOf(PER, 1)));
  // "They don't match": nothing added, and said.
  await click(popup.el("compare-no-match"));
  assert.equal(popup.el("share-status").textContent, u.texts.t("sharing.compare.not_confirmed"));
  assert.equal(u.w.core.book.has(PER), false);
  // Again, and "All 30 digits match": Per is a contact, and "Share" on Per has the focus.
  popup.el("share-email").value = "per@example.test";
  await submit(popup.el("share-new-form"));
  await click(popup.el("compare-match"));
  assert.equal(u.w.core.book.has(PER), true);
  assert.equal(u.doc.activeElement?.getAttribute("aria-label"), "Share “Netflix” with per@example.test");
  // An unknown e-mail, and no e-mail at all, say so.
  popup.el("share-email").value = "nobody@example.test";
  await submit(popup.el("share-new-form"));
  assert.equal(popup.el("share-error").textContent, u.texts.t("sharing.error.not_found"));
  // A person who just joined has no sharing keys until their vault opens once: the dialog says what has to happen.
  u.w.server.fail.set("/api/sharing/lookup", [[409, "no_sharing_keys"]]);
  popup.el("share-email").value = "new@example.test";
  await submit(popup.el("share-new-form"));
  assert.equal(popup.el("share-error").textContent, "new@example.test has no sharing keys yet. They need to open their vault once before you can share with them.");
  popup.el("share-email").value = "not an address";
  await submit(popup.el("share-new-form"));
  assert.equal(popup.el("share-error").textContent, u.texts.t("sharing.error.invalid_email"));
});

test("change_password_now_opens_the_edit_form_with_the_generator", async () => {
  const u = await uiWorld();
  const { load } = await pkg();
  const { createItemForm } = await load("pages/edit.gen.mjs");
  /** @type {any[]} */
  const made = [];
  const edit = {
    createForm: (/** @type {any} */ o) => {
      made.push(o);
      return createItemForm(o);
    },
    ui: { request: u.request },
    options: { load: async () => (await load("pages/generatorView.mjs")).readOptions(null) },
    serverHost: "vault.example",
    openWebVault: () => {},
  };
  u.state.editOpen = { ok: true, edit_id: "e".repeat(32), type: "login", editable: true, name: "Netflix", email: "", username: "family", url: "", notes: "", has_password: true, has_totp: false };
  const open = await u.w.call("share_open", { ref: "h1" });
  await u.w.call("share_create", { dialog_id: open.dialog_id, contact_id: open.contacts[0].contact_id });
  const popup = await dialogOf(u, { edit, view: { ...OWN_VIEW, shared_out: 1 } });
  await click(popup.el("recipient-stop"));
  await click(popup.el("stop-confirm"));
  assert.equal(popup.el("stop-done").textContent, u.texts.t("sharing.stop.done", { email: "kari@example.test" }));
  await click(popup.el("stop-change-password"));
  await settle();
  // Both dialogs are gone, and the edit form of the item is open, asked for with the reference the stop gave.
  assert.equal(popup.el("share-dialog"), null);
  assert.equal(popup.el("stop-dialog"), null);
  assert.deepEqual(inertBelow(popup.body), []);
  assert.deepEqual(u.asked.find(([type]) => type === "item_edit_open"), ["item_edit_open", { ref: "e1" }]);
  assert.equal(made.length, 1);
  assert.equal(made[0].mode, "edit");
  assert.equal(made[0].generate, true);
  // The password field holds a new generated password, never the stored one (the stored one never came to the popup).
  assert.ok(u.asked.some(([type]) => type === "generate"));
  assert.equal(popup.el("edit-password").value, "Generated-New-Password-7");
  // The form says what the new password is for: save it here, and change it at the service too.
  assert.equal(popup.el("edit-generated-note").textContent, u.texts.t("edit.password.after_stop"));
  // It stands at the top of the form, before the first field, where it is seen without scrolling; the password field names it.
  const shown = popup.el("edit-body").childNodes.filter((/** @type {any} */ n) => n.nodeType === 1 && !n.hidden && n.getAttribute("role") !== "status" && n.getAttribute("role") !== "alert");
  assert.equal(shown[0].getAttribute("data-role"), "edit-generated-note");
  const noteId = popup.el("edit-generated-note").getAttribute("id");
  assert.ok(popup.el("edit-password").getAttribute("aria-describedby").split(" ").includes(noteId));
  assert.equal(JSON.stringify(u.replies).includes("PASSWORD-of-the-item"), false);

  // A build without the edit form: the stop offers the way to the web vault.
  const v = await uiWorld();
  let webVault = 0;
  const again = await v.w.call("share_open", { ref: "h1" });
  await v.w.call("share_create", { dialog_id: again.dialog_id, contact_id: again.contacts[0].contact_id });
  const plain = await dialogOf(v, { edit: null, openWebVault: () => void (webVault += 1), view: { ...OWN_VIEW, shared_out: 1 } });
  await click(plain.el("recipient-stop"));
  await click(plain.el("stop-confirm"));
  assert.equal(plain.el("stop-change-password"), null);
  await click(plain.el("stop-change-web-vault"));
  assert.equal(webVault, 1);
});

test("a_shared_item_offers_no_share", async () => {
  const u = await uiWorld();
  const popup = await u.popup({ ok: true, name: "From Ada", type: "login", favorite: false, urls: [], copyable: ["password"], editable: false, edit_reason: "shared", shared_by: "ada@example.test", shareable: false });
  await click(popup.el("menu-view"));
  assert.ok(popup.el("item-name"));
  assert.equal(popup.el("item-share"), null);
  assert.equal(popup.el("item-shared-out"), null);
  // And the background refuses a dialog for it whatever a page sends.
  assert.deepEqual(await u.w.call("share_open", { ref: "h3" }), { ok: false, reason: "shared_read_only" });
});

test("the_sharer_keeps_edit_on_a_shared_out_item", async () => {
  const u = await uiWorld();
  const edit = { createForm: () => null, ui: { request: u.request }, options: { load: async () => ({}) }, serverHost: "vault.example", openWebVault: () => {} };
  const popup = await u.popup({ ...OWN_VIEW, shared_out: 2 }, { edit });
  await click(popup.el("menu-view"));
  assert.ok(popup.el("item-edit"), "Edit");
  assert.ok(popup.el("item-share"), "Share");
  assert.equal(popup.el("item-shared-out").textContent, "Shared with 2 people");
  const one = await u.popup({ ...OWN_VIEW, shared_out: 1 }, { edit });
  await click(one.el("menu-view"));
  assert.equal(one.el("item-shared-out").textContent, "Shared with 1 person");
  // The background's marks: the sharer's own item stays shareable and editable once it is shared.
  const open = await u.w.call("share_open", { ref: "h1" });
  await u.w.call("share_create", { dialog_id: open.dialog_id, contact_id: open.contacts[0].contact_id });
  u.w.state.outgoing = await (await pkg()).load("shared/flows/share.mjs").then((m) => m.outgoingShares(u.w.env));
  assert.deepEqual(await u.w.flow.marks(ITEM), { shareable: true, shared_out: 1 });
});

test("the_dialog_keeps_the_focus_and_the_lock_closes_it", async () => {
  const u = await uiWorld();
  const popup = await dialogOf(u);
  const dialog = popup.el("share-dialog");
  // Tab from the last control goes to the first, Shift+Tab from the first to the last; Escape closes and gives the focus back.
  const close = popup.el("dialog-close");
  const lookup = popup.el("share-lookup");
  lookup.focus();
  const forward = press(dialog, "Tab");
  assert.equal(forward.defaultPrevented, true);
  assert.equal(u.doc.activeElement, close);
  const backward = press(dialog, "Tab", { shiftKey: true });
  assert.equal(backward.defaultPrevented, true);
  assert.equal(u.doc.activeElement, lookup);
  press(dialog, "Escape");
  assert.equal(popup.el("share-dialog"), null);
  assert.equal(u.doc.activeElement, popup.el("item-share"));
  assert.deepEqual(inertBelow(popup.body), []);
  // Open again, with a comparison in it; the vault locks: the dialog and its references are gone.
  await click(popup.el("item-share"));
  popup.el("share-email").value = "per@example.test";
  await submit(popup.el("share-new-form"));
  const candidate = /** @type {any} */ (u.replies.find((r) => typeof r?.candidate_id === "string")).candidate_id;
  const dialogId = /** @type {any} */ (u.replies.find((r) => typeof r?.dialog_id === "string")).dialog_id;
  u.w.lock();
  popup.vault.wipe();
  assert.equal(popup.el("share-dialog"), null);
  assert.equal(popup.el("compare-step"), null);
  assert.deepEqual(inertBelow(popup.body), []);
  assert.equal(popup.body.textContent.includes("per@example.test"), false);
  assert.deepEqual(await u.w.call("sharing_confirm", { candidate_id: candidate, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  assert.deepEqual(await u.w.call("share_create", { dialog_id: dialogId, contact_id: "00".repeat(16) }), { ok: false, reason: "dialog_gone" });
});

test("every_sharing_text_is_in_both_languages_and_neutral", async () => {
  const { dir } = await pkg();
  const en = JSON.parse(readFileSync(join(dir, "locales.en.json"), "utf8"));
  const nb = JSON.parse(readFileSync(join(dir, "locales.nb.json"), "utf8"));
  const keys = Object.keys(en).filter((k) => k.startsWith("sharing."));
  assert.ok(keys.length > 80, `${keys.length}`);
  const holes = (/** @type {string} */ s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const key of keys) {
    assert.equal(typeof nb[key], "string", key);
    assert.deepEqual(holes(nb[key]), holes(en[key]), key);
  }
  for (const key of Object.keys(nb).filter((k) => k.startsWith("sharing."))) assert.ok(key in en, key);
  // They/their for a person, never he or she, and never the word for an account's holder that the plan forbids (GC 90).
  const holder = ["o", "w", "n", "e", "r"].join("");
  const gendered = new RegExp(`\\b(she|her|hers|he|him|his|${holder}|${holder}s)\\b`, "i");
  const nbGendered = /\b(hun|henne|hennes|han|hans|eier|eieren)\b/i;
  assert.deepEqual(keys.filter((k) => gendered.test(en[k])), []);
  assert.deepEqual(keys.filter((k) => nbGendered.test(nb[k])), []);
  // Positive control.
  assert.ok(gendered.test("Ask her to read it") && nbGendered.test("Be henne lese den"));
});

test("a_contact_in_an_unexpected_state_is_not_called_confirmed", async () => {
  const u = await uiWorld();
  u.state.rewrite = (type, reply) => (type === "share_open" && reply.ok ? { ...reply, contacts: reply.contacts.map((/** @type {any} */ c) => ({ ...c, state: "unknown" })) } : reply);
  const popup = await dialogOf(u);
  const row = popup.el("dialog-contact");
  assert.equal(row.getAttribute("data-state"), "unknown");
  assert.equal(row.textContent.includes(u.texts.t("sharing.state.unknown")), true);
  assert.equal(row.textContent.includes(u.texts.t("sharing.state.here")), false);
  assert.equal(popup.all("contact-share").length, 0, "no Share for a person not confirmed");
  assert.equal(popup.all("contact-compare-again").length, 1);
});
