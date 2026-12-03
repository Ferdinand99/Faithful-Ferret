// The Sharing page with its actions (spec Fase 1 § 2.4, § 4.5, § 8.9 "The Sharing page, in both clients"): the
// page of the built package over a stand-in DOM, talking to the background's real flow of sharing (shareWorld.mjs) through a
// port that checks every request and reply against the protocol. The codes the page shows come from the background; the
// comparison has two buttons of equal weight and no default; a removal is asked first and says how to recover after a restore;
// a stop names who else loses the share and offers a new password; held choices and ended shares are named; the lock wipes the
// page and every reference.
import assert from "node:assert/strict";
import { test } from "node:test";
import { click, fire, settle, submit } from "./pageDom.mjs";
import { pkg } from "./sessionHelpers.mjs";
import { ADA, ITEM, KARI, OLA, OWN_CODE, PER, RECEIVED, codeOf, keysOf } from "./shareWorld.mjs";
import { ancestorsOf, inertBelow, press, uiWorld } from "./shareUiWorld.mjs";

/** Shares the share world's item with Kari from the background, as another page of the session would. @param {any} w */
async function sharedWithKari(w) {
  const open = await w.call("share_open", { ref: "h1" });
  const kari = open.contacts.find((/** @type {any} */ c) => c.email === "kari@example.test");
  assert.equal((await w.call("share_create", { dialog_id: open.dialog_id, contact_id: kari.contact_id })).ok, true);
}

/** Types `text` into the input and submits its form. @param {any} input @param {any} form @param {string} text */
async function typeAndSubmit(input, form, text) {
  input.value = text;
  await submit(form);
}

test("the_sharing_page_shows_own_code_contacts_add_waiting_and_outgoing", async () => {
  const u = await uiWorld();
  u.w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: false, refused: true });
  u.w.state.waiting = [{ shareId: "e1".repeat(16), sharerId: OLA, sharerEmail: "ola@example.test", state: "unverified", code: "share_unverified" }];
  u.w.server.inbox = [{ share_id: "e1".repeat(16), sharer_id: OLA, sharer_email: "ola@example.test", sharer_keys: keysOf(OLA, 1) }];
  await sharedWithKari(u.w);
  let webVault = 0;
  const p = await u.sharingPage({ openWebVault: () => void (webVault += 1) });
  const t = u.texts.t;
  // The own code, from the background, with the spoken form (the digits one by one, the groups apart).
  const own = p.el("sharing-own-code");
  assert.equal(own.getAttribute("data-code"), OWN_CODE);
  assert.ok(own.textContent.includes("1 1 1 1 1, 2 2 2 2 2"));
  // The contacts with their codes, states and actions; the refused one says how to recover after a restore.
  assert.deepEqual(p.all("sharing-contact").map((n) => n.getAttribute("data-state")), ["here", "refused"]);
  assert.deepEqual(p.all("sharing-contact-code").map((n) => n.getAttribute("data-code")), [codeOf(KARI, keysOf(KARI, 1)), codeOf(PER, keysOf(PER, 1))]);
  assert.equal(p.all("contact-remove").length, 2);
  assert.equal(p.all("contact-compare-again").length, 2);
  assert.equal(p.el("contact-remove").getAttribute("aria-label"), "Remove kari@example.test from the contacts");
  assert.equal(p.el("contact-refused").textContent, `${t("sharing.contacts.refused", { email: "per@example.test" })} ${t("sharing.contacts.restored_hint", { email: "per@example.test" })}`);
  // "Add contact", "Waiting for you" (Ola, 1 item), "You share" (Netflix with Kari), and "Replace my sharing keys".
  assert.ok(p.el("add-form"));
  assert.equal(p.el("add-email").getAttribute("type"), "email");
  assert.deepEqual(p.all("waiting-share").map((n) => n.textContent.includes("Confirm ola@example.test to see 1 shared item")), [true]);
  assert.deepEqual(p.all("outgoing-share").map((n) => n.textContent.includes("Netflix") && n.textContent.includes("kari@example.test")), [true]);
  assert.equal(p.el("outgoing-stop").getAttribute("aria-label"), "Stop sharing “Netflix” with kari@example.test");
  assert.equal(p.el("rotate-body").textContent, t("sharing.rotate.body"));
  assert.equal(p.el("rotate-keys").textContent, t("sharing.rotate.button"));
  assert.equal(p.el("rotate-web-vault"), null, "the keys are replaced here, not only in the web vault");
  assert.equal(webVault, 0);
  // Nothing waits for the keys: that part is hidden.
  assert.equal(p.el("sharing-held").hidden, true);
  assert.equal(p.section.pages[0].summary.textContent, "Contacts: 2");
  // The page computed nothing: every code it shows is one the background sent.
  const sent = JSON.stringify(u.replies);
  for (const n of [...p.all("sharing-own-code"), ...p.all("sharing-contact-code")]) assert.ok(sent.includes(n.getAttribute("data-code")));
});

test("the_compare_step_shows_both_codes_and_two_equal_buttons_with_no_default", async () => {
  const u = await uiWorld();
  const p = await u.sharingPage();
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "per@example.test");
  const step = p.el("compare-step");
  assert.ok(step, "the comparison opened");
  // Both codes: the one the background's core computed for Per, and the own one.
  assert.equal(p.el("compare-theirs").getAttribute("data-code"), codeOf(PER, keysOf(PER, 1)));
  assert.equal(p.el("compare-own").getAttribute("data-code"), OWN_CODE);
  // Two buttons of equal weight: the same class, plain buttons, neither focused (the heading is), and no form around them.
  const [match, noMatch] = [p.el("compare-match"), p.el("compare-no-match")];
  assert.equal(match.getAttribute("class"), noMatch.getAttribute("class"));
  assert.deepEqual([match.getAttribute("type"), noMatch.getAttribute("type")], ["button", "button"]);
  assert.equal(u.doc.activeElement, p.el("compare-heading"));
  assert.notEqual(u.doc.activeElement, match);
  assert.notEqual(u.doc.activeElement, noMatch);
  assert.deepEqual(ancestorsOf(step).filter((n) => n.tagName === "FORM"), [], "Enter submits nothing");
  assert.equal(step.getAttribute("role"), "group");
  assert.equal(step.getAttribute("aria-labelledby"), p.el("compare-heading").getAttribute("id"));
  // Enter on the step presses neither answer.
  press(step, "Enter");
  fire(step, "submit");
  await settle();
  assert.deepEqual(u.w.confirmed, []);
  assert.ok(!u.asked.some(([type]) => type === "sharing_confirm"));
  // "All 30 digits match": confirmed and uploaded by the background, and said.
  await click(match);
  assert.deepEqual(u.w.confirmed.map((/** @type {any} */ c) => c.pending.accountId), [PER]);
  assert.equal(p.el("sharing-message").textContent, "per@example.test is confirmed.");
  assert.equal(p.el("compare-step"), null);
  assert.deepEqual(p.all("sharing-contact-email").map((n) => n.textContent), ["kari@example.test", "per@example.test"]);
});

test("not_matching_says_nothing_was_added", async () => {
  const u = await uiWorld();
  const p = await u.sharingPage();
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "per@example.test");
  const candidate = /** @type {any} */ (u.replies.find((r) => typeof r?.candidate_id === "string")).candidate_id;
  await click(p.el("compare-no-match"));
  assert.equal(p.el("sharing-message").textContent, u.texts.t("sharing.compare.not_confirmed"));
  assert.deepEqual(u.w.confirmed, []);
  assert.equal(u.w.core.book.has(PER), false);
  assert.equal(p.el("compare-step"), null);
  // The candidate is gone: a "match" sent for it now confirms nothing.
  assert.deepEqual(await u.w.call("sharing_confirm", { candidate_id: candidate, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  // "Confirm" on a waiting person opens the same comparison.
  u.w.state.waiting = [{ shareId: "e1".repeat(16), sharerId: OLA, sharerEmail: "ola@example.test", state: "unverified", code: "share_unverified" }];
  u.w.server.inbox = [{ share_id: "e1".repeat(16), sharer_id: OLA, sharer_email: "ola@example.test", sharer_keys: keysOf(OLA, 1) }];
  await p.section.refresh();
  await click(p.el("waiting-confirm"));
  assert.equal(p.el("compare-theirs").getAttribute("data-code"), codeOf(OLA, keysOf(OLA, 1)));
  await click(p.el("compare-no-match"));
  assert.equal(u.w.core.book.has(OLA), false);
});

test("a_key_change_warning_shows_on_the_page_the_dialog_and_the_item", async () => {
  const u = await uiWorld();
  await sharedWithKari(u.w);
  // Kari's shares to the user wait: her key changed (the feed found it). She is "changed" everywhere until compared again.
  u.w.state.waiting = [{ shareId: "e3".repeat(16), sharerId: KARI, sharerEmail: "kari@example.test", state: "key_changed", code: "share_key_changed" }];
  u.w.server.inbox = [{ share_id: "e3".repeat(16), sharer_id: KARI, sharer_email: "kari@example.test", sharer_keys: keysOf(KARI, 2) }];
  const p = await u.sharingPage();
  const warning = u.texts.t("sharing.contacts.changed", { email: "kari@example.test" });
  assert.equal(p.el("sharing-contact").getAttribute("data-state"), "changed");
  assert.equal(p.el("contact-changed").textContent, warning);
  assert.equal(p.el("waiting-share").getAttribute("data-state"), "changed");
  assert.equal(p.el("outgoing-warning").textContent, u.texts.t("sharing.out.key_changed", { email: "kari@example.test" }));
  // The item's view: the background's marks name Kari's changed key under "Shared with 1 person".
  u.w.state.outgoing = await (await pkg()).load("shared/flows/share.mjs").then((m) => m.outgoingShares(u.w.env));
  const popup = await u.popup(async () => ({ ok: true, name: "Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], editable: true, ...(await u.w.flow.marks(ITEM)) }));
  await click(popup.el("menu-view"));
  assert.equal(popup.el("item-shared-out").textContent, "Shared with 1 person");
  assert.deepEqual(popup.all("item-key-warning").map((n) => n.textContent), [u.texts.t("sharing.item.key_changed_out", { email: "kari@example.test" })]);
  // The share dialog of the item: Kari is shared with, and marked.
  await click(popup.el("item-share"));
  assert.equal(popup.el("recipient").getAttribute("data-state"), "changed");
  assert.equal(popup.el("recipient-warning").textContent, warning);
  // Compared again ("Confirm" on her): no longer changed.
  await click(p.el("waiting-confirm"));
  assert.ok(p.el("compare-changed"), "the comparison says her key changed");
  // (The feed's round after the confirmation opens her shares: nothing of hers waits any more.)
  u.w.state.waiting = [];
  await click(p.el("compare-match"));
  assert.equal(p.el("sharing-contact").getAttribute("data-state"), "here");
  assert.equal(p.el("contact-changed"), null);
  // The other way: an item Ada shares with the user, while a look-up of this unlock found other keys for her.
  u.w.core.book.set(ADA, { email: "ada@example.test", keys: keysOf(ADA, 1), here: true });
  u.w.server.accounts.get("ada@example.test").keys = keysOf(ADA, 1, "swapped");
  assert.equal((await u.w.call("sharing_lookup", { email: "ada@example.test" })).state, "changed");
  const received = await u.popup(async () => ({ ok: true, name: "From Ada", type: "login", favorite: false, urls: [], copyable: ["password"], shared_by: "ada@example.test", ...(await u.w.flow.marks(RECEIVED)) }));
  await click(received.el("menu-view"));
  assert.equal(received.el("item-share"), null);
  assert.deepEqual(received.all("item-key-warning").map((n) => n.textContent), [u.texts.t("sharing.item.key_changed_in", { email: "ada@example.test" })]);
});

test("the_item_view_says_a_recipient_is_no_longer_a_contact_and_a_received_item_shows_its_last_good_copy", async () => {
  const u = await uiWorld();
  const own = await u.popup(async () => ({
    ok: true, name: "Netflix", type: "login", favorite: false, urls: [], copyable: ["password"], editable: true, shared_out: 1,
    key_warnings: [{ email: "per@example.test", why: "unverified" }, { email: "kari@example.test", why: "kept" }],
  }));
  await click(own.el("menu-view"));
  // A "kept" warning belongs to a received item only: an own item never shows it.
  assert.deepEqual(own.all("item-key-warning").map((n) => [n.getAttribute("data-why"), n.textContent]), [
    ["unverified", u.texts.t("sharing.item.key_unverified_out", { email: "per@example.test" })],
  ]);
  const received = await u.popup(async () => ({
    ok: true, name: "From Ada", type: "login", favorite: false, urls: [], copyable: ["password"], shared_by: "ada@example.test",
    key_warnings: [{ email: "ada@example.test", why: "changed" }, { email: "ada@example.test", why: "kept" }, { email: "ada@example.test", why: "unverified" }],
  }));
  await click(received.el("menu-view"));
  assert.deepEqual(received.all("item-key-warning").map((n) => [n.getAttribute("data-why"), n.textContent]), [
    ["changed", u.texts.t("sharing.item.key_changed_in", { email: "ada@example.test" })],
    ["kept", u.texts.t("sharing.item.key_kept_in", { email: "ada@example.test" })],
  ]);
});

test("the_sharing_page_says_when_an_item_with_more_than_ten_shares_was_left_as_it_is", async () => {
  const u = await uiWorld();
  /** @type {any} */ (u.w.state).overfull = 1;
  const p = await u.sharingPage();
  const note = p.all("sharing-note").find((n) => n.getAttribute("data-note") === "overfull");
  assert.ok(note);
  assert.equal(note.textContent, u.texts.t("sharing.health.overfull"));
});

test("the_sharing_page_warns_when_the_server_showed_an_older_contact_book", async () => {
  const u = await uiWorld();
  const p = await u.sharingPage();
  assert.equal(p.all("sharing-note").filter((n) => n.getAttribute("data-note") === "contacts_older").length, 0);
  /** @type {any} */ (u.w.state).bookCode = "contacts_older";
  const again = await u.sharingPage();
  const note = again.all("sharing-note").find((n) => n.getAttribute("data-note") === "contacts_older");
  assert.ok(note, "the attack warning is on the page");
  assert.equal(note.textContent, u.texts.t("sharing.health.contacts_older"));
  assert.equal(note.getAttribute("role"), "alert");
});

test("add_contact_says_a_person_without_sharing_keys_must_open_their_vault_once", async () => {
  const u = await uiWorld();
  const p = await u.sharingPage();
  u.w.server.fail.set("/api/sharing/lookup", [[409, "no_sharing_keys"]]);
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "new@example.test");
  assert.equal(p.el("sharing-error").textContent, "new@example.test has no sharing keys yet. They need to open their vault once before you can share with them.");
  assert.equal(p.el("compare-step"), null);
});

test("removing_a_contact_asks_first_and_is_the_way_back_after_a_restore", async () => {
  const u = await uiWorld();
  // Kari was confirmed at her second keys; she restored her account from a backup, so the server shows her first keys.
  u.w.core.book.set(KARI, { email: "kari@example.test", keys: keysOf(KARI, 2), here: true });
  u.w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1);
  const p = await u.sharingPage();
  const t = u.texts.t;
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "kari@example.test");
  assert.equal(p.el("sharing-error").textContent, t("sharing.error.contact_key_older", { email: "kari@example.test" }));
  assert.equal(p.el("sharing-error").getAttribute("role"), "alert");
  assert.equal(p.el("compare-step"), null, "older keys are never offered for a comparison");
  // The refusal offers "Remove on this device", with the way back after a restore.
  assert.ok(p.el("contact-forget").textContent.includes(t("sharing.contacts.forget_here", { email: "kari@example.test" })));
  assert.equal(p.el("contact-forget-here").getAttribute("aria-label"), "Remove kari@example.test on this device");
  // "Remove": asked first, in a modal dialog that says what it means and how it helps after a restore.
  const remove = p.el("contact-remove");
  await click(remove);
  const dialog = p.el("confirm-dialog");
  assert.equal(dialog.getAttribute("role"), "dialog");
  assert.equal(dialog.getAttribute("aria-modal"), "true");
  assert.equal(u.doc.activeElement, p.el("dialog-title"), "the focus is on the question, not on a button");
  assert.deepEqual(p.all("confirm-body").map((n) => n.textContent), [
    t("sharing.contacts.remove_body", { email: "kari@example.test" }), t("sharing.contacts.remove_effects", { email: "kari@example.test" }), t("sharing.contacts.remove_restored", { email: "kari@example.test" }),
  ]);
  assert.ok(t("sharing.contacts.remove_effects", { email: "x" }).includes("Waiting for you"));
  assert.ok(inertBelow(p.body).includes(p.other), "the rest of the page is inert");
  // Escape: nothing removed, the focus back on "Remove", nothing inert.
  press(dialog, "Escape");
  await settle();
  assert.equal(p.el("confirm-dialog"), null);
  assert.equal(u.doc.activeElement, remove);
  assert.deepEqual(inertBelow(p.body), []);
  assert.deepEqual(u.w.removed, []);
  // Yes: removed, said, and the list no longer has her.
  await click(remove);
  await click(p.el("confirm-yes"));
  assert.deepEqual(u.w.removed.map((/** @type {any} */ r) => r.accountId), [KARI]);
  assert.equal(p.el("sharing-message").textContent, "kari@example.test was removed from your contacts.");
  assert.deepEqual(p.all("sharing-contact"), []);
  // A new comparison of all 30 digits takes her first keys.
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "kari@example.test");
  assert.equal(p.el("compare-theirs").getAttribute("data-code"), codeOf(KARI, keysOf(KARI, 1)));
  await click(p.el("compare-match"));
  assert.deepEqual(u.w.core.book.get(KARI)?.keys, keysOf(KARI, 1));
  // A confirmation the core refuses as older keys says to remove the contact first.
  u.w.server.fail.set("confirm", [["core", "contact_key_older"]]);
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "per@example.test");
  await click(p.el("compare-match"));
  assert.equal(p.el("sharing-error").textContent, t("sharing.error.contact_key_older_confirm", { email: "per@example.test" }));
});

test("remove_on_this_device_is_offered_from_the_refusal_of_older_keys", async () => {
  const u = await uiWorld();
  u.w.core.book.set(KARI, { email: "kari@example.test", keys: keysOf(KARI, 2), here: true });
  u.w.server.accounts.get("kari@example.test").keys = keysOf(KARI, 1);
  const p = await u.sharingPage();
  const t = u.texts.t;
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "kari@example.test");
  // Asked first; Escape removes nothing.
  await click(p.el("contact-forget-here"));
  const dialog = p.el("confirm-dialog");
  assert.ok(dialog);
  assert.deepEqual(p.all("confirm-body").map((n) => n.textContent), [t("sharing.contacts.forget_here", { email: "kari@example.test" }), t("sharing.contacts.remove_body", { email: "kari@example.test" })]);
  press(dialog, "Escape");
  await settle();
  assert.deepEqual(u.w.removed, []);
  // Yes: the removal of the background (the shared flow, which forgets a contact this device alone still holds), said.
  await click(p.el("contact-forget-here"));
  await click(p.el("confirm-yes"));
  assert.deepEqual(u.w.removed.map((/** @type {any} */ r) => r.accountId), [KARI]);
  assert.equal(p.el("sharing-message").textContent, t("sharing.contacts.forget_here_done", { email: "kari@example.test" }));
  assert.equal(p.el("contact-forget"), null);
  // A new comparison of all 30 digits takes the first keys.
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "kari@example.test");
  assert.equal(p.el("compare-theirs").getAttribute("data-code"), codeOf(KARI, keysOf(KARI, 1)));
});

test("replace_my_sharing_keys_is_asked_first_and_names_the_shares_that_ended", async () => {
  const u = await uiWorld();
  const p = await u.sharingPage();
  const t = u.texts.t;
  const state = /** @type {any} */ (u.w.state);
  // Asked first, with the same text as the web vault; Escape replaces nothing.
  await click(p.el("rotate-keys"));
  const dialog = p.el("confirm-dialog");
  assert.deepEqual(p.all("confirm-body").map((n) => n.textContent), [t("sharing.rotate.body")]);
  press(dialog, "Escape");
  await settle();
  assert.equal(state.rotations ?? 0, 0);
  // Yes: the sharer's side replaces the keys and re-keys; the shares that ended are named.
  state.rotateEnded = [{ shareId: "e9".repeat(16), itemId: ITEM, email: "per@example.test" }];
  await click(p.el("rotate-keys"));
  await click(p.el("confirm-yes"));
  assert.equal(state.rotations, 1);
  assert.equal(p.el("sharing-message").textContent, `${t("sharing.rotate.done")} ${t("sharing.stop.ended_too", { email: "per@example.test" })}`);
  // Keys from the device's copy: refused, and said.
  state.keys = { ...state.keys, offline: true };
  await click(p.el("rotate-keys"));
  await click(p.el("confirm-yes"));
  assert.equal(state.rotations, 1, "nothing is replaced with keys the server was not asked about");
  assert.ok(p.el("sharing-error").textContent.length > 0);
});

test("stop_shows_who_also_loses_the_share_and_offers_a_new_password", async () => {
  const u = await uiWorld();
  u.w.core.book.set(PER, { email: "per@example.test", keys: keysOf(PER, 1), here: true });
  const open = await u.w.call("share_open", { ref: "h1" });
  for (const c of open.contacts) assert.equal((await u.w.call("share_create", { dialog_id: open.dialog_id, contact_id: c.contact_id })).ok, true);
  // Per is no longer a contact: a stop of Kari's share ends Per's too, and the preview says so.
  u.w.core.book.delete(PER);
  /** @type {string[]} */
  const changed = [];
  const p = await u.sharingPage({ changePassword: (/** @type {string} */ ref) => changed.push(ref) });
  const t = u.texts.t;
  const kariStop = p.all("outgoing-stop").find((n) => n.getAttribute("aria-label").includes("kari@example.test"));
  await click(kariStop);
  const dialog = p.el("stop-dialog");
  assert.ok(dialog);
  assert.equal(p.el("dialog-title").textContent, "Stop sharing “Netflix” with kari@example.test?");
  assert.equal(u.doc.activeElement, p.el("dialog-title"));
  assert.equal(p.el("stop-also-ends").textContent, t("sharing.stop.also_ends.unverified", { email: "per@example.test" }));
  assert.equal(u.w.server.shares.length, 2, "nothing stopped before the yes");
  await click(p.el("stop-confirm"));
  // Stopped in one request; both shares ended; the people have seen the password, and a new one is offered.
  assert.equal(u.w.server.shares.length, 0);
  assert.equal(p.el("stop-done").textContent, t("sharing.stop.done", { email: "kari@example.test" }));
  assert.equal(p.el("stop-ended-too").textContent, t("sharing.stop.ended_too", { email: "per@example.test" }));
  const change = p.el("stop-change-password");
  assert.equal(u.doc.activeElement, change);
  await click(change);
  assert.deepEqual(changed, ["e1"], "the edit form of the item the stop named, by its reference");
  assert.equal(p.el("stop-dialog"), null);
  assert.deepEqual(u.w.issued.at(-1).slice(1), ["copy", { purpose: "copy", itemId: ITEM }]);
  // Without the edit form (the options page): the way to the web vault instead.
  await sharedWithKari(u.w);
  let webVault = 0;
  const q = await u.sharingPage({ changePassword: null, openWebVault: () => void (webVault += 1) });
  await click(q.el("outgoing-stop"));
  await click(q.el("stop-confirm"));
  assert.equal(q.el("stop-change-password"), null);
  await click(q.el("stop-change-web-vault"));
  assert.equal(webVault, 1);
});

test("a_stop_that_must_wait_keeps_its_button_and_a_refused_one_says_why", async () => {
  const u = await uiWorld();
  await sharedWithKari(u.w);
  const p = await u.sharingPage();
  await click(p.el("outgoing-stop"));
  u.w.state.online = false;
  await click(p.el("stop-confirm"));
  assert.equal(p.el("stop-error").textContent, u.texts.t("sharing.error.offline"));
  assert.equal(p.el("stop-confirm").hidden, false, "offline: the same stop can be sent again");
  u.w.state.online = true;
  await click(p.el("stop-confirm"));
  assert.equal(u.w.server.shares.length, 0);
  // A change of the item waits to be sent: refused, said, and the button goes.
  await sharedWithKari(u.w);
  await p.section.refresh();
  await click(p.el("outgoing-stop"));
  u.w.pending.add(ITEM);
  await click(p.el("stop-confirm"));
  assert.equal(p.el("stop-error").textContent, u.texts.t("sharing.error.sync_pending"));
  assert.equal(p.el("stop-confirm").hidden, true);
});

test("paused_shares_offer_resume", async () => {
  const u = await uiWorld();
  await sharedWithKari(u.w);
  u.w.server.shares[0].paused = true;
  const p = await u.sharingPage();
  assert.equal(p.el("outgoing-share").getAttribute("data-paused"), "true");
  assert.equal(p.el("outgoing-paused").textContent, "Paused");
  assert.equal(p.el("outgoing-resume").getAttribute("aria-label"), "Continue sharing “Netflix” with kari@example.test");
  await click(p.el("outgoing-resume"));
  assert.equal(u.w.server.shares[0].paused, false);
  assert.equal(p.el("sharing-message").textContent, "“Netflix” is shared with kari@example.test again.");
  assert.equal(p.el("outgoing-resume"), null);
});

test("held_choices_and_shares_a_rekey_ended_are_named", async () => {
  const u = await uiWorld();
  u.w.state.held = [ITEM, "f0".repeat(16)];
  u.w.state.ended = [{ shareId: "e9".repeat(16), itemId: ITEM, email: "ola@example.test" }, { shareId: "e8".repeat(16), itemId: ITEM, email: "lea@example.test" }];
  const p = await u.sharingPage();
  const t = u.texts.t;
  assert.equal(p.el("sharing-held").hidden, false);
  assert.equal(p.el("held-body").textContent, t("sharing.held.body"));
  assert.deepEqual(p.all("held-choice").map((n) => n.textContent), ["Netflix", t("sharing.held.unnamed")]);
  assert.deepEqual(p.all("sharing-note").map((n) => n.textContent.includes(t("sharing.health.ended", { name: "Netflix", email: "ola@example.test" }))), [true, false]);
  // "Dismiss": the note goes, and the focus moves to the next note's Dismiss, then to the page's heading.
  await click(p.el("ended-dismiss"));
  assert.deepEqual(u.w.state.ended.map((/** @type {any} */ e) => e.email), ["lea@example.test"]);
  assert.equal(p.all("sharing-note").length, 1);
  assert.equal(u.doc.activeElement, p.el("ended-dismiss"));
  await click(p.el("ended-dismiss"));
  assert.equal(p.all("sharing-note").length, 0);
  assert.equal(u.doc.activeElement, p.title);
  // Once the keys open, the held choices are made and the part is hidden.
  u.w.state.held = [];
  await p.section.refresh();
  assert.equal(p.el("sharing-held").hidden, true);
});

test("the_lock_wipes_the_dialog_and_every_reference", async () => {
  const u = await uiWorld();
  await sharedWithKari(u.w);
  /** @type {Array<() => void>} */
  const ticks = [];
  let cleared = 0;
  const timers = { setInterval: (/** @type {() => void} */ fn) => (ticks.push(fn), ticks.length), clearInterval: () => void (cleared += 1) };
  const p = await u.sharingPage({ poll: true, timers });
  // A comparison and a removal's question are open.
  await typeAndSubmit(p.el("add-email"), p.el("add-form"), "per@example.test");
  const candidate = /** @type {any} */ (u.replies.find((r) => typeof r?.candidate_id === "string")).candidate_id;
  const contactId = /** @type {any} */ (u.replies.find((r) => Array.isArray(r?.contacts) && r.contacts[0]?.contact_id)).contacts[0].contact_id;
  await click(p.el("contact-remove"));
  assert.ok(p.el("confirm-dialog"));
  // The vault locks: the background ends every reference, and the popup wipes the page.
  u.w.lock();
  p.section.wipe();
  for (const role of ["confirm-dialog", "compare-step", "sharing-contact", "sharing-own-code", "outgoing-share", "add-form", "waiting-empty"]) assert.equal(p.el(role), null, role);
  assert.deepEqual(inertBelow(p.body), [], "nothing is left inert");
  assert.equal(p.body.textContent.includes("kari@example.test"), false);
  assert.equal(p.body.textContent.includes(OWN_CODE.slice(0, 5)), false);
  assert.equal(cleared, 1, "the page stops looking");
  assert.deepEqual(await u.w.call("sharing_confirm", { candidate_id: candidate, verdict: "match" }), { ok: false, reason: "candidate_gone" });
  assert.deepEqual(await u.w.call("sharing_remove", { contact_id: contactId }), { ok: false, reason: "contact_gone" });
  // The options page, which no lock builds again, sees the lock in its own look (a read that does not move the deadline).
  const q = await u.sharingPage({ poll: true, timers });
  assert.ok(q.el("sharing-contact"));
  u.state.locked = true;
  const before = u.asked.length;
  ticks.at(-1)?.();
  await settle();
  assert.equal(q.el("sharing-status").textContent, u.texts.t("settings.sharing.locked"));
  assert.equal(q.el("sharing-contact"), null);
  const looks = u.asked.slice(before);
  assert.ok(looks.length > 0 && looks.every(([type, body]) => type !== "sharing_codes" && body.automatic === true), JSON.stringify(looks));
});

test("the_options_page_wipes_at_a_lock_and_unlock_between_its_looks_and_looks_when_shown", async () => {
  const u = await uiWorld();
  await sharedWithKari(u.w);
  /** @type {Array<() => void>} */
  const ticks = [];
  const timers = { setInterval: (/** @type {() => void} */ fn) => (ticks.push(fn), ticks.length), clearInterval: () => {} };
  const p = await u.sharingPage({ poll: true, timers });
  assert.ok(p.el("outgoing-share"));
  /** @type {any} */ (p.el("outgoing-stop")).focus();
  // The vault locks and opens again between two looks: the page's references are dead, so what it shows goes, and it says so.
  u.w.lock();
  ticks.at(-1)?.();
  await settle();
  assert.equal(p.el("outgoing-share"), null);
  assert.equal(p.el("sharing-own-code"), null);
  assert.equal(p.el("sharing-status").textContent, u.texts.t("sharing.reopened"));
  // The focus was on the page (its Stop of a share, say) and goes to "Show again", never to nothing.
  assert.equal(/** @type {any} */ (globalThis).document.activeElement, p.el("sharing-show-again"));
  // "Show again": read afresh, with references of this unlock.
  await click(p.el("sharing-show-again"));
  assert.ok(p.el("outgoing-share"));
  assert.ok(p.el("sharing-own-code"));
  // Shown again (the tab comes to the front): the page looks at once, and a lock it finds wipes it.
  u.state.locked = true;
  u.fireDoc("visibilitychange");
  await settle();
  assert.equal(p.el("sharing-status").textContent, u.texts.t("settings.sharing.locked"));
  assert.equal(p.el("outgoing-share"), null);
});
