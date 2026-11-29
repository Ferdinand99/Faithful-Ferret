// The popup's edit form in real Firefox (Release and ESR; the `edit` feature, design § 10.11). What the unit tests cannot see:
// the style sheet in the popup's own frame (380 wide and 600 high, the header, the bottom bar and the foot), where the form
// fits without the page scrolling, keeps Cancel and Save at the top and "Move to trash" at the bottom in sight, and scrolls its
// fields in between; the order a person reaches the controls in with Tab, which follows the sketch; and a real Enter, which
// saves and never deletes. The form for a new item fits with each of its three types, and the line after "Move to trash"
// sits over the list inside the popup with "Undo" in sight.
//
// The form runs here on the test build's canned page (pages/test-only/itemFormPage.html), which answers the form's requests
// itself, with no vault, sync engine or core, and shows the types and the key names of what it was sent in `data-calls` on the
// body. The screenshots (dark and light) go to FERRET_SHOTS_DIR when it is set, else to a folder of the container's own.
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { EXTENSION_ORIGIN, TEST_ADDON_ID, channels, launch, stopFixtures } from "./harness.mjs";

after(() => stopFixtures());

const ENTER = String.fromCharCode(0xe007);
const TAB = String.fromCharCode(0xe004);
const PAGE = `${EXTENSION_ORIGIN}/pages/test-only/itemFormPage.html`;
/** The height Firefox gives a toolbar popup at most, and the popup's width (popup.css, session.css). */
const POPUP = Object.freeze({ width: 380, height: 600 });

/** @param {import("./driver.mjs").Session} session @param {string} scenario @param {"dark" | "light"} [theme] */
async function open(session, scenario, theme = "dark") {
  await session.navigate(`${PAGE}?s=${scenario}&theme=${theme}`);
  await session.waitFor(() => session.content(() => document.body?.dataset.ready === "1"), 20_000, `the edit form page (${scenario})`);
}

/** What the form sent so far, and how it ended. @param {import("./driver.mjs").Session} session */
const sent = (session) =>
  session.content(() => ({ calls: JSON.parse(document.body.dataset.calls ?? "[]"), done: document.body.dataset.done ?? "" }));

/** @param {import("./driver.mjs").Session} session @param {string} css */
async function one(session, css) {
  const [element] = await session.findAll(css);
  assert.ok(element, css);
  return element;
}

/** Where the screenshots of a channel go. @param {string} channel */
function shotsDir(channel) {
  const dir = join(process.env.FERRET_SHOTS_DIR ?? join(tmpdir(), "ferret-shots"), channel);
  mkdirSync(dir, { recursive: true });
  return dir;
}

/** How the form is laid out in the popup's frame. @param {import("./driver.mjs").Session} session */
const layout = (session) =>
  session.content(() => {
    const box = (/** @type {string} */ role) => {
      const node = document.querySelector(`[data-role="${role}"]`);
      if (!node) return null;
      const r = node.getBoundingClientRect();
      return { top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), right: Math.round(r.right) };
    };
    const scroller = /** @type {HTMLElement} */ (document.querySelector('[data-role="edit-body"]'));
    const root = document.documentElement;
    const widest = Math.max(0, ...[...document.querySelectorAll('[data-role="item-form"] *')].map((n) => Math.round(n.getBoundingClientRect().right)));
    return {
      body: { width: Math.round(document.body.getBoundingClientRect().width), height: Math.round(document.body.getBoundingClientRect().height) },
      pageScrolls: root.scrollHeight > root.clientHeight + 1 || document.body.scrollHeight > document.body.clientHeight + 1,
      sideways: root.scrollWidth > root.clientWidth,
      widest,
      cancel: box("edit-cancel"),
      save: box("edit-save"),
      trash: box("edit-trash"),
      tabs: box("tabs"),
      scrolls: scroller.scrollHeight > scroller.clientHeight,
      scroller: { top: Math.round(scroller.getBoundingClientRect().top), bottom: Math.round(scroller.getBoundingClientRect().bottom), overflowY: getComputedStyle(scroller).overflowY },
    };
  });

/** Firefox's offers to save a login or a card, and the prefs that turn its password manager and its card capture on. */
const NOTIFICATIONS = Object.freeze(["password", "password-change", "autofill-credit-card", "autofill-credit-card-add", "autofill-credit-card-update"]);
const PREFS = Object.freeze(["signon.rememberSignons", "signon.formRemovalCapture.enabled", "extensions.formautofill.creditCards.enabled"]);

/**
 * Turns Firefox's password manager and card capture on, and gives a check of the offers to save that it shows now (each
 * one is closed again).
 * @param {import("./driver.mjs").Session} session
 * @returns {Promise<() => Promise<string[]>>}
 */
async function savePrompts(session) {
  await session.chrome((/** @type {string[]} */ prefs) => {
    for (const pref of prefs) Services.prefs.setBoolPref(pref, true);
  }, [...PREFS]);
  return () =>
    session.chrome((/** @type {string[]} */ ids) => {
      const window = /** @type {any} */ (globalThis);
      const browser = window.gBrowser.selectedBrowser;
      const shown = ids.filter((id) => window.PopupNotifications.getNotification(id, browser) !== null);
      for (const id of shown) window.PopupNotifications.remove(window.PopupNotifications.getNotification(id, browser));
      return shown;
    }, [...NOTIFICATIONS]);
}

/** Sets the prefs of `savePrompts` back. @param {import("./driver.mjs").Session} session */
async function clearPrompts(session) {
  await session
    .chrome((/** @type {string[]} */ prefs) => {
      for (const pref of prefs) Services.prefs.clearUserPref(pref);
    }, [...PREFS])
    .catch(() => {});
}

/**
 * The control: a plain password field on the form's page, typed and sent, is offered, so a check that sees no offer
 * can see one. It is the password manager's control only. Firefox's card capture runs on web pages, not on a page of an
 * extension, so on the popup's page only the password manager could ever make an offer: the card ids in NOTIFICATIONS are a
 * belt, and the password check is the one that can fail. (A card form on a page of the test sites, typed and sent with the
 * capture's prefs on, brought up no card offer in the runner either, so there is no card control.)
 * @param {import("./driver.mjs").Session} session @param {() => Promise<string[]>} offers @param {string} channel
 */
async function control(session, offers, channel) {
  await open(session, "new");
  await session.content(() => {
    const probe = document.createElement("form");
    probe.setAttribute("data-role", "control-form");
    probe.addEventListener("submit", (event) => event.preventDefault());
    const user = document.createElement("input");
    user.setAttribute("data-role", "control-user");
    const secret = document.createElement("input");
    secret.type = "password";
    secret.setAttribute("data-role", "control-password");
    const send = document.createElement("button");
    send.type = "submit";
    send.setAttribute("data-role", "control-send");
    probe.append(user, secret, send);
    document.body.append(probe);
  });
  await session.type(await one(session, '[data-role="control-user"]'), "anna");
  await session.type(await one(session, '[data-role="control-password"]'), "Control-Password-7");
  await session.click(await one(session, '[data-role="control-send"]'));
  await session.waitFor(async () => (await offers()).includes("password"), 10_000, `${channel}: the control's offer`);
}

describe("edit_form", () => {
  test("the_edit_form_fits_the_popup_and_scrolls", async () => {
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        await session.setWindowSize(900, 900);
        for (const scenario of ["edit", "plain", "long"]) {
          for (const theme of /** @type {const} */ (["dark", "light"])) {
            await open(session, scenario, theme);
            const shape = await layout(session);
            assert.deepEqual(shape.body, POPUP, `${channel} ${scenario}: the popup's frame`);
            assert.equal(shape.pageScrolls, false, `${channel} ${scenario}: the page itself does not scroll`);
            assert.equal(shape.sideways, false, `${channel} ${scenario}: nothing is wider than the popup`);
            assert.ok(shape.widest <= POPUP.width, `${channel} ${scenario}: nothing sticks out (${shape.widest} of ${POPUP.width})`);
            // Cancel and Save at the top, "Move to trash" at the bottom, above the bottom bar: all in sight.
            for (const part of /** @type {const} */ (["cancel", "save", "trash"])) {
              const b = shape[part];
              assert.ok(b !== null && b.top >= 0 && b.bottom <= POPUP.height, `${channel} ${scenario}: ${part} is in sight (${JSON.stringify(b)})`);
            }
            assert.ok(shape.save !== null && shape.cancel !== null && shape.save.top < shape.scroller.top && shape.cancel.top < shape.scroller.top, `${channel} ${scenario}: Cancel and Save above the fields`);
            assert.ok(shape.trash !== null && shape.trash.top >= shape.scroller.bottom, `${channel} ${scenario}: "Move to trash" below the fields`);
            assert.ok(shape.tabs !== null && shape.trash.bottom <= shape.tabs.top, `${channel} ${scenario}: above the bottom bar`);
            assert.equal(shape.scroller.overflowY, "auto", `${channel} ${scenario}: the fields scroll`);
            await session.screenshot(join(shotsDir(channel), `u6-edit-${scenario}-${theme}.png`));
          }
          if (scenario === "long") {
            const shape = await layout(session);
            assert.equal(shape.scrolls, true, `${channel}: a long item scrolls inside the form`);
            // Scrolled to its end, the last field is reachable and the top and the bottom stay where they were.
            const end = await session.content(() => {
              const scroller = /** @type {HTMLElement} */ (document.querySelector('[data-role="edit-body"]'));
              scroller.scrollTop = scroller.scrollHeight;
              const notes = /** @type {HTMLElement} */ (document.querySelector('[data-role="edit-notes"]')).getBoundingClientRect();
              const r = scroller.getBoundingClientRect();
              return { notesBottom: Math.round(notes.bottom), scrollerBottom: Math.round(r.bottom), scrolled: scroller.scrollTop > 0 };
            });
            assert.equal(end.scrolled, true, channel);
            assert.ok(end.notesBottom <= end.scrollerBottom, `${channel}: the notes are in sight at the end`);
            const later = await layout(session);
            assert.deepEqual([later.save, later.trash], [shape.save, shape.trash], `${channel}: the top and the bottom do not move`);
          }
        }
      } finally {
        await session.quit();
      }
    }
  });

  test("tab_order_follows_the_sketch", async () => {
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        await session.setWindowSize(900, 900);
        await open(session, "edit");
        // The focus starts on the name, never on "Move to trash".
        assert.equal(await session.content(() => document.activeElement?.getAttribute("data-role")), "edit-name", channel);
        // From Cancel, Tab goes through the form in the sketch's order: the top, the fields, then "Move to trash".
        await session.content(() => /** @type {HTMLElement} */ (document.querySelector('[data-role="edit-cancel"]')).focus());
        /** @type {Array<string | null>} */
        const order = [];
        for (let i = 0; i < 16; i += 1) {
          order.push(await session.content(() => document.activeElement?.getAttribute("data-role") ?? null));
          if (order.at(-1) === "edit-trash") break;
          const [focused] = await session.findAll(":focus");
          assert.ok(focused, `${channel}: something has the focus`);
          await session.type(focused, TAB);
        }
        assert.deepEqual(order, [
          "edit-cancel",
          "edit-save",
          "edit-name",
          "edit-email",
          "edit-username",
          "edit-password",
          "edit-password-show",
          "edit-password-generate",
          "edit-totp",
          "edit-totp-show",
          "edit-totp-remove",
          "edit-url",
          "edit-notes",
          "edit-trash",
        ], channel);
        // The ring of the focus shows on what has it.
        assert.notEqual(await session.content(() => getComputedStyle(/** @type {Element} */ (document.activeElement)).outlineStyle), "none", `${channel}: the focus is seen`);

        // A real Enter in a field saves, and nothing is deleted.
        await session.type(await one(session, '[data-role="edit-email"]'), `x${ENTER}`);
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        const { calls } = await sent(session);
        assert.deepEqual(calls.map((/** @type {any} */ c) => c.type), ["item_save"], `${channel}: one save and no deletion`);
        assert.deepEqual(calls[0].keys, ["edit_id", "email", "name", "type"], `${channel}: only what changed`);
        // Enter on "Move to trash"'s neighbour in the order does not reach it either: a new form, Enter in the notes is a new line.
        await open(session, "edit");
        await session.type(await one(session, '[data-role="edit-notes"]'), ENTER);
        await new Promise((resolve) => setTimeout(resolve, 300));
        assert.deepEqual((await sent(session)).calls, [], `${channel}: Enter in the notes sends nothing`);
      } finally {
        await session.quit();
      }
    }
  });

  test("the_new_item_form_and_the_trash_line_fit_the_popup", async () => {
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        await session.setWindowSize(900, 900);
        for (const theme of /** @type {const} */ (["dark", "light"])) {
          await open(session, "new", theme);
          for (const type of ["login", "note", "card"]) {
            await session.click(await one(session, `[data-role="edit-type-${type}"]`));
            const shape = await layout(session);
            const types = await session.content(() => {
              const r = /** @type {Element} */ (document.querySelector('[data-role="edit-type"]')).getBoundingClientRect();
              return { top: Math.round(r.top), bottom: Math.round(r.bottom) };
            });
            assert.deepEqual(shape.body, POPUP, `${channel} new ${type}: the popup's frame`);
            assert.equal(shape.pageScrolls, false, `${channel} new ${type}: the page itself does not scroll`);
            assert.equal(shape.sideways, false, `${channel} new ${type}: nothing is wider than the popup`);
            assert.ok(shape.widest <= POPUP.width, `${channel} new ${type}: nothing sticks out (${shape.widest} of ${POPUP.width})`);
            for (const part of /** @type {const} */ (["cancel", "save"])) {
              const b = shape[part];
              assert.ok(b !== null && b.top >= 0 && b.bottom <= types.top, `${channel} new ${type}: ${part} at the top (${JSON.stringify(b)})`);
            }
            assert.ok(types.bottom <= shape.scroller.top, `${channel} new ${type}: the type choice above the fields`);
            assert.equal(shape.trash, null, `${channel} new ${type}: nothing to delete`);
            assert.ok(shape.tabs !== null && shape.scroller.bottom <= shape.tabs.top, `${channel} new ${type}: the fields end above the bottom bar`);
            await session.screenshot(join(shotsDir(channel), `u6-new-${type}-${theme}.png`));
          }
        }
        // A real Enter in the name of a new login saves it, with what the tab and the generator gave, and no reference.
        await open(session, "new");
        await session.type(await one(session, '[data-role="edit-name"]'), `x${ENTER}`);
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        const { calls } = await sent(session);
        assert.deepEqual(calls.map((/** @type {any} */ c) => c.type), ["generate", "item_save"], channel);
        assert.deepEqual(calls[1].keys, ["name", "password", "type", "url"], `${channel}: a new login, no edit reference`);

        // The line after "Move to trash": over the list, inside the popup, above the bottom bar, with "Undo" in sight.
        for (const theme of /** @type {const} */ (["dark", "light"])) {
          await open(session, "trash", theme);
          const line = await session.content(() => {
            const box = (/** @type {string} */ role) => {
              const node = document.querySelector(`[data-role="${role}"]`);
              if (!node) return null;
              const r = node.getBoundingClientRect();
              return { top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), right: Math.round(r.right) };
            };
            const root = document.documentElement;
            return {
              line: box("trash-line"),
              undo: box("trash-undo"),
              passkey: box("trash-passkey"),
              tabs: box("tabs"),
              pageScrolls: root.scrollHeight > root.clientHeight + 1,
              sideways: root.scrollWidth > root.clientWidth,
            };
          });
          assert.ok(line.line !== null && line.line.left >= 0 && line.line.right <= POPUP.width && line.line.top >= 0, `${channel} trash: the line is inside the popup (${JSON.stringify(line.line)})`);
          assert.ok(line.tabs !== null && line.line.bottom <= line.tabs.top, `${channel} trash: above the bottom bar`);
          assert.ok(line.undo !== null && line.undo.right <= line.line.right && line.undo.left >= line.line.left, `${channel} trash: "Undo" in the line`);
          assert.ok(line.passkey !== null, `${channel} trash: the passkey line`);
          assert.deepEqual([line.pageScrolls, line.sideways], [false, false], `${channel} trash: the page does not scroll`);
          await session.screenshot(join(shotsDir(channel), `u6-trash-line-${theme}.png`));
        }
        // "Undo" without a network says where the item is, in the line, which stays in the popup.
        await session.click(await one(session, '[data-role="trash-undo"]'));
        await session.waitFor(() => session.content(() => !(document.querySelector('[data-role="trash-status"]')?.hasAttribute("hidden") ?? true)), 10_000, "the answer of Undo");
        const after = await session.content(() => {
          const r = /** @type {Element} */ (document.querySelector('[data-role="trash-line"]')).getBoundingClientRect();
          const tabs = /** @type {Element} */ (document.querySelector('[data-role="tabs"]')).getBoundingClientRect();
          return { top: Math.round(r.top), bottom: Math.round(r.bottom), tabs: Math.round(tabs.top), undo: document.querySelector('[data-role="trash-undo"]') !== null };
        });
        assert.ok(after.top >= 0 && after.bottom <= after.tabs, `${channel} trash: the longer line still fits (${JSON.stringify(after)})`);
        assert.equal(after.undo, false, `${channel}: the spent Undo is gone`);
      } finally {
        await session.quit();
      }
    }
  });

  test("the_card_number_and_code_are_never_a_password_to_firefox", async () => {
    // The card's number and security code are hidden as they are typed. Firefox's password manager offers to save any
    // field that ever was `type=password` as a password, whatever its `autocomplete` says (seen in Release and ESR), so
    // they are text fields whose characters the style sheet hides. With the password manager and the card capture on, a
    // saved new card (the form then leaves the page, as in the popup) must bring up no offer to save anything.
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        const offers = await savePrompts(session);
        await control(session, offers, channel);

        await open(session, "new");
        await session.click(await one(session, '[data-role="edit-type-card"]'));
        /** How the number and the code look to Firefox: their type and whether their characters are hidden. */
        const fields = () =>
          session.content(() =>
            ["edit-card-number", "edit-card-code"].map((role) => {
              const input = /** @type {HTMLInputElement} */ (document.querySelector(`[data-role="${role}"]`));
              return [input.type, getComputedStyle(input).getPropertyValue("-webkit-text-security")];
            }),
          );
        assert.deepEqual(await fields(), [["text", "disc"], ["text", "disc"]], `${channel}: text fields, their characters hidden`);
        await session.type(await one(session, '[data-role="edit-card-holder"]'), "Anna Example");
        await session.type(await one(session, '[data-role="edit-card-number"]'), "4111111111111111");
        await session.type(await one(session, '[data-role="edit-card-exp-month"]'), "08");
        await session.type(await one(session, '[data-role="edit-card-exp-year"]'), "2029");
        await session.type(await one(session, '[data-role="edit-card-code"]'), "737");
        // "Show" shows the typed number, and the field stays a text field.
        await session.click(await one(session, '[data-role="edit-card-number-show"]'));
        assert.deepEqual(await fields(), [["text", "none"], ["text", "disc"]], `${channel}: the number shows`);
        await session.click(await one(session, '[data-role="edit-save"]'));
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        const { calls } = await sent(session);
        assert.deepEqual(calls.at(-1).keys, ["card_code", "card_exp_month", "card_exp_year", "card_holder", "card_number", "name", "type"], channel);
        // Give a doorhanger the time it would take to come up.
        await new Promise((resolve) => setTimeout(resolve, 1500));
        assert.deepEqual(await offers(), [], `${channel}: Firefox offers to save nothing of the card`);
      } finally {
        await clearPrompts(session);
        await session.quit();
      }
    }
  });

  test("a_login_saved_in_the_popup_is_never_offered_to_firefox", async () => {
    // Firefox offered to save the password of the popup's login form into its own password manager when the form was sent
    // (seen in Release and ESR, edit and new). The password and the one-time code are now text fields whose characters the
    // style sheet hides, as the card's are. With the password manager on, an edited login and a new login, saved with a
    // click and with Enter, bring up no offer and leave no saved login; "show" and "Generate" still work. The control on
    // the same page (a plain password field) is offered, so the check can see an offer.
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        const offers = await savePrompts(session);
        await control(session, offers, channel);
        /** How a secret field looks to Firefox: its type and whether its characters are hidden. @param {string} role */
        const look = (role) =>
          session.content((/** @type {string} */ wanted) => {
            const input = /** @type {HTMLInputElement} */ (document.querySelector(`[data-role="${wanted}"]`));
            return [input.type, getComputedStyle(input).getPropertyValue("-webkit-text-security")];
          }, role);

        // An edited login: a typed password, shown and hidden again, a pasted one-time code, saved with a click.
        await open(session, "edit");
        // Empty, each one shows its hint ("Unchanged", the shape of a code) as it is; what is typed is hidden.
        for (const role of ["edit-password", "edit-totp"]) assert.deepEqual(await look(role), ["text", "none"], `${channel}: ${role} is a text field, its hint readable`);
        await session.type(await one(session, '[data-role="edit-username"]'), "x");
        await session.type(await one(session, '[data-role="edit-password"]'), "Typed-Edit-Password-41");
        assert.deepEqual(await look("edit-password"), ["text", "disc"], `${channel}: the typed password is hidden`);
        await session.click(await one(session, '[data-role="edit-password-show"]'));
        assert.deepEqual(await look("edit-password"), ["text", "none"], `${channel}: the typed password shows`);
        await session.click(await one(session, '[data-role="edit-password-show"]'));
        assert.deepEqual(await look("edit-password"), ["text", "disc"], `${channel}: and is hidden again`);
        await session.type(await one(session, '[data-role="edit-totp"]'), "JBSWY3DPEHPK3PXP");
        assert.deepEqual(await look("edit-totp"), ["text", "disc"], `${channel}: the pasted code is hidden`);
        await session.click(await one(session, '[data-role="edit-save"]'));
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        assert.deepEqual((await sent(session)).calls.find((/** @type {any} */ c) => c.type === "item_save")?.keys, ["edit_id", "name", "password", "totp_secret", "type", "username"], channel);
        await new Promise((resolve) => setTimeout(resolve, 1500));
        assert.deepEqual(await offers(), [], `${channel}: Firefox offers to save nothing of an edited login`);

        // The same with "Generate" in place of a typed password, saved with Enter.
        await open(session, "edit");
        await session.click(await one(session, '[data-role="edit-password-generate"]'));
        await session.waitFor(() => session.content(() => /** @type {HTMLInputElement} */ (document.querySelector('[data-role="edit-password"]')).value !== ""), 10_000, "the generated password");
        assert.deepEqual(await look("edit-password"), ["text", "none"], `${channel}: a generated password shows`);
        await session.type(await one(session, '[data-role="edit-email"]'), ENTER);
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        await new Promise((resolve) => setTimeout(resolve, 1500));
        assert.deepEqual(await offers(), [], `${channel}: nor of a generated one`);

        // A new login from the tab, with its generated password and a typed user name, saved with Enter.
        await open(session, "new");
        await session.waitFor(() => session.content(() => /** @type {HTMLInputElement} */ (document.querySelector('[data-role="edit-password"]')).value !== ""), 10_000, "the new password");
        assert.deepEqual(await look("edit-password"), ["text", "none"], `${channel}: the new login's password shows`);
        await session.type(await one(session, '[data-role="edit-username"]'), "anna-new");
        await session.type(await one(session, '[data-role="edit-name"]'), ENTER);
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        assert.deepEqual((await sent(session)).calls.find((/** @type {any} */ c) => c.type === "item_save")?.keys, ["name", "password", "type", "url", "username"], channel);
        await new Promise((resolve) => setTimeout(resolve, 1500));
        assert.deepEqual(await offers(), [], `${channel}: Firefox offers to save nothing of a new login`);
        // (Firefox stores a login only when its offer is accepted, so the checks of the offers above are the test. Whether a
        // typed password reaches a file of the profile, the form history among them, is scanned by
        // 53-edit-leak.e2e.spec.mjs, `leak_tap_finds_no_typed_secret_after_an_edit`, whose cases are in editCases.mjs.)
      } finally {
        await clearPrompts(session);
        await session.quit();
      }
    }
  });

  test("the_note_edit_form_fits_the_popup_with_a_long_note", async () => {
    // A note's form (its name and its text) and a card's form (the holder, the brand, the number, the expiry and the
    // security code) in the popup's frame: Cancel and Save at the top, "Move to trash" at the bottom, all in sight; a long
    // note is shown whole (never clipped) and scrolls inside its field to its last line. An edited card saved with a typed
    // number brings up no offer of Firefox to save it (its password manager and card capture on; the control on the same
    // page is offered, so the check can see an offer).
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        await session.setWindowSize(900, 900);
        const offers = await savePrompts(session);
        await control(session, offers, channel);
        for (const scenario of ["note", "note-long", "card"]) {
          for (const theme of /** @type {const} */ (["dark", "light"])) {
            await open(session, scenario, theme);
            const shape = await layout(session);
            assert.deepEqual(shape.body, POPUP, `${channel} ${scenario}: the popup's frame`);
            assert.equal(shape.pageScrolls, false, `${channel} ${scenario}: the page itself does not scroll`);
            assert.equal(shape.sideways, false, `${channel} ${scenario}: nothing is wider than the popup`);
            assert.ok(shape.widest <= POPUP.width, `${channel} ${scenario}: nothing sticks out (${shape.widest} of ${POPUP.width})`);
            for (const part of /** @type {const} */ (["cancel", "save", "trash"])) {
              const b = shape[part];
              assert.ok(b !== null && b.top >= 0 && b.bottom <= POPUP.height, `${channel} ${scenario}: ${part} is in sight (${JSON.stringify(b)})`);
            }
            assert.ok(shape.save !== null && shape.save.top < shape.scroller.top, `${channel} ${scenario}: Save above the fields`);
            assert.ok(shape.trash !== null && shape.trash.top >= shape.scroller.bottom, `${channel} ${scenario}: "Move to trash" below the fields`);
            assert.ok(shape.tabs !== null && shape.trash.bottom <= shape.tabs.top, `${channel} ${scenario}: above the bottom bar`);
            await session.screenshot(join(shotsDir(channel), `u6-edit-${scenario}-${theme}.png`));
          }
          if (scenario === "card") {
            const card = await session.content(() =>
              ["edit-card-holder", "edit-card-brand", "edit-card-number", "edit-card-exp-month", "edit-card-exp-year", "edit-card-code"].map((role) => {
                const input = /** @type {HTMLInputElement} */ (document.querySelector(`[data-role="${role}"]`));
                return [input.value, input.placeholder, getComputedStyle(input).getPropertyValue("-webkit-text-security")];
              }),
            );
            // The number and the code are empty with "Unchanged" readable in them.
            assert.deepEqual(card, [["Anna Example", "", "none"], ["Visa", "", "none"], ["", "Unchanged", "none"], ["08", "", "none"], ["2029", "", "none"], ["", "Unchanged", "none"]], `${channel}: the card's facts, and the number and code empty`);
            // A typed number is hidden, and a save sends it and nothing untouched.
            await session.type(await one(session, '[data-role="edit-card-number"]'), "4111111111111111");
            const typed = await session.content(() => getComputedStyle(/** @type {Element} */ (document.querySelector('[data-role="edit-card-number"]'))).getPropertyValue("-webkit-text-security"));
            assert.equal(typed, "disc", `${channel}: the typed number is hidden`);
            await session.click(await one(session, '[data-role="edit-save"]'));
            await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
            assert.deepEqual((await sent(session)).calls, [{ type: "item_save", keys: ["card_number", "edit_id", "name", "type"], nameAsStored: true }], `${channel} card`);
            // Give a doorhanger the time it would take to come up.
            await new Promise((resolve) => setTimeout(resolve, 1500));
            assert.deepEqual(await offers(), [], `${channel}: Firefox offers to save nothing of an edited card`);
            continue;
          }
          // The text is the note's whole text, and its last line can be reached inside the field.
          const text = await session.content(() => {
            const field = /** @type {HTMLTextAreaElement} */ (document.querySelector('[data-role="edit-notes"]'));
            const scroller = /** @type {HTMLElement} */ (document.querySelector('[data-role="edit-body"]'));
            field.scrollIntoView({ block: "nearest" });
            field.scrollTop = field.scrollHeight;
            const r = field.getBoundingClientRect();
            const s = scroller.getBoundingClientRect();
            return {
              length: field.value.length,
              lines: field.value.split("\n").length,
              scrolls: field.scrollHeight > field.clientHeight,
              atEnd: field.scrollTop > 0 && Math.abs(field.scrollTop + field.clientHeight - field.scrollHeight) <= 2,
              inSight: r.top >= s.top - 1 && r.bottom <= s.bottom + 1,
              right: Math.round(r.right),
            };
          });
          const stored = await session.content(() => /** @type {HTMLTextAreaElement} */ (document.querySelector('[data-role="edit-notes"]')).value);
          if (scenario === "note") assert.equal(stored, "one\ntwo\nthree", channel);
          else {
            assert.equal(text.lines, 200, `${channel}: every line of the long note`);
            assert.ok(text.length > 13_000, `${channel}: never clipped (${text.length})`);
            assert.equal(text.scrolls, true, `${channel}: the long note scrolls inside its field`);
            assert.equal(text.atEnd, true, `${channel}: to its last line`);
          }
          assert.equal(text.inSight, true, `${channel} ${scenario}: the field is in sight inside the form`);
          assert.ok(text.right <= POPUP.width, `${channel} ${scenario}: the field fits the width`);
          // Untouched, a save sends the name alone.
          await session.click(await one(session, '[data-role="edit-save"]'));
          await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
          assert.deepEqual((await sent(session)).calls, [{ type: "item_save", keys: ["edit_id", "name", "type"], nameAsStored: true }], `${channel} ${scenario}`);
        }
      } finally {
        await clearPrompts(session);
        await session.quit();
      }
    }
  });

  test("untouched_fields_the_browser_rewrote_go_up_as_stored", async () => {
    // Stored values a field cannot show as they are (CR LF notes, line breaks in the name, the user name and the address, a
    // space after the e-mail): the browser rewrites them as it fills the fields, and a save the user changed nothing in must
    // not send the rewritten values.
    for (const channel of channels()) {
      const session = await launch({ channel });
      try {
        await session.waitFor(() => session.addonInfo(TEST_ADDON_ID), 30_000, "the add-on");
        await open(session, "rewritten");
        const shown = await session.content(() =>
          ["edit-name", "edit-email", "edit-username", "edit-url", "edit-notes"].map((role) => /** @type {HTMLInputElement} */ (document.querySelector(`[data-role="${role}"]`)).value),
        );
        assert.deepEqual(shown, ["Exampleline", "anna@example.com", "anna", "https://login.example.com", "a\nb\nc"], `${channel}: what the fields show`);
        await session.click(await one(session, '[data-role="edit-save"]'));
        await session.waitFor(async () => (await sent(session)).done === "saved", 10_000, "the save");
        const { calls } = await sent(session);
        assert.deepEqual(calls, [{ type: "item_save", keys: ["edit_id", "name", "type"], nameAsStored: true }], `${channel}: the name as stored, nothing else`);
      } finally {
        await session.quit();
      }
    }
  });
});
