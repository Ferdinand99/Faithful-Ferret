// The popup's edit form in real Firefox (Release and ESR; the `edit` feature, design § 10.11). What the unit tests cannot see:
// the style sheet in the popup's own frame (380 wide and 600 high, the header, the bottom bar and the foot), where the form
// fits without the page scrolling, keeps Cancel and Save at the top and "Move to trash" at the bottom in sight, and scrolls its
// fields in between; the order a person reaches the controls in with Tab, which follows the sketch; and a real Enter, which
// saves and never deletes.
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
