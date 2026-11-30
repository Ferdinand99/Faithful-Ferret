// The line over the popup's list after "Move to trash" (the `edit` feature; design document, section 10.11, UK139, and the
// approved sketch "Delete"): "<name> moved to trash", "It stays in the trash for 30 days.", a line about the passkey when
// the item had one, and "Undo", for UNDO_SHOW_MS.
//
// "Undo" sends the Undo reference of the deletion (`item_undo`) and nothing else. The background puts the item back once
// the server has the deletion (section 8.4); until then it waits, at most 15 seconds, and the line says so and stays. Put
// back, the line goes and the list is told (`onUndone`). Refused, the line says why: without a network, where the item
// is (`undo_offline`); no longer in the trash (`not_in_trash`); for any other answer, a failed port among them, it cannot
// know whether the item came back, and says where to look (`edit.undo_failed`). The reference is spent either way, so
// "Undo" goes. The background ends the wait when the popup
// closes or the vault locks; the popup hides the line on a lock (`hide`), and an answer that comes after that, or after
// a newer deletion took the line, shows nothing.
//
// The line holds the item's name and the reference while it shows, and nothing else; `hide` drops both.

import { el, mount } from "../shared/dom.mjs";
import { FEATURES } from "../shared/features.mjs";
/** How long the line stays after a deletion, and after a refused Undo, in milliseconds. */
export const UNDO_SHOW_MS = 10_000;

/** The refusals of an Undo that say what became of the item; for any other the line cannot know. */
const KNOWN_REFUSALS = Object.freeze(["undo_offline", "not_in_trash", "sharing_web_vault"]);

/** The text of a refused Undo. @param {unknown} reason */
const refusalKey = (reason) => (typeof reason === "string" && KNOWN_REFUSALS.includes(reason) ? `edit.error.${reason}` : "edit.undo_failed");

/**
 * @param {{
 *   texts: import("./page.mjs").Texts,
 *   ui: { request: import("./ui.mjs").Request },
 *   onUndone: (result: { name: string }) => void,
 *   timers?: { setTimeout(fn: () => void, ms: number): unknown, clearTimeout(id: any): void },
 * }} deps `onUndone`: the item is back (the list reads itself again)
 * @returns {{ root: HTMLElement, show(o: { name: string, undoId: string, hasPasskey: boolean }): void, hide(): void }}
 */
export function createTrashToast({ texts, ui, onUndone, timers = globalThis }) {
  if (!FEATURES.edit) throw new TypeError("trashToast: the edit feature is off");
  const t = texts.t;
  const root = el("div", { class: "ff-trash", "data-role": "trash-line", "data-feature": "edit", hidden: true });
  /** Counts the lines shown: an answer for one that is gone does nothing. */
  let generation = 0;
  /** @type {unknown} */
  let timer = null;

  const stopTimer = () => {
    if (timer !== null) timers.clearTimeout(timer);
    timer = null;
  };
  const hideLater = () => {
    stopTimer();
    timer = timers.setTimeout(() => {
      timer = null;
      hide();
    }, UNDO_SHOW_MS);
  };

  function hide() {
    generation += 1;
    stopTimer();
    mount(root);
    root.hidden = true;
  }

  /** @param {{ name: string, undoId: string, hasPasskey: boolean }} o */
  function show({ name, undoId, hasPasskey }) {
    hide();
    const mine = generation;
    const shown = name === "" ? t("popup.item.unnamed") : name;
    const status = el("p", { class: "ff-trash-status", "data-role": "trash-status", hidden: true });
    const text = el(
      "div",
      { class: "ff-trash-text", role: "status", "data-role": "trash-text" },
      el("p", { class: "ff-trash-title", "data-role": "trash-title" }, t("edit.trashed", { name: shown })),
      el("p", { class: "ff-trash-body", "data-role": "trash-body" }, t("edit.trashed_body")),
      hasPasskey ? el("p", { class: "ff-trash-body", "data-role": "trash-passkey" }, t("edit.trashed_passkey")) : null,
      status,
    );
    const undo = el("button", { type: "button", class: "ff-trash-undo", "data-role": "trash-undo" }, t("edit.undo"));
    /** @param {string} key @param {boolean} [bad] */
    const say = (key, bad = false) => {
      status.textContent = t(key);
      status.hidden = false;
      root.classList.toggle("ff-trash-bad", bad);
    };
    undo.addEventListener("click", async () => {
      if (mine !== generation || undo.hasAttribute("disabled")) return;
      undo.setAttribute("disabled", "");
      // The line stays while the background waits for the server.
      stopTimer();
      say("edit.undo_waiting");
      /** @type {any} */
      let reply;
      try {
        reply = await ui.request("item_undo", { undo_id: undoId });
      } catch (failure) {
        reply = { ok: false, reason: /** @type {any} */ (failure)?.code };
      }
      if (mine !== generation) return;
      if (reply?.ok === true) {
        hide();
        onUndone({ name });
        return;
      }
      // The reference is spent: there is nothing to try again with, so the line keeps only its text. Without a network
      // the item is in the trash; gone from the trash, it cannot come back; any other answer (a failed port among them)
      // leaves the outcome unknown, since the background may have put the item back already.
      mount(root, text);
      say(refusalKey(reply?.reason), true);
      hideLater();
    });
    mount(root, text, undo);
    root.hidden = false;
    hideLater();
  }

  return { root, show, hide };
}
