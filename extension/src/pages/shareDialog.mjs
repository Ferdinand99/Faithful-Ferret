// The pieces of sharing on the extension's pages (spec Fase 1 § 8.9 "The browser extension", "The comparison step", "Making a
// share", "Stopping a share"; L2 task EXT-b): a sharing code on the screen, the comparison of two codes, a modal dialog, the stop
// of a share and the popup's share dialog.
//
// - A code is six groups of five digits. The visible groups are hidden from a screen reader, which hears "<whose code>: 1 2 3 4
//   5, 6 7 8 9 0, ..." from a text of its own: the digits one by one, the groups apart, so nobody compares "twelve thousand
//   three hundred" with a number read another way.
// - The comparison shows the code this extension's core computed for the person and the user's own code, and two buttons of
//   equal weight, "All 30 digits match" and "They don't match". Neither is the default, neither has the focus when the step
//   opens (the focus goes to its heading), the step is not a form, so Enter in it presses neither, and "They don't match"
//   stores nothing (FE3).
// - A dialog is modal: the rest of the page is inert while it is open, the focus moves into it (its heading), Tab stays in it,
//   Escape closes it, and the focus goes back to the button that opened it. Errors are read out (role alert), progress is
//   polite (role status).
// - "Stop sharing" shows first whom it stops for and whose share ends too (a key changed, or the person is not confirmed: a stop
//   never waits for anyone), then stops once. The answer says the people have seen the password, with "Change password now"
//   (the popup's edit form with a new generated password, FE8) or, without the form, the way to the web vault.
// - The share dialog of an own item (the popup's item view): what sharing gives, the people it is shared with (with "Stop
//   sharing"), the contacts it can be shared with ("Share" for a confirmed one, "Compare codes" for one whose key changed or is
//   refused), and "Someone new": an e-mail, the look-up, the comparison, then "Share".
//
// Nothing here computes a code or holds a key: the background answers finished strings and references (sharingFlow.mjs).

import { el, mount } from "../shared/dom.mjs";
import { errorKey, groupsOf, looksLikeEmail, spokenOf } from "./sharingFlow.mjs";

/** @typedef {import("./page.mjs").Texts} Texts */
/** @typedef {import("./sharingFlow.mjs").SharingFlow} SharingFlow */

/** Counts the dialogs and steps, so the ids of one never meet another's. */
let made = 0;
/** @param {string} stem */
const nextId = (stem) => `${stem}-${(made += 1)}`;

/**
 * A code as six groups, with the spoken form for a screen reader. A value that is not a code shows "No code".
 * @param {{ t: Texts["t"], code: unknown, label: string, role: string }} o `label` names whose code it is; "" when a visible
 *   label stands right before the code (it is read once, not again with the digits)
 */
export function codeView({ t, code, label, role }) {
  const groups = groupsOf(code);
  if (groups === null) return el("p", { class: "ff-sharing-code ff-sharing-code-none", "data-role": role, "data-state": "none" }, t("sharing.code.none"));
  return el(
    "p",
    { class: "ff-sharing-code", "data-role": role, "data-code": groups.join(" ") },
    el("span", { class: "ff-visually-hidden" }, label === "" ? spokenOf(groups) : `${label}: ${spokenOf(groups)}`),
    el("span", { class: "ff-sharing-groups", "aria-hidden": "true" }, ...groups.map((g) => el("span", { class: "ff-sharing-group" }, g))),
  );
}

/**
 * The comparison step. `theirs` is the code this extension computed for `email` from the keys the server shows; `own` is the
 * user's own code (the other person compares it on their side). Calls `onMatch` or `onNoMatch` on the user's click, once at a
 * time; the caller confirms on a match and stores nothing otherwise.
 * @param {{
 *   t: Texts["t"], email: string, theirs: string, own: string | null, changed?: boolean,
 *   onMatch: () => void | Promise<void>, onNoMatch: () => void | Promise<void>,
 * }} o `changed`: the person was confirmed before with other keys
 * @returns {{ root: HTMLElement, focus(): void, busy(on: boolean): void }}
 */
export function compareStep({ t, email, theirs, own, changed = false, onMatch, onNoMatch }) {
  const headingId = nextId("ff-compare");
  const heading = el("h3", { class: "ff-sharing-step-title", id: headingId, tabindex: "-1", "data-role": "compare-heading" }, t("sharing.compare.heading", { email }));
  // Two buttons of equal weight: the same class, neither the default (type=button, no form), neither focused.
  const match = el("button", { type: "button", class: "ff-button", "data-role": "compare-match" }, t("sharing.compare.match"));
  const noMatch = el("button", { type: "button", class: "ff-button", "data-role": "compare-no-match" }, t("sharing.compare.no_match"));
  let answering = false;
  /** @param {() => void | Promise<void>} fn */
  const answer = (fn) => async () => {
    if (answering) return;
    answering = true;
    try {
      await fn();
    } finally {
      answering = false;
    }
  };
  match.addEventListener("click", answer(onMatch));
  noMatch.addEventListener("click", answer(onNoMatch));
  const root = el(
    "section",
    { class: "ff-sharing-compare", role: "group", "aria-labelledby": headingId, "data-role": "compare-step" },
    heading,
    changed ? el("p", { class: "ff-sharing-warn", "data-role": "compare-changed" }, t("sharing.compare.changed", { email })) : null,
    el("p", { class: "ff-hint", "data-role": "compare-how" }, t("sharing.compare.how", { email })),
    el("p", { class: "ff-sharing-label" }, t("sharing.compare.theirs", { email })),
    codeView({ t, code: theirs, label: "", role: "compare-theirs" }),
    el("p", { class: "ff-sharing-label" }, t("sharing.compare.yours", { email })),
    codeView({ t, code: own, label: "", role: "compare-own" }),
    el("div", { class: "ff-sharing-actions ff-sharing-compare-actions" }, match, noMatch),
  );
  return {
    root,
    focus: () => /** @type {any} */ (heading).focus?.(),
    busy(on) {
      for (const button of [match, noMatch]) button.setAttribute("aria-disabled", on ? "true" : "false");
      root.setAttribute("aria-busy", on ? "true" : "false");
    },
  };
}

/** What can take the focus inside `root`, in order. @param {any} root @returns {any[]} */
function focusables(root) {
  /** @type {any[]} */
  const out = [];
  /** @param {any} node */
  const walk = (node) => {
    for (const child of node.childNodes ?? []) {
      if (child.nodeType !== 1 || child.hidden) continue;
      const tag = String(child.tagName ?? "").toLowerCase();
      if (["button", "input", "a", "select", "textarea"].includes(tag) && !child.disabled && child.getAttribute?.("tabindex") !== "-1") out.push(child);
      walk(child);
    }
  };
  walk(root);
  return out;
}

/**
 * Makes everything on the page outside `node` inert (not clickable, not focusable, hidden from assistive technology), as a modal
 * dialog needs; `release` gives back exactly what it marked.
 * @param {any} node
 */
function inertAround(node) {
  /** @type {Set<any>} */
  const marked = new Set();
  for (let at = node; at?.parentNode; at = at.parentNode) {
    for (const sibling of at.parentNode.childNodes ?? []) {
      if (sibling === at || sibling.nodeType !== 1 || sibling.getAttribute?.("inert") !== null) continue;
      sibling.setAttribute("inert", "");
      marked.add(sibling);
    }
  }
  return () => {
    for (const sibling of marked) sibling.removeAttribute?.("inert");
    marked.clear();
  };
}

/** The dialogs open in each host, so a lock can close them all (`closeDialogsIn`). @type {WeakMap<object, Set<() => void>>} */
const openIn = new WeakMap();

/**
 * Closes every dialog open in `host` (the lock: what they showed goes, and the page behind them is no longer inert).
 * @param {HTMLElement} host
 */
export function closeDialogsIn(host) {
  for (const finish of [...(openIn.get(host) ?? [])]) finish();
}

/**
 * A modal dialog in `host`, with a heading and a body the caller fills. Escape and "Close" close it; closing it gives the focus
 * back to `opener` (or, when the opener has left the page, to what `fallback` gives).
 * @param {{ t: Texts["t"], host: HTMLElement, title: string, opener?: any, fallback?: () => any, role?: string }} o
 */
export function openDialog({ t, host, title, opener = null, fallback, role = "share-dialog" }) {
  const titleId = nextId("ff-sdialog");
  const heading = el("h2", { class: "ff-sdialog-title", id: titleId, tabindex: "-1", "data-role": "dialog-title" }, title);
  const body = el("div", { class: "ff-sdialog-body", "data-role": "dialog-body" });
  const close = el("button", { type: "button", class: "ff-sdialog-close", "data-role": "dialog-close", "aria-label": t("sharing.dialog.close") }, "✕");
  const box = el("div", { class: "ff-sdialog", role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, "data-role": role }, el("div", { class: "ff-sdialog-head" }, heading, close), body);
  const shade = el("div", { class: "ff-sdialog-shade", "data-role": "dialog-shade" }, box);
  /** @type {Set<() => void>} */
  const closing = new Set();
  let open = true;
  const finish = () => {
    if (!open) return;
    open = false;
    openIn.get(host)?.delete(finish);
    release();
    shade.parentNode?.removeChild(shade);
    for (const fn of closing) fn();
    const back = opener && /** @type {any} */ (opener).isConnected !== false ? opener : (fallback?.() ?? null);
    /** @type {any} */ (back)?.focus?.();
  };
  close.addEventListener("click", finish);
  box.addEventListener("keydown", (/** @type {any} */ event) => {
    if (event?.key === "Escape") {
      event.preventDefault?.();
      finish();
      return;
    }
    if (event?.key !== "Tab") return;
    const list = focusables(box);
    if (list.length === 0) return;
    const active = /** @type {any} */ (globalThis).document?.activeElement;
    const first = list[0];
    const last = list[list.length - 1];
    if (event.shiftKey && (active === first || !list.includes(active))) {
      event.preventDefault?.();
      last.focus?.();
    } else if (!event.shiftKey && (active === last || !list.includes(active))) {
      event.preventDefault?.();
      first.focus?.();
    }
  });
  host.appendChild(shade);
  const release = inertAround(shade);
  if (!openIn.has(host)) openIn.set(host, new Set());
  openIn.get(host)?.add(finish);
  /** @type {any} */ (heading).focus?.();
  return {
    root: box,
    body,
    heading,
    close: finish,
    isOpen: () => open,
    /** @param {string} text */
    title: (text) => mount(heading, document.createTextNode(text)),
    /** @param {() => void} fn */
    onClose: (fn) => void closing.add(fn),
    /** @param {...(Node | null)} nodes */
    show: (...nodes) => mount(body, ...nodes.filter((n) => n !== null)),
  };
}

/**
 * Asks before something is done: the question, what it means, and two buttons. Neither has the focus when it opens (the heading
 * has), so a key pressed by mistake does nothing. Answers whether the user said yes.
 * @param {{ t: Texts["t"], host: HTMLElement, opener?: any, fallback?: () => any, title: string, body: string[], yes: string, role?: string }} o
 * @returns {Promise<boolean>}
 */
export function askFirst({ t, host, opener, fallback, title, body, yes, role = "confirm-dialog" }) {
  return new Promise((resolve) => {
    const dialog = openDialog({ t, host, title, opener, fallback, role });
    let answered = false;
    const go = el("button", { type: "button", class: "ff-button ff-danger", "data-role": "confirm-yes" }, yes);
    const cancel = el("button", { type: "button", class: "ff-button", "data-role": "confirm-no" }, t("sharing.dialog.cancel"));
    go.addEventListener("click", () => {
      answered = true;
      dialog.close();
      resolve(true);
    });
    cancel.addEventListener("click", () => dialog.close());
    dialog.onClose(() => {
      if (!answered) resolve(false);
    });
    dialog.show(...body.map((text) => el("p", { "data-role": "confirm-body" }, text)), el("div", { class: "ff-sharing-actions" }, go, cancel));
  });
}

/**
 * "Stop sharing": the preview first (whom it stops for, whose share ends too), the user's yes, then the stop, once. The answer
 * says the people have seen the password, with "Change password now" (`changePassword` with the edit form's reference) or the way
 * to the web vault. Answers whether the share was stopped, or the reason the preview was refused (shown by the caller).
 * @param {{
 *   t: Texts["t"], host: HTMLElement, flow: SharingFlow, shareRefs: string[], name: string, opener?: any, fallback?: () => any,
 *   changePassword?: ((editRef: string) => void) | null, openWebVault?: (() => void) | null, onStopped?: () => void,
 * }} o
 * @returns {Promise<{ ok: true, stopped: boolean } | { ok: false, reason: string }>}
 */
export async function stopShare({ t, host, flow, shareRefs, name, opener, fallback, changePassword = null, openWebVault = null, onStopped }) {
  const preview = await flow.preview(shareRefs);
  if (!preview.ok) return { ok: false, reason: preview.reason };
  const email = (preview.stopping ?? []).join(", ");
  const shown = preview.name === "" ? t("sharing.unnamed") : (preview.name ?? name);
  const dialog = openDialog({ t, host, title: t("sharing.stop.title", { name: shown, email }), opener, fallback, role: "stop-dialog" });
  const error = el("p", { class: "ff-error", role: "alert", "data-role": "stop-error", hidden: true });
  const status = el("p", { class: "ff-status", role: "status", "data-role": "stop-status" });
  const go = el("button", { type: "button", class: "ff-button ff-danger", "data-role": "stop-confirm" }, t("sharing.stop.confirm"));
  const cancel = el("button", { type: "button", class: "ff-button", "data-role": "stop-cancel" }, t("sharing.dialog.cancel"));
  cancel.addEventListener("click", () => dialog.close());
  dialog.show(
    el("p", { "data-role": "stop-body" }, t("sharing.stop.body", { email })),
    ...(preview.also_ends ?? []).map((/** @type {{ email: string, why: string }} */ other) =>
      el("p", { class: "ff-sharing-warn", "data-role": "stop-also-ends", "data-why": other.why }, t(`sharing.stop.also_ends.${other.why === "unverified" ? "unverified" : "key_changed"}`, { email: other.email }))),
    el("div", { class: "ff-sharing-actions" }, go, cancel),
    error,
    status,
  );
  return new Promise((resolve) => {
    let busy = false;
    let stopped = false;
    dialog.onClose(() => resolve({ ok: true, stopped }));
    go.addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      go.setAttribute("aria-disabled", "true");
      error.hidden = true;
      mount(status, document.createTextNode(t("sharing.stop.busy")));
      const reply = await flow.stop(preview.stop_id);
      busy = false;
      go.setAttribute("aria-disabled", "false");
      mount(status);
      if (!dialog.isOpen()) return;
      if (!reply.ok) {
        // Offline, or keys from this device's copy: the stop is kept, and the same button sends it again. Anything else ends it.
        const again = reply.reason === "offline" || reply.reason === "keys_provisional";
        mount(error, document.createTextNode(t(errorKey(reply.reason), { email })));
        error.hidden = false;
        if (!again) {
          go.hidden = true;
          mount(cancel, document.createTextNode(t("sharing.dialog.close")));
        }
        return;
      }
      stopped = true;
      onStopped?.();
      const ended = /** @type {string[]} */ (reply.ended ?? []);
      const asked = new Set(preview.stopping ?? []);
      /** @type {HTMLElement | null} */
      let change = null;
      if (reply.offer_change === true && typeof reply.edit_ref === "string" && typeof changePassword === "function") {
        change = el("button", { type: "button", class: "ff-button ff-primary", "data-role": "stop-change-password" }, t("sharing.stop.change_now"));
        const ref = reply.edit_ref;
        change.addEventListener("click", () => {
          dialog.close();
          changePassword(ref);
        });
      } else if (reply.offer_change === true && typeof openWebVault === "function") {
        change = el("button", { type: "button", class: "ff-button ff-primary", "data-role": "stop-change-web-vault" }, t("sharing.stop.change_web_vault"));
        change.addEventListener("click", () => {
          dialog.close();
          openWebVault();
        });
      }
      const later = el("button", { type: "button", class: "ff-button", "data-role": "stop-later" }, t(change === null ? "sharing.dialog.close" : "sharing.stop.later"));
      later.addEventListener("click", () => dialog.close());
      dialog.title(t("sharing.stop.heading", { name: shown }));
      dialog.show(
        el("p", { class: reply.offer_change === true ? "ff-sharing-warn" : "", role: "status", "data-role": "stop-done" },
          t(reply.offer_change === true ? "sharing.stop.done" : "sharing.stop.done_plain", { email: ended.filter((e) => asked.has(e)).join(", ") || email, name: shown })),
        ...ended.filter((e) => !asked.has(e)).map((other) => el("p", { class: "ff-sharing-warn", "data-role": "stop-ended-too" }, t("sharing.stop.ended_too", { email: other }))),
        el("div", { class: "ff-sharing-actions" }, change, later),
      );
      /** @type {any} */ (change ?? later).focus?.();
    });
  });
}

/** The marks of a person's state in the dialog and on the Sharing page (`sharing.state.<state>`). */
export const STATE_MARKS = Object.freeze(["here", "elsewhere", "changed", "refused"]);

/**
 * The share dialog of an own item, opened from the popup's item view. Everything it shows comes from `share_open`; the dialog is
 * read again after each step that changes it (a share, a stop, a confirmation).
 * @param {{
 *   t: Texts["t"], host: HTMLElement, flow: SharingFlow, ref: string, opener?: any,
 *   changePassword?: ((editRef: string) => void) | null, openWebVault?: (() => void) | null, onChanged?: () => void, onClose?: () => void,
 * }} o `ref` is the popup's reference of the item; `onChanged` is told after a share or a stop (the item view reads its count again);
 *   `onClose` when the dialog closes
 * @returns {{ close(): void, isOpen(): boolean, ready: Promise<void> }}
 */
export function openShareDialog({ t, host, flow, ref, opener, changePassword = null, openWebVault = null, onChanged, onClose }) {
  const dialog = openDialog({ t, host, title: t("sharing.dialog.title_plain"), opener, role: "share-dialog" });
  if (typeof onClose === "function") dialog.onClose(onClose);
  const error = el("p", { class: "ff-error", role: "alert", "data-role": "share-error", hidden: true });
  const status = el("p", { class: "ff-status", role: "status", "data-role": "share-status" });
  /** @param {string} text */
  const fail = (text) => {
    mount(error, ...(text === "" ? [] : [document.createTextNode(text)]));
    error.hidden = text === "";
  };
  /** @param {string} text */
  const say = (text) => mount(status, ...(text === "" ? [] : [document.createTextNode(text)]));
  /** The item's name as the dialog says it. */
  let name = "";
  /** The user's own code, for a comparison. @type {string | null} */
  let own = null;

  /** Reads the dialog again and draws it; `then` puts the focus where the step that read it wants it. @param {(parts: any) => void} [then] */
  async function load(then) {
    const reply = await flow.open(ref);
    if (!dialog.isOpen()) return;
    if (!reply.ok) {
      dialog.show(el("p", { class: "ff-error", role: "alert", "data-role": "share-error" }, t(errorKey(reply.reason))));
      /** @type {any} */ (dialog.heading).focus?.();
      return;
    }
    name = reply.name === "" ? t("sharing.unnamed") : reply.name;
    dialog.title(t("sharing.dialog.title", { name }));
    const parts = draw(reply);
    then?.(parts);
  }

  /** @param {any} reply */
  function draw(reply) {
    /** @type {Map<string, HTMLElement>} */
    const shareButtons = new Map();
    const recipients = reply.recipients ?? [];
    const contacts = reply.contacts ?? [];
    const recipientRows = recipients.map((/** @type {any} */ r) => {
      const stop = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.out.stop_label", { name, email: r.email }), "data-role": "recipient-stop" }, t("sharing.out.stop"));
      stop.addEventListener("click", () => void stopOne(r, stop));
      return el(
        "li",
        { class: "ff-sharing-row", "data-role": "recipient", "data-state": r.state, "data-paused": r.paused ? "true" : "false" },
        el("span", { class: "ff-sharing-email", dir: "ltr" }, r.email),
        r.paused ? el("span", { class: "ff-sharing-mark", "data-role": "recipient-paused" }, t("sharing.out.paused")) : null,
        warnOf(r.state, r.email, "recipient-warning"),
        el("div", { class: "ff-sharing-actions" }, stop),
      );
    });
    const contactRows = contacts.map((/** @type {any} */ c) => {
      const confirmed = c.state === "here" || c.state === "elsewhere";
      const slot = el("div", { "data-role": "contact-compare" });
      /** @type {HTMLElement} */
      let action;
      if (confirmed) {
        action = el("button", { type: "button", class: "ff-button ff-small ff-primary", "aria-label": t("sharing.dialog.share_label", { name, email: c.email }), "data-role": "contact-share" }, t("sharing.dialog.share"));
        action.addEventListener("click", () => summary(c));
        shareButtons.set(c.email, action);
      } else {
        action = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.contacts.compare_label", { email: c.email }), "data-role": "contact-compare-again" }, t("sharing.contacts.compare_again"));
        action.addEventListener("click", () => void compareWith(c.email, slot, action));
      }
      return el(
        "li",
        { class: "ff-sharing-row", "data-role": "dialog-contact", "data-state": c.state },
        el("span", { class: "ff-sharing-email", dir: "ltr" }, c.email),
        el("span", { class: `ff-sharing-state ff-sharing-state-${c.state}` }, t(`sharing.state.${STATE_MARKS.includes(c.state) ? c.state : "unknown"}`)),
        warnOf(c.state, c.email, "contact-warning"),
        el("div", { class: "ff-sharing-actions" }, action),
        slot,
      );
    });
    const inputId = nextId("ff-share-email");
    const helpId = nextId("ff-share-help");
    const input = /** @type {HTMLInputElement} */ (el("input", {
      id: inputId, class: "ff-input", type: "email", autocomplete: "off", dir: "ltr", maxlength: 254, "aria-describedby": helpId, "data-role": "share-email",
    }));
    const lookup = el("button", { type: "submit", class: "ff-button", "data-role": "share-lookup" }, t("sharing.add.lookup"));
    const newSlot = el("div", { "data-role": "share-new-compare" });
    const form = el(
      "form",
      { class: "ff-sharing-form", "data-role": "share-new-form" },
      el("label", { for: inputId, class: "ff-label" }, t("sharing.dialog.email")),
      el("div", { class: "ff-sharing-add-row" }, input, lookup),
      el("p", { class: "ff-hint", id: helpId }, t("sharing.add.help")),
    );
    form.addEventListener("submit", (/** @type {any} */ event) => {
      event?.preventDefault?.();
      const email = input.value.trim();
      if (!looksLikeEmail(email)) {
        fail(t("sharing.error.invalid_email"));
        return;
      }
      void compareWith(email, newSlot, input);
    });
    dialog.show(
      el("p", { class: "ff-hint", "data-role": "share-everything" }, t("sharing.dialog.everything")),
      el("h3", { class: "ff-sharing-heading" }, t("sharing.dialog.shared_with")),
      recipientRows.length === 0
        ? el("p", { class: "ff-hint", "data-role": "recipients-empty" }, t("sharing.dialog.shared_with_none"))
        : el("ul", { class: "ff-sharing-list", "data-role": "recipients" }, ...recipientRows),
      el("h3", { class: "ff-sharing-heading" }, t("sharing.dialog.contacts")),
      contactRows.length === 0
        ? el("p", { class: "ff-hint", "data-role": "dialog-contacts-empty" }, t("sharing.dialog.contacts_none"))
        : el("ul", { class: "ff-sharing-list", "data-role": "dialog-contacts" }, ...contactRows),
      el("h3", { class: "ff-sharing-heading" }, t("sharing.dialog.someone_new")),
      form,
      newSlot,
      error,
      status,
    );
    return { shareButtons, input, dialogId: reply.dialog_id };
  }

  /** The warning under a person whose key changed or is refused. @param {string} state @param {string} email @param {string} role */
  function warnOf(state, email, role) {
    if (state === "changed") return el("p", { class: "ff-sharing-warn", "data-role": role }, t("sharing.contacts.changed", { email }));
    if (state === "refused") return el("p", { class: "ff-sharing-warn", "data-role": role }, t("sharing.contacts.refused", { email }));
    return null;
  }

  /**
   * "Share" on a confirmed contact: what the person gets, then "Share" once more.
   * @param {{ contact_id: string, email: string }} contact
   */
  function summary(contact) {
    fail("");
    const text = el("p", { tabindex: "-1", "data-role": "share-summary" }, t("sharing.dialog.summary", { name, email: contact.email }));
    const go = el("button", { type: "button", class: "ff-button ff-primary", "data-role": "share-confirm" }, t("sharing.dialog.share"));
    const back = el("button", { type: "button", class: "ff-button", "data-role": "share-back" }, t("sharing.dialog.back"));
    back.addEventListener("click", () => void load((parts) => parts.shareButtons.get(contact.email)?.focus?.()));
    let running = false;
    go.addEventListener("click", async () => {
      if (running) return;
      running = true;
      go.setAttribute("aria-disabled", "true");
      fail("");
      say(t("sharing.dialog.sharing"));
      // The dialog's reference is read again first: a share made meanwhile from another page changes nothing here.
      const fresh = await flow.open(ref);
      const reply = fresh.ok ? await flow.share(fresh.dialog_id, contact.contact_id) : fresh;
      running = false;
      go.setAttribute("aria-disabled", "false");
      say("");
      if (!dialog.isOpen()) return;
      if (!reply.ok) {
        fail(t(errorKey(reply.reason), { email: contact.email }));
        return;
      }
      onChanged?.();
      await load(() => {
        say(t("sharing.dialog.done", { name, email: contact.email }));
        /** @type {any} */ (dialog.heading).focus?.();
      });
    });
    dialog.show(text, el("div", { class: "ff-sharing-actions" }, go, back), error, status);
    /** @type {any} */ (text).focus?.();
  }

  /**
   * The comparison of `email`'s code in `slot`; on a match the person is confirmed and the dialog read again with the person's
   * "Share" focused.
   * @param {string} email @param {HTMLElement} slot @param {any} opener
   */
  async function compareWith(email, slot, opener) {
    fail("");
    say(t("sharing.dialog.looking"));
    const [found, codes] = await Promise.all([flow.lookup(email), own === null ? flow.codes() : Promise.resolve({ ok: true, own })]);
    say("");
    if (!dialog.isOpen()) return;
    if (codes.ok && typeof codes.own === "string") own = codes.own;
    if (!found.ok) {
      const why = t(errorKey(found.reason), { email });
      // Keys older than the book's: if the person restored a backup, the way on is to remove the contact on the Sharing page.
      fail(found.reason === "contact_key_older" ? `${why} ${t("sharing.contacts.restored_hint", { email })}` : why);
      return;
    }
    if (found.state === "verified" && found.here === true) {
      await load((parts) => {
        say(t("sharing.add.verified_already", { email: found.email }));
        parts.shareButtons.get(found.email)?.focus?.();
      });
      return;
    }
    const close = () => {
      mount(slot);
      opener?.focus?.();
    };
    const step = compareStep({
      t, email: found.email, theirs: found.sharing_code, own, changed: found.state === "changed",
      onMatch: async () => {
        step.busy(true);
        const reply = await flow.confirm(found.candidate_id, "match");
        step.busy(false);
        if (!dialog.isOpen()) return;
        if (!reply.ok) {
          fail(t(errorKey(reply.reason, { confirm: true }), { email: found.email }));
          return;
        }
        await load((parts) => {
          say(t("sharing.dialog.confirmed_share", { email: found.email }));
          /** @type {any} */ (parts.shareButtons.get(found.email) ?? dialog.heading).focus?.();
        });
      },
      onNoMatch: async () => {
        await flow.confirm(found.candidate_id, "no_match");
        close();
        say(t("sharing.compare.not_confirmed"));
      },
    });
    const cancel = el("button", { type: "button", class: "ff-button ff-plain", "data-role": "compare-cancel" }, t("sharing.dialog.cancel"));
    cancel.addEventListener("click", close);
    mount(slot, step.root, cancel);
    step.focus();
  }

  /** "Stop sharing" on one person. @param {any} recipient @param {HTMLElement} button */
  async function stopOne(recipient, button) {
    fail("");
    const outcome = await stopShare({
      t, host, flow, shareRefs: [recipient.share_ref], name, opener: button, fallback: () => dialog.heading,
      changePassword: changePassword === null ? null : (editRef) => {
        dialog.close();
        changePassword(editRef);
      },
      openWebVault,
      onStopped: () => onChanged?.(),
    });
    if (!dialog.isOpen()) return;
    if (!outcome.ok) {
      fail(t(errorKey(outcome.reason), { email: recipient.email }));
      return;
    }
    if (outcome.stopped) await load(() => /** @type {any} */ (dialog.heading).focus?.());
  }

  const ready = load(() => /** @type {any} */ (dialog.heading).focus?.());
  return { close: dialog.close, isOpen: dialog.isOpen, ready };
}
