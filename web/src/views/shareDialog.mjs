// The share dialog and the stop of a share (spec Fase 1 § 8.9 "Making a share", "Stopping a share, and re-keying",
// "The Sharing page, in both clients").
//
// Sharing starts on the view of one of the user's own items, online only. The dialog asks for the e-mail of the
// person, looks the account up (the e-mail goes in the body of the request, never in an address), and, when the
// person is not confirmed with exactly the keys the server shows, asks for the comparison of all 30 digits first
// (sharingCode.mjs). Only then does it say what the person gets, and "Share" seals the item key to them.
//
// "Stop sharing" asks first, then ends the share in one request (the item gets a new item key, and every other
// recipient is sealed again; one whose key changed ends too and is named). The answer says that the person has seen
// the password, with "Change password now", which opens the edit with a new password in it.
//
// The dialogs are modal: the focus moves into them when they open, stays there (Tab goes round), Escape closes them,
// and the focus goes back to the button that opened them. Each step puts the focus on its own heading or first field,
// errors are read out (role alert) and progress is polite (role status). No secret passes through here: e-mails, item
// names, codes as finished strings and the binding's references only.
import { el, mount } from "../dom.mjs";
import { askConfirm, codeOf } from "./common.mjs";
import { compareStep } from "./sharingCode.mjs";

/** @typedef {import("./common.mjs").Translate} Translate */

/** The refusals of sharing with a text of their own under `sharing.error.` (each may name `{email}`). */
export const SHARE_ERRORS = Object.freeze([
  "no_sharing_keys", "not_found", "key_changed", "quota_exceeded", "pair_quota_exceeded", "contacts_unreadable", "record_full", "sync_pending", "network", "throttled", "conflict",
  "contact_key_older", "contact_key_changed", "contact_unverified", "contacts_full", "user_keys_older", "shares_changed", "invalid_email",
  "offline", "unauthorized", "busy",
]);

/**
 * The refusals that mean the user keys are not open yet. On these pages nothing is kept for later (unlike a held "Keep mine"):
 * the user tries again once they are.
 */
const KEYS_NOT_OPEN = Object.freeze(["sharing_keys", "user_keys_missing"]);

/**
 * The text of a refusal of sharing. Only the code is read; the message of an error is never shown.
 * @param {Translate} t @param {unknown} error @param {Record<string, string | number>} [vars]
 */
export function shareErrorText(t, error, vars = {}) {
  const code = codeOf(error);
  if (KEYS_NOT_OPEN.includes(code)) return t("sharing.error.keys_not_open");
  return t(SHARE_ERRORS.includes(code) ? `sharing.error.${code}` : "sharing.error.unknown", { email: "", ...vars });
}

/**
 * The text of a refused confirmation (the comparison's "All 30 digits match"): keys older than the contact the book holds say
 * what the user can do about it (remove the contact, then compare again, if the person restored a backup); any other refusal
 * is `shareErrorText`'s.
 * @param {Translate} t @param {unknown} error @param {Record<string, string | number>} [vars]
 */
export function confirmErrorText(t, error, vars = {}) {
  if (codeOf(error) === "contact_key_older") return t("sharing.error.contact_key_older_confirm", { email: "", ...vars });
  return shareErrorText(t, error, vars);
}

let dialogs = 0;

/** What can take the focus inside a dialog, in order. @param {any} root */
function focusables(root) {
  /** @type {any[]} */
  const out = [];
  /** @param {any} node */
  const walk = (node) => {
    for (const child of node.childNodes ?? []) {
      if (child.nodeType !== 1 || child.hidden) continue;
      const tag = String(child.tagName ?? "").toLowerCase();
      const can = (tag === "button" || tag === "input" || tag === "a") && !child.disabled && child.getAttribute?.("tabindex") !== "-1";
      if (can) out.push(child);
      walk(child);
    }
  };
  walk(root);
  return out;
}

/**
 * Makes everything in the vault's frame outside `node` inert (not clickable, not focusable, hidden from assistive
 * technology), as a modal dialog needs; what it marked is given back by `release`, and only that.
 * It stops at the frame (`data-role="shell"`): what a lock or a new screen puts in place of the frame's content starts
 * fresh, so nothing outside the frame can stay inert when a dialog is left open.
 * @param {any} node
 * @returns {{ refresh: () => void, release: () => void }} `refresh` marks what was drawn since; `release` gives it all back
 */
function inertAround(node) {
  /** @type {Set<any>} */
  const made = new Set();
  const top = /** @type {any} */ (globalThis).document?.body ?? null;
  /** The frame the dialog is in (where a redraw happens), or the page. */
  let frame = null;
  /** Marks what is outside the dialog now: also what a redraw of the page behind it put there since. */
  const mark = () => {
    for (let at = node; at?.parentNode && at !== top && at.getAttribute?.("data-role") !== "shell"; at = at.parentNode) {
      frame = at.parentNode;
      for (const sibling of at.parentNode.childNodes ?? []) {
        if (sibling === at || sibling.nodeType !== 1 || sibling.getAttribute?.("inert") !== null) continue;
        sibling.setAttribute("inert", "");
        made.add(sibling);
      }
    }
  };
  mark();
  // The page behind the dialog may be drawn again while it is open (the item page after a share or a stop, the Sharing page's
  // lists): what comes in is made inert too.
  const Observer = /** @type {any} */ (globalThis).MutationObserver;
  const watch = typeof Observer === "function" && frame !== null ? new Observer(() => mark()) : null;
  watch?.observe(frame, { childList: true, subtree: true });
  return {
    refresh: mark,
    release: () => {
      watch?.disconnect();
      for (const sibling of made) sibling.removeAttribute?.("inert");
      made.clear();
    },
  };
}

/**
 * A modal dialog in `host`: a heading and a body that the caller fills. The rest of the page is inert while it is open,
 * Escape closes it, Tab stays in it, and closing it gives the focus back to `opener` (or, when the opener has left the
 * page, to what `fallback` gives).
 * @param {{ t: Translate, host: HTMLElement, title: string, opener?: any, fallback?: () => any, role?: string }} options
 */
export function openDialog({ t, host, title, opener = null, fallback, role = "share-dialog" }) {
  dialogs += 1;
  const titleId = `sharing-dialog-${dialogs}`;
  const heading = el("h2", { id: titleId, tabindex: "-1" }, title);
  const body = el("div", { class: "sharing-dialog-body" });
  const close = el("button", { type: "button", class: "btn btn-secondary btn-sm sharing-dialog-close", "data-role": "dialog-close" }, t("sharing.dialog.close"));
  const root = el("div", { class: "dialog sharing-dialog", role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, "data-role": role },
    el("div", { class: "sharing-dialog-head" }, heading, close), body);
  /** @type {Set<() => void>} */
  const closing = new Set();
  let open = true;
  const finish = () => {
    if (!open) return;
    open = false;
    inert.release();
    root.remove();
    for (const fn of closing) fn();
    // The opener may have been drawn again meanwhile (the page follows the shares): then the fallback takes the focus.
    const back = opener && /** @type {any} */ (opener).isConnected !== false ? opener : fallback?.() ?? null;
    /** @type {any} */ (back)?.focus?.();
  };
  close.addEventListener("click", finish);
  root.addEventListener("keydown", (/** @type {any} */ event) => {
    if (event?.key === "Escape") {
      event.preventDefault?.();
      finish();
      return;
    }
    if (event?.key !== "Tab") return;
    const list = focusables(root);
    if (list.length === 0) return;
    const active = /** @type {any} */ (globalThis).document?.activeElement;
    const first = list[0];
    const last = list[list.length - 1];
    if (event.shiftKey && (active === first || !list.includes(active))) {
      event.preventDefault?.();
      first === last ? first.focus?.() : last.focus?.();
    } else if (!event.shiftKey && (active === last || !list.includes(active))) {
      event.preventDefault?.();
      first.focus?.();
    }
  });
  host.appendChild(root);
  const inert = inertAround(root);
  return {
    root,
    body,
    heading,
    id: titleId,
    close: finish,
    isOpen: () => open,
    /** @param {() => void} fn */
    onClose: (fn) => void closing.add(fn),
    /** @param {...Node | null} nodes */
    show: (...nodes) => {
      mount(body, ...nodes.filter((n) => n !== null));
      inert.refresh();
    },
  };
}

/** A simple check that the field holds an e-mail address; the server decides whether it is an account. @param {string} text */
const looksLikeEmail = (text) => /^[^\s@]{1,64}@[^\s@]{1,253}$/.test(text);

/**
 * The share dialog for the own item `name`.
 * @param {{
 *   t: Translate, host: HTMLElement, name: string, opener?: any,
 *   own: () => string | null,
 *   online: () => boolean,
 *   lookup: (email: string) => Promise<{ code: string, state: "verified" | "changed" | "unknown", pending: { accountId: string, keys: Record<string, any> } & Record<string, any>, email: string }>,
 *   confirm: (pending: any) => Promise<unknown>,
 *   share: (recipient: { accountId: string, keys: Record<string, any> }) => Promise<unknown>,
 *   onShared?: (email: string) => void,
 * }} options `own` gives the user's own code; `lookup`, `confirm` and `share` are the flows (`lookupContact`,
 *   `confirmContact`, `shareItem` for this item); `online` whether the server can be reached now
 * @returns {ReturnType<typeof openDialog>}
 */
export function shareDialog({ t, host, name, opener, own, online, lookup, confirm, share, onShared }) {
  const dialog = openDialog({ t, host, title: t("sharing.dialog.title", { name }), opener });
  const error = el("p", { class: "error", role: "alert", "data-role": "share-error" });
  const status = el("p", { class: "status", role: "status", "data-role": "share-status" });
  /** @param {string} text */
  const fail = (text) => {
    mount(error, document.createTextNode(text));
    error.hidden = text === "";
  };
  /** @param {string} text */
  const say = (text) => mount(status, document.createTextNode(text));
  fail("");

  /** Step 1: the e-mail. @param {string} [value] @param {string} [why] */
  function askEmail(value = "", why = "") {
    const input = /** @type {HTMLInputElement} */ (el("input", {
      id: `${dialog.id}-email`, type: "email", name: "email", autocomplete: "off", "data-role": "share-email",
      "aria-describedby": `${dialog.id}-email-help`,
    }));
    input.value = value;
    const next = el("button", { type: "submit", class: "btn btn-primary", "data-role": "share-next" }, t("sharing.dialog.next"));
    const cancel = el("button", { type: "button", class: "btn btn-secondary", "data-role": "share-cancel" }, t("sharing.dialog.cancel"));
    cancel.addEventListener("click", () => dialog.close());
    const form = el("form", { class: "stack", "data-role": "share-form" },
      el("label", { for: `${dialog.id}-email` }, t("sharing.dialog.email")),
      input,
      el("p", { class: "help", id: `${dialog.id}-email-help` }, t("sharing.add.help")),
      el("div", { class: "actions" }, next, cancel));
    form.addEventListener("submit", (/** @type {any} */ event) => {
      event?.preventDefault?.();
      void find(input.value.trim());
    });
    dialog.show(form, error, status);
    fail(why);
    say("");
    /** @type {any} */ (input).focus?.();
  }

  /** Step 2: the lookup, and the comparison when the person is not confirmed. @param {string} email */
  async function find(email) {
    if (!looksLikeEmail(email)) {
      fail(shareErrorText(t, { code: "invalid_email" }));
      return;
    }
    if (!online()) {
      fail(shareErrorText(t, { code: "offline" }));
      return;
    }
    fail("");
    say(t("sharing.dialog.looking"));
    let found;
    try {
      found = await lookup(email);
    } catch (refused) {
      say("");
      askEmail(email, shareErrorText(t, refused, { email }));
      return;
    }
    say("");
    if (found.state === "verified") {
      summary(found.email, found.pending);
      return;
    }
    const step = compareStep({
      t, email: found.email, theirs: found.code, own: own(), changed: found.state === "changed",
      onMatch: async () => {
        step.busy(true);
        try {
          await confirm(found.pending);
        } catch (refused) {
          step.busy(false);
          fail(confirmErrorText(t, refused, { email: found.email }));
          return;
        }
        summary(found.email, found.pending, t("sharing.compare.confirmed", { email: found.email }));
      },
      // Nothing is stored: back to the e-mail, with what it means.
      onNoMatch: () => askEmail("", t("sharing.compare.not_confirmed")),
    });
    dialog.show(el("p", { "data-role": "share-verify-first" }, t("sharing.dialog.verify_first", { email: found.email })), step.root, error, status);
    step.focus();
  }

  /**
   * Step 3: what the person gets, and "Share".
   * @param {string} email @param {{ accountId: string, keys: Record<string, any> }} pending @param {string} [note]
   */
  function summary(email, pending, note = "") {
    const text = el("p", { class: "sharing-summary", tabindex: "-1", "data-role": "share-summary" }, t("sharing.dialog.summary", { name, email }));
    const go = /** @type {HTMLButtonElement} */ (el("button", { type: "button", class: "btn btn-primary", "data-role": "share-confirm" }, t("sharing.dialog.share")));
    const cancel = el("button", { type: "button", class: "btn btn-secondary", "data-role": "share-cancel" }, t("sharing.dialog.cancel"));
    cancel.addEventListener("click", () => dialog.close());
    let running = false;
    go.addEventListener("click", async () => {
      if (running) return;
      if (!online()) {
        fail(shareErrorText(t, { code: "offline" }));
        return;
      }
      running = true;
      go.setAttribute("aria-disabled", "true");
      fail("");
      say(t("sharing.dialog.sharing"));
      try {
        await share({ accountId: pending.accountId, keys: pending.keys });
      } catch (refused) {
        running = false;
        go.setAttribute("aria-disabled", "false");
        say("");
        fail(shareErrorText(t, refused, { email }));
        return;
      }
      onShared?.(email);
      done(email);
    });
    dialog.show(note === "" ? null : el("p", { class: "ok", "data-role": "share-confirmed" }, note), text, el("div", { class: "actions" }, go, cancel), error, status);
    say("");
    /** @type {any} */ (text).focus?.();
  }

  /** @param {string} email */
  function done(email) {
    const close = el("button", { type: "button", class: "btn btn-primary", "data-role": "share-done-close" }, t("sharing.dialog.close"));
    close.addEventListener("click", () => dialog.close());
    const text = el("p", { class: "ok", role: "status", tabindex: "-1", "data-role": "share-done" }, t("sharing.dialog.done", { name, email }));
    dialog.show(text, el("div", { class: "actions" }, close));
    /** @type {any} */ (close).focus?.();
  }

  if (!online()) {
    dialog.show(el("p", { class: "error", role: "alert", "data-role": "share-error" }, shareErrorText(t, { code: "offline" })));
    /** @type {any} */ (dialog.heading).focus?.();
  } else {
    askEmail();
  }
  return dialog;
}

/**
 * "Stop sharing" `name` with `email`: asks first, then stops. The answer names the people whose share ended too
 * (their key changed), says that `email` has seen the password, and offers "Change password now" when the item is
 * on this device (`changePassword`).
 * @param {{
 *   t: Translate, host: HTMLElement, name: string, email: string, opener?: any, fallback?: () => any,
 *   stop: () => Promise<{ ended: string[] }>,
 *   changePassword?: (() => void) | null,
 *   onStopped?: () => void,
 * }} options `stop` answers the e-mails of the shares that ended too; `fallback` gives what takes the focus when the dialog
 *   closes and the opener has left the page (a stop redraws the list it was in)
 * @returns {Promise<boolean>} whether the share was stopped
 */
export async function stopDialog({ t, host, name, email, opener, fallback, stop, changePassword = null, onStopped }) {
  const yes = await askConfirm({
    t, host, title: "sharing.stop.title", body: "sharing.stop.body", confirm: "sharing.stop.confirm", cancel: "sharing.dialog.cancel", vars: { name, email },
  });
  if (!yes) {
    /** @type {any} */ (opener)?.focus?.();
    return false;
  }
  const dialog = openDialog({ t, host, title: t("sharing.stop.heading", { name }), opener, ...(fallback ? { fallback } : {}), role: "stop-dialog" });
  const status = el("p", { class: "status", role: "status", "data-role": "stop-status" }, t("sharing.stop.busy"));
  dialog.show(status);
  /** @type {any} */ (dialog.heading).focus?.();
  let ended;
  try {
    ({ ended } = await stop());
  } catch (refused) {
    const close = el("button", { type: "button", class: "btn btn-secondary", "data-role": "stop-close" }, t("sharing.dialog.close"));
    close.addEventListener("click", () => dialog.close());
    dialog.show(el("p", { class: "error", role: "alert", "data-role": "stop-error" }, shareErrorText(t, refused, { email })), el("div", { class: "actions" }, close));
    /** @type {any} */ (close).focus?.();
    return false;
  }
  onStopped?.();
  const later = el("button", { type: "button", class: "btn btn-secondary", "data-role": "stop-later" }, t("sharing.stop.later"));
  later.addEventListener("click", () => dialog.close());
  /** @type {HTMLElement | null} */
  let change = null;
  if (typeof changePassword === "function") {
    change = el("button", { type: "button", class: "btn btn-primary", "data-role": "stop-change-password" }, t("sharing.stop.change_now"));
    change.addEventListener("click", () => {
      dialog.close();
      changePassword();
    });
  }
  const seen = el("p", { class: "sharing-warn", role: "status", tabindex: "-1", "data-role": "stop-done" }, t("sharing.stop.done", { email }));
  dialog.show(
    seen,
    ...ended.map((other) => el("p", { class: "sharing-warn", "data-role": "stop-ended-too" }, t("sharing.stop.ended_too", { email: other }))),
    el("div", { class: "actions" }, change, later));
  /** @type {any} */ (change ?? later).focus?.();
  return true;
}
