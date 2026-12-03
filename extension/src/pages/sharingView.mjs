// The Sharing page of the settings (spec Fase 1 § 2.4, § 4.5 and § 8.9 "The Sharing page, in both clients"),
// in the popup's "Settings" and on the add-on's options page:
//
//   - notes: a share a re-key ended (a rotation, an accepted restore: its recipient could no longer be sealed to), named until
//     dismissed;
//   - "Your sharing code": the own code, six groups, for the people who add the user;
//   - "Contacts": each with the code of the keys confirmed for them and how they stand on this device (confirmed here, on
//     another device, key changed, key refused), "Compare codes again" and "Remove". A refused or older key says what helps
//     when the person restored their account from a backup: remove the contact, then compare all 30 digits again;
//   - "Add contact": an e-mail, the look-up, the comparison of all 30 digits;
//   - "Waiting for you": the people whose shares wait for a comparison, with "Confirm";
//   - "Waiting for the sharing keys": the "Keep mine" and restore choices the vault holds until the keys open;
//   - "You share": per item and person, "Stop sharing", and "Continue sharing" for a share a restore paused;
//   - "Replace my sharing keys": done in the web vault, with the way there.
//
// Every code is computed by this extension's own core (the trusted display, § 2.4); the page gets finished strings, e-mails,
// states, item names and references, and never computes or holds anything else. The lock wipes the page (`wipe`), and any
// answer that says the vault is locked does too. The codes themselves are drawn by shareDialog.mjs (`codeView`, the
// comparison), shared with the popup's share dialog.

import { el, mount } from "../shared/dom.mjs";
import { STATE_MARKS, askFirst, closeDialogsIn, codeView, compareStep, stopShare } from "./shareDialog.mjs";
import { codeGroups } from "./settingsFlow.mjs";
import { createMore, createSummary, note } from "./settingsParts.mjs";
import { errorKey, looksLikeEmail, spokenOf } from "./sharingFlow.mjs";

/** What a screen reader hears for a code: each digit alone, the groups apart. @param {string[]} groups */
export const spokenCode = spokenOf;

/**
 * How often the open options page looks (without moving the lock's deadline, and without a request to the server) whether the
 * vault is still open, and at the notes, the held choices and the contacts.
 */
const POLL_MS = 15_000;

/**
 * @typedef {{
 *   changePassword?: ((editRef: string) => void) | null,
 *   openWebVault?: (() => void) | null,
 *   poll?: boolean,
 *   timers?: { setInterval(fn: () => void, ms: number): unknown, clearInterval(id: any): void },
 * }} SharingOptions `changePassword`: the popup's edit form for the reference a stop gave (none on the options page: the web
 *   vault instead); `openWebVault`: opens the web vault; `poll`: the page looks every 15 seconds by itself (the options page,
 *   which no lock rebuilds)
 */

/** The first element below `root` whose `data-role` is `role`. @param {any} root @param {string} role @returns {any} */
function findRole(root, role) {
  for (const child of Array.from(root?.childNodes ?? [])) {
    const node = /** @type {any} */ (child);
    if (node.nodeType !== 1) continue;
    if (node.getAttribute?.("data-role") === role) return node;
    const inner = findRole(node, role);
    if (inner) return inner;
  }
  return null;
}

/**
 * The Sharing part of the settings: one page.
 * @param {{ sharing: { load(): Promise<import("./settingsFlow.mjs").SharingCodes> } & Partial<import("./sharingFlow.mjs").SharingFlow> }} flow
 * @param {import("./page.mjs").Texts} texts
 * @param {SharingOptions} [options]
 * @returns {{ pages: Array<{ id: string, title: string, icon: string, attrs: Record<string, string>, node: HTMLElement, summary: HTMLElement }>, refresh: () => Promise<void>, wipe: () => void }}
 */
export function createSharingSection(flow, texts, options = {}) {
  const t = texts.t;
  const { changePassword = null, openWebVault = null, poll = false, timers = globalThis } = options;
  const actions = typeof flow.sharing.overview === "function" ? /** @type {import("./sharingFlow.mjs").SharingFlow} */ (/** @type {any} */ (flow.sharing)) : null;
  const summary = createSummary("sharing-summary");
  const status = el("p", { class: "ff-hint", "data-role": "sharing-status", role: "status" });
  const message = el("p", { class: "ff-status ff-sharing-message", "data-role": "sharing-message", role: "status" });
  const error = el("p", { class: "ff-error", "data-role": "sharing-error", role: "alert", hidden: true });
  const notes = el("div", { class: "ff-sharing-notes", "data-role": "sharing-notes" });
  const own = el("div", { class: "ff-sharing-own", "data-role": "sharing-own" });
  const contacts = el("div", { class: "ff-sharing-contacts", "data-role": "sharing-contacts" });
  const add = el("div", { class: "ff-sharing-add", "data-role": "sharing-add" });
  const waiting = el("div", { class: "ff-sharing-waiting", "data-role": "sharing-waiting" });
  const held = el("div", { class: "ff-sharing-held", "data-role": "sharing-held", hidden: true });
  const outgoing = el("div", { class: "ff-sharing-outgoing", "data-role": "sharing-outgoing" });
  const rotate = el("div", { class: "ff-sharing-rotate", "data-role": "sharing-rotate" });
  const host = el("div", { class: "ff-sharing-host", "data-role": "sharing-dialog-host" });
  const heading = (/** @type {string} */ key) => el("h3", { class: "ff-sharing-heading" }, t(key));

  const node = el(
    "div",
    { class: "ff-spage-body ff-sharing-page", "data-role": "sharing-section" },
    status,
    notes,
    message,
    error,
    heading("settings.sharing.own"),
    own,
    heading("settings.sharing.contacts"),
    contacts,
    ...(actions === null
      ? []
      : [heading("sharing.add.heading"), add, heading("sharing.waiting.heading"), waiting, held, heading("sharing.out.heading"), outgoing, heading("sharing.rotate.heading"), rotate]),
    createMore(texts, [note(t("settings.sharing.hint"), "sharing-hint"), note(t("settings.sharing.read_only"), "sharing-read-only")]),
    host,
  );

  /** The own code as last read (the comparison shows it). @type {string | null} */
  let ownCode = null;
  /** A comparison is open on the page: the lists it sits in are not drawn again under it. */
  let comparing = false;
  /** The page was wiped (a lock): an answer that comes after it draws nothing. */
  let wiped = false;
  /** Counts the reads: an answer to an older one is dropped. */
  let reads = 0;
  /** @type {unknown} */
  let poller = null;
  /** The unlock the page's references were read in (the overview's `unlock`); null before the first read. @type {number | null} */
  let drawnUnlock = null;
  /** The options page looks at once when it is shown again (the tab comes to the front), besides every 15 seconds. */
  let listening = false;
  /**
   * What each part was last drawn from: a look the page makes by itself draws a part again only when it changed, so the control
   * that has the focus stays the same element and a screen reader is not told the same note again.
   * @type {Map<string, string>}
   */
  const drawnFrom = new Map();
  /** Whether the part `key` has to be drawn from `what`; notes it as drawn. @param {string} key @param {unknown} what */
  const changedPart = (key, what) => {
    const shape = JSON.stringify(what);
    if (drawnFrom.get(key) === shape) return false;
    drawnFrom.set(key, shape);
    return true;
  };

  /** @param {string} text */
  const say = (text) => mount(message, ...(text === "" ? [] : [document.createTextNode(text)]));
  /** @param {string} text */
  const fail = (text) => {
    mount(error, ...(text === "" ? [] : [document.createTextNode(text)]));
    error.hidden = text === "";
  };
  /** The heading of the page (the settings view's), which takes the focus when the control that had it goes. */
  const pageTitle = () => findRole(/** @type {any} */ (node).parentNode, "settings-page-title");
  /** The page says the vault is locked, and shows nothing else. */
  const lockedNow = () => {
    wipe();
    status.textContent = t("settings.sharing.locked");
    summary.textContent = t("settings.sharing.summary_locked");
  };
  /** A refusal that says the vault locked meanwhile wipes the page; any other is said. @param {string} reason @param {string} text */
  const refused = (reason, text) => {
    if (reason === "vault_locked") lockedNow();
    else fail(text);
  };

  // ------------------------------------------------------------------------------------------ comparing

  /**
   * Opens the comparison in `slot` for what `open` answers (a look-up of an e-mail, or "Confirm" on a waiting person); on a match
   * the person is confirmed and the page read again.
   * @param {() => Promise<any>} open @param {HTMLElement} slot @param {any} opener @param {string} email what the user named
   */
  async function compareIn(open, slot, opener, email) {
    if (actions === null) return;
    say(t("sharing.dialog.looking"));
    fail("");
    const found = await open();
    say("");
    if (wiped) return;
    if (!found.ok) {
      const why = t(errorKey(found.reason), { email });
      if (found.reason === "contact_key_older" && typeof found.contact_id === "string") {
        // Older keys than this device confirmed: never compared. If the person restored a backup, the way back is to remove the
        // contact here (also when only this device still holds it) and compare all 30 digits again.
        fail(why);
        forgetOffer(slot, email, found.contact_id);
        return;
      }
      refused(found.reason, found.reason === "contact_key_older" ? `${why} ${t("sharing.contacts.restored_hint", { email })}` : why);
      return;
    }
    const close = () => {
      comparing = false;
      mount(slot);
      opener?.focus?.();
    };
    const step = compareStep({
      t, email: found.email, theirs: found.sharing_code, own: ownCode, changed: found.state === "changed",
      onMatch: async () => {
        step.busy(true);
        const reply = await actions.confirm(found.candidate_id, "match");
        step.busy(false);
        if (wiped) return;
        if (!reply.ok) {
          refused(reply.reason, t(errorKey(reply.reason, { confirm: true }), { email: found.email }));
          return;
        }
        comparing = false;
        mount(slot);
        say(t("sharing.compare.confirmed", { email: found.email }));
        await refresh();
        pageTitle()?.focus?.();
      },
      onNoMatch: async () => {
        await actions.confirm(found.candidate_id, "no_match");
        close();
        say(t("sharing.compare.not_confirmed"));
      },
    });
    const cancel = el("button", { type: "button", class: "ff-button ff-plain", "data-role": "compare-cancel" }, t("sharing.dialog.cancel"));
    cancel.addEventListener("click", close);
    comparing = true;
    const already = found.state === "verified" && found.here === true ? el("p", { class: "ff-hint", "data-role": "compare-verified" }, t("sharing.add.verified_already", { email: found.email })) : null;
    mount(slot, ...(already === null ? [] : [already]), step.root, cancel);
    step.focus();
  }

  // ------------------------------------------------------------------------------------------ drawing

  /** @param {string | null} code @param {string} ownState */
  function drawOwn(code, ownState) {
    const groups = codeGroups(code);
    ownCode = groups === null ? null : /** @type {string} */ (code);
    if (groups !== null) mount(own, codeView({ t, code, label: t("settings.sharing.own"), role: "sharing-own-code" }), note(t("settings.sharing.own_hint"), "sharing-own-hint"));
    else mount(own, el("p", { class: "ff-hint", "data-role": "sharing-own-state", "data-state": ownState }, t(`settings.sharing.own_state.${ownState}`)));
  }

  /**
   * The contacts: with references (the overview) they get "Compare codes again" and "Remove"; from the codes alone (a moment
   * without the overview) they are shown without actions.
   * @param {Array<{ email: string, code: string, state: string, contactId?: string }>} list
   */
  function drawContacts(list) {
    if (list.length === 0) {
      mount(contacts, note(t("settings.sharing.no_contacts"), "sharing-no-contacts"));
      return;
    }
    mount(contacts, el("ul", { class: "ff-sharing-list" }, ...list.map((c) => {
      const slot = el("div", { "data-role": "contact-compare" });
      /** @type {HTMLElement[]} */
      const buttons = [];
      if (actions !== null && typeof c.contactId === "string") {
        const again = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.contacts.compare_label", { email: c.email }), "data-role": "contact-compare-again" }, t("sharing.contacts.compare_again"));
        again.addEventListener("click", () => void compareIn(() => actions.lookup(c.email), slot, again, c.email));
        const remove = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.contacts.remove_label", { email: c.email }), "data-role": "contact-remove" }, t("sharing.contacts.remove_action"));
        const contactId = c.contactId;
        remove.addEventListener("click", () => void removeContact(c.email, contactId, remove));
        buttons.push(again, remove);
      }
      return el(
        "li",
        { class: "ff-sharing-contact", "data-role": "sharing-contact", "data-state": c.state },
        el("span", { class: "ff-sharing-email", dir: "ltr", "data-role": "sharing-contact-email" }, c.email),
        codeView({ t, code: c.code, label: t("sharing.contacts.code_label", { email: c.email }), role: "sharing-contact-code" }),
        el("span", { class: `ff-sharing-state ff-sharing-state-${c.state}`, "data-role": "sharing-contact-state" },
          t(STATE_MARKS.includes(c.state) ? `settings.sharing.state.${c.state}` : "sharing.state.unknown")),
        c.state === "refused"
          ? el("p", { class: "ff-sharing-warn", "data-role": "contact-refused" }, `${t("sharing.contacts.refused", { email: c.email })} ${t("sharing.contacts.restored_hint", { email: c.email })}`)
          : null,
        c.state === "changed" ? el("p", { class: "ff-sharing-warn", "data-role": "contact-changed" }, t("sharing.contacts.changed", { email: c.email })) : null,
        buttons.length === 0 ? null : el("div", { class: "ff-sharing-actions" }, ...buttons),
        slot,
      );
    })));
  }

  /**
   * "Remove on this device" after a refusal of older keys: the contact goes from the book, or, when only this device still holds
   * it (another device removed it), from this device. @param {HTMLElement} slot @param {string} email @param {string} contactId
   */
  function forgetOffer(slot, email, contactId) {
    const button = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.contacts.forget_here_label", { email }), "data-role": "contact-forget-here" }, t("sharing.contacts.forget_here_button"));
    button.addEventListener("click", async () => {
      if (actions === null) return;
      const yes = await askFirst({
        t, host, opener: button, fallback: pageTitle, title: t("sharing.contacts.forget_here_title", { email }),
        body: [t("sharing.contacts.forget_here", { email }), t("sharing.contacts.remove_body", { email })], yes: t("sharing.contacts.remove_confirm"),
      });
      if (!yes || wiped || actions === null) return;
      fail("");
      const reply = await actions.removeContact(contactId);
      if (wiped) return;
      if (!reply.ok) {
        refused(reply.reason, t(errorKey(reply.reason), { email }));
        return;
      }
      mount(slot);
      say(t("sharing.contacts.forget_here_done", { email }));
      await refresh();
      pageTitle()?.focus?.();
    });
    mount(slot, el("div", { class: "ff-sharing-forget", "data-role": "contact-forget" },
      el("p", { class: "ff-sharing-warn" }, t("sharing.contacts.forget_here", { email })),
      el("div", { class: "ff-sharing-actions" }, button)));
  }

  /**
   * "Remove" on a contact, asked first. An ordinary removal keeps this device's protection against older versions of the
   * person's items; only the removal to make room (`freeRoom`) lets it go, and its question says so.
   * @param {string} email @param {string} contactId @param {HTMLElement} button @param {boolean} [freeRoom]
   */
  async function removeContact(email, contactId, button, freeRoom = false) {
    if (actions === null) return;
    const yes = await askFirst({
      t, host, opener: button, fallback: pageTitle, title: t("sharing.contacts.remove_title", { email }),
      body: freeRoom
        ? [t("sharing.contacts.remove_room_body", { email }), t("sharing.contacts.remove_effects", { email })]
        : [t("sharing.contacts.remove_body", { email }), t("sharing.contacts.remove_effects", { email }), t("sharing.contacts.remove_restored", { email })],
      yes: t("sharing.contacts.remove_confirm"),
    });
    if (!yes || wiped) return;
    fail("");
    const reply = await actions.removeContact(contactId, freeRoom);
    if (wiped) return;
    if (!reply.ok) {
      refused(reply.reason, t(errorKey(reply.reason), { email }));
      return;
    }
    say(t("sharing.contacts.removed", { email }));
    await refresh();
    pageTitle()?.focus?.();
  }

  function drawAdd() {
    if (actions === null) return;
    const input = /** @type {HTMLInputElement} */ (el("input", {
      id: "ff-sharing-add-email", class: "ff-input", type: "email", autocomplete: "off", dir: "ltr", maxlength: 254, "aria-describedby": "ff-sharing-add-help", "data-role": "add-email",
    }));
    const lookup = el("button", { type: "submit", class: "ff-button", "data-role": "add-lookup" }, t("sharing.add.lookup"));
    const slot = el("div", { "data-role": "add-compare" });
    const form = el(
      "form",
      { class: "ff-sharing-form", "data-role": "add-form" },
      el("label", { for: "ff-sharing-add-email", class: "ff-label" }, t("sharing.add.email")),
      el("div", { class: "ff-sharing-add-row" }, input, lookup),
      el("p", { class: "ff-hint", id: "ff-sharing-add-help" }, t("sharing.add.help")),
    );
    form.addEventListener("submit", (/** @type {any} */ event) => {
      event?.preventDefault?.();
      const email = input.value.trim();
      if (!looksLikeEmail(email)) {
        fail(t("sharing.error.invalid_email"));
        return;
      }
      void compareIn(() => actions.lookup(email), slot, input, email).then(() => {
        input.value = "";
      });
    });
    mount(add, form, slot);
  }

  /** @param {any} reply */
  function drawWaiting(reply) {
    if (actions === null) return;
    if (!reply.ok) {
      mount(waiting, el("p", { class: "ff-hint", "data-role": "waiting-state" }, t(errorKey(reply.reason))));
      return;
    }
    const senders = reply.senders ?? [];
    if (senders.length === 0) {
      mount(waiting, el("p", { class: "ff-hint", "data-role": "waiting-empty" }, t("sharing.waiting.empty")));
      return;
    }
    mount(waiting, el("ul", { class: "ff-sharing-list" }, ...senders.map((/** @type {any} */ s) => {
      const slot = el("div", { "data-role": "waiting-compare" });
      const confirm = el("button", { type: "button", class: "ff-button ff-small ff-primary", "aria-label": t("sharing.waiting.confirm_label", { email: s.email }), "data-role": "waiting-confirm" }, t("sharing.waiting.confirm"));
      confirm.addEventListener("click", () => void compareIn(() => actions.compare(s.sender_ref), slot, confirm, s.email));
      const text = s.state === "changed"
        ? t("sharing.waiting.key_changed", { email: s.email })
        : t(s.items === 1 ? "sharing.waiting.unverified_one" : "sharing.waiting.unverified_many", { email: s.email, count: s.items });
      return el("li", { class: "ff-sharing-row", "data-role": "waiting-share", "data-state": s.state }, el("p", null, text), el("div", { class: "ff-sharing-actions" }, confirm), slot);
    })));
  }

  /** @param {string[]} names */
  function drawHeld(names) {
    held.hidden = names.length === 0;
    mount(held, ...(names.length === 0 ? [] : [
      heading("sharing.held.heading"),
      el("p", { class: "ff-hint", role: "status", "data-role": "held-body" }, t("sharing.held.body")),
      el("ul", { class: "ff-sharing-list", "data-role": "held-list" }, ...names.map((name) => el("li", { class: "ff-sharing-row", "data-role": "held-choice" }, name === "" ? t("sharing.held.unnamed") : name))),
    ]));
  }

  /**
   * What the notes of the page are drawn from (`sharing_overview`): the server showed an older contact book (refused), the
   * server's book does not open here, an item the server lists with more than 10 shares was left as it is, and the sync took
   * a restore of the server by itself (the user is asked to accept it for sharing).
   * @param {any} overview
   */
  const notesOf = (overview) => ({
    ended: /** @type {Array<{ ended_ref: string, item_name: string, email: string, unknown?: boolean }>} */ (overview.ended ?? []),
    bookOlder: overview.book_older === true,
    bookUnreadable: overview.book_unreadable === true,
    overfull: overview.overfull === true,
    restoreOffer: typeof overview.restore_offer === "number" ? overview.restore_offer : null,
    recordFull: overview.record_full === true,
    roomMost: /** @type {Array<{ contact_id: string, email: string }>} */ (overview.room_most ?? []),
    crowded: /** @type {Array<{ contact_id: string, email: string }>} */ (overview.crowded ?? []),
  });

  /** @param {ReturnType<typeof notesOf>} notesNow */
  function drawNotes({ ended, bookOlder, bookUnreadable, overfull, restoreOffer, recordFull, roomMost, crowded }) {
    // The server showed an older contact book than this device has seen: refused, and said (an attack warning). A book that does
    // not open is never taken as an empty one, and is said too.
    const book = [
      ...(bookOlder ? [el("p", { class: "ff-sharing-note ff-sharing-warn", role: "alert", "data-role": "sharing-note", "data-note": "contacts_older" }, t("sharing.health.contacts_older"))] : []),
      ...(bookUnreadable ? [el("p", { class: "ff-sharing-note ff-sharing-warn", role: "alert", "data-role": "sharing-note", "data-note": "book_unreadable" }, t("sharing.health.book_unreadable"))] : []),
      ...(overfull ? [el("p", { class: "ff-sharing-note ff-sharing-warn", role: "alert", "data-role": "sharing-note", "data-note": "overfull" }, t("sharing.health.overfull"))] : []),
      ...(restoreOffer !== null ? [restoreNote(restoreOffer)] : []),
      ...roomNotes(recordFull, roomMost, crowded),
    ];
    mount(notes, ...book, ...ended.map((e) => {
      const name = e.item_name === "" ? t("sharing.out.unnamed_item") : e.item_name;
      const dismiss = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.health.ended_dismiss_label", { name, email: e.email }), "data-role": "ended-dismiss" }, t("sharing.health.dismiss"));
      dismiss.addEventListener("click", async () => {
        if (actions === null) return;
        const reply = await actions.dismiss(e.ended_ref);
        if (!reply.ok && reply.reason === "vault_locked") {
          lockedNow();
          return;
        }
        await refresh();
        // The focus goes to the next note's Dismiss, or to the page's heading.
        (findRole(notes, "ended-dismiss") ?? pageTitle())?.focus?.();
      });
      return el(
        "div",
        { class: "ff-sharing-note", role: "status", "data-role": "sharing-note", "data-note": "ended" },
        el("p", null, t(e.unknown === true ? "sharing.health.unknown" : "sharing.health.ended", { name, email: e.email })),
        el("div", { class: "ff-sharing-actions" }, dismiss),
      );
    }));
  }

  /**
   * The device's record of sharing is full (the people who use the most room on it are named), and the contacts whose room is
   * spent on shares that are all still shared: each named person has "Remove", which frees the room they use.
   * @param {boolean} recordFull @param {Array<{ contact_id: string, email: string }>} roomMost
   * @param {Array<{ contact_id: string, email: string }>} crowded
   */
  function roomNotes(recordFull, roomMost, crowded) {
    /** @param {{ contact_id: string, email: string }} c */
    const removeButton = (c) => {
      const button = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.contacts.remove_label", { email: c.email }), "data-role": "contact-remove", "data-contact": c.contact_id }, t("sharing.health.remove_named", { email: c.email }));
      button.addEventListener("click", () => void removeContact(c.email, c.contact_id, button, true));
      return button;
    };
    const out = [];
    if (recordFull) {
      out.push(el("div", { class: "ff-sharing-note ff-sharing-warn", role: "status", "data-role": "sharing-note", "data-note": "record_full" },
        el("p", null, t("sharing.health.record_full")),
        ...(roomMost.length > 0 ? [el("p", null, t("sharing.health.record_full_most")), el("div", { class: "ff-sharing-actions" }, ...roomMost.map(removeButton))] : [])));
    }
    for (const c of crowded) {
      out.push(el("div", { class: "ff-sharing-note ff-sharing-warn", role: "status", "data-role": "sharing-note", "data-note": "crowded" },
        el("p", null, t("sharing.health.crowded", { email: c.email })), el("div", { class: "ff-sharing-actions" }, removeButton(c))));
    }
    return out;
  }

  /**
   * A restore of the server the sync took by itself (nothing of the user's own vault was older): the items others share stay
   * held back until the user accepts the restored state here. Only the user's click accepts it, for the epoch shown: a newer
   * one accepts nothing, and the page shows the notice again for it.
   * @param {number} epoch
   */
  function restoreNote(epoch) {
    const accept = /** @type {HTMLButtonElement} */ (el("button", { type: "button", class: "ff-button ff-small", "data-role": "restore-accept", "data-epoch": String(epoch) }, t("sharing.health.restore_accept")));
    accept.addEventListener("click", async () => {
      if (actions === null || accept.disabled) return;
      accept.disabled = true;
      const reply = await actions.acceptRestore(epoch);
      accept.disabled = false;
      if (!reply.ok && reply.reason === "vault_locked") {
        lockedNow();
        return;
      }
      await refresh();
    });
    return el(
      "div",
      { class: "ff-sharing-note ff-sharing-warn", role: "status", "data-role": "sharing-note", "data-note": "restore_offer" },
      el("p", null, t("sharing.health.restore_offer")),
      el("div", { class: "ff-sharing-actions" }, accept),
    );
  }

  /** @param {any} reply */
  function drawOutgoing(reply) {
    if (actions === null) return;
    if (!reply.ok) {
      mount(outgoing, el("p", { class: "ff-hint", "data-role": "outgoing-state" }, t(reply.reason === "offline" ? "sharing.out.offline" : "sharing.out.unreadable")));
      return;
    }
    const shares = reply.shares ?? [];
    if (shares.length === 0) {
      mount(outgoing, el("p", { class: "ff-hint", "data-role": "outgoing-empty" }, t("sharing.out.empty")));
      return;
    }
    mount(outgoing, el("ul", { class: "ff-sharing-list", "data-role": "outgoing-list" }, ...shares.map((/** @type {any} */ s) => {
      const name = s.item_name === "" ? t("sharing.out.unnamed_item") : s.item_name;
      const stop = el("button", { type: "button", class: "ff-button ff-small", "aria-label": t("sharing.out.stop_label", { name, email: s.email }), "data-role": "outgoing-stop" }, t("sharing.out.stop"));
      stop.addEventListener("click", () => void stopOne(s, name, stop));
      /** @type {HTMLElement | null} */
      let resume = null;
      if (s.paused) {
        const button = el("button", { type: "button", class: "ff-button ff-small ff-primary", "aria-label": t("sharing.out.resume_label", { name, email: s.email }), "data-role": "outgoing-resume" }, t("sharing.out.resume"));
        button.addEventListener("click", () => void resumeOne(s, name));
        resume = button;
      }
      const warn = s.state === "changed" || s.state === "refused";
      return el(
        "li",
        { class: "ff-sharing-row", "data-role": "outgoing-share", "data-state": s.state, "data-paused": s.paused ? "true" : "false" },
        el("span", { class: "ff-sharing-item" }, name),
        el("span", { class: "ff-sharing-email", dir: "ltr" }, s.email),
        s.paused ? el("span", { class: "ff-sharing-mark", "data-role": "outgoing-paused" }, t("sharing.out.paused")) : null,
        warn && STATE_MARKS.includes(s.state)
          ? el("p", { class: "ff-sharing-warn", "data-role": "outgoing-warning" }, t(s.state === "changed" ? "sharing.out.key_changed" : "sharing.out.key_refused", { email: s.email }))
          : null,
        el("div", { class: "ff-sharing-actions" }, resume, stop),
      );
    })));
  }

  /** @param {any} share @param {string} name @param {HTMLElement} button */
  async function stopOne(share, name, button) {
    if (actions === null) return;
    fail("");
    const outcome = await stopShare({
      t, host, flow: actions, shareRefs: [share.share_ref], name, opener: button, fallback: pageTitle, changePassword, openWebVault,
      onStopped: () => void refresh(),
    });
    if (!outcome.ok) refused(outcome.reason, t(errorKey(outcome.reason), { email: share.email }));
  }

  /** @param {any} share @param {string} name */
  async function resumeOne(share, name) {
    if (actions === null) return;
    fail("");
    say(t("sharing.out.resuming"));
    const reply = await actions.resume(share.share_ref);
    say("");
    if (wiped) return;
    if (!reply.ok) {
      refused(reply.reason, t(errorKey(reply.reason), { email: share.email }));
      return;
    }
    say(t("sharing.out.resumed", { name, email: share.email }));
    await refresh();
    pageTitle()?.focus?.();
  }

  /** "Replace my sharing keys", asked first: as in the web vault, every contact then sees a key change. */
  function drawRotate() {
    if (actions === null) return;
    const button = el("button", { type: "button", class: "ff-button", "data-role": "rotate-keys" }, t("sharing.rotate.button"));
    button.addEventListener("click", async () => {
      if (actions === null) return;
      const yes = await askFirst({
        t, host, opener: button, fallback: pageTitle, title: t("sharing.rotate.title"), body: [t("sharing.rotate.body")], yes: t("sharing.rotate.confirm"),
      });
      if (!yes || wiped || actions === null) return;
      fail("");
      button.setAttribute("disabled", "");
      say(t("sharing.rotate.busy"));
      const reply = await actions.rotate();
      button.removeAttribute("disabled");
      if (wiped) return;
      if (!reply.ok) {
        say("");
        refused(reply.reason, t(errorKey(reply.reason), { email: "" }));
        return;
      }
      say([t("sharing.rotate.done"), ...(reply.ended ?? []).map((/** @type {string} */ email) => t("sharing.stop.ended_too", { email }))].join(" "));
      await refresh();
      pageTitle()?.focus?.();
    });
    mount(rotate, el("p", { class: "ff-hint", "data-role": "rotate-body" }, t("sharing.rotate.body")), el("div", { class: "ff-sharing-actions" }, button));
  }

  // ------------------------------------------------------------------------------------------ reading

  /** Reads everything the page shows and draws it. A read the page makes by itself does not move the lock's deadline. @param {{ automatic?: boolean }} [o] */
  async function refresh({ automatic = false } = {}) {
    const mine = (reads += 1);
    const [codes, overview, wait, out] = await Promise.all([
      // `sharing_codes` has no `automatic`: a read the page makes by itself leaves it out.
      automatic ? null : flow.sharing.load(),
      actions === null ? null : actions.overview({ automatic }),
      actions === null ? null : actions.waiting({ automatic }),
      actions === null ? null : actions.outgoing({ automatic }),
    ]);
    if (mine !== reads) return;
    if ((codes !== null && !codes.ok && codes.reason === "vault_locked") || (overview !== null && !overview.ok && overview.reason === "vault_locked")) {
      lockedNow();
      return;
    }
    if (codes !== null && !codes.ok) {
      status.textContent = t("settings.sharing.error");
      summary.textContent = "";
      mount(own);
      mount(contacts);
      return;
    }
    if (automatic && wiped) return;
    wiped = false;
    status.textContent = "";
    if (codes !== null && codes.ok) drawOwn(codes.own, codes.ownState);
    if (!comparing) {
      if (overview !== null && overview.ok) {
        drawContacts((overview.contacts ?? []).map((/** @type {any} */ c) => ({ email: c.email, code: c.sharing_code, state: c.state, contactId: c.contact_id })));
      } else if (codes !== null && codes.ok) {
        drawContacts(codes.contacts);
      }
      if (wait !== null) drawWaiting(wait);
      if (add.childNodes.length === 0) drawAdd();
    }
    if (overview !== null && overview.ok) {
      drawNotes(notesOf(overview));
      drawHeld(overview.held ?? []);
    }
    if (out !== null) drawOutgoing(out);
    if (rotate.childNodes.length === 0) drawRotate();
    const count = overview !== null && overview.ok ? (overview.contacts ?? []).length : codes !== null && codes.ok ? codes.contacts.length : null;
    if (count !== null) summary.textContent = t("settings.sharing.summary", { count });
    if (overview !== null && overview.ok) {
      drawnUnlock = typeof overview.unlock === "number" ? overview.unlock : null;
      drawnFrom.set("notes", JSON.stringify(notesOf(overview)));
      drawnFrom.set("held", JSON.stringify(overview.held ?? []));
      drawnFrom.set("contacts", JSON.stringify((overview.contacts ?? []).map((/** @type {any} */ c) => ({ email: c.email, code: c.sharing_code, state: c.state, contactId: c.contact_id }))));
    }
    if (poll && poller === null) poller = timers.setInterval(() => void look().catch(() => {}), POLL_MS);
    if (poll && !listening) {
      listening = true;
      const doc = /** @type {any} */ (globalThis).document;
      doc?.addEventListener?.("visibilitychange", () => {
        if (doc.visibilityState !== "hidden") void look().catch(() => {});
      });
      /** @type {any} */ (globalThis).addEventListener?.("focus", () => void look().catch(() => {}));
    }
  }

  /**
   * The options page's own look: only what this device holds (`sharing_overview`, no request to the server, the lock's deadline
   * left as it is). A lock wipes the page; the notes, the held choices and the contacts are drawn again when they changed.
   */
  async function look() {
    if (actions === null || wiped) return;
    const mine = reads;
    const overview = await actions.overview({ automatic: true });
    if (mine !== reads || wiped) return;
    if (!overview.ok) {
      if (overview.reason === "vault_locked") lockedNow();
      return;
    }
    // The vault locked and opened again since the page was read: its references are void. What it shows goes, and it says so.
    if (drawnUnlock !== null && overview.unlock !== drawnUnlock) {
      reopened();
      return;
    }
    const notesNow = notesOf(overview);
    if (changedPart("notes", notesNow)) drawNotes(notesNow);
    if (changedPart("held", overview.held ?? [])) drawHeld(overview.held ?? []);
    const list = (overview.contacts ?? []).map((/** @type {any} */ c) => ({ email: c.email, code: c.sharing_code, state: c.state, contactId: c.contact_id }));
    if (!comparing && changedPart("contacts", list)) drawContacts(list);
  }

  /** Whether the focus is on this page (a control of it, or the page itself). */
  function holdsFocus() {
    for (let at = /** @type {any} */ (globalThis).document?.activeElement ?? null; at !== null && at !== undefined; at = at.parentNode) {
      if (at === node) return true;
    }
    return false;
  }

  /**
   * The vault was locked and opened again between two looks: the page is emptied, with "Show again" (a read the user asks for).
   * A focus that was on the page goes to "Show again", never to the body with the control that held it.
   */
  function reopened() {
    const focused = holdsFocus();
    wipe();
    const again = el("button", { type: "button", class: "ff-button ff-small", "data-role": "sharing-show-again" }, t("sharing.show_again"));
    again.addEventListener("click", () => void refresh().then(() => pageTitle()?.focus?.()));
    status.textContent = t("sharing.reopened");
    mount(notes, el("div", { class: "ff-sharing-actions" }, again));
    if (focused) again.focus?.();
  }

  /** The lock: every e-mail, code, name and reference on the page goes, and every dialog closes. */
  function wipe() {
    wiped = true;
    comparing = false;
    reads += 1;
    if (poller !== null) timers.clearInterval(/** @type {any} */ (poller));
    poller = null;
    ownCode = null;
    drawnUnlock = null;
    drawnFrom.clear();
    closeDialogsIn(host);
    for (const part of [notes, own, contacts, add, waiting, held, outgoing, rotate, host, message]) mount(part);
    fail("");
    held.hidden = true;
    status.textContent = "";
  }

  return {
    pages: [{ id: "sharing", title: t("settings.sharing.title"), icon: "share", attrs: {}, node, summary }],
    refresh: () => refresh(),
    wipe,
  };
}
