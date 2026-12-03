// `#/sharing`: the Sharing page (spec Fase 1 § 8.9 "The Sharing page, in both clients"; § 4.5 for the codes, the
// states and the rotation).
//
//   - "Your sharing code": the user's own code, six groups, for the people who add them;
//   - "Contacts": the people the user confirmed, each with the code of the keys they confirmed and its state: confirmed, key
//     changed (the server shows other or newer keys for the person: compare all 30 digits again), or key refused (this
//     device refuses the keys the book holds, or the server shows older ones); "Compare codes again" and "Remove"
//     (removing ends no share);
//   - "Add contact": the e-mail, the lookup, then the comparison of all 30 digits ("All 30 digits match" or
//     "They don't match", which adds nothing);
//   - "Waiting for you": shares from people who are not confirmed (with "Confirm"), or whose key changed;
//   - "Waiting for the sharing keys": the choices the vault holds until the user keys are open (a "Keep mine" or a
//     restore from the trash of a shared item);
//   - "You share": per item and person, "Stop sharing", and "Continue sharing" for a share a restore paused;
//   - "Replace my sharing keys": a rotation.
//
// Notes at the top say what the feed found: the data of a sharer was restored, the server showed an older contact
// book or older own keys (an attack or a restore this device did not accept: refused, never taken), the device's
// record is full or could not be opened, a newer version of a shared item did not check out. They also name each share
// that a re-key of the sharer's side ended because its recipient could no longer be sealed to (a rotation of the keys,
// an accepted restore, a re-key the server asked for): it left "You share", and the note says why, until dismissed.
//
// Everything the page shows comes from the flows through `data` (sharing.route.mjs): e-mails, item names, finished
// codes and states. It never sees a key.
import { el, mount } from "../dom.mjs";
import { askConfirm, formatMoment } from "./common.mjs";
import { confirmErrorText, shareErrorText, stopDialog } from "./shareDialog.mjs";
import { compareStep, sharingCodeView } from "./sharingCode.mjs";

/** @typedef {import("./common.mjs").Translate} Translate */

/**
 * @typedef {object} SharingData what the page reads and does (see sharing.route.mjs)
 * @property {() => { code: string | null, error: string | null, provisional?: boolean }} own the own code, or why there is none yet;
 *   `provisional`: the keys came from this device's copy and the server has not confirmed them yet (rotation, upkeep and held
 *   choices wait)
 * @property {() => Promise<import("../flows/contacts.mjs").Contact[]>} contacts the book (read from the server when it can be)
 * @property {(email: string) => Promise<any>} lookup `lookupContact`
 * @property {(pending: any) => Promise<unknown>} confirm `confirmContact`
 * @property {(accountId: string, options?: { freeRoom?: boolean }) => Promise<unknown>} remove `removeContact`; `freeRoom`: the
 *   user's removal to make room, which also lets the floors of the person's shares go
 * @property {() => Array<{ shareId: string, sharerEmail: string, state: string, code: string | null, kept?: boolean }>} waiting the
 *   feed's waiting shares; `kept`: the last good copy of the share is still shown, marked
 * @property {() => Promise<import("../flows/share.mjs").OutgoingShare[]>} outgoing the user's shares
 * @property {() => import("../flows/share.mjs").OutgoingShare[] | null} [outgoingNow] the user's shares as the sharer's side read
 *   them last (no request; null before its first read): the page follows it when `on` tells of a change, so a share that ended
 *   elsewhere (a deletion of the item by another client, a stop on another device) leaves "You share" without a reload
 * @property {(itemId: string) => string | null} itemName the name of an own item on this device, or null
 * @property {(itemId: string, shareIds: string[]) => Promise<{ ended: string[] }>} stop answers the e-mails whose share ended too
 * @property {(shareId: string) => Promise<{ ended: string[] }>} resume answers the e-mails whose share ended first
 * @property {() => Promise<{ code: string, ended: string[] }>} rotate "Replace my sharing keys"; `ended`: the e-mails whose share the re-keys ended
 * @property {(shareId: string) => void} dismissEnded the user has read the note of an ended share
 * @property {(contacts: import("../flows/contacts.mjs").Contact[], outgoing?: import("../flows/share.mjs").OutgoingShare[] | null, options?: { stop?: () => boolean }) => Promise<Map<string, "verified" | "changed" | "refused">>} [contactStates]
 *   how each contact stands against the keys the server shows now (a contact left out is shown as confirmed); `stop` ends
 *   the check early (a comparison was opened). The page asks once per visit.
 * @property {() => string[]} held the names of the choices that wait for the sharing keys
 * @property {() => {
 *   restored: string[], bookCode: string | null, recordUnreadable: boolean, recordFull: boolean, refused: number, offline: boolean,
 *   ended: Array<{ shareId: string, email: string, name: string | null, why?: "unknown" }>, overfull?: number, restoreOffer?: number | null,
 *   crowded?: string[],
 * }} health `crowded`: the contacts (account ids) whose room on this device is spent on shares that are all still shared: their
 *   new shares wait `restoreOffer`: the sync took a restore of the server by itself, and the page asks the user to accept it for sharing
 * @property {(epoch: number) => Promise<unknown>} [acceptRestore] the user accepts that restore for sharing, for the epoch the
 *   notice showed (a newer one accepts nothing: the notice is shown again for it)
 * @property {() => boolean} online
 * @property {() => Promise<unknown>} refresh reads the feed again (after a confirmation)
 * @property {(fn: () => void) => () => void} on calls `fn` when something above changed
 */

/** The refusals a contact or the own keys can meet, said as notes. */
const KEY_NOTES = Object.freeze({ user_keys_older: "sharing.keys.user_keys_older" });

/**
 * @param {{
 *   t: Translate, data: SharingData, go?: (path: string) => void, touch?: () => boolean,
 *   scope?: { add(fn: () => void): () => void }, locale?: string,
 * }} options
 * @returns {HTMLElement}
 */
export function sharingView({ t, data, go = () => {}, touch = () => true, scope, locale }) {
  const root = el("section", { class: "card sharing-page", "data-role": "sharing-page" });
  const host = el("div", { class: "dialog-host", "data-role": "dialog-host" });
  const notes = el("div", { class: "sharing-notes", "data-role": "sharing-notes" });
  const message = el("p", { class: "status", role: "status", "data-role": "sharing-message" });
  const ownBox = el("section", { class: "sharing-section", "data-role": "sharing-own" });
  const contactsList = el("ul", { class: "sharing-list", "data-role": "contacts-list" });
  const addBox = el("section", { class: "sharing-section", "data-role": "add-contact" });
  const waitingBox = el("section", { class: "sharing-section", "data-role": "waiting" });
  const heldBox = el("section", { class: "sharing-section", "data-role": "held" });
  const outBox = el("section", { class: "sharing-section", "data-role": "outgoing" });
  const rotateBox = el("section", { class: "sharing-section", "data-role": "rotate" });
  /** How each contact stands against the keys the server shows now (`contactStates`); a contact not in it is confirmed. @type {Map<string, string>} */
  let states = new Map();
  /** The states were asked for in this visit (once: the look-ups they make share the server's limit with the user's own). */
  let statesAsked = false;
  /**
   * What each part of the page was last drawn from. The feed and the sharer's side tell the page about every round, most of
   * which change nothing here: a part is drawn again only when what it shows changed, so a button under the pointer or the
   * focus stays the same element, and a screen reader is not told the same note again.
   * @type {Map<string, string>}
   */
  const drawnFrom = new Map();
  /** Whether the part `key` has to be drawn from `what`; notes it as drawn. @param {string} key @param {unknown} what */
  const changed = (key, what) => {
    const shape = JSON.stringify(what, (_k, v) => (v instanceof Map ? [...v] : v));
    if (drawnFrom.get(key) === shape) return false;
    drawnFrom.set(key, shape);
    return true;
  };
  let gone = false;
  /** The contacts as last read, for the codes and the states. @type {import("../flows/contacts.mjs").Contact[]} */
  let contacts = [];
  /** @type {import("../flows/share.mjs").OutgoingShare[] | null} */
  let outgoing = null;
  let outgoingError = /** @type {unknown} */ (null);
  /** A comparison is on the page: the lists it sits in are not drawn again under it (the feed may change meanwhile). */
  let comparing = false;

  /** @param {string} text */
  const say = (text) => mount(message, document.createTextNode(text));
  /** The page's heading: it takes the focus when the control that had it goes. */
  const heading = el("h1", { tabindex: "-1", "data-role": "sharing-heading" }, t("sharing.heading"));
  /** Every element below `node`. @param {any} node @returns {Generator<any>} */
  function* walkOf(node) {
    for (const child of node.childNodes ?? []) {
      if (child.nodeType !== 1) continue;
      yield child;
      yield* walkOf(child);
    }
  }

  // ---------------------------------------------------------------- notes
  function renderNotes() {
    const health = data.health();
    const own = data.own();
    if (!changed("notes", [health, own.error, contacts])) return;
    /** @type {HTMLElement[]} */
    const out = [];
    /** @param {string} kind @param {string} text */
    const note = (kind, text) => out.push(el("p", { class: `notice notice-${kind}`, role: kind === "warning" ? "alert" : "status", "data-role": "sharing-note", "data-note": kind }, text));
    for (const email of health.restored) note("restored", t("sharing.health.restored", { email }));
    if (own.error !== null && Object.hasOwn(KEY_NOTES, own.error)) note("warning", t(KEY_NOTES[/** @type {keyof typeof KEY_NOTES} */ (own.error)]));
    if (health.bookCode === "contacts_older") note("warning", t("sharing.health.contacts_older"));
    // A book that does not open is never taken as an empty one; the page says so.
    if (health.bookCode === "decrypt") note("warning", t("sharing.health.book_unreadable"));
    // An item the server lists with more than 10 shares is left as it is (the others are looked after).
    if ((health.overfull ?? 0) > 0) note("warning", t("sharing.health.overfull"));
    // A restore of the server the sync took by itself: the items others share stay held back until the user accepts it here.
    const offered = health.restoreOffer;
    if (typeof offered === "number" && typeof data.acceptRestore === "function") {
      const accept = /** @type {HTMLButtonElement} */ (el("button", { type: "button", class: "btn btn-primary btn-sm", "data-role": "restore-accept", "data-epoch": String(offered) }, t("sharing.health.restore_accept")));
      accept.addEventListener("click", async () => {
        if (!touch() || accept.disabled) return;
        accept.disabled = true;
        try {
          await data.acceptRestore?.(offered);
        } finally {
          accept.disabled = false;
          renderNotes();
        }
      });
      out.push(el("div", { class: "notice notice-warning", role: "status", "data-role": "sharing-note", "data-note": "restore_offer" },
        el("p", null, t("sharing.health.restore_offer")), el("div", { class: "actions" }, accept)));
    }
    if (health.recordUnreadable) note("info", t("sharing.health.record_unreadable"));
    // The record is full: the people who use the most room on this device are named, each with "Remove".
    if (health.recordFull) {
      const most = contacts.filter((c) => (c.room ?? 0) > 0).sort((a, b) => (b.room ?? 0) - (a.room ?? 0)).slice(0, 3);
      out.push(el("div", { class: "notice notice-warning", role: "status", "data-role": "sharing-note", "data-note": "record_full" },
        el("p", null, t("sharing.health.record_full")),
        ...(most.length > 0 ? [el("p", null, t("sharing.health.record_full_most")), el("div", { class: "actions" }, ...most.map((c) => removeButton(c, "sharing.health.remove_named", true)))] : [])));
    }
    // A contact whose room is spent on shares that are all still shared: their new shares wait. Named, with "Remove".
    for (const id of health.crowded ?? []) {
      const contact = contacts.find((c) => c.accountId === id);
      if (!contact) continue;
      out.push(el("div", { class: "notice notice-warning", role: "status", "data-role": "sharing-note", "data-note": "crowded" },
        el("p", null, t("sharing.health.crowded", { email: contact.email })), el("div", { class: "actions" }, removeButton(contact, "sharing.health.remove_named", true))));
    }
    if (health.refused > 0) note("info", t("sharing.health.refused"));
    if (health.offline) note("info", t("sharing.health.offline"));
    // A share a re-key ended: said until the user dismisses it.
    for (const ended of health.ended ?? []) {
      const name = ended.name === null ? t("sharing.out.unnamed_item") : ended.name === "" ? t("vault.item.unnamed") : ended.name;
      const dismiss = el("button", { type: "button", class: "btn btn-secondary btn-sm", "aria-label": t("sharing.health.ended_dismiss_label", { name, email: ended.email }), "data-role": "ended-dismiss" }, t("vault.banner.dismiss"));
      dismiss.addEventListener("click", () => {
        if (!touch()) return;
        data.dismissEnded(ended.shareId);
        renderNotes();
        // The focus goes to the next note's Dismiss, or to the page's heading.
        const next = [...walkOf(notes)].find((n) => n.getAttribute?.("data-role") === "ended-dismiss");
        /** @type {any} */ (next ?? heading).focus?.();
      });
      out.push(el("div", { class: "notice notice-warning", role: "status", "data-role": "sharing-note", "data-note": "ended", "data-share": ended.shareId },
        el("p", null, t(ended.why === "unknown" ? "sharing.health.unknown" : "sharing.health.ended", { name, email: ended.email })), el("div", { class: "actions" }, dismiss)));
    }
    mount(notes, ...out);
  }

  // ------------------------------------------------------------ own code
  function renderOwn() {
    const own = data.own();
    if (!changed("own", own)) return;
    const body = own.code !== null
      ? [
        sharingCodeView({ t, code: own.code, label: t("sharing.own.heading"), role: "own-code" }), el("p", { class: "help" }, t("sharing.own.help")),
        // Keys opened from this device's copy (the server did not answer): what changes the server's state waits until it does.
        ...(own.provisional === true ? [el("p", { class: "sharing-warn", role: "status", "data-role": "own-provisional" }, t("sharing.own.provisional"))] : []),
      ]
      : [el("p", { "data-role": "own-code-waiting" }, t(own.error === null ? "sharing.own.waiting" : own.error === "user_keys_older" ? "sharing.own.refused" : "sharing.own.retrying"))];
    mount(ownBox, el("h2", null, t("sharing.own.heading")), ...body);
  }

  // ------------------------------------------------------------ comparing
  /**
   * Looks `email` up and shows the comparison in `where`; on a match the contact is confirmed and the page read again.
   * @param {string} email @param {HTMLElement} where @param {any} [opener]
   */
  async function compareWith(email, where, opener) {
    if (!touch()) return;
    if (!data.online()) {
      say(shareErrorText(t, { code: "offline" }));
      return;
    }
    say(t("sharing.dialog.looking"));
    let found;
    try {
      found = await data.lookup(email);
    } catch (error) {
      say(shareErrorText(t, error, { email }));
      const accountId = /** @type {any} */ (error)?.accountId;
      // Older keys than this device confirmed: never compared. If the person restored a backup, the way back is to remove the
      // contact here (also when only this device still holds it) and compare all 30 digits again.
      if (/** @type {any} */ (error)?.code === "contact_key_older" && typeof accountId === "string") forgetOffer(where, email, accountId);
      return;
    }
    if (gone) return;
    say("");
    // What the look-up found is the contact's state for the rest of the visit (no check of its own is made for it).
    if (found.state === "changed") states = new Map([...states, [found.accountId, "changed"]]);
    const close = () => {
      comparing = false;
      mount(where);
      /** @type {any} */ (opener)?.focus?.();
      redraw();
    };
    const step = compareStep({
      t, email: found.email, theirs: found.code, own: data.own().code, changed: found.state === "changed",
      onMatch: async () => {
        if (!touch()) return;
        step.busy(true);
        try {
          await data.confirm(found.pending);
        } catch (error) {
          step.busy(false);
          say(confirmErrorText(t, error, { email: found.email }));
          return;
        }
        states = new Map([...states, [found.accountId, "verified"]]);
        close();
        say(t("sharing.compare.confirmed", { email: found.email }));
        await reload();
        void data.refresh();
      },
      onNoMatch: () => {
        close();
        say(t("sharing.compare.not_confirmed"));
      },
    });
    const cancel = el("button", { type: "button", class: "btn btn-plain btn-sm", "data-role": "compare-cancel" }, t("sharing.dialog.cancel"));
    cancel.addEventListener("click", close);
    const already = found.state === "verified" ? [el("p", { "data-role": "compare-verified" }, t("sharing.add.verified_already", { email: found.email }))] : [];
    comparing = true;
    mount(where, ...already, step.root, cancel);
    step.focus();
  }

  /**
   * "Remove on this device" after a refusal of older keys: the contact goes from the book, or, when only this device still holds
   * it (another device removed it), from this device. @param {HTMLElement} where @param {string} email @param {string} accountId
   */
  function forgetOffer(where, email, accountId) {
    const button = el("button", { type: "button", class: "btn btn-secondary btn-sm", "aria-label": t("sharing.contacts.forget_here_label", { email }), "data-role": "contact-forget-here" }, t("sharing.contacts.forget_here_button"));
    button.addEventListener("click", async () => {
      if (!touch()) return;
      const yes = await askConfirm({
        t, host, title: "sharing.contacts.forget_here_title", body: "sharing.contacts.forget_here_body", confirm: "sharing.contacts.remove_confirm", cancel: "sharing.dialog.cancel", vars: { email },
      });
      if (!yes || gone) return;
      try {
        await data.remove(accountId);
      } catch (error) {
        say(shareErrorText(t, error, { email }));
        return;
      }
      mount(where);
      say(t("sharing.contacts.forget_here_done", { email }));
      await reload();
    });
    mount(where, el("div", { class: "notice notice-warning", "data-role": "contact-forget" }, el("p", null, t("sharing.contacts.forget_here", { email })), el("div", { class: "actions" }, button)));
  }

  /**
   * "Remove" on a contact (asked first): the contact goes from the book; the person's shares wait for a new comparison. An
   * ordinary removal keeps this device's protection against older versions of the person's items; only the removal to
   * make room (`freeRoom`, from the notes of a contact out of room and of a full record) lets it go, and says so.
   * @param {import("../flows/contacts.mjs").Contact} contact @param {string} label the text of the button
   * @param {boolean} [freeRoom]
   */
  function removeButton(contact, label, freeRoom = false) {
    const remove = el("button", { type: "button", class: "btn btn-secondary btn-sm", "aria-label": t("sharing.contacts.remove_label", { email: contact.email }), "data-role": "contact-remove", "data-account": contact.accountId }, t(label, { email: contact.email }));
    remove.addEventListener("click", async () => {
      if (!touch()) return;
      const yes = await askConfirm({
        t, host, title: "sharing.contacts.remove_title", body: freeRoom ? "sharing.contacts.remove_room_body" : "sharing.contacts.remove_body",
        confirm: "sharing.contacts.remove_confirm", cancel: "sharing.dialog.cancel", vars: { email: contact.email },
      });
      if (!yes) {
        /** @type {any} */ (remove).focus?.();
        return;
      }
      try {
        await data.remove(contact.accountId, { freeRoom });
        say(t("sharing.contacts.removed", { email: contact.email }));
        // The shares of that person wait for a new comparison from now on.
        void data.refresh();
      } catch (error) {
        say(shareErrorText(t, error, { email: contact.email }));
      }
      await reload();
    });
    return remove;
  }

  // ------------------------------------------------------------- contacts
  function renderContacts() {
    if (!changed("contacts", [contacts, states])) return;
    if (contacts.length === 0) {
      mount(contactsList, el("li", { class: "help", "data-role": "contacts-empty" }, t("sharing.contacts.empty")));
      return;
    }
    mount(contactsList, ...contacts.map((contact) => {
      const slot = el("div", { "data-role": "contact-compare" });
      const again = el("button", { type: "button", class: "btn btn-secondary btn-sm", "aria-label": t("sharing.contacts.compare_label", { email: contact.email }), "data-role": "contact-compare-again" }, t("sharing.contacts.compare_again"));
      again.addEventListener("click", () => void compareWith(contact.email, slot, again));
      const remove = removeButton(contact, "sharing.contacts.remove");
      const since = formatMoment(contact.verifiedAt, locale);
      const state = contact.refused || states.get(contact.accountId) === "refused" ? "refused" : states.get(contact.accountId) === "changed" ? "changed" : "verified";
      const mark = { refused: ["mark-blocked", "sharing.contacts.refused_mark"], changed: ["mark-blocked", "sharing.contacts.changed_mark"], verified: ["mark-verified", "sharing.contacts.verified"] }[state];
      return el("li", { class: "sharing-row", "data-role": "contact", "data-state": state },
        el("div", { class: "sharing-row-head" },
          el("strong", { class: "sharing-email" }, contact.email),
          el("span", { class: `mark ${mark[0]}`, "data-role": "contact-state" }, t(mark[1]))),
        state === "refused" ? el("p", { class: "sharing-warn", role: "note", "data-role": "contact-refused" }, t("sharing.contacts.refused", { email: contact.email })) : null,
        state === "changed" ? el("p", { class: "sharing-warn", role: "note", "data-role": "contact-changed" }, t("sharing.contacts.changed", { email: contact.email })) : null,
        sharingCodeView({ t, code: contact.code, label: t("sharing.contacts.code_label", { email: contact.email }), role: "contact-code" }),
        since === null ? null : el("p", { class: "help" }, t("sharing.contacts.since", { time: since })),
        el("div", { class: "actions" }, again, remove),
        slot);
    }));
  }

  // ---------------------------------------------------------- add contact
  function renderAdd() {
    const input = /** @type {HTMLInputElement} */ (el("input", { id: "sharing-add-email", type: "email", name: "email", autocomplete: "off", "aria-describedby": "sharing-add-help", "data-role": "add-email" }));
    const lookup = el("button", { type: "submit", class: "btn btn-primary", "data-role": "add-lookup" }, t("sharing.add.lookup"));
    const slot = el("div", { "data-role": "add-compare" });
    const form = el("form", { class: "stack sharing-add-form", "data-role": "add-form" },
      el("label", { for: "sharing-add-email" }, t("sharing.add.email")),
      el("div", { class: "sharing-add-row" }, input, lookup),
      el("p", { class: "help", id: "sharing-add-help" }, t("sharing.add.help")));
    form.addEventListener("submit", (/** @type {any} */ event) => {
      event?.preventDefault?.();
      const email = input.value.trim();
      if (!/^[^\s@]{1,64}@[^\s@]{1,253}$/.test(email)) {
        say(shareErrorText(t, { code: "invalid_email" }));
        return;
      }
      void compareWith(email, slot, input).then(() => {
        input.value = "";
      });
    });
    mount(addBox, el("h2", null, t("sharing.add.heading")), form, slot);
  }

  // ------------------------------------------------------------- waiting
  function renderWaiting() {
    const waiting = data.waiting();
    if (!changed("waiting", waiting)) return;
    /** @type {Map<string, { email: string, state: string, count: number, kept: boolean }>} */
    const groups = new Map();
    for (const w of waiting) {
      // `kept`: the last good copy of the share is still in the vault, marked (a refusal never removes an item).
      const kept = w.kept === true;
      const key = `${w.state}\u0000${w.sharerEmail}\u0000${kept}`;
      const group = groups.get(key) ?? { email: w.sharerEmail, state: w.state, count: 0, kept };
      group.count += 1;
      groups.set(key, group);
    }
    const rows = [...groups.values()].map((group) => {
      const slot = el("div", { "data-role": "waiting-compare" });
      /** @type {HTMLElement | null} */
      let action = null;
      // A share whose sharer is not confirmed, or whose key changed, waits for a comparison; older keys are refused, never offered.
      if (group.state === "unverified" || group.state === "key_changed") {
        const button = el("button", { type: "button", class: "btn btn-primary btn-sm", "aria-label": t("sharing.waiting.confirm_label", { email: group.email }), "data-role": "waiting-confirm" }, t("sharing.waiting.confirm"));
        button.addEventListener("click", () => void compareWith(group.email, slot, button));
        action = button;
      }
      const text = group.state === "unverified"
        ? t(group.count === 1 ? "sharing.waiting.unverified_one" : "sharing.waiting.unverified_many", { email: group.email, count: group.count })
        : t(`sharing.waiting.${["key_changed", "key_older"].includes(group.state) ? group.state : "refused"}${group.kept ? "_kept" : ""}`, { email: group.email });
      return el("li", { class: "sharing-row", "data-role": "waiting-share", "data-state": group.state, ...(group.kept ? { "data-kept": "true" } : {}) },
        el("p", null, text), action === null ? null : el("div", { class: "actions" }, action), slot);
    });
    mount(waitingBox, el("h2", null, t("sharing.waiting.heading")),
      rows.length === 0 ? el("p", { class: "help", "data-role": "waiting-empty" }, t("sharing.waiting.empty")) : el("ul", { class: "sharing-list" }, ...rows));
  }

  // ----------------------------------------------------------------- held
  function renderHeld() {
    const held = data.held();
    if (!changed("held", held)) return;
    heldBox.hidden = held.length === 0;
    mount(heldBox, ...(held.length === 0 ? [] : [
      el("h2", null, t("sharing.held.heading")),
      el("p", { role: "status" }, t("sharing.held.body")),
      el("ul", { class: "sharing-list", "data-role": "held-list" }, ...held.map((name) => el("li", { class: "sharing-row", "data-role": "held-choice" }, name === "" ? t("sharing.held.unnamed") : name)))]));
  }

  // ------------------------------------------------------------ you share
  function renderOutgoing() {
    const head = el("h2", null, t("sharing.out.heading"));
    if (outgoing === null) {
      mount(outBox, head, el("p", { class: "help", "data-role": "outgoing-state" }, t(outgoingError === null ? "sharing.out.loading" : "sharing.out.unreadable")));
      return;
    }
    if (outgoing.length === 0) {
      mount(outBox, head, el("p", { class: "help", "data-role": "outgoing-empty" }, t("sharing.out.empty")));
      return;
    }
    /** @type {Map<string, import("../flows/share.mjs").OutgoingShare[]>} */
    const byItem = new Map();
    for (const share of outgoing) byItem.set(share.itemId, [...(byItem.get(share.itemId) ?? []), share]);
    const items = [...byItem.entries()].map(([itemId, shares]) => {
      const known = data.itemName(itemId);
      const name = known === null ? t("sharing.out.unnamed_item") : known === "" ? t("vault.item.unnamed") : known;
      return el("li", { class: "sharing-item", "data-role": "outgoing-item", "data-item": itemId },
        known === null ? el("strong", null, name) : el("a", { href: `#/items/${itemId}`, class: "sharing-item-name", "data-role": "outgoing-item-link" }, name),
        el("ul", { class: "sharing-list" }, ...shares.map((share) => {
          const email = share.recipient.email;
          const stop = el("button", { type: "button", class: "btn btn-secondary btn-sm", "aria-label": t("sharing.out.stop_label", { name, email }), "data-role": "outgoing-stop" }, t("sharing.out.stop"));
          stop.addEventListener("click", async () => {
            if (!touch()) return;
            if (!data.online()) {
              say(shareErrorText(t, { code: "offline" }));
              return;
            }
            await stopDialog({
              t, host, name, email, opener: stop,
              stop: () => data.stop(itemId, [share.shareId]),
              changePassword: known === null ? null : () => go(`/items/${itemId}/edit?gen=1`),
              onStopped: () => void reload(),
            });
          });
          /** @type {HTMLElement | null} */
          let resume = null;
          if (share.paused) {
            resume = el("button", { type: "button", class: "btn btn-primary btn-sm", "aria-label": t("sharing.out.resume_label", { name, email }), "data-role": "outgoing-resume" }, t("sharing.out.resume"));
            resume.addEventListener("click", async () => {
              if (!touch()) return;
              if (!data.online()) {
                say(shareErrorText(t, { code: "offline" }));
                return;
              }
              say(t("sharing.out.resuming"));
              try {
                const { ended } = await data.resume(share.shareId);
                say([t("sharing.out.resumed", { name, email }), ...ended.map((other) => t("sharing.stop.ended_too", { email: other }))].join(" "));
              } catch (error) {
                say(shareErrorText(t, error, { email }));
              }
              await reload();
            });
          }
          return el("li", { class: "sharing-row", "data-role": "outgoing-share", "data-paused": share.paused ? "true" : "false" },
            el("div", { class: "sharing-row-head" },
              el("span", { class: "sharing-email" }, email),
              share.paused ? el("span", { class: "mark mark-pending", "data-role": "outgoing-paused" }, t("sharing.out.paused")) : null),
            el("div", { class: "actions" }, resume, stop));
        })));
    });
    mount(outBox, head, el("ul", { class: "sharing-items" }, ...items));
  }

  // --------------------------------------------------------------- rotate
  function renderRotate() {
    const button = el("button", { type: "button", class: "btn btn-secondary", "data-role": "rotate-keys" }, t("sharing.rotate.button"));
    button.addEventListener("click", async () => {
      if (!touch()) return;
      if (!data.online()) {
        say(shareErrorText(t, { code: "offline" }));
        return;
      }
      const yes = await askConfirm({ t, host, title: "sharing.rotate.title", body: "sharing.rotate.body", confirm: "sharing.rotate.confirm", cancel: "sharing.dialog.cancel" });
      if (!yes) {
        /** @type {any} */ (button).focus?.();
        return;
      }
      say(t("sharing.rotate.busy"));
      try {
        const { ended } = await data.rotate();
        say([t("sharing.rotate.done"), ...ended.map((email) => t("sharing.stop.ended_too", { email }))].join(" "));
      } catch (error) {
        say(shareErrorText(t, error));
      }
      renderOwn();
      await reload();
    });
    mount(rotateBox, el("h2", null, t("sharing.rotate.heading")), el("p", null, t("sharing.rotate.body")), el("div", { class: "actions" }, button));
  }

  // ----------------------------------------------------------------- data
  /** Reads the contacts and the shares again and draws what depends on them. */
  async function reload() {
    const [book, out] = await Promise.allSettled([data.contacts(), data.outgoing()]);
    if (gone) return;
    if (book.status === "fulfilled") contacts = book.value;
    if (out.status === "fulfilled") {
      outgoing = out.value;
      outgoingError = null;
    } else {
      outgoingError = out.reason;
    }
    if (!comparing) renderContacts();
    renderNotes(); // the notes of a full record and of a contact out of room name contacts
    renderOutgoing();
    seenOutgoing();
    // How each contact stands against the keys the server shows now: a contact who replaced their keys is "Key changed". Once
    // per visit, and never while a comparison is open (its candidate must stay valid): a later reload or "Compare codes again"
    // does not ask again; a visit whose first reload met a comparison asks at the next one.
    if (typeof data.contactStates === "function" && contacts.length > 0 && !statesAsked && !comparing) {
      statesAsked = true;
      try {
        const found = await data.contactStates(contacts, outgoing, { stop: () => comparing || gone });
        states = new Map([...found, ...states]); // what a comparison of this visit found stays
      } catch {
        return;
      }
      if (!gone && !comparing) renderContacts();
    }
  }

  /** What follows the feed and the keys without the network. */
  function redraw() {
    if (gone) return;
    renderNotes();
    renderOwn();
    if (!comparing) {
      renderWaiting();
      renderContacts();
    }
    renderHeld();
  }

  /**
   * The list the sharer's side holds now counts as followed: the page's own read is as new as it, or newer (a stop on this
   * page reads the server itself), so only a later read of the side may replace what the page shows.
   */
  function seenOutgoing() {
    const now = typeof data.outgoingNow === "function" ? data.outgoingNow() : null;
    if (Array.isArray(now)) changed("outgoing-known", now);
  }

  /**
   * "You share" follows the list the sharer's side read last (at each sync and after the `shared` event): a share that ended
   * on the server leaves the page without a reload. Drawn only when that list changed since it was last followed.
   */
  function followOutgoing() {
    if (gone || typeof data.outgoingNow !== "function") return;
    const now = data.outgoingNow();
    if (!Array.isArray(now) || !changed("outgoing-known", now)) return;
    outgoing = now;
    outgoingError = null;
    renderOutgoing();
  }

  mount(root,
    heading,
    el("p", { "data-role": "sharing-intro" }, t("sharing.intro")),
    notes,
    message,
    ownBox,
    el("section", { class: "sharing-section", "data-role": "contacts" }, el("h2", null, t("sharing.contacts.heading")), contactsList),
    addBox,
    waitingBox,
    heldBox,
    outBox,
    rotateBox,
    host);
  redraw();
  renderContacts();
  renderAdd();
  renderOutgoing();
  renderRotate();
  seenOutgoing();
  const off = data.on(() => {
    redraw();
    followOutgoing();
  });
  // The lock wipes the page: no e-mail or item name stays on it.
  scope?.add(() => {
    gone = true;
    off();
    contacts = [];
    outgoing = null;
    mount(root);
  });
  const ready = reload();
  /** @type {any} */ (root).ready = ready;
  return root;
}
