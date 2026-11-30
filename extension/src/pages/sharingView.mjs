// The Sharing page of the settings (spec Fase 1 § 2.4 and § 4.5, read only): the user's own sharing code and the codes of
// the contacts, as the core of this extension computes them from the user keys and the contact book (`sharing_codes`).
// Each code is shown as six groups of five digits; a screen reader hears the digits one by one, group by group, from a
// visually hidden text (the visible groups are hidden from it). A contact says whether its keys were confirmed on this
// device, on another device, or are refused by the device's pin. Nothing here changes anything: confirming a code,
// sharing an item and stopping a share come with the next part of sharing in the extension.
//
// The page reads the codes when it is shown (`refresh`); a locked vault gets a line that says to unlock. No key and no
// value of an item ever reaches it: the answer holds codes, e-mails and states.

import { el, mount } from "../shared/dom.mjs";
import { createMore, createSummary, note } from "./settingsParts.mjs";
import { codeGroups } from "./settingsFlow.mjs";

/** What a screen reader hears for a code: each digit alone, the groups apart. @param {string[]} groups */
export const spokenCode = (groups) => groups.map((group) => [...group].join(" ")).join(", ");

/**
 * A code as six groups, with the spoken form for a screen reader.
 * @param {string[]} groups @param {string} role
 */
function codeView(groups, role) {
  return el(
    "p",
    { class: "ff-sharing-code", "data-role": role, "data-code": groups.join(" ") },
    el("span", { class: "ff-sharing-groups", "aria-hidden": "true" }, ...groups.map((g) => el("span", { class: "ff-sharing-group" }, g))),
    el("span", { class: "ff-visually-hidden" }, spokenCode(groups)),
  );
}

/**
 * The Sharing part of the settings: one page, read only.
 * @param {{ sharing: { load(): Promise<import("./settingsFlow.mjs").SharingCodes> } }} flow
 * @param {import("./page.mjs").Texts} texts
 * @returns {{ pages: Array<{ id: string, title: string, icon: string, attrs: Record<string, string>, node: HTMLElement, summary: HTMLElement }>, refresh: () => Promise<void> }}
 */
export function createSharingSection(flow, texts) {
  const t = texts.t;
  const summary = createSummary("sharing-summary");
  const own = el("div", { class: "ff-sharing-own", "data-role": "sharing-own" });
  const contacts = el("div", { class: "ff-sharing-contacts", "data-role": "sharing-contacts" });
  const status = el("p", { class: "ff-hint", "data-role": "sharing-status", role: "status" });

  const node = el(
    "div",
    { class: "ff-spage-body", "data-role": "sharing-section" },
    status,
    el("h3", { class: "ff-sharing-heading" }, t("settings.sharing.own")),
    own,
    el("h3", { class: "ff-sharing-heading" }, t("settings.sharing.contacts")),
    contacts,
    createMore(texts, [note(t("settings.sharing.hint"), "sharing-hint"), note(t("settings.sharing.read_only"), "sharing-read-only")]),
  );

  /** @param {import("./settingsFlow.mjs").SharingCodes} read */
  function render(read) {
    if (!read.ok) {
      status.textContent = t(read.reason === "vault_locked" ? "settings.sharing.locked" : "settings.sharing.error");
      summary.textContent = read.reason === "vault_locked" ? t("settings.sharing.summary_locked") : "";
      mount(own);
      mount(contacts);
      return;
    }
    status.textContent = "";
    const groups = codeGroups(read.own);
    if (groups !== null) {
      mount(own, codeView(groups, "sharing-own-code"), note(t("settings.sharing.own_hint"), "sharing-own-hint"));
    } else {
      mount(own, el("p", { class: "ff-hint", "data-role": "sharing-own-state", "data-state": read.ownState }, t(`settings.sharing.own_state.${read.ownState}`)));
    }
    if (read.contacts.length === 0) {
      mount(contacts, note(t("settings.sharing.no_contacts"), "sharing-no-contacts"));
    } else {
      mount(
        contacts,
        el(
          "ul",
          { class: "ff-sharing-list" },
          ...read.contacts.map((c) =>
            el(
              "li",
              { class: "ff-sharing-contact", "data-role": "sharing-contact", "data-state": c.state },
              el("span", { class: "ff-sharing-email", dir: "ltr", "data-role": "sharing-contact-email" }, c.email),
              codeView(/** @type {string[]} */ (codeGroups(c.code)), "sharing-contact-code"),
              el("span", { class: `ff-sharing-state ff-sharing-state-${c.state}`, "data-role": "sharing-contact-state" }, t(`settings.sharing.state.${c.state}`)),
            ),
          ),
        ),
      );
    }
    summary.textContent = t("settings.sharing.summary", { count: read.contacts.length });
  }

  const refresh = async () => render(await flow.sharing.load());
  return {
    pages: [{ id: "sharing", title: t("settings.sharing.title"), icon: "share", attrs: {}, node, summary }],
    refresh,
  };
}
