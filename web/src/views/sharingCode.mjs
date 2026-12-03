// The 30-digit sharing code on the screen, and the step where two people compare it (spec Fase 1 § 4.5
// "Fingerprint and sharing code", § 8.9 "The comparison step").
//
// The code is made in the core (in the vault's worker) and comes here as a finished string of six groups of
// five digits. It is shown as six groups; a screen reader hears the digits one by one, group by group, so
// that nobody compares "twelve thousand three hundred" with a number read in another way.
//
// The comparison step shows the code this vault computed for the other person and the user's own code, and two
// buttons of equal weight: "All 30 digits match" and "They don't match". Neither is the default, neither has the
// focus when the step opens (the focus goes to the step's heading), the step is not a form, so Enter in it presses
// neither, and "They don't match" stores nothing.
import { el } from "../dom.mjs";

/** @typedef {import("./common.mjs").Translate} Translate */

/** Six groups of five digits, separated by single spaces. */
const CODE = /^\d{5}(?: \d{5}){5}$/;

/**
 * The six groups of a code, or null when it is not one.
 * @param {unknown} code
 * @returns {string[] | null}
 */
export function codeGroups(code) {
  if (typeof code !== "string" || !CODE.test(code)) return null;
  return code.split(" ");
}

/**
 * What a screen reader hears for a code: each digit alone, the groups apart.
 * @param {string[]} groups
 */
export const spokenCode = (groups) => groups.map((group) => [...group].join(" ")).join(", ");

/**
 * A code as six groups. The visible groups are hidden from a screen reader, which reads the digits one by one
 * from a text of its own.
 * @param {{ t: Translate, code: string | null, label: string, role?: string }} options `label` names whose code it is
 * @returns {HTMLElement}
 */
export function sharingCodeView({ t, code, label, role = "sharing-code" }) {
  const groups = codeGroups(code);
  if (groups === null) {
    return el("p", { class: "sharing-code sharing-code-none", "data-role": role, "data-state": "none" }, t("sharing.code.none"));
  }
  return el("p", { class: "sharing-code", "data-role": role, "data-code": groups.join(" ") },
    el("span", { class: "visually-hidden" }, `${label}: ${spokenCode(groups)}`),
    el("span", { class: "sharing-code-groups", "aria-hidden": "true" },
      ...groups.map((group) => el("span", { class: "sharing-code-group", "data-role": "code-group" }, group))));
}

let steps = 0;

/**
 * The comparison step. `theirs` is the code this vault computed for `email` from the keys the server gave; `own`
 * is the user's own code (the other person compares it on their side). Calls `onMatch` or `onNoMatch` once, on the
 * user's click; the caller stores the contact on a match and nothing otherwise.
 * @param {{
 *   t: Translate, email: string, theirs: string, own: string | null, changed?: boolean,
 *   onMatch: () => void | Promise<void>, onNoMatch: () => void | Promise<void>,
 * }} options `changed`: the person was confirmed before with other keys
 * @returns {{ root: HTMLElement, focus(): void, busy(on: boolean): void }}
 */
export function compareStep({ t, email, theirs, own, changed = false, onMatch, onNoMatch }) {
  steps += 1;
  const headingId = `sharing-compare-${steps}`;
  const heading = el("h3", { id: headingId, tabindex: "-1", "data-role": "compare-heading" }, t("sharing.compare.heading", { email }));
  const match = /** @type {HTMLButtonElement} */ (el("button", { type: "button", class: "btn btn-secondary", "data-role": "compare-match" }, t("sharing.compare.match")));
  const noMatch = /** @type {HTMLButtonElement} */ (el("button", { type: "button", class: "btn btn-secondary", "data-role": "compare-no-match" }, t("sharing.compare.no_match")));
  let answered = false;
  /** @param {() => void | Promise<void>} fn */
  const answer = (fn) => async () => {
    if (answered) return;
    answered = true;
    try {
      await fn();
    } finally {
      answered = false;
    }
  };
  match.addEventListener("click", answer(onMatch));
  noMatch.addEventListener("click", answer(onNoMatch));
  const root = el("section", { class: "sharing-compare", role: "group", "aria-labelledby": headingId, "data-role": "compare-step" },
    heading,
    changed ? el("p", { class: "sharing-warn", "data-role": "compare-changed" }, t("sharing.compare.changed", { email })) : null,
    el("p", { "data-role": "compare-how" }, t("sharing.compare.how", { email })),
    el("div", { class: "sharing-compare-codes" },
      el("div", { class: "sharing-compare-code" },
        el("p", { class: "label" }, t("sharing.compare.theirs", { email })),
        sharingCodeView({ t, code: theirs, label: t("sharing.compare.theirs", { email }), role: "compare-theirs" })),
      el("div", { class: "sharing-compare-code" },
        el("p", { class: "label" }, t("sharing.compare.yours", { email })),
        sharingCodeView({ t, code: own, label: t("sharing.compare.yours", { email }), role: "compare-own" }))),
    // Two buttons of equal weight: the same class, neither the default, neither focused.
    el("div", { class: "actions sharing-compare-actions" }, match, noMatch));
  return {
    root,
    focus: () => /** @type {any} */ (heading).focus?.(),
    busy(on) {
      for (const button of [match, noMatch]) button.setAttribute("aria-disabled", on ? "true" : "false");
      root.setAttribute("aria-busy", on ? "true" : "false");
    },
  };
}
