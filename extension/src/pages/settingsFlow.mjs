// The steps of the settings page, with no DOM (the tests run it as it is). The
// page has one setting, "Lock after": how long the vault stays open with no
// activity in Ferret's own pages. It is one of the fixed choices of the
// protocol, in seconds. The background keeps it and checks it again; the page
// never sends a value that is not one of the choices.

import { CAPTURE_ORIGINS } from "../shared/captureConfig.mjs";
import { LOCK_CHOICES } from "../shared/protocol.mjs";
import { createSharingFlow } from "./sharingFlow.mjs";
import { createUnlockFlow } from "./unlockFlow.mjs";

export { LOCK_CHOICES };

/** The text of a choice (`settings.lock.choice.<seconds>`). @param {number} seconds */
export const choiceKey = (seconds) => `settings.lock.choice.${seconds}`;

/** The text of a reason (`settings.error.<reason>`); one the page has no text for is `unknown`. @param {unknown} reason */
export function errorKey(reason) {
  return `settings.error.${typeof reason === "string" && ["invalid_input", "internal_error", "disconnected"].includes(reason) ? reason : "unknown"}`;
}

/**
 * The text of a reason of the capture setting (`capture.error.<reason>`); one the page has no text for is `unknown`.
 * @param {unknown} reason
 */
export function captureErrorKey(reason) {
  const known = ["disconnected", "not_available", "permission_missing", "permission_refused", "register_failed"];
  return `capture.error.${typeof reason === "string" && known.includes(reason) ? reason : "unknown"}`;
}

/**
 * The text of a reason of the passkeys setting (`passkeys.settings.error.<reason>`); one the page has no text for is `unknown`.
 * @param {unknown} reason
 */
export function passkeyErrorKey(reason) {
  const known = ["disconnected", "not_available", "permission_missing", "permission_refused"];
  return `passkeys.settings.error.${typeof reason === "string" && known.includes(reason) ? reason : "unknown"}`;
}

/** Six groups of five digits, as the core makes a sharing code. */
const CODE = /^[0-9]{5}( [0-9]{5}){5}$/;

/** The states of the own code that have a text of their own (`settings.sharing.own_state.<state>`). */
const OWN_STATES = Object.freeze(["waiting", "no_sharing_keys", "user_keys_older", "none"]);

/** The states of a contact (`settings.sharing.state.<state>`). */
const CONTACT_STATES = Object.freeze(["here", "elsewhere", "changed", "refused"]);

/**
 * The groups of a sharing code, or null for anything else.
 * @param {unknown} code
 * @returns {string[] | null}
 */
export function codeGroups(code) {
  return typeof code === "string" && CODE.test(code) ? code.split(" ") : null;
}

/**
 * The sharing codes as the settings flow reads them: the own code (or why there is none) and the contacts. An answer of
 * another shape is not shown.
 * @typedef {{ ok: true, own: string | null, ownState: string, contacts: Array<{ email: string, code: string, state: string }> } | { ok: false, reason: string }} SharingCodes
 */

/**
 * Reads what the background answers to `sharing_codes`, as the page shows it.
 * @param {any} reply
 * @returns {SharingCodes}
 */
export function sharingCodesOf(reply) {
  if (reply?.ok !== true) return { ok: false, reason: typeof reply?.reason === "string" ? reply.reason : "unknown" };
  const contacts = (Array.isArray(reply.contacts) ? reply.contacts : [])
    .filter((/** @type {any} */ c) => typeof c?.email === "string" && codeGroups(c.sharing_code) !== null && CONTACT_STATES.includes(c.state))
    .map((/** @type {any} */ c) => ({ email: c.email, code: c.sharing_code, state: c.state }));
  const own = codeGroups(reply.own) === null ? null : /** @type {string} */ (reply.own);
  const ownState = own !== null ? "open" : OWN_STATES.includes(reply.own_state) ? reply.own_state : "waiting";
  return { ok: true, own, ownState, contacts };
}

/** @param {unknown} error */
const reasonOf = (error) => {
  const code = /** @type {{ code?: unknown }} */ (error)?.code;
  return typeof code === "string" ? code : "unknown";
};

/**
 * @typedef {{ ok: true, seconds: number } | { ok: false, reason: string }} Outcome
 * @typedef {{ on: boolean, permission: boolean, never: string[], autoOpen?: boolean, autoOpenState?: "unknown" | "works" | "fails" }} CaptureState
 * @typedef {({ ok: true } & CaptureState) | ({ ok: false, reason: string } & Partial<CaptureState>)} CaptureOutcome
 * @typedef {{ on: boolean, permission: boolean, signedIn: boolean, never: string[], recentUnlock: boolean }} PasskeyState
 * @typedef {({ ok: true } & PasskeyState) | ({ ok: false, reason: string } & Partial<PasskeyState>)} PasskeyOutcome
 * @param {import("./ui.mjs").Request} request
 * @param {{
 *   requestPermission?: ((wanted: { origins: string[] }) => Promise<boolean>) | null,
 *   openTab?: ((url: string) => Promise<unknown>) | null,
 * }} [options]
 *   `requestPermission` is `browser.permissions.request`, which the browser lets a page call only from a click: the
 *   steps that need it call it first, before anything is awaited (the permission is taken back by the background, never by a page: it is shared);
 *   `openTab` opens an address in a tab of the browser (the way from the "Unlock" part to the web vault)
 */
export function createSettingsFlow(request, { requestPermission = null, openTab = null } = {}) {
  /**
   * What the background says about capture: whether it is on, whether the permission for https pages is there, and
   * the hosts of the never list. An answer of another shape is not shown.
   * @param {Record<string, unknown>} body @returns {Promise<CaptureOutcome>}
   */
  async function askCapture(body) {
    try {
      const reply = await request("capture_settings", body);
      if (typeof reply?.on !== "boolean" || typeof reply.permission !== "boolean" || !Array.isArray(reply.never)) return { ok: false, reason: "unknown" };
      /** @type {CaptureState} */
      const state = { on: reply.on, permission: reply.permission, never: reply.never.filter((/** @type {unknown} */ h) => typeof h === "string") };
      // "Open the popup by itself" and what the browser has shown about it (only when the background says).
      if (typeof reply.auto_open === "boolean") {
        state.autoOpen = reply.auto_open;
        state.autoOpenState = reply.auto_open_state === "works" || reply.auto_open_state === "fails" ? reply.auto_open_state : "unknown";
      }
      return reply.ok === true ? { ok: true, ...state } : { ok: false, reason: typeof reply.reason === "string" ? reply.reason : "unknown", ...state };
    } catch (error) {
      return { ok: false, reason: reasonOf(error) };
    }
  }

  /**
   * What the background says about the passkey provider: whether it is on, whether the permission for https pages is there,
   * whether Ferret is signed in, the sites of the "never" list and the recent-unlock choice. An answer of another shape is not shown.
   * @param {Record<string, unknown>} body @returns {Promise<PasskeyOutcome>}
   */
  async function askPasskeys(body) {
    try {
      const reply = await request("passkey_settings", body);
      if (typeof reply?.on !== "boolean" || typeof reply.permission !== "boolean" || !Array.isArray(reply.never) || typeof reply.recent_unlock !== "boolean") return { ok: false, reason: "unknown" };
      /** @type {PasskeyState} */
      const state = {
        on: reply.on,
        permission: reply.permission,
        signedIn: reply.signed_in === true,
        never: reply.never.filter((/** @type {unknown} */ h) => typeof h === "string"),
        recentUnlock: reply.recent_unlock,
      };
      return reply.ok === true ? { ok: true, ...state } : { ok: false, reason: typeof reply.reason === "string" ? reply.reason : "unknown", ...state };
    } catch (error) {
      return { ok: false, reason: reasonOf(error) };
    }
  }

  /** @param {Record<string, unknown>} body @returns {Promise<Outcome>} */
  async function ask(body) {
    try {
      const reply = await request("settings", body);
      // The background answers with a value of the list; anything else is not shown as a setting.
      if (!LOCK_CHOICES.includes(reply?.lock_seconds)) return { ok: false, reason: "internal_error" };
      return { ok: true, seconds: reply.lock_seconds };
    } catch (error) {
      return { ok: false, reason: reasonOf(error) };
    }
  }
  return {
    /** Reads the setting. */
    load: () => ask({}),
    /** The Sharing page: the own code and the contacts' codes, made by this extension's core (`load`), and the page's steps. */
    sharing: Object.freeze({
      // The steps of the Sharing page (confirming, removing, stopping, continuing): sharingFlow.mjs.
      ...createSharingFlow(request),
      /** @returns {Promise<SharingCodes>} */
      async load() {
        try {
          return sharingCodesOf(await request("sharing_codes", {}));
        } catch (error) {
          return { ok: false, reason: reasonOf(error) };
        }
      },
    }),
    /**
     * The steps of the "Unlock" part (the PIN and the passkeys). Nothing is asked of the background until the part, which
     * a build with unlock off does not show, calls one of them.
     */
    unlock: createUnlockFlow(request, { openTab }),
    /** What is true of "Offer to save passwords" and the never list. */
    capture: Object.freeze({
      load: () => askCapture({}),
      /**
       * Turns "Offer to save passwords" on. The permission for https pages is asked for first, in the click that
       * called this (a request from anywhere else the browser refuses); the background checks it again before it
       * registers the capture script. Nothing is asked of the background when the user said no.
       * @returns {Promise<CaptureOutcome>}
       */
      async turnOn() {
        const asking = typeof requestPermission === "function" ? requestPermission({ origins: [...CAPTURE_ORIGINS] }) : null;
        // The permission is shared with the passkeys: the background finishes a grant only for the switch that marked it.
        const marking = askCapture({ pending: true });
        /** @type {boolean} */
        let granted = false;
        try {
          granted = asking !== null && (await asking) === true;
        } catch {
          granted = false;
        }
        await marking;
        if (!granted) {
          const state = /** @type {any} */ (await askCapture({ pending: false }));
          return typeof state.on === "boolean"
            ? { ok: false, reason: "permission_refused", on: state.on, permission: state.permission, never: state.never }
            : { ok: false, reason: "permission_refused" };
        }
        return askCapture({ enable: true });
      },
      /**
       * Turns it off: the capture script goes, and so does the access to https pages that was asked for with it unless the
       * passkeys are on and need it. The background takes the permission back (the page never removes it itself: the
       * permission is shared); the browser then tells the background, which finds nothing left to switch off.
       * @returns {Promise<CaptureOutcome>}
       */
      turnOff() {
        return askCapture({ enable: false });
      },
      /** @param {string} host */
      removeNever: (host) => askCapture({ never_remove: host }),
      /** "Open the popup by itself when there is an offer": the setting only (a click on the offer is still needed to save). @param {boolean} on */
      setAutoOpen: (on) => askCapture({ auto_open: on === true }),
      clearNever: () => askCapture({ never_clear: true }),
    }),
    /** What is true of "Use Ferret for passkeys", the "never" list and the recent-unlock choice (passkey_settings). */
    passkeys: Object.freeze({
      load: () => askPasskeys({}),
      /**
       * Turns "Use Ferret for passkeys" on. The permission for https pages is asked for first, in the click that called this (a
       * request from anywhere else the browser refuses), and the switch marks that it asked, so that a grant that lands after the
       * popup that asked was closed by the browser's prompt is still finished; the background checks the permission again before
       * it registers the scripts. Nothing is turned on when the person said no.
       * @returns {Promise<PasskeyOutcome>}
       */
      async turnOn() {
        const asking = typeof requestPermission === "function" ? requestPermission({ origins: [...CAPTURE_ORIGINS] }) : null;
        const marking = askPasskeys({ pending: true });
        /** @type {boolean} */
        let granted = false;
        try {
          granted = asking !== null && (await asking) === true;
        } catch {
          granted = false;
        }
        await marking;
        if (!granted) {
          const state = /** @type {any} */ (await askPasskeys({ pending: false }));
          return typeof state.on === "boolean" ? { ok: false, reason: "permission_refused", on: state.on, permission: state.permission, signedIn: state.signedIn, never: state.never, recentUnlock: state.recentUnlock } : { ok: false, reason: "permission_refused" };
        }
        return askPasskeys({ enable: true });
      },
      /** Turns it off: the scripts go, and so does the permission unless saving passwords is on and needs it (the background decides). */
      turnOff: () => askPasskeys({ enable: false }),
      /** @param {string} rpId */
      removeNever: (rpId) => askPasskeys({ never_remove: rpId }),
      clearNever: () => askPasskeys({ never_clear: true }),
      /** "Count an unlock in the last 5 minutes as verification". @param {boolean} on */
      setRecentUnlock: (on) => askPasskeys({ recent_unlock: on === true }),
    }),
    /**
     * Saves the setting. A value outside the choices is refused here and never sent.
     * @param {unknown} seconds
     * @returns {Promise<Outcome>}
     */
    async setLockSeconds(seconds) {
      if (typeof seconds !== "number" || !LOCK_CHOICES.includes(seconds)) return { ok: false, reason: "invalid_input" };
      return ask({ lock_seconds: seconds });
    },
  };
}
