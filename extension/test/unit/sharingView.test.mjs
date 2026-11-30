// The Sharing page of the settings (spec Fase 1 § 2.4 and § 4.5; L2 task 10, read only): the own sharing code and the
// contacts' codes come from the core of this extension (the keys the server shows, opened by the extension's own core with
// the device's token; this extension makes no keys), as six groups of five digits, with how each contact stands on this
// device. The answer holds codes, e-mails and states and passes the protocol's checks; the page says to unlock when the
// vault is locked, and says why there is no own code when there is none.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { one, byRole, textsOf, useDocument } from "./pageDom.mjs";
import { answer, coreClient, deviceServer, fakeEngines, pkg } from "./sessionHelpers.mjs";
import { ADA_CODE, BEA_CODE, KEYS_SELF, OWN_CODE, SHARER, fakeFeeds, sharingCore } from "./sharedWorld.mjs";
import { syncWorld, until } from "./syncWorld.mjs";

/** The background with a fake feed, over a server that shows the own keys, and a core that opens them. @param {{ action?: string }} [o] */
async function background({ action = "open", core = {} } = {}) {
  const feeds = fakeFeeds();
  const server = deviceServer({ "/api/sharing/keys/self": () => answer(200, KEYS_SELF) });
  const sync = await syncWorld({ engines: fakeEngines(), feeds, server, client: coreClient({ ...sharingCore(feeds.calls, { action }), ...core }) });
  await sync.signIn();
  await until(() => feeds.calls.includes("refresh"), "the feed's first round");
  return { sync, feeds, server };
}

// The codes here come from a fake of the core (`sharingCore`); the real binding's codes are compared with the web vault's in the
// Firefox spec 74-shared (the_recipient_fills_password_and_totp_from_a_shared_item).
test("the_sharing_view_shows_the_codes_the_background_reads_from_its_core", async () => {
  const { load } = await pkg();
  const [{ encode, decode, UI_TYPES, FORBIDDEN_KEYS }, handler] = await Promise.all([load("shared/protocol.mjs"), load("background/handlers/sharing.handler.mjs")]);
  const { sync, server } = await background();
  const reply = /** @type {any} */ (await sync.world.coreHost.call("sharing_codes", {}));
  assert.deepEqual(reply, {
    ok: true,
    own: OWN_CODE,
    own_state: "open",
    contacts: [
      { email: SHARER, sharing_code: ADA_CODE, state: "elsewhere" },
      { email: "bea@example.test", sharing_code: BEA_CODE, state: "refused" },
    ],
  });
  // The own code is what this extension's core made when it opened the keys the server showed, read with the device's token.
  const reads = server.to("/api/sharing/keys/self");
  assert.equal(reads.length, 1);
  assert.equal(reads[0].method, "GET");
  assert.match(String(reads[0].headers.Authorization ?? reads[0].headers.authorization ?? ""), /^DPoP /);
  assert.equal(sync.world.client.calls.filter((c) => c.method === "user_keys_open").length, 1);
  assert.equal(sync.world.client.calls.some((c) => /user_keys_(new|rotate|commit)/.test(c.method)), false, "the extension makes no keys");
  // The reply passes the protocol's schema, and no key of it is a forbidden one (a code is `sharing_code`, never `code`).
  const wire = encode("sharing_codes", reply, { id: "a".repeat(16), reply: true });
  assert.deepEqual(decode(wire, UI_TYPES, { reply: true }).body, reply);
  const keys = (/** @type {any} */ v) => (v && typeof v === "object" ? Object.entries(v).flatMap(([k, x]) => [k, ...keys(x)]) : []);
  assert.deepEqual(keys(reply).filter((k) => FORBIDDEN_KEYS.includes(k)), []);
  // A code of another shape is not passed on.
  assert.throws(() => encode("sharing_codes", { ...reply, own: "12345" }, { id: "a".repeat(16), reply: true }));
  // The handler asks the core op and nothing else.
  /** @type {any[]} */
  const called = [];
  const ctx = { call: async (/** @type {string} */ op, /** @type {any} */ args) => (called.push([op, args]), reply) };
  assert.deepEqual(await handler.default.handle({}, ctx), reply);
  assert.deepEqual(called, [["sharing_codes", {}]]);
  assert.deepEqual(handler.default.types, ["sharing_codes"]);

  // Keys the device's pin refuses (older or other than this device pinned): no own code, the reason, and nothing is made or
  // uploaded over them. (An account without keys gets them from the extension: sharedKeep.test.mjs.)
  const refused = () => {
    throw Object.assign(new Error("user_keys_older"), { code: "user_keys_older" });
  };
  const none = await background({ core: { user_keys_action: refused } });
  const empty = /** @type {any} */ (await none.sync.world.coreHost.call("sharing_codes", {}));
  assert.equal(empty.own, null);
  assert.equal(empty.own_state, "user_keys_older");
  assert.equal(none.server.calls.some((c) => c.method === "PUT" || c.path === "/api/auth/challenge"), false, "nothing made over refused keys");
  assert.equal(none.server.calls.some((c) => c.method === "PUT" || c.path === "/api/auth/challenge"), false);

  // The page: the own code as six groups (a screen reader hears the digits one by one), the contacts with their states.
  useDocument();
  const { dir } = await pkg();
  const catalog = JSON.parse(readFileSync(join(dir, "locales.en.json"), "utf8"));
  const texts = textsOf(catalog, "en");
  const [{ createSharingSection }, { createSettingsFlow }] = await Promise.all([load("pages/sharingView.mjs"), load("pages/settingsFlow.mjs")]);
  /** @type {any} */
  let answerNow = reply;
  // The page's other reads (its actions: sharingManage.test.mjs) answer nothing here: the contacts come from the codes alone.
  const flow = createSettingsFlow(async (/** @type {string} */ type) => {
    if (type !== "sharing_codes") return { ok: false, reason: "internal" };
    if (answerNow instanceof Error) throw answerNow;
    return answerNow;
  });
  const section = createSharingSection(flow, texts);
  assert.deepEqual(section.pages.map((p) => [p.id, p.title, p.icon]), [["sharing", "Sharing", "share"]]);
  const root = /** @type {any} */ (section.pages[0].node);
  await section.refresh();
  const own = /** @type {any} */ (one(root, "sharing-own-code"));
  assert.equal(own.getAttribute("data-code"), OWN_CODE);
  assert.equal(own.textContent.includes("1 1 1 1 1, 2 2 2 2 2"), true, "the spoken form, digit by digit");
  const rows = byRole(root, "sharing-contact");
  assert.deepEqual(rows.map((r) => r.getAttribute("data-state")), ["elsewhere", "refused"]);
  assert.deepEqual(byRole(root, "sharing-contact-email").map((n) => n.textContent), [SHARER, "bea@example.test"]);
  assert.deepEqual(byRole(root, "sharing-contact-code").map((n) => n.getAttribute("data-code")), [ADA_CODE, BEA_CODE]);
  assert.deepEqual(byRole(root, "sharing-contact-state").map((n) => n.textContent), ["Confirmed on another device: compare again here", "Key refused: this device does not trust the keys it was shown"]);
  assert.equal(section.pages[0].summary.textContent, "Contacts: 2");
  // Without the references of the overview the contacts have no button (removing needs one), and the page never points to
  // the web vault for a confirmation (the extension confirms itself).
  assert.deepEqual(byRole(root, "contact-remove"), []);
  assert.equal(JSON.stringify(catalog).includes("Confirm in the web vault"), false);
  // No own code: the reason is said.
  answerNow = empty;
  await section.refresh();
  assert.equal(one(root, "sharing-own-code"), null);
  assert.equal(/** @type {any} */ (one(root, "sharing-own-state")).getAttribute("data-state"), "user_keys_older");
  // A locked vault: the page says to unlock, and shows no code.
  answerNow = Object.assign(new Error("vault_locked"), { code: "vault_locked" });
  await section.refresh();
  assert.equal(/** @type {any} */ (one(root, "sharing-status")).textContent, "Unlock the vault to see the sharing codes.");
  assert.equal(byRole(root, "sharing-contact").length, 0);
  // Both languages have every text of the page.
  const nb = JSON.parse(readFileSync(join(dir, "locales.nb.json"), "utf8"));
  for (const key of Object.keys(catalog).filter((k) => k.startsWith("settings.sharing.") || k === "settings.group.sharing")) assert.equal(typeof nb[key], "string", key);
});
