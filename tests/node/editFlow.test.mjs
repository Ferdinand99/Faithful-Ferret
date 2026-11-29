// The operations of the extension's edit form (extension/src/background/editFlow.mjs) over the real core: the preview of a
// one-time code is the code the core makes for the address (RFC 6238), made in a throwaway item, with the facts the core
// parsed and never the secret; every address the core refuses is one reason; the warning about the signed-in server reads
// the core's facts; and a new login is filled in from the tab with the core's origin and the host it shows (an IDN host
// in Unicode, the address in its A-label form).
// Run: node --test tests/node/editFlow.test.mjs (against pkg-node-test).
//
// The module imports the shared one-time code rules as a package of the extension has them (shared/items/), so this test
// lays out the few modules it needs that way in a temporary folder, from the same source files the build copies.
import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { after, test } from "node:test";
import { newAccount, root, wasm } from "./helpers.mjs";

const SESSION = "1".repeat(32);
const SERVER_HOST = "vault.example.com";
// RFC 6238, appendix B: the SHA-1 seed "12345678901234567890" in Base32; at 59 s the 8-digit code is 94287082.
const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

const laidOut = mkdtempSync(join(tmpdir(), "ferret-edit-flow-"));
after(() => rmSync(laidOut, { recursive: true, force: true }));

/** The edit flow module, with its imports where a package has them. */
async function flowModule() {
  cpSync(join(root, "extension", "src", "shared"), join(laidOut, "shared"), { recursive: true });
  cpSync(join(root, "web", "src", "items"), join(laidOut, "shared", "items"), { recursive: true });
  mkdirSync(join(laidOut, "background"), { recursive: true });
  for (const name of ["editFlow.mjs", "frames.mjs"]) cpSync(join(root, "extension", "src", "background", name), join(laidOut, "background", name));
  return import(pathToFileURL(join(laidOut, "background", "editFlow.mjs")).href);
}

/**
 * The client an op of the core host gets, over the real core: the vault's methods and the core's free functions, each
 * answering in a later turn as the worker does. `calls` names every method asked for.
 */
function realClient() {
  const { vault } = newAccount("edit-flow");
  /** @type {string[]} */
  const calls = [];
  /** @type {Record<string, (...args: any[]) => any>} */
  const methods = {
    encrypt_item: (...a) => vault.encrypt_item(...a),
    open_item: (...a) => vault.open_item(...a),
    close_item: (...a) => vault.close_item(...a),
    totp_code: (...a) => vault.totp_code(...a),
    totp_parse: (uri) => wasm.totp_parse(uri),
    page_origin: (url) => wasm.page_origin(url),
    display_host: (url) => wasm.display_host(url),
  };
  const client = {
    vault: Object.fromEntries(Object.entries(methods).map(([name, fn]) => [name, async (/** @type {any[]} */ ...args) => {
      calls.push(name);
      await Promise.resolve();
      return fn(...args);
    }])),
  };
  return { client, calls, vault };
}

/** An edit flow over the real core at `nowMs`, with a tab whose frames are `frames`. @param {number} nowMs @param {any[]} [frames] */
async function flowOver(nowMs, frames = []) {
  const { createEditFlow } = await flowModule();
  const real = realClient();
  const flow = createEditFlow({
    refs: { get: () => null, issue: () => "r".repeat(32) },
    syncHost: { itemWriter: () => null },
    webNavigation: { getAllFrames: async () => structuredClone(frames) },
    serverHosts: () => [SERVER_HOST],
    now: () => nowMs,
  });
  /** @param {string} op @param {Record<string, unknown>} args */
  const call = (op, args) => flow.ops[op].run(real.client, { session: SESSION, ...args }, {});
  return { ...real, flow, call };
}

test("the_preview_is_the_core_s_code_for_the_address_and_never_the_secret", async () => {
  const w = await flowOver(59_000);
  const reply = await w.call("totp_preview", { totp_secret: `otpauth://totp/Example:anna?secret=${RFC_SECRET}&issuer=Example`, name: "Example" });
  assert.deepEqual(reply, { ok: true, issuer: "Example", label: "anna", digits: 6, period: 30, algorithm: "SHA1", code: "287082", seconds_left: 1, own_host: false });
  const eight = await w.call("totp_preview", { totp_secret: `otpauth://totp/Example:anna?secret=${RFC_SECRET}&digits=8`, name: "Example" });
  assert.deepEqual([eight.ok, eight.digits, eight.code], [true, 8, "94287082"]);
  // A bare secret, in lower case with spaces: the defaults and the item's name as the label.
  const bare = await w.call("totp_preview", { totp_secret: RFC_SECRET.toLowerCase().replace(/(.{4})/g, "$1 "), name: "My bank" });
  assert.deepEqual([bare.ok, bare.label, bare.code], [true, "My bank", "287082"]);
  for (const r of [reply, eight, bare]) assert.equal(JSON.stringify(r).includes(RFC_SECRET), false);
  // The code came from a throwaway item that was opened for the call and closed again.
  assert.deepEqual(w.calls.filter((c) => c !== "totp_parse"), ["encrypt_item", "open_item", "totp_code", "close_item", "encrypt_item", "open_item", "totp_code", "close_item", "encrypt_item", "open_item", "totp_code", "close_item"]);
});

test("every_address_the_core_refuses_is_one_reason", async () => {
  for (const text of [
    `otpauth://hotp/Example?secret=${RFC_SECRET}&counter=1`,
    `otpauth://totp/Example?secret=${RFC_SECRET}&counter=1`,
    "steam://ABCDEFGH",
    "otpauth://totp/Example?secret=not-base32!",
    `otpauth://totp/Example?secret=${RFC_SECRET}&algorithm=MD5`,
    `otpauth://totp/Example?secret=${RFC_SECRET}&digits=12`,
  ]) {
    // A flow of its own for each (the limit of five previews a second is not what this test is about).
    const w = await flowOver(59_000);
    assert.deepEqual(await w.call("totp_preview", { totp_secret: text, name: "x" }), { ok: false, reason: "malformed_otpauth" }, text);
    assert.deepEqual(w.calls, ["totp_parse"], `${text}: no code is made for a refused address`);
  }
});

test("the_warning_reads_the_core_s_issuer_and_label", async () => {
  const w = await flowOver(59_000);
  const own = await w.call("totp_preview", { totp_secret: `otpauth://totp/Vault.Example.com:anna?secret=${RFC_SECRET}`, name: "x" });
  assert.equal(own.own_host, true);
  const other = await w.call("totp_preview", { totp_secret: `otpauth://totp/Example:anna?secret=${RFC_SECRET}&issuer=Example`, name: "x" });
  assert.equal(other.own_host, false);
});

test("the_prefill_uses_the_core_s_origin_and_host", async () => {
  const idn = await flowOver(59_000, [{ frameId: 0, parentFrameId: -1, url: "https://www.bücher.example/shop?x=1" }]);
  assert.deepEqual(await idn.call("item_new_prefill", { tab_id: 3 }), { ok: true, name: "bücher.example", url: "https://www.xn--bcher-kva.example", host: "www.bücher.example" });
  const http = await flowOver(59_000, [{ frameId: 0, parentFrameId: -1, url: "http://intranet.example:8080/app" }]);
  assert.deepEqual(await http.call("item_new_prefill", { tab_id: 3 }), { ok: true, name: "intranet.example", url: "http://intranet.example:8080", host: "intranet.example" });
  for (const url of ["about:blank", "file:///home/anna/a.html", "data:text/html,x"]) {
    const none = await flowOver(59_000, [{ frameId: 0, parentFrameId: -1, url }]);
    assert.deepEqual(await none.call("item_new_prefill", { tab_id: 3 }), { ok: true }, url);
  }
});
