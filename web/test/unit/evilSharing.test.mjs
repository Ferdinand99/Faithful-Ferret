// The malicious server of the end-to-end stack lies about sharing too (web/test/e2e-stack/evil/sharing.mjs): one test for
// every sharing mode against a fake server that answers the sharing routes, and the promises that keep the rig honest:
// the honest mode passes every sharing answer through byte for byte, a mode touches only the answers it names, and the
// book of one account is never shown to another.
import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import http from "node:http";
import { after, describe, it } from "node:test";
import { MODE_NAMES, ModeError, parseMode } from "../e2e-stack/evil/modes.mjs";
import { createProxy } from "../e2e-stack/evil/proxy.mjs";

/** A 32 digit id. @param {number} n */
const id = (n) => n.toString(16).padStart(32, "0");
/** A base64url text of `len` bytes that all have the value `fill`. @param {number} len @param {number} fill */
const b64 = (len, fill) => Buffer.alloc(len, fill).toString("base64url");
const ACC_A = id(0xa1);
const ACC_B = id(0xb1);
const VAULT_A = id(0xa2);
const SHARE_1 = id(0x51);
const SHARE_2 = id(0x52);
const ITEM_1 = id(0x11);
const ITEM_2 = id(0x12);
const SID_A = "session-a-0123456789";
const SID_B = "session-b-0123456789";
const cookie = (/** @type {string} */ sid) => ({ cookie: `__Host-ferret_sid=${sid}` });

/** Public keys as the wire has them. @param {number} gen @param {number} fill */
const keys = (gen, fill) => ({ key_generation: gen, sign_public: b64(32, fill), seal_public: b64(32, fill + 1), self_sig: b64(64, fill + 2) });

/** An inbox entry from A. @param {string} share @param {string} item @param {number} rev @param {any} [sharerKeys] */
const grant = (share, item, rev, sharerKeys = keys(1, 1)) => ({
  share_id: share, sharer_id: ACC_A, sharer_vault_id: VAULT_A, sharer_email: "a@example.test", sharer_keys: sharerKeys,
  item_id: item, rev, key_generation: 1, ik_seal: b64(80, share === SHARE_1 ? 0x31 : 0x32), grant_sig: b64(64, share === SHARE_1 ? 0x41 : 0x42), created_at: 5,
});

/** A row of a share. @param {string} share @param {string} item @param {number} rev */
const row = (share, item, rev) => ({ share_id: share, item_id: item, rev, blob: b64(40, rev), tag: b64(32, rev + 10), ik_commit: b64(32, 0x60), row_sig: b64(64, rev + 20) });

/** A fake server: `answers` maps "METHOD path" to `[status, json]` (changed by the test as it goes). */
function fakeServer() {
  /** @type {Map<string, [number, any]>} */
  const answers = new Map();
  /** @type {{ method: string, url: string, body: string }[]} */
  const calls = [];
  const handler = (/** @type {http.IncomingMessage} */ req, /** @type {http.ServerResponse} */ res) => {
    /** @type {Buffer[]} */
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      calls.push({ method: req.method ?? "", url: req.url ?? "", body: Buffer.concat(chunks).toString("utf8") });
      const [status, json] = answers.get(`${req.method} ${req.url}`) ?? [404, { error: "not_found" }];
      const text = Buffer.from(typeof json === "string" ? json : JSON.stringify(json));
      res.writeHead(status, { "content-type": "application/json", "content-length": text.length, "cache-control": "no-store" });
      res.end(text);
    });
  };
  return { answers, calls, handler };
}

/** @param {number} port @param {string} method @param {string} path @param {{ headers?: Record<string, string>, body?: string }} [options] */
function call(port, method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers, agent: false }, (res) => {
      /** @type {Buffer[]} */
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function rig() {
  const up = fakeServer();
  const server = http.createServer(up.handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(undefined)));
  const upPort = /** @type {import("node:net").AddressInfo} */ (server.address()).port;
  const proxy = createProxy({ upstreamVault: `http://127.0.0.1:${upPort}`, upstreamAdmin: `http://127.0.0.1:${upPort}`, random: (n) => new Uint8Array(n).fill(7) });
  const ports = await proxy.listen({ host: "127.0.0.1", vaultPort: 0, adminPort: 0, controlPort: 0 });
  after(async () => {
    await proxy.close();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(() => resolve(undefined)));
  });
  /** @param {string} method @param {string} path @param {string} sid @param {any} [body] */
  const send = async (method, path, sid = SID_B, body = undefined) => {
    const r = /** @type {{ status: number, body: Buffer }} */ (await call(ports.vault, method, path, {
      headers: { "content-type": "application/json", ...cookie(sid) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }));
    return { status: r.status, raw: r.body, json: JSON.parse(r.body.toString("utf8")) };
  };
  return {
    up,
    proxy,
    send,
    /** @param {string} mode @param {object} [params] */
    async mode(mode, params = {}) {
      const r = /** @type {{ status: number, body: Buffer }} */ (await call(ports.control, "POST", "/mode", { headers: { "content-type": "application/json" }, body: JSON.stringify({ mode, ...params }) }));
      assert.equal(r.status, 200, r.body.toString());
    },
    async recorded() {
      const r = /** @type {{ status: number, body: Buffer }} */ (await call(ports.control, "GET", "/recorded"));
      return JSON.parse(r.body.toString("utf8"));
    },
  };
}

/** The TLV of the self-signature, written from the spec (Fase 1 § 3.1, § 4.5) for this test. @param {string} account @param {number} gen @param {Buffer} x */
function selfSigMessage(account, gen, x) {
  const field = (/** @type {number} */ tag, /** @type {Buffer} */ v) => Buffer.concat([Buffer.from([tag, v.length >> 8, v.length & 0xff]), v]);
  const g = Buffer.alloc(8);
  g.writeBigUInt64BE(BigInt(gen));
  return Buffer.concat([field(0x01, Buffer.from("ferret/v1/user-keys")), field(0x03, Buffer.from([1])), field(0x10, Buffer.from(account, "hex")), field(0x24, g), field(0x3b, x)]);
}

/** Whether `k` is self-signed for `account`. @param {any} k @param {string} account */
function selfSigned(k, account) {
  const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: k.sign_public }, format: "jwk" });
  return verify(null, selfSigMessage(account, k.key_generation, Buffer.from(k.seal_public, "base64url")), pub, Buffer.from(k.self_sig, "base64url"));
}

describe("evil sharing modes", () => {
  it("swap_user_keys_shows_other_self_signed_keys_for_one_email_in_lookup_inbox_and_outgoing", async () => {
    const r = await rig();
    const real = keys(2, 1);
    r.up.answers.set("POST /api/sharing/lookup", [200, { account_id: ACC_A, email: "a@example.test", keys: real }]);
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [grant(SHARE_1, ITEM_1, 3, real), { ...grant(SHARE_2, ITEM_2, 1), sharer_email: "c@example.test", sharer_id: id(0xc1) }] }]);
    r.up.answers.set("GET /api/sharing/outgoing", [200, { shares: [{ share_id: SHARE_1, item_id: ITEM_1, recipient_id: ACC_A, recipient_email: "a@example.test", key_generation: 2, recipient_keys: real, paused: false, created_at: 5 }], items: [] }]);
    await r.mode("swap_user_keys", { email: "a@example.test", bump: 1 });
    const looked = await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" });
    const lie = looked.json.keys;
    assert.notDeepEqual(lie, real);
    assert.equal(lie.key_generation, 3);
    assert.ok(selfSigned(lie, ACC_A), "the keys the proxy made verify under their own self-signature for the account");
    assert.ok(!selfSigned(lie, ACC_B), "and only for that account");
    // The same lie every time, and in every answer that carries the keys of that e-mail.
    assert.deepEqual((await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" })).json.keys, lie);
    const inbox = (await r.send("GET", "/api/sharing/inbox")).json;
    assert.deepEqual(inbox.shares[0].sharer_keys, lie);
    assert.deepEqual(inbox.shares[1].sharer_keys, keys(1, 1), "another sharer's keys stay");
    assert.deepEqual((await r.send("GET", "/api/sharing/outgoing", SID_A)).json.shares[0].recipient_keys, lie);
    // Bump 0: other keys at the same generation.
    await r.mode("swap_user_keys", { email: "a@example.test" });
    const same = (await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" })).json.keys;
    assert.equal(same.key_generation, 2);
    assert.notEqual(same.sign_public, real.sign_public);
    // Honest again: the real bytes.
    await r.mode("honest");
    assert.deepEqual((await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" })).json.keys, real);
  });

  it("older_user_keys_shows_the_oldest_keys_seen_for_the_email", async () => {
    const r = await rig();
    r.up.answers.set("POST /api/sharing/lookup", [200, { account_id: ACC_A, email: "a@example.test", keys: keys(1, 1) }]);
    await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" });
    r.up.answers.set("POST /api/sharing/lookup", [200, { account_id: ACC_A, email: "a@example.test", keys: keys(2, 9) }]);
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [grant(SHARE_1, ITEM_1, 3, keys(2, 9))] }]);
    assert.equal((await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" })).json.keys.key_generation, 2);
    await r.mode("older_user_keys", { email: "a@example.test" });
    assert.deepEqual((await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" })).json.keys, keys(1, 1));
    assert.deepEqual((await r.send("GET", "/api/sharing/inbox")).json.shares[0].sharer_keys, keys(1, 1));
  });

  it("forge_grant_and_swap_seal_change_only_the_named_grants", async () => {
    const r = await rig();
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [grant(SHARE_1, ITEM_1, 1), grant(SHARE_2, ITEM_2, 1)] }]);
    await r.mode("forge_grant", { share: SHARE_2 });
    let shares = (await r.send("GET", "/api/sharing/inbox")).json.shares;
    assert.deepEqual(shares[0], grant(SHARE_1, ITEM_1, 1));
    assert.notEqual(shares[1].grant_sig, grant(SHARE_2, ITEM_2, 1).grant_sig);
    assert.deepEqual({ ...shares[1], grant_sig: "" }, { ...grant(SHARE_2, ITEM_2, 1), grant_sig: "" });
    const one = Buffer.from(shares[1].grant_sig, "base64url");
    const was = Buffer.from(grant(SHARE_2, ITEM_2, 1).grant_sig, "base64url");
    assert.equal(one.length, 64);
    assert.equal(one.filter((b, i) => b !== was[i]).length, 1, "one byte");
    await r.mode("forge_grant");
    shares = (await r.send("GET", "/api/sharing/inbox")).json.shares;
    assert.ok(shares.every((/** @type {any} */ s, /** @type {number} */ i) => s.grant_sig !== [grant(SHARE_1, ITEM_1, 1), grant(SHARE_2, ITEM_2, 1)][i].grant_sig));
    await r.mode("swap_seal", { a: SHARE_1, b: SHARE_2 });
    shares = (await r.send("GET", "/api/sharing/inbox")).json.shares;
    assert.equal(shares[0].ik_seal, grant(SHARE_2, ITEM_2, 1).ik_seal);
    assert.equal(shares[1].ik_seal, grant(SHARE_1, ITEM_1, 1).ik_seal);
    assert.equal(shares[0].grant_sig, grant(SHARE_1, ITEM_1, 1).grant_sig);
  });

  it("inject_share_adds_a_made_up_share_and_its_row_to_the_named_session_only", async () => {
    const r = await rig();
    r.up.answers.set("POST /api/sharing/lookup", [200, { account_id: ACC_A, email: "a@example.test", keys: keys(1, 1) }]);
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [grant(SHARE_1, ITEM_1, 1)] }]);
    await r.send("POST", "/api/sharing/lookup", SID_B, { email: "a@example.test" });
    await r.send("GET", "/api/sharing/inbox");
    await r.mode("inject_share", { email: "a@example.test", sid: SID_B });
    const shares = (await r.send("GET", "/api/sharing/inbox")).json.shares;
    assert.equal(shares.length, 2);
    const made = shares[1];
    // The control port names the ids of the share it made up.
    const named = /** @type {any} */ (await call(/** @type {any} */ (r.proxy).servers.control.address().port, "GET", "/mode"));
    assert.deepEqual(JSON.parse(named.body.toString()).injected, { share_id: made.share_id, item_id: made.item_id });
    assert.equal(made.sharer_id, ACC_A);
    assert.equal(made.sharer_vault_id, VAULT_A);
    assert.deepEqual(made.sharer_keys, keys(1, 1), "the sharer's real keys by default");
    assert.notEqual(made.share_id, SHARE_1);
    const got = await r.send("GET", `/api/sharing/rows/${made.share_id}`);
    assert.equal(got.status, 200);
    assert.equal(got.json.share_id, made.share_id);
    assert.equal(got.json.item_id, made.item_id);
    // Another session's inbox is left alone.
    assert.equal((await r.send("GET", "/api/sharing/inbox", SID_A)).json.shares.length, 1);
    await r.mode("inject_share", { email: "a@example.test", keys: "server" });
    const server = (await r.send("GET", "/api/sharing/inbox", SID_A)).json.shares[1];
    assert.notDeepEqual(server.sharer_keys, keys(1, 1));
    assert.ok(selfSigned(server.sharer_keys, ACC_A));
  });

  it("replay_shared_old_hide_share_and_forge_row_reshape_the_row_of_one_share", async () => {
    const r = await rig();
    r.up.answers.set(`GET /api/sharing/rows/${SHARE_1}`, [200, row(SHARE_1, ITEM_1, 1)]);
    await r.send("GET", `/api/sharing/rows/${SHARE_1}`);
    r.up.answers.set(`GET /api/sharing/rows/${SHARE_1}`, [200, row(SHARE_1, ITEM_1, 2)]);
    await r.send("GET", `/api/sharing/rows/${SHARE_1}`);
    r.up.answers.set(`GET /api/sharing/rows/${SHARE_1}`, [200, row(SHARE_1, ITEM_1, 3)]);
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [grant(SHARE_1, ITEM_1, 3), grant(SHARE_2, ITEM_2, 1)] }]);
    await r.mode("replay_shared_old", { share: SHARE_1 });
    assert.deepEqual((await r.send("GET", `/api/sharing/rows/${SHARE_1}`)).json, row(SHARE_1, ITEM_1, 1));
    assert.equal((await r.send("GET", "/api/sharing/inbox")).json.shares[0].rev, 3, "the inbox names the newest");
    await r.mode("forge_row", { share: SHARE_1, field: "ik_commit" });
    const forged = (await r.send("GET", `/api/sharing/rows/${SHARE_1}`)).json;
    assert.notEqual(forged.ik_commit, row(SHARE_1, ITEM_1, 3).ik_commit);
    assert.equal(forged.row_sig, row(SHARE_1, ITEM_1, 3).row_sig);
    await r.mode("forge_row", { share: SHARE_1, field: "stale" });
    const stale = (await r.send("GET", `/api/sharing/rows/${SHARE_1}`)).json;
    assert.deepEqual(stale, { ...row(SHARE_1, ITEM_1, 3), row_sig: row(SHARE_1, ITEM_1, 1).row_sig }, "the newest body with the oldest signature");
    await r.mode("hide_share", { share: SHARE_1 });
    assert.deepEqual((await r.send("GET", "/api/sharing/inbox")).json.shares.map((/** @type {any} */ s) => s.share_id), [SHARE_2]);
    assert.equal((await r.recorded()).reshaped.replay_shared_old, 1, "one row was replayed");
    const hidden = await r.send("GET", `/api/sharing/rows/${SHARE_1}`);
    assert.deepEqual([hidden.status, hidden.json], [404, { error: "not_found" }]);
  });

  it("hide_stop_keeps_a_stopped_share_in_its_recipients_inbox_with_the_row_of_the_stop", async () => {
    const r = await rig();
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [grant(SHARE_1, ITEM_1, 1)] }]);
    r.up.answers.set(`GET /api/sharing/rows/${SHARE_1}`, [200, row(SHARE_1, ITEM_1, 1)]);
    await r.send("GET", "/api/sharing/inbox", SID_B);
    await r.send("GET", `/api/sharing/rows/${SHARE_1}`, SID_B);
    // A stops: a new item key at rev 2. The real server drops the share.
    const stop = { item_id: ITEM_1, stop: [SHARE_1], write: { base_rev: 1, blob: b64(40, 0x77), tag: b64(32, 0x78), idem: id(9) }, ik_commit: b64(32, 0x79), row_sig: b64(64, 0x7a), reseal: [] };
    r.up.answers.set("POST /api/sharing/stop", [200, { rev: 2, seq: 9 }]);
    assert.equal((await r.send("POST", "/api/sharing/stop", SID_A, stop)).status, 200);
    r.up.answers.set("GET /api/sharing/inbox", [200, { shares: [] }]);
    r.up.answers.delete(`GET /api/sharing/rows/${SHARE_1}`);
    await r.mode("hide_stop", { share: SHARE_1 });
    const listed = (await r.send("GET", "/api/sharing/inbox", SID_B)).json.shares;
    assert.deepEqual(listed, [{ ...grant(SHARE_1, ITEM_1, 1), rev: 2 }]);
    assert.deepEqual((await r.send("GET", `/api/sharing/rows/${SHARE_1}`, SID_B)).json, {
      share_id: SHARE_1, item_id: ITEM_1, rev: 2, blob: stop.write.blob, tag: stop.write.tag, ik_commit: stop.ik_commit, row_sig: stop.row_sig,
    });
    assert.deepEqual((await r.send("GET", "/api/sharing/inbox", SID_A)).json.shares, [], "only the recipient who saw it");
  });

  it("rollback_contacts_shows_an_older_book_of_the_same_account_only", async () => {
    const r = await rig();
    // A's book at rev 1 (read), rev 2 (written); B's own book at rev 1.
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 1, blob: b64(300, 1) }]);
    await r.send("GET", "/api/sharing/contacts", SID_A);
    r.up.answers.set("PUT /api/sharing/contacts", [200, { rev: 2 }]);
    await r.send("PUT", "/api/sharing/contacts", SID_A, { base_rev: 1, blob: b64(300, 2) });
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 1, blob: b64(300, 9) }]);
    await r.send("GET", "/api/sharing/contacts", SID_B);
    await r.mode("rollback_contacts");
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 2, blob: b64(300, 2) }]);
    assert.deepEqual((await r.send("GET", "/api/sharing/contacts", SID_A)).json, { rev: 1, blob: b64(300, 1) });
    // B's book has no older revision: the lie cannot be told, and the answer says so loudly (never the real book as if lied).
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 1, blob: b64(300, 9) }]);
    const none = await r.send("GET", "/api/sharing/contacts", SID_B);
    assert.deepEqual([none.status, none.json], [502, { error: "evil_no_older_book" }]);
    assert.equal((await r.recorded()).unserved.rollback_contacts, 1);
    // A renewed token (another who) that reads A's current book is still A.
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 2, blob: b64(300, 2) }]);
    assert.deepEqual((await r.send("GET", "/api/sharing/contacts", "session-a-renewed-0000")).json, { rev: 1, blob: b64(300, 1) });
    // The control port counts the answers the lie was told in.
    assert.equal((await r.recorded()).reshaped.rollback_contacts, 2);
    // With `rev`, a book at or below that revision is left as it is (nothing older to show), and nothing is counted.
    await r.mode("rollback_contacts", { rev: 2 });
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 2, blob: b64(300, 2) }]);
    assert.deepEqual((await r.send("GET", "/api/sharing/contacts", SID_A)).json, { rev: 2, blob: b64(300, 2) });
    assert.equal((await r.recorded()).reshaped.rollback_contacts, 2);
    assert.equal((await r.recorded()).unserved.rollback_contacts, 1);
    // With `sid`, only that session is lied to: another one gets the real book, and nothing is counted for it.
    await r.mode("rollback_contacts", { sid: "session-a-renewed-0000" });
    r.up.answers.set("GET /api/sharing/contacts", [200, { rev: 1, blob: b64(300, 9) }]);
    assert.deepEqual((await r.send("GET", "/api/sharing/contacts", SID_B)).json, { rev: 1, blob: b64(300, 9) });
    assert.equal((await r.recorded()).unserved.rollback_contacts, 1);
  });

  it("hide_own_keys_answers_404_to_one_session_and_key_writes_are_counted", async () => {
    const r = await rig();
    r.up.answers.set("GET /api/sharing/keys/self", [200, { ...keys(1, 1), keys_wrap: b64(104, 3), vk_epoch: 1 }]);
    r.up.answers.set("PUT /api/sharing/keys/self", [409, { error: "conflict" }]);
    await r.mode("hide_own_keys", { sid: SID_B });
    assert.equal((await r.send("GET", "/api/sharing/keys/self", SID_B)).status, 404);
    assert.equal((await r.send("GET", "/api/sharing/keys/self", SID_A)).status, 200);
    assert.equal((await r.recorded()).sharing.key_writes, 0);
    // An attempt counts whatever the server answers (here a 409).
    await r.send("PUT", "/api/sharing/keys/self", SID_A, { ...keys(1, 1), keys_wrap: b64(104, 3), vk_epoch: 1 });
    assert.equal((await r.recorded()).sharing.key_writes, 1);
    assert.deepEqual((await r.recorded()).reshaped, { hide_own_keys: 1 });
  });

  it("hide_rekey_due_clears_the_mark_in_the_outgoing_list_only_when_there_is_one", async () => {
    const r = await rig();
    const item = (/** @type {string} */ id, /** @type {boolean} */ due) => ({ item_id: id, signed_rev: 2, ik_commit: b64(32, 1), rekey_due: due });
    r.up.answers.set("GET /api/sharing/outgoing", [200, { shares: [], items: [item(ITEM_1, true), item(ITEM_2, false)] }]);
    await r.mode("hide_rekey_due", {});
    const got = (await r.send("GET", "/api/sharing/outgoing", SID_A)).json;
    assert.deepEqual(got.items.map((/** @type {any} */ i) => [i.item_id, i.rekey_due]), [[ITEM_1, false], [ITEM_2, false]]);
    assert.equal((await r.recorded()).reshaped.hide_rekey_due, 1);
    // Nothing marked: the answer stays as it is, and nothing is counted.
    r.up.answers.set("GET /api/sharing/outgoing", [200, { shares: [], items: [item(ITEM_1, false)] }]);
    assert.equal((await r.send("GET", "/api/sharing/outgoing", SID_A)).json.items[0].rekey_due, false);
    assert.equal((await r.recorded()).reshaped.hide_rekey_due, 1);
  });

  it("sharing_modes_leave_the_sync_routes_alone_and_count_nothing_there", async () => {
    const r = await rig();
    const feed = '{"changes":[{"id":"' + ITEM_1 + '","rev":1,"seq":1,"deleted":false,"blob":"AA","tag":"BB"}],"latest_seq":1,"vk_epoch":1,"restore_epoch":0,"restore_seq":0,"has_more":false}';
    r.up.answers.set("GET /api/sync/changes?since=0", [200, feed]);
    const params = /** @type {Record<string, object>} */ ({
      swap_user_keys: { email: "a@example.test" }, older_user_keys: { email: "a@example.test" }, forge_grant: {}, swap_seal: { a: SHARE_1, b: SHARE_2 },
      inject_share: { email: "a@example.test" }, replay_shared_old: { share: SHARE_1 }, hide_share: { share: SHARE_1 }, hide_stop: { share: SHARE_1 },
      forge_row: { share: SHARE_1 }, rollback_contacts: {}, hide_own_keys: { sid: SID_B }, hide_rekey_due: {},
    });
    for (const [mode, p] of Object.entries(params)) {
      await r.mode(mode, p);
      const got = /** @type {any} */ (await call(/** @type {any} */ (r.proxy).servers.vault.address().port, "GET", "/api/sync/changes?since=0", { headers: cookie(SID_B) }));
      assert.equal(got.body.toString(), feed, mode);
    }
    assert.deepEqual((await r.recorded()).reshaped, {});
  });

  it("the_shares_made_are_listed_on_the_control_port", async () => {
    const r = await rig();
    r.up.answers.set("POST /api/sharing/shares", [201, { share_id: SHARE_1 }]);
    await r.send("POST", "/api/sharing/shares", SID_A, { share_id: SHARE_1, item_id: ITEM_1, recipient_id: ACC_B, key_generation: 1, ik_seal: b64(80, 1), grant_sig: b64(64, 1), rev: 1, ik_commit: b64(32, 1), row_sig: b64(64, 1) });
    const made = (await r.recorded()).sharing.shares_made;
    assert.deepEqual(made.map((/** @type {any} */ m) => [m.share_id, m.item_id, m.recipient_id]), [[SHARE_1, ITEM_1, ACC_B]]);
  });

  it("the_honest_mode_passes_sharing_answers_and_other_sharing_routes_byte_for_byte", async () => {
    const r = await rig();
    const odd = ' { "shares" : [ ] }\n';
    r.up.answers.set("GET /api/sharing/inbox", [200, odd]);
    r.up.answers.set("GET /api/sharing/other", [200, '{"x" :1}']);
    assert.equal((await call(/** @type {any} */ (r.proxy).servers.vault.address().port, "GET", "/api/sharing/inbox", { headers: cookie(SID_B) }).then((/** @type {any} */ x) => x.body.toString())), odd);
    // Every sharing mode leaves a route it does not name alone.
    for (const [mode, params] of /** @type {[string, object][]} */ ([["forge_grant", {}], ["hide_share", { share: SHARE_1 }], ["rollback_contacts", {}], ["swap_user_keys", { email: "a@example.test" }]])) {
      await r.mode(mode, params);
      const other = /** @type {any} */ (await call(/** @type {any} */ (r.proxy).servers.vault.address().port, "GET", "/api/sharing/other", { headers: cookie(SID_B) }));
      assert.equal(other.body.toString(), '{"x" :1}', mode);
    }
  });

  it("sharing_modes_and_bad_parameters_are_refused_or_named", () => {
    for (const name of ["swap_user_keys", "older_user_keys", "forge_grant", "swap_seal", "inject_share", "replay_shared_old", "hide_share", "hide_stop", "forge_row", "rollback_contacts", "hide_own_keys", "hide_rekey_due"]) {
      assert.ok(MODE_NAMES.includes(name), name);
    }
    for (const bad of [
      { mode: "swap_user_keys" },
      { mode: "swap_user_keys", email: "nope" },
      { mode: "swap_user_keys", email: "a@example.test", bump: -1 },
      { mode: "swap_user_keys", email: "a@example.test", other: 1 },
      { mode: "forge_grant", share: "xyz" },
      { mode: "swap_seal", a: SHARE_1, b: SHARE_1 },
      { mode: "inject_share", email: "a@example.test", keys: "mine" },
      { mode: "inject_share", email: "a@example.test", sid: "short" },
      { mode: "replay_shared_old" },
      { mode: "hide_stop", share: id(0xab51).toUpperCase() },
      { mode: "forge_row", share: SHARE_1, field: "blob" },
      { mode: "rollback_contacts", rev: 0 },
      { mode: "rollback_contacts", sid: "short" },
      { mode: "hide_own_keys" },
      { mode: "hide_rekey_due", share: SHARE_1 },
    ]) {
      assert.throws(() => parseMode(bad), ModeError, JSON.stringify(bad));
    }
    assert.deepEqual(parseMode({ mode: "swap_user_keys", email: "a@example.test" }).params, { email: "a@example.test", bump: 0 });
    assert.deepEqual(parseMode({ mode: "forge_row", share: SHARE_1 }).params, { share: SHARE_1, field: "row_sig" });
  });
});
