// The account's user keys for sharing (spec Fase 1 § 4.5, "When they are made", "Rotation"; § 4.6
// `user-keys.put`). The web vault and the browser extension share this file (extension/shared.json): it takes
// the API client and the crypto client from outside and assumes no cookie.
//
// After every unlock the client calls `ensureUserKeys`:
//
//   GET /api/sharing/keys/self          the keys the server holds, or 404
//   vault.user_keys_action(shown)       the device's pin decides: open them, make the first ones, or rotate
//                                       forward after an accepted restore. A 404 or older keys inside the
//                                       pin's restore epoch are `user_keys_older`: an attack or a denial, so
//                                       nothing is made (never new keys over a suspicious 404)
//   open:    vault.user_keys_open(shown)                  -> the own code
//   create:  vault.user_keys_new(shown), signed PUT       -> 201/200: vault.user_keys_commit() -> the own code
//                                                        -> 409: another tab or device was first: read the
//                                                           keys again, open and pin them (made once)
//
// The device's sharing record holds the pin: it must be open (`sharing_record_open`) before, and `record.save()`
// stores it sealed after every change. Nothing here is a secret: the upload holds public keys, a signature and
// the seeds sealed under VK; the proof and the nonce are public.
//
// The keys the server showed last are kept on the device (the meta record of the store `shared`, when the env has
// `store` and `scope`), so that after an unlock without a network the keys open from that copy, and the shares the
// device keeps open with them. A copy is only ever opened (the pin checks it as it checks the server's answer);
// nothing is made or rotated from it.
//
// `openUserKeys` is the read-only path (the browser extension, which makes no keys yet): it opens the keys the
// server holds (or the kept copy offline) and makes nothing; an account without keys this device may open is
// `no_sharing_keys`.
import { ApiError } from "../api.mjs";
import { b64u } from "../b64.mjs";
import { shared } from "../store/shared.mjs";
import { encodeWireBytes, NONCE_LEN, PROOF_LEN } from "../wire.mjs";

/** The path of the own keys. */
export const KEYS_SELF_PATH = "/api/sharing/keys/self";

/** The signed operation that uploads the keys. */
export const USER_KEYS_OP = "user-keys.put";

/**
 * What a flow of sharing is given: the API client (session-bound in the web vault, the device's tokens in the
 * extension) and the crypto client. `record.save()` stores the device's sharing record after a change; `store` and `scope`
 * (the store service and the account), when given, keep the keys the server showed on the device.
 * @typedef {{
 *   api: any, client: any, record?: { save(): Promise<void> },
 *   store?: { open(): Promise<any> }, scope?: import("../store/shared.mjs").SharedScope,
 * }} SharingEnv
 */

/** The bytes of the own keys as the binding takes them, from the wire. @param {Record<string, any>} wire */
export function ownKeysOf(wire) {
  return {
    key_generation: wire.key_generation,
    sign_public: b64u.decode(wire.sign_public),
    seal_public: b64u.decode(wire.seal_public),
    self_sig: b64u.decode(wire.self_sig),
    keys_wrap: b64u.decode(wire.keys_wrap),
    vk_epoch: wire.vk_epoch,
  };
}

/** The wire form of an upload the binding made. @param {Record<string, any>} up */
function uploadWire(up) {
  return {
    key_generation: up.key_generation,
    sign_public: b64u.encode(up.sign_public),
    seal_public: b64u.encode(up.seal_public),
    self_sig: b64u.encode(up.self_sig),
    keys_wrap: b64u.encode(up.keys_wrap),
    vk_epoch: up.vk_epoch,
  };
}

/**
 * The own keys the server holds (`GET /api/sharing/keys/self`), in the wire form, or null for `404`. It makes
 * nothing.
 * @param {{ api: any }} env
 * @returns {Promise<Record<string, any> | null>}
 */
export async function readUserKeys({ api }) {
  try {
    return await api.get(KEYS_SELF_PATH, { shape: "user_keys_self_res" });
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null;
    throw error;
  }
}

/**
 * Keeps the keys the server showed on the device (the meta record of the store `shared`), when the env has a store.
 * @param {{ store?: { open(): Promise<any> }, scope?: import("../store/shared.mjs").SharedScope }} env
 * @param {Record<string, any>} wire
 */
async function keepKeys(env, wire) {
  if (!env.store || !env.scope) return;
  // In one transaction with its read: the feed's writes of the meta record (floors, the book) are never lost to it.
  await shared.setOwnKeys(await env.store.open(), env.scope, wire);
}

/**
 * The own keys as the server shows them, or the copy the device kept when the server cannot be reached (`offline`).
 * Null for `404`. Nothing is kept here: the copy is replaced only once the pin has taken an answer (`opened`).
 * @param {{ api: any, store?: { open(): Promise<any> }, scope?: import("../store/shared.mjs").SharedScope }} env
 * @returns {Promise<{ shown: Record<string, any> | null, offline: boolean }>}
 */
async function shownKeys(env) {
  try {
    return { shown: await readUserKeys(env), offline: false };
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 0 || !env.store || !env.scope) throw error;
    const scope = env.scope;
    const kept = await env.store.open().then((db) => shared.meta(db, scope)).then((meta) => meta.ownKeys ?? null, () => null);
    if (kept === null) throw error;
    return { shown: kept, offline: true };
  }
}

/**
 * The answer of an opening: the own code, whether the keys came from the kept copy (`offline`: the server was not asked,
 * so the caller reads them again once it answers, and re-keys nothing with them meanwhile) and their generation.
 * @typedef {{ code: string, offline: boolean, keyGeneration: number }} OpenedKeys
 */

/**
 * Opens keys the pin accepted (`user_keys_open`), stores the record, and keeps a server's answer as the device's copy (only
 * now, so a set the pin refuses never replaces the last good copy; keeping it is a convenience and may fail).
 * @param {SharingEnv} env @param {Record<string, any>} shown the wire form @param {boolean} offline it is the kept copy
 * @returns {Promise<OpenedKeys>}
 */
async function opened(env, shown, offline) {
  const done = await env.client.vault.user_keys_open(ownKeysOf(shown));
  await env.record?.save();
  if (!offline) await keepKeys(env, shown).catch(() => {});
  return { code: done.code, offline, keyGeneration: shown.key_generation };
}

/**
 * Uploads keys the binding made, with the `sk_a` proof `user-keys.put` over the exact bytes.
 * @param {{ api: any, client: any }} env
 * @param {Record<string, any>} up
 */
async function putKeys({ api, client }, up) {
  const bytes = encodeWireBytes("user_keys_put_req", uploadWire(up));
  const challenge = await api.post("/api/auth/challenge", undefined, { shape: "challenge_res" });
  const nonce = b64u.decode(challenge.nonce);
  if (nonce.length !== NONCE_LEN) throw new ApiError(200, "bad_response");
  const proof = await client.vault.auth_sign(USER_KEYS_OP, nonce.slice(), bytes.slice());
  if (!(proof instanceof Uint8Array) || proof.length !== PROOF_LEN) throw new ApiError(200, "bad_response");
  await api.sendSigned("PUT", KEYS_SELF_PATH, bytes, { nonce, proof }, { empty: true });
}

/**
 * Uploads `up` and pins it once the server took it; a `409` (another tab or device was first) reads the keys
 * the server holds now and opens and pins those. Answers the own code.
 * @param {SharingEnv} env
 * @param {Record<string, any>} up
 * @returns {Promise<OpenedKeys>}
 */
async function upload(env, up) {
  const { client } = env;
  try {
    await putKeys(env, up);
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 409) throw error;
    const winner = await readUserKeys(env);
    if (winner === null) throw error; // the server took none and says another did: say so, make nothing more
    return opened(env, winner, false);
  }
  const committed = await client.vault.user_keys_commit();
  await env.record?.save();
  await keepKeys(env, uploadWire(up)).catch(() => {});
  return { code: committed.code, offline: false, keyGeneration: up.key_generation };
}

/**
 * Makes sure the account has user keys and the device holds them open: after every unlock. Answers the own
 * sharing code. Rejects with the binding's `user_keys_older` when the server shows older or other keys than
 * this device pinned, or none inside the pin's restore epoch: warn, and make nothing.
 * @param {SharingEnv} env
 * @returns {Promise<OpenedKeys>}
 */
export async function ensureUserKeys(env) {
  const { client } = env;
  const { shown, offline } = await shownKeys(env);
  const own = shown === null ? null : ownKeysOf(shown);
  const { action } = await client.vault.user_keys_action(own);
  if (action === "open" && shown !== null) return opened(env, shown, offline);
  // Nothing is made from a kept copy: that waits for the server.
  if (offline) throw new ApiError(0, "network");
  return upload(env, await client.vault.user_keys_new(own));
}

/**
 * Opens the user keys the server holds (or, without a network, the copy this device kept), and makes nothing: the
 * read-only path of a client that does not make keys. Answers the own sharing code. Rejects with `no_sharing_keys`
 * when the account has no keys this device may open (none yet, or the device's pin asks for new ones after an
 * accepted restore), and with the binding's `user_keys_older` when the pin refuses what the server shows.
 * @param {SharingEnv} env
 * @returns {Promise<OpenedKeys>}
 */
export async function openUserKeys(env) {
  const { client } = env;
  const { shown, offline } = await shownKeys(env);
  const own = shown === null ? null : ownKeysOf(shown);
  const { action } = await client.vault.user_keys_action(own);
  if (action !== "open" || shown === null) throw Object.assign(new Error("no_sharing_keys"), { code: "no_sharing_keys" });
  return opened(env, shown, offline);
}

/**
 * "Replace my sharing keys": new keys at the next generation, uploaded and pinned. The caller re-keys every item
 * it shares afterwards (`maintainShares` with `rekeyAll`), so every grant and row is signed with the new key.
 * @param {SharingEnv} env
 * @returns {Promise<OpenedKeys>}
 */
export async function rotateUserKeys(env) {
  return upload(env, await env.client.vault.user_keys_rotate());
}
