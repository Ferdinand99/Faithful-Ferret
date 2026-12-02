// The sharer's side of sharing (spec Fase 1 § 4.4 "Re-key", "The sharer signs every shared row"; § 8.9 "Making a
// share", "Writes of the sharer", "Stopping a share, and re-keying", "Pause and resume"). Shared with the browser
// extension (extension/shared.json): every flow takes the API client from outside and assumes no cookie.
//
// The sync engine is never handed to these flows. They get a guard over it instead:
//
//   guard.pending(itemId)  whether the item has a change waiting in the outbox, a refused change or a conflict
//   guard.open(itemId)     the engine's reading open: `{ handle, view, close() }` of the item's current row
//   guard.syncNow()        the engine reads the feed (after a write these flows made outside the outbox)
//
// A stop, a resume and a re-key are one request each (`POST /api/sharing/stop`, `.../resume`), which writes the
// item under a new item key outside the outbox; so they are refused with `sync_pending` while the item has a
// change waiting on this device ("Sync first"), or the old item key could come back with it. They are online
// only, and a stop never waits for anyone: a remaining recipient whose key changed, or who is no longer
// confirmed, cannot be sealed to again, so her share ends in the same request and the answer names it (`ended`).
//
// Only the user's own shares are ever sealed to: each share is recorded in the contact book (sealed under a key of the
// vault, which every device of the user reads) before it is made, and a stop takes it out of the book before the stop is
// sent. A re-key seals the new item key only to shares the book holds; a share the server lists that the book does not hold
// is never sealed to, is ended in the same request, and is named (`unknown`), so a server cannot have the client seal an item
// key to an account the user did not choose.
//
// `maintainShares` is what a client of the sharer does at each sync with the outgoing list: it signs a newer row
// that is under the item key of the last signature, and re-keys instead where a row is under another item key,
// the server marks the item `rekey_due`, a share of the item is paused (the first write after a restore), the
// item came back after its shares ended (a resurrection), the user's keys were rotated, or a restore was accepted
// (every live item of the device's sharing record, once per restore epoch). A tombstone is never re-keyed.
import { ApiError } from "../api.mjs";
import { b64u, hex16 } from "../b64.mjs";
import { bookTurn, loadContacts, publicOf, putBook } from "./contacts.mjs";
import { shared } from "../store/shared.mjs";
import { encodeWire } from "../wire.mjs";

export const OUTGOING_PATH = "/api/sharing/outgoing";
export const SHARES_PATH = "/api/sharing/shares";
export const STOP_PATH = "/api/sharing/stop";
export const ROW_SIG_PATH = "/api/sharing/row-sig";
/** @param {string} shareId */
export const resumePath = (shareId) => `/api/sharing/shares/${shareId}/resume`;

/** An error of these flows: `code` is a word for the caller to switch on. */
export class ShareError extends Error {
  /** @param {string} code @param {{ ended?: string[] }} [detail] */
  constructor(code, detail = {}) {
    super(code);
    this.name = "ShareError";
    /** @type {string} */
    this.code = code;
    /** The shares that ended too, or would have to (their recipient's key changed). @type {string[]} */
    this.ended = detail.ended ?? [];
  }
}

/** The most people one item is shared with. */
const MAX_RECIPIENTS = 10;

/** The contact book changed on the server between the read and the upload: read again and make the change once more. */
const BOOK_CHANGED = "book_changed";

/** The refusals of a signature the server checks under the account's current keys: another device rotated them. */
const KEYS_MOVED = Object.freeze(["grant_invalid", "row_sig_invalid"]);

/**
 * @typedef {{ pending(itemId: string): boolean, open(itemId: string): Promise<{ handle: number, view?: any, close(): Promise<void> }>, syncNow(): unknown }} Guard
 * @typedef {{
 *   api: any, client: any, store: { open(): Promise<any> }, scope: import("../store/shared.mjs").SharedScope, guard?: Guard,
 *   record?: { save(): Promise<void>, reload?: () => Promise<void> },
 *   keysAgain?: () => Promise<void>, noteUnknown?: (shares: OutgoingShare[]) => void,
 * }} ShareEnv `keysAgain` reads the user keys again from the server (another device may have rotated them); `noteUnknown`
 *   is told of shares the server listed that the user never made (they are ended, and named on the Sharing page)
 */

/**
 * Runs a write of sharing, and once more after the user keys are read again when the server refuses a signature under the
 * account's current keys (`422 grant_invalid` / `row_sig_invalid`: another device rotated them).
 * @template T
 * @param {ShareEnv} env @param {() => Promise<T>} fn
 * @returns {Promise<T>}
 */
async function withCurrentKeys(env, fn) {
  try {
    return await fn();
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 422 || !KEYS_MOVED.includes(error.code) || !env.keysAgain) throw error;
    await env.keysAgain();
    return fn();
  }
}

/** 16 random bytes as hex: a share id, an idempotency key. */
const randomHex = () => hex16.encode(crypto.getRandomValues(new Uint8Array(16)));

/** @param {unknown} error */
const codeOf = (error) => /** @type {any} */ (error)?.code ?? "internal";

/** @param {{ api: any }} env */
const readOutgoing = ({ api }) => api.get(OUTGOING_PATH, { shape: "outgoing_res" });

/**
 * @typedef {{
 *   shareId: string, itemId: string, paused: boolean, createdAt: number,
 *   recipient: { accountId: string, email: string, keyGeneration: number, keys?: Record<string, any> },
 * }} OutgoingShare `recipient.keyGeneration` is the generation the share is sealed to; `recipient.keys` the public keys the
 *   server shows for her now (wire form), when it gave them
 */

/** The shares of an outgoing list, one entry per item and person. @param {any} out @returns {OutgoingShare[]} */
const sharesOf = (out) => out.shares.map((/** @type {any} */ s) => ({
  shareId: s.share_id,
  itemId: s.item_id,
  recipient: {
    accountId: s.recipient_id, email: s.recipient_email, keyGeneration: s.key_generation,
    ...(s.recipient_keys ? { keys: s.recipient_keys } : {}),
  },
  paused: s.paused,
  createdAt: s.created_at,
}));

/**
 * The user's shares: one entry per item and person.
 * @param {{ api: any }} env
 * @returns {Promise<OutgoingShare[]>}
 */
export async function outgoingShares(env) {
  return sharesOf(await readOutgoing(env));
}

/** The shares that stay, as the binding takes them. @param {any[]} shares */
const remainingOf = (shares) => shares.map((s) => ({ share_id: hex16.decode(s.share_id), recipient: publicOf(s.recipient_id, s.recipient_keys) }));

/** Ids (hex) as the binding takes a list of them: 16 bytes each, one after the other. @param {string[]} ids */
function idsOf(ids) {
  const out = new Uint8Array(16 * ids.length);
  ids.forEach((id, n) => out.set(hex16.decode(id), 16 * n));
  return out;
}

/** @param {Uint8Array[]} ids */
const hexes = (ids) => ids.map((id) => hex16.encode(id));

/** The shares of an outgoing list (wire form) among `ids`, as `outgoingShares` gives them. @param {any} out @param {string[]} ids */
const namedOf = (out, ids) => sharesOf({ shares: out.shares.filter((/** @type {any} */ s) => ids.includes(s.share_id)) });

/**
 * The body of a stop, a re-key or a resume from what `rekey_item` made.
 * @param {string} itemId @param {any} made @param {string[] | null} stop null for a resume (no `stop` list)
 */
function rekeyBody(itemId, made, stop) {
  /** @type {Record<string, any>} */
  const body = { item_id: itemId };
  if (stop !== null) body.stop = stop;
  body.write = { base_rev: made.item.rev - 1, blob: b64u.encode(made.item.envelope), tag: b64u.encode(made.item.tag), idem: randomHex() };
  body.ik_commit = b64u.encode(made.ik_commit);
  body.row_sig = b64u.encode(made.row_sig);
  body.reseal = made.reseal.map((/** @type {any} */ g) => ({
    share_id: hex16.encode(g.share_id), key_generation: g.key_generation, ik_seal: b64u.encode(g.ik_seal), grant_sig: b64u.encode(g.grant_sig),
  }));
  return body;
}

/**
 * Reads the newest contact book before a re-key, a stop or a resume. A book that cannot be read stops the step (it is tried
 * again later): an older open book could end a share another device of the user just made, and a stop is never made without
 * the book (the stopped share must leave it). Without a network the step fails as offline.
 * @param {ShareEnv} env
 */
async function newestBook(env) {
  try {
    await loadContacts(env);
  } catch (error) {
    if (error instanceof ApiError && (error.status === 0 || error.status === 429)) throw error;
    throw new ShareError("contacts_unreadable");
  }
}

/**
 * Gives the open item a new item key and sends it in one request: the shares in `stop` end, every other active share of the
 * item that the contact book holds as the user's own, with a grant for the item's current key, is sealed again, and a paused
 * one stays as it is. A remaining recipient who cannot be sealed to ends too (`ended`), and so does a share the book does not
 * hold with a grant for that key (`unknown`: the user never made it, or a stop on another device ended it). The book without
 * exactly the shares that end goes up first, so a share that ends here is never sealed to again, whatever the server lists
 * later; an entry the outgoing list did not show (a share another device made meanwhile) stays. A book that changed on the
 * server meanwhile is read again and the re-key is refused with `book_changed` (the open item holds a row the server never
 * got: open it again). The item key the grants must be for is the one of the item's last signed row as the outgoing list
 * gives it (every grant is made with a signed row): a row under a fresh key ("Keep mine", a restore from the trash, an older
 * client's version from before a stop) keeps the shares of the signed key and never takes those of its own. An item the
 * list has no signed row for takes the row's key.
 * @param {ShareEnv} env @param {number} handle @param {string} itemId @param {any} out the outgoing list
 * @param {string[]} stop @param {boolean} afterRestore
 * @returns {Promise<{ ended: string[], unknown: string[] }>}
 */
async function rekeyOpen(env, handle, itemId, out, stop, afterRestore) {
  const { api, client } = env;
  const signed = out.items.find((/** @type {any} */ i) => i.item_id === itemId)?.ik_commit;
  const signedCommit = typeof signed === "string" ? b64u.decode(signed) : null;
  const ofItem = out.shares.filter((/** @type {any} */ s) => s.item_id === itemId && !stop.includes(s.share_id));
  const active = ofItem.filter((/** @type {any} */ s) => !s.paused);
  await newestBook(env);
  const made = await bookTurn(env, async () => {
    let m;
    try {
      m = await client.vault.rekey_item(handle, remainingOf(active), afterRestore, idsOf(stop), signedCommit, null);
    } catch (error) {
      // The record takes the re-key after a restore once per restore epoch: a second one is an ordinary re-key.
      if (!afterRestore || codeOf(error) !== "invalid_state") throw error;
      m = await client.vault.rekey_item(handle, remainingOf(active), false, idsOf(stop), signedCommit, null);
    }
    if (m.book && !(await putBook(env, m.book))) return null;
    return m;
  });
  if (made === null) {
    await loadContacts(env);
    throw new ShareError(BOOK_CHANGED);
  }
  const ended = hexes(made.ended);
  const unknown = hexes(made.unknown ?? []);
  if (unknown.length > 0) env.noteUnknown?.(namedOf(out, unknown));
  await api.post(STOP_PATH, encodeWire("stop_req", rekeyBody(itemId, made, [...stop, ...ended, ...unknown])), { shape: "stop_res" });
  return { ended, unknown };
}

/** @param {ShareEnv} env @returns {Guard} */
function guardOf(env) {
  if (!env.guard) throw new TypeError("a write of sharing needs the guard over the engine");
  return env.guard;
}

/**
 * Shares the open own item `handle` (of `itemId`) with a confirmed contact. `recipient` is the account and the keys
 * the server shows for her (`lookupContact`). An item with a paused share, or one the server marks `rekey_due`, is
 * re-keyed first, so a new share never gets an item key a restore brought back; so is a row under another item key than
 * the item's last signature (a version from before a stop). The share is recorded in the contact book first (the book goes
 * up), then made. Online only.
 * @param {ShareEnv} env
 * @param {number} handle
 * @param {string} itemId
 * @param {{ accountId: string, keys: Record<string, any> }} recipient
 * @returns {Promise<{ shareId: string }>}
 */
export function shareItem(env, handle, itemId, recipient) {
  return withCurrentKeys(env, () => shareOnce(env, handle, itemId, recipient));
}

/** @param {ShareEnv} env @param {number} handle @param {string} itemId @param {{ accountId: string, keys: Record<string, any> }} recipient */
async function shareOnce(env, handle, itemId, recipient) {
  const { api, client } = env;
  const out = await readOutgoing(env);
  const paused = out.shares.some((/** @type {any} */ s) => s.item_id === itemId && s.paused);
  const listed = out.items.find((/** @type {any} */ i) => i.item_id === itemId);
  let rekeyed = false;
  const rekeyFirst = async () => {
    const guard = guardOf(env);
    if (guard.pending(itemId)) throw new ShareError("sync_pending");
    await rekeyOpen(env, handle, itemId, out, [], false); // the handle holds the new row from here on
    rekeyed = true;
  };
  if (paused || listed?.rekey_due === true) await rekeyFirst();
  const shareId = randomHex();
  const pub = publicOf(recipient.accountId, recipient.keys);
  for (let tries = 0; ; tries += 1) {
    const made = await bookTurn(env, async () => {
      /** @type {any} */
      let m;
      try {
        m = await client.vault.share_seal(handle, pub, hex16.decode(shareId), listed ? b64u.decode(listed.ik_commit) : null);
      } catch (error) {
        if (codeOf(error) === "shared_row_invalid" && !rekeyed) return "rekey";
        throw error;
      }
      // The device's sharing record must still fit its sealed form (about 900 items): a share it cannot keep is not made, and
      // the record goes back to what was stored before the seal noted the item.
      try {
        await client.vault.sharing_record_seal();
      } catch (error) {
        await client.vault.contacts_rollback();
        if (codeOf(error) !== "too_large") throw error;
        await env.record?.reload?.();
        throw new ShareError("record_full");
      }
      return !m.book || (await putBook(env, m.book)) ? m : null;
    });
    if (made === "rekey") {
      // A row under another item key than the last signature's (an older client's "Keep mine" with a version from before a
      // stop): it gets a new key before anyone gets it.
      await rekeyFirst();
      continue;
    }
    if (made === null) {
      if (tries >= 2) throw new ApiError(409, "shares_changed");
      await loadContacts(env);
      continue;
    }
    const body = {
      share_id: shareId, item_id: itemId, recipient_id: recipient.accountId,
      key_generation: recipient.keys.key_generation, ik_seal: b64u.encode(made.ik_seal), grant_sig: b64u.encode(made.grant_sig),
      rev: made.rev, ik_commit: b64u.encode(made.ik_commit), row_sig: b64u.encode(made.row_sig),
    };
    await api.post(SHARES_PATH, encodeWire("share_create_req", body), { shape: "share_create_res" });
    await env.record?.save();
    if (rekeyed) void env.guard?.syncNow();
    return { shareId };
  }
}

/**
 * "Stop sharing": the shares `shareIds` of the item end, the item gets a new item key, and every other active share
 * of it is sealed again. Refused with `sync_pending` while the item has a change waiting on this device. Answers
 * the shares that ended as well (their recipient's key changed): name them in the dialog; `unknown` are shares the server
 * listed that the user never made (ended too, and named on the Sharing page through `noteUnknown`).
 * @param {ShareEnv} env
 * @param {string} itemId
 * @param {string[]} shareIds
 * @returns {Promise<{ ended: string[], unknown: string[] }>}
 */
export function stopSharing(env, itemId, shareIds) {
  return withCurrentKeys(env, () => stopOnce(env, itemId, shareIds));
}

/** @param {ShareEnv} env @param {string} itemId @param {string[]} shareIds @returns {Promise<{ ended: string[], unknown: string[] }>} */
async function stopOnce(env, itemId, shareIds) {
  const guard = guardOf(env);
  for (let tries = 0; ; tries += 1) {
    if (guard.pending(itemId)) throw new ShareError("sync_pending");
    const out = await readOutgoing(env);
    const ofItem = new Set(out.shares.filter((/** @type {any} */ s) => s.item_id === itemId).map((/** @type {any} */ s) => s.share_id));
    if (shareIds.some((id) => !ofItem.has(id)) || new Set(shareIds).size !== shareIds.length) throw new ShareError("not_found");
    const opened = await guard.open(itemId);
    /** @type {{ ended: string[], unknown: string[] }} */
    let done;
    try {
      done = await rekeyOpen(env, opened.handle, itemId, out, [...shareIds], false);
    } catch (error) {
      if (codeOf(error) !== BOOK_CHANGED) throw error;
      if (tries >= 2) throw new ApiError(409, "shares_changed");
      continue;
    } finally {
      await opened.close();
    }
    await env.record?.save();
    void guard.syncNow();
    return done;
  }
}

/**
 * "Continue sharing" after a restore: the paused share comes back with a re-key of the item, which seals the new
 * item key to it and to every other active share. A resumed recipient whose key changed cannot be sealed to
 * (`key_changed`), nor a share the contact book does not hold as the user's own (`not_found`); another share that cannot
 * be sealed to is stopped first, and named in `ended`.
 * @param {ShareEnv} env
 * @param {string} shareId
 * @returns {Promise<{ ended: string[] }>}
 */
export function resumeShare(env, shareId) {
  return withCurrentKeys(env, () => resumeOnce(env, shareId));
}

/** @param {ShareEnv} env @param {string} shareId @returns {Promise<{ ended: string[] }>} */
async function resumeOnce(env, shareId) {
  const { api, client } = env;
  const guard = guardOf(env);
  let out = await readOutgoing(env);
  const share = out.shares.find((/** @type {any} */ s) => s.share_id === shareId);
  if (!share || !share.paused) throw new ShareError("not_found");
  const itemId = share.item_id;
  if (guard.pending(itemId)) throw new ShareError("sync_pending");
  /** @type {string[]} */
  let ended = [];
  for (let tries = 0; tries < 3; tries += 1) {
    const ofItem = out.shares.filter((/** @type {any} */ s) => s.item_id === itemId);
    const keep = ofItem.filter((/** @type {any} */ s) => !s.paused || s.share_id === shareId);
    await newestBook(env); // the newest book first, as for a stop
    const opened = await guard.open(itemId);
    /** @type {string[]} */
    let cannot = [];
    try {
      const step = await bookTurn(env, async () => {
        // The user's explicit "Continue sharing": the resumed share's grant may be for the key from before the restore.
        const made = await client.vault.rekey_item(opened.handle, remainingOf(keep), false, idsOf([]), null, hex16.decode(shareId));
        const unknown = hexes(made.unknown ?? []);
        if (unknown.includes(shareId)) throw new ShareError("not_found");
        if (unknown.length > 0) env.noteUnknown?.(namedOf(out, unknown));
        const refused = [...hexes(made.ended), ...unknown];
        if (refused.includes(shareId)) throw new ShareError("key_changed", { ended: [shareId] });
        if (refused.length > 0) return { made, refused };
        if (made.book && !(await putBook(env, made.book))) return null;
        return { made, refused };
      });
      if (step === null) {
        await loadContacts(env);
        continue;
      }
      if (step.refused.length === 0) {
        await api.post(resumePath(shareId), encodeWire("resume_req", rekeyBody(itemId, step.made, null)), { shape: "stop_res" });
        await env.record?.save();
        void guard.syncNow();
        return { ended };
      }
      cannot = step.refused;
      ended = [...ended, ...cannot.filter((id) => !ended.includes(id))];
    } finally {
      await opened.close();
    }
    // Another share cannot be sealed to: it ends first (a stop), then the resume is made again.
    await stopOnce(env, itemId, cannot);
    await guard.syncNow();
    out = await readOutgoing(env);
  }
  throw new ShareError("shares_changed", { ended });
}

/**
 * The live items of the device's sharing record still to be re-keyed after a restore the user accepted: empty
 * when this restore epoch is done already.
 * @param {{ store: { open(): Promise<any> }, scope: import("../store/shared.mjs").SharedScope }} env
 * @param {{ items: { item_id: Uint8Array }[], restoreEpoch: number }} info what the feed opened the record with
 * @returns {Promise<string[]>}
 */
export async function afterRestoreItems({ store, scope }, info) {
  const meta = await shared.meta(await store.open(), scope);
  if (meta.rekeyEpoch >= info.restoreEpoch) return [];
  return info.items.map((i) => hex16.encode(i.item_id));
}

/**
 * The re-keys after the restore of `epoch` are done.
 * @param {{ store: { open(): Promise<any> }, scope: import("../store/shared.mjs").SharedScope }} env @param {number} epoch
 */
export async function afterRestoreDone({ store, scope }, epoch) {
  const db = await store.open();
  const meta = await shared.meta(db, scope);
  if (meta.rekeyEpoch < epoch) await shared.setMeta(db, scope, { ...meta, rekeyEpoch: epoch });
}

/**
 * What a client of the sharer does with the outgoing list at each sync (see the top of this file). `own` lists the
 * user's live items (the engine's `list`). `afterRestore` names the items to re-key once after an accepted
 * restore; `rekeyAll` re-keys every shared item (after a rotation of the user keys). Answers what it did; an item
 * with a change waiting is left for a later round (`skipped`). `ended` names the shares a re-key ended because their
 * recipient can no longer be sealed to (name them on the Sharing page), and `items` every item the outgoing list names
 * (shared now or before: the engine writes a kept version of those under a fresh item key). `unknown` names the shares the
 * server listed that the user never made (the contact book does not hold them): they are ended, never sealed to.
 *
 * A newer row is signed when it is under the item key of the last signature and the item has shares. It is re-keyed
 * when it is under another key the binding refuses to sign, when a share of the item is paused, or when it has no
 * share any more (it may be an older client's resurrection under the key from before). A newer row under a fresh key
 * of this device (a "Keep mine" or a restore from the trash of the engine) is re-keyed when the item has active
 * shares, so they get the new key, and signed when it has none.
 *
 * An item the server lists with more than 10 shares is left as it is (`overfull`) and the others are looked after. At the end
 * the contact book drops the own shares of items that are gone (neither live here nor listed by the server).
 * @param {ShareEnv & { own: { list(): Array<{ id: string, rev: number }> }, afterRestore?: string[], rekeyAll?: boolean }} env
 * @returns {Promise<{ signed: string[], rekeyed: string[], skipped: string[], ended: string[], unknown: string[], overfull: string[], items: string[], shares: OutgoingShare[] }>}
 *   `shares` is the outgoing list as it was read at the start (as `outgoingShares` gives it), for the pages that show it
 */
export async function maintainShares(env) {
  const { api, client, own } = env;
  const guard = guardOf(env);
  const out = await readOutgoing(env);
  const live = new Map(own.list().map((item) => [item.id, item.rev]));
  const restoreSet = new Set(env.afterRestore ?? []);
  /** @type {Map<string, any>} */
  const items = new Map(out.items.map((/** @type {any} */ i) => [i.item_id, i]));
  for (const id of restoreSet) if (!items.has(id)) items.set(id, null); // shared before the backup, and the set lost the share
  /** @type {{ signed: string[], rekeyed: string[], skipped: string[], ended: string[], unknown: string[], overfull: string[], items: string[], shares: OutgoingShare[] }} */
  const done = {
    signed: [], rekeyed: [], skipped: [], ended: [], unknown: [], overfull: [],
    items: [...new Set([...out.items.map((/** @type {any} */ i) => i.item_id), ...out.shares.map((/** @type {any} */ s) => s.item_id)])],
    shares: sharesOf(out),
  };
  for (const [id, item] of items) {
    const rev = live.get(id);
    if (rev === undefined) continue; // deleted, or not this vault's: a tombstone is never re-keyed
    const shares = out.shares.filter((/** @type {any} */ s) => s.item_id === id);
    const paused = shares.some((/** @type {any} */ s) => s.paused);
    const signedRev = item?.signed_rev ?? 0;
    const afterRestore = restoreSet.has(id);
    const active = shares.filter((/** @type {any} */ s) => !s.paused);
    // An item is shared with at most 10 people: a list with more is left alone, and the other items are still looked after.
    if (active.length > MAX_RECIPIENTS) {
      done.overfull.push(id);
      continue;
    }
    let rekey = env.rekeyAll === true || afterRestore || item === null || item.rekey_due === true || (rev > signedRev && paused);
    if (!rekey && rev <= signedRev) continue;
    if (guard.pending(id)) {
      done.skipped.push(id);
      continue;
    }
    const opened = await guard.open(id);
    try {
      if (!rekey) {
        try {
          const sig = await client.vault.row_sign(opened.handle, b64u.decode(item.ik_commit));
          const fresh = b64u.encode(sig.ik_commit) !== item.ik_commit;
          // Under the last signature's key with no share left (perhaps an older client's resurrection), or under a fresh key
          // the active shares do not have yet: re-key. Otherwise sign.
          rekey = fresh ? active.length > 0 : shares.length === 0;
          if (!rekey) {
            const body = { item_id: id, rev: sig.rev, ik_commit: b64u.encode(sig.ik_commit), row_sig: b64u.encode(sig.row_sig) };
            await api.put(ROW_SIG_PATH, encodeWire("row_sig_req", body), { empty: true });
            done.signed.push(id);
            continue;
          }
        } catch (error) {
          if (error instanceof ApiError && (error.status === 409 || error.status === 404)) continue; // the row moved on, or the shares ended: the next round sees it
          if (codeOf(error) !== "shared_row_invalid") throw error;
          // A row under another item key (an older client's "Keep mine" with a version from before a stop): re-key it.
        }
      }
      try {
        const r = await rekeyOpen(env, opened.handle, id, out, [], afterRestore);
        done.ended.push(...r.ended);
        done.unknown.push(...r.unknown);
        done.rekeyed.push(id);
      } catch (error) {
        if ((error instanceof ApiError && error.status === 409) || codeOf(error) === BOOK_CHANGED || codeOf(error) === "contacts_unreadable") {
          done.skipped.push(id); // the item, its shares or the contact book changed meanwhile, or the book could not be read now
          continue;
        }
        throw error;
      }
    } finally {
      await opened.close();
    }
  }
  if (done.signed.length + done.rekeyed.length > 0) {
    await env.record?.save();
    void guard.syncNow();
  }
  await pruneBook(env, out, [...live.keys()]).catch(() => {});
  return done;
}

/**
 * Drops the own shares of items that are gone from the contact book (a deletion ended them): an entry stays while its share is
 * in the outgoing list or its item is live on this device or listed by the server, so a share another device made meanwhile
 * stays. Nothing goes up when nothing went; a book that cannot be changed now is pruned at a later round.
 * @param {ShareEnv} env @param {any} out the outgoing list @param {string[]} live the ids of the live own items
 */
async function pruneBook(env, out, live) {
  const keep = [...new Set([
    ...out.shares.map((/** @type {any} */ s) => s.share_id), ...out.items.map((/** @type {any} */ i) => i.item_id), ...live,
  ])];
  await bookTurn(env, async () => {
    const up = await env.client.vault.contacts_seal(idsOf(keep));
    if (up) await putBook(env, up);
  });
}
