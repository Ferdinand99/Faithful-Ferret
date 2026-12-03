// The contact book (spec Fase 1 § 4.5, "The contact book", "States"; § 8.9 "Finding the recipient"). Shared
// with the browser extension (extension/shared.json): it takes the API client, the crypto client and the store
// service from outside and assumes no cookie.
//
// Every change of the book is made by the binding as the next revision and kept aside there until the server
// has it: `PUT /api/sharing/contacts {base_rev, blob}` stores exactly `base_rev + 1`, and the change is then
// committed; any refusal rolls it back. On `409` the book is read again and the change is made once more on
// top of it (a confirmation with the keys whose code the user compared, never with keys shown later). The device keeps the book as the server last gave it in the meta record of the store `shared`, so
// the feed opens offline, and the binding's record keeps the floor of the book: a lower revision is
// `contacts_older`, except after a restore the user accepted. Then the device's own newer copy is uploaded
// again (`contacts_rebase`).
//
// The e-mail of a lookup goes in the body, never in a path or a query string, and nothing here logs it.
import { ApiError } from "../api.mjs";
import { b64u, hex16 } from "../b64.mjs";
import { shared } from "../store/shared.mjs";
import { checkStep, encodeWire } from "../wire.mjs";

export const CONTACTS_PATH = "/api/sharing/contacts";
export const LOOKUP_PATH = "/api/sharing/lookup";

/**
 * What the contact flows are given: the API client, the crypto client, the store service and the account the
 * book belongs to. `record.save()` stores the device's sharing record after a change.
 * @typedef {{
 *   api: any, client: any, store: { open(): Promise<any> },
 *   scope: import("../store/shared.mjs").SharedScope,
 *   record?: { save(): Promise<unknown> },
 *   now?: () => number,
 * }} ContactsEnv
 *
 * @typedef {object} Contact a contact in the book
 * @property {string} accountId
 * @property {string} email
 * @property {number} keyGeneration
 * @property {number} verifiedAt
 * @property {string} code the 30-digit sharing code of the pinned keys
 * @property {boolean} here the keys were confirmed on this device
 * @property {boolean} refused the device's pin refuses the book's keys: warn; the contact is refused until a new comparison
 * @property {number} [room] the room the contact uses in this device's sharing record and book: the floors of the
 *   contact's shares and the user's own shares with the contact
 *
 * @typedef {object} PendingContact a contact shown for a comparison (pass it back to `confirmContact`)
 * @property {number} number the binding's candidate
 * @property {string} code the code the user compares
 * @property {string} email
 * @property {string} accountId
 * @property {Record<string, any>} keys the public keys the lookup gave (wire form)
 */

/** The public keys of an account as the binding takes them. @param {string} accountId @param {Record<string, any>} keys */
export function publicOf(accountId, keys) {
  return {
    account_id: hex16.decode(accountId),
    key_generation: keys.key_generation,
    sign_public: b64u.decode(keys.sign_public),
    seal_public: b64u.decode(keys.seal_public),
    self_sig: b64u.decode(keys.self_sig),
  };
}

/** The tail of the book's queue, per crypto client. @type {WeakMap<object, Promise<unknown>>} */
const bookTails = new WeakMap();

/**
 * Runs `fn` alone among the changes of the contact book of this crypto client: the binding keeps one change aside at a time
 * (made as the next revision, committed once the server has it), so a change is made and uploaded before the next one is made.
 * Every flow that makes a change and uploads it (`putBook`) runs through here; `fn` must not call another flow that does.
 * @template T
 * @param {{ client: any }} env
 * @param {() => Promise<T>} fn
 * @returns {Promise<T>}
 */
export function bookTurn({ client }, fn) {
  const key = /** @type {object} */ (client);
  const before = bookTails.get(key) ?? Promise.resolve();
  const run = before.then(fn, fn);
  bookTails.set(key, run.catch(() => {}));
  return run;
}

/** @param {any} client @returns {Promise<Contact[]>} */
async function listOf(client) {
  const list = await client.vault.contacts_list();
  return list.map((/** @type {any} */ c) => ({
    accountId: hex16.encode(c.account_id),
    email: c.email,
    keyGeneration: c.key_generation,
    verifiedAt: c.verified_at,
    code: c.code,
    here: c.here === true,
    refused: c.refused === true,
    room: (Number.isSafeInteger(c.floors) ? c.floors : 0) + (Number.isSafeInteger(c.own_shares) ? c.own_shares : 0),
  }));
}

/**
 * Uploads a change the binding kept aside, and commits it once the server has it (rolls it back otherwise).
 * Answers false on `409` (the book changed meanwhile: nothing was stored).
 * @param {ContactsEnv} env
 * @param {{ rev: number, blob: Uint8Array }} up
 * @returns {Promise<boolean>}
 */
export async function putBook(env, up) {
  const { api, client, store, scope } = env;
  try {
    const body = encodeWire("contacts_put_req", { base_rev: up.rev - 1, blob: b64u.encode(up.blob) });
    const answer = await api.put(CONTACTS_PATH, body, { shape: "contacts_put_res" });
    if (answer?.rev !== up.rev) throw new ApiError(200, "bad_response");
  } catch (error) {
    await client.vault.contacts_rollback();
    if (error instanceof ApiError && error.status === 409) return false;
    throw error;
  }
  await client.vault.contacts_commit(up.rev);
  // In one transaction with the read, so a floor the feed keeps meanwhile is not undone.
  await shared.updateMeta(await store.open(), scope, (meta) => ({ ...meta, contactsRevMax: Math.max(meta.contactsRevMax, up.rev), book: { rev: up.rev, blob: up.blob } }));
  await env.record?.save();
  return true;
}

/**
 * Opens the book the device last had, without the network (the feed's start, and offline). Answers false when
 * the device has none.
 * @param {ContactsEnv} env
 * @returns {Promise<boolean>}
 */
export function openCachedContacts({ client, store, scope }) {
  return bookTurn({ client }, async () => {
    const meta = await shared.meta(await store.open(), scope);
    if (!meta.book) return false;
    await client.vault.contacts_open(meta.book.rev, meta.book.blob);
    return true;
  });
}

/**
 * Reads the book the server holds and opens it. A book below the device's floor in the same restore epoch is
 * refused by the binding (`contacts_older`; the book that was open stays). After an accepted restore the
 * server's older book opens, and when the device holds a newer copy, that copy goes up again.
 * @param {ContactsEnv} env
 * @returns {Promise<{ rev: number, contacts: Contact[], reuploaded: boolean }>}
 */
export function loadContacts(env) {
  return bookTurn(env, () => loadContactsNow(env));
}

/** `loadContacts` inside the book's turn. @param {ContactsEnv} env @returns {Promise<{ rev: number, contacts: Contact[], reuploaded: boolean }>} */
async function loadContactsNow(env) {
  const { api, client, store, scope } = env;
  for (let tries = 0; ; tries += 1) {
    const got = await api.get(CONTACTS_PATH, { shape: "contacts_res" });
    checkStep("contacts_res", got);
    const blob = got.rev === 0 ? null : b64u.decode(got.blob);
    await client.vault.contacts_open(got.rev, blob);
    const db = await store.open();
    const meta = await shared.meta(db, scope);
    // Opened below what this device had: only after an accepted restore. The device's copy is newer: put it back.
    if (meta.book && meta.book.rev > got.rev) {
      const up = await client.vault.contacts_rebase(meta.book.rev, meta.book.blob);
      if (await putBook(env, up)) return { rev: up.rev, contacts: await listOf(client), reuploaded: true };
      if (tries >= 2) throw new ApiError(409, "conflict");
      continue; // the server's book moved meanwhile: read it again
    }
    // Written in one transaction with a fresh read, so a change another writer made since the read above stays.
    await shared.updateMeta(db, scope, (now) => ({
      ...now,
      contactsRevMax: Math.max(got.rev, now.book ? now.contactsRevMax : 0),
      book: blob === null ? null : { rev: got.rev, blob },
    }));
    await env.record?.save();
    return { rev: got.rev, contacts: await listOf(client), reuploaded: false };
  }
}

/**
 * The contacts of the open book.
 * @param {{ client: any }} env
 */
export const contactsOf = ({ client }) => listOf(client);

/**
 * Looks an account up by its exact e-mail and gives the code to compare. `state` is `verified` (the same keys as
 * pinned), `changed` (other or newer keys: compare all 30 digits again) or `unknown`. The binding refuses keys
 * older than the book or the device's pin (`contact_key_older`: warn, never offer to confirm; the error carries `accountId`
 * and `email`, so the page can offer "Remove on this device", the way back after the person restored a backup). The server answers
 * `404 not_found` (unknown, disabled, or the caller's own) and `409 no_sharing_keys`.
 * @param {{ api: any, client: any }} env
 * @param {string} email
 * @returns {Promise<{ code: string, state: "verified" | "changed" | "unknown", pending: PendingContact, accountId: string, email: string }>}
 */
export async function lookupContact({ api, client }, email) {
  const found = await api.post(LOOKUP_PATH, encodeWire("lookup_req", { email }), { shape: "lookup_res" });
  let candidate;
  try {
    candidate = await client.vault.contact_candidate(publicOf(found.account_id, found.keys), found.email);
  } catch (error) {
    if (/** @type {any} */ (error)?.code === "contact_key_older") Object.assign(/** @type {any} */ (error), { accountId: found.account_id, email: found.email });
    throw error;
  }
  return {
    code: candidate.code,
    state: candidate.state,
    pending: { number: candidate.pending, code: candidate.code, email: found.email, accountId: found.account_id, keys: found.keys },
    accountId: found.account_id,
    email: found.email,
  };
}

/**
 * The user compared all 30 digits of `pending`: the contact is confirmed in the book and the book uploaded. On
 * `409` the book is read again and the contact confirmed once more on top of it, with the very keys whose code the
 * user compared (never keys the server shows later). `active` names the shares active in the inbox (`sharer_id ‖
 * item_id`, 32 bytes each): with it, a full book drops the floors of ended shares, oldest first, to make room.
 * @param {ContactsEnv & { active?: Uint8Array | null }} env
 * @param {PendingContact} pending
 * @returns {Promise<Contact[]>}
 */
export async function confirmContact(env, pending) {
  const { client } = env;
  const now = env.now ?? Date.now;
  let number = pending.number;
  for (let tries = 0; tries < 3; tries += 1) {
    const n = number;
    if (await bookTurn(env, async () => putBook(env, await client.vault.contact_confirm(n, now(), env.active ?? null)))) return listOf(client);
    await loadContacts(env);
    const again = await client.vault.contact_candidate(publicOf(pending.accountId, pending.keys), pending.email);
    number = again.pending;
  }
  throw new ApiError(409, "conflict");
}

/**
 * Removes a contact from the book (no share ends by it). On `409` the book is read again and the contact removed
 * from that one; a contact that is gone already is done. A contact that is no longer in the book but that this device
 * still holds a pin of (another device removed them, and this device carried its pin over a restore) is forgotten on this
 * device only: then the binding stages nothing, and the device's record is stored. The floors of the person's shares stay:
 * only `freeRoom`, the user's own removal to make room (the contact's budget of floors, a full record), lets them go, with
 * the user's own shares with the person.
 * @param {ContactsEnv} env
 * @param {string} accountId
 * @param {{ freeRoom?: boolean }} [options]
 * @returns {Promise<Contact[]>}
 */
export async function removeContact(env, accountId, { freeRoom = false } = {}) {
  const { client } = env;
  for (let tries = 0; tries < 3; tries += 1) {
    const done = await bookTurn(env, async () => {
      /** @type {{ rev: number, blob: Uint8Array } | null} */
      let up;
      try {
        up = await client.vault.contact_remove(hex16.decode(accountId), freeRoom === true);
      } catch (error) {
        if (/** @type {any} */ (error)?.code === "invalid_input" && tries > 0) return true; // gone already
        throw error;
      }
      if (up === null) {
        await env.record?.save();
        return true;
      }
      return putBook(env, up);
    });
    if (done) return listOf(client);
    await loadContacts(env);
  }
  throw new ApiError(409, "conflict");
}

/** The most warnings an item carries (an item is shared with at most 10 people). */
export const MAX_KEY_WARNINGS = 10;

/**
 * @typedef {{ email: string, why: "changed" | "refused" | "unverified" | "kept" }} KeyWarning a warning on an item, both ways
 *   (spec Fase 1 § 8.9 "on the item"): `changed` the person's key changed; `refused` this device refuses the keys the server
 *   shows for them (older than it confirmed, or not what its pin holds); `unverified` a person the user shares the item with
 *   who is no longer a contact (the next stop or new share of the item ends their share); `kept` an item shared with the
 *   user shows its last good copy, because what the server shows now did not check out
 */

/**
 * The key warnings of an item, judged from the book without a request, the same in the web vault and the extension. For an
 * item shared with the user, `received` names its sharer (the e-mail from the book) and the feed's `refused` mark; for an own
 * item, `recipients` are the people it is shared with (the keys the server shows for each, when the outgoing list gave
 * them). `changed` holds the accounts whose key is known to have changed (the feed's waiting shares, a look-up).
 * `book` is null when the book could not be read (none open yet, or the server's did not open): then nothing is judged from
 * it. Without a book a recipient is never "no longer a contact", and no pin is known; only what is known without it is said
 * (a key the feed or a look-up found changed, and a received item's last good copy).
 * @param {Contact[] | null} book
 * @param {{
 *   received?: { sharerId: string, email: string, refused?: string } | null,
 *   recipients?: Array<{ accountId: string, email: string, keys?: Record<string, any> | null }>,
 *   changed?: Set<string>,
 * }} of
 * @returns {KeyWarning[]}
 */
export function keyWarnings(book, { received = null, recipients = [], changed = new Set() }) {
  /** @type {KeyWarning[]} */
  const out = [];
  if (received !== null) {
    if (typeof received.email !== "string" || received.email === "") return out;
    const contact = book?.find((c) => c.accountId === received.sharerId);
    // A refused key is the stronger signal, and comes first, as for a recipient.
    if (received.refused === "key_older" || contact?.refused === true) out.push({ email: received.email, why: "refused" });
    else if (received.refused === "key_changed" || changed.has(received.sharerId)) out.push({ email: received.email, why: "changed" });
    if (typeof received.refused === "string") out.push({ email: received.email, why: "kept" });
    return out;
  }
  for (const person of recipients) {
    if (typeof person?.email !== "string" || person.email === "" || out.some((o) => o.email === person.email)) continue;
    /** @type {KeyWarning["why"] | null} */
    let why = null;
    if (book === null) {
      if (changed.has(person.accountId)) out.push({ email: person.email, why: "changed" });
      continue;
    }
    const contact = book.find((c) => c.accountId === person.accountId);
    if (contact === undefined) why = "unverified";
    else if (contact.refused) why = "refused";
    else if (changed.has(person.accountId)) why = "changed";
    else if (person.keys && person.keys.key_generation !== contact.keyGeneration) why = "changed";
    if (why !== null) out.push({ email: person.email, why });
  }
  return out.slice(0, MAX_KEY_WARNINGS);
}
