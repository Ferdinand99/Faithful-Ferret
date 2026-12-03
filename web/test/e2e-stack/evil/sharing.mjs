// The lies of the malicious server about sharing (spec Fase 1 § 8.9): what it remembers of the answers and the writes of
// `/api/sharing/*`, and the modes that reshape those answers. As for the sync modes (modes.mjs), the real server's
// answer is the starting point: a lie is a lie about what the real server holds. The proxy (proxy.mjs) reads the routes
// below and passes every other route of `/api/sharing/*` through untouched.
//
//   mode                        what the proxy does                                what the client should do
//   swap_user_keys {email, bump}  every answer that carries the keys of `email`     another code; "They don't match" adds
//                               (lookup, inbox `sharer_keys`, outgoing              nothing; a confirmed contact shows a key
//                               `recipient_keys`) carries keys the proxy made,       change (bump 1: a higher generation, as
//                               self-signed for that account, at the real            after a rotation; bump 0: other keys at
//                               generation + `bump` (default 0)                       the same generation)
//   older_user_keys {email}     the same answers carry the oldest keys of `email`  contact_key_older: refused, and never
//                               the proxy saw (a restore that only one side sees)   offered for a comparison
//   forge_grant {share?}        one byte of `grant_sig` flipped in the inbox        the share never opens
//                               (every share when `share` is left out)
//   swap_seal {a, b}            `ik_seal` of the two shares swapped in the inbox    neither opens
//   inject_share {email, keys?, sid?}
//                               a share the proxy made up is added to the inbox:    never in the list, a search or a fill;
//                               sharer `email`, an item and an item key of the      it waits under Sharing as a share that
//                               proxy's own (random bytes), with the sharer's real  does not check out
//                               keys (keys "sharer", the default) or with keys the
//                               proxy made (keys "server"); its row is made up too
//   replay_shared_old {share}   the row of the share is the oldest one seen         shared_rev_lower: refused, the newest
//                                                                                    good version stays
//   hide_share {share}          the share is left out of the inbox and its row      the item leaves the list; its floor
//                               answers 404                                         stays, so an older row that comes back
//                                                                                    later is refused
//   hide_stop {share}           a stopped share stays in the inbox of its           the known limit: the version the
//                               recipient, and its row is the item's newest signed  recipient holds stays; the rows under
//                               row the proxy saw (under the item key of the stop)  the new item key never open
//   forge_row {share, field}    the row of the share: one byte of `row_sig` or of   shared_row_invalid: refused, the last
//                               `ik_commit` flipped, or (field "stale") the         good version stays
//                               signature of the oldest row seen
//   rollback_contacts {rev?, sid?}  `GET /api/sharing/contacts` answers an older       contacts_older: refused, the newer book
//                               revision of the caller's own book that the proxy   stays in use; a contact removed since is
//                               saw (the oldest, or `rev`); 502 when it saw none;   never confirmed again by it
//                               only to the session `sid` when it is given
//   hide_own_keys {sid}         `GET /api/sharing/keys/self` of the session         no new keys: a device that has its keys
//                               answers 404                                         pinned refuses and warns
//   hide_rekey_due {}           the outgoing list says no item is `rekey_due`       an item with no share left (its only
//                               (after a recipient's deletion, or a rotation)       recipient was deleted) is re-keyed at its
//                                                                                    next write all the same; the known limit
//                                                                                    of § 8.8 for an item that keeps shares
//
// "Who" a request comes from is its session cookie, or for a client with a token its Authorization header. Books are
// grouped by who wrote or read them and by their bytes, so the book of one account is never shown to another.
//
// Test rig only: it lives in the end-to-end stack and in no production image.
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";

export const SHARING_MODE_NAMES = Object.freeze([
  "swap_user_keys",
  "older_user_keys",
  "forge_grant",
  "swap_seal",
  "inject_share",
  "replay_shared_old",
  "hide_share",
  "hide_stop",
  "forge_row",
  "rollback_contacts",
  "hide_own_keys",
  "hide_rekey_due",
]);

const ID = /^[0-9a-f]{32}$/;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,253}$/;
// A prefix of a session cookie (as in modes.mjs).
const SID = /^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]{8,200}$/;

/**
 * Checks the parameters of a sharing mode. `fail` throws the proxy's ModeError.
 * @param {string} mode @param {Record<string, any>} rest @param {(message: string) => never} fail
 * @returns {Record<string, any>}
 */
export function parseSharingMode(mode, rest, fail) {
  const only = (/** @type {string[]} */ allowed) => {
    for (const key of Object.keys(rest)) if (!allowed.includes(key)) fail(`unknown parameter ${key}`);
  };
  const share = (/** @type {string} */ name, /** @type {unknown} */ value) => {
    if (typeof value !== "string" || !ID.test(value)) fail(`${name} must be a share id (32 lower case hex digits)`);
    return /** @type {string} */ (value);
  };
  const email = (/** @type {unknown} */ value) => {
    if (typeof value !== "string" || !EMAIL.test(value)) fail("email must be an e-mail address");
    return /** @type {string} */ (value);
  };
  const sid = (/** @type {unknown} */ value) => {
    if (typeof value !== "string" || !SID.test(value)) fail("sid must be the session cookie (8 characters or more)");
    return /** @type {string} */ (value);
  };
  switch (mode) {
    case "swap_user_keys": {
      only(["email", "bump"]);
      const bump = rest.bump ?? 0;
      if (!Number.isSafeInteger(bump) || bump < 0 || bump > 1000) fail("bump must be an integer from 0 to 1000");
      return { email: email(rest.email), bump };
    }
    case "older_user_keys":
      only(["email"]);
      return { email: email(rest.email) };
    case "forge_grant":
      only(["share"]);
      return rest.share === undefined ? {} : { share: share("share", rest.share) };
    case "swap_seal": {
      only(["a", "b"]);
      const a = share("a", rest.a);
      const b = share("b", rest.b);
      if (a === b) fail("a and b must be two shares");
      return { a, b };
    }
    case "inject_share": {
      only(["email", "keys", "sid"]);
      const keys = rest.keys ?? "sharer";
      if (keys !== "sharer" && keys !== "server") fail('keys must be "sharer" or "server"');
      return { email: email(rest.email), keys, ...(rest.sid === undefined ? {} : { sid: sid(rest.sid) }) };
    }
    case "replay_shared_old":
    case "hide_share":
    case "hide_stop":
      only(["share"]);
      return { share: share("share", rest.share) };
    case "forge_row": {
      only(["share", "field"]);
      const field = rest.field ?? "row_sig";
      if (!["row_sig", "ik_commit", "stale"].includes(field)) fail('field must be "row_sig", "ik_commit" or "stale"');
      return { share: share("share", rest.share), field };
    }
    case "rollback_contacts": {
      only(["rev", "sid"]);
      /** @type {Record<string, any>} */
      const params = {};
      if (rest.rev !== undefined) {
        if (!Number.isSafeInteger(rest.rev) || rest.rev < 1) fail("rev must be an integer of at least 1");
        params.rev = rest.rev;
      }
      if (rest.sid !== undefined) params.sid = sid(rest.sid);
      return params;
    }
    case "hide_own_keys":
      only(["sid"]);
      return { sid: sid(rest.sid) };
    case "hide_rekey_due":
      only([]);
      return {};
    default:
      return fail(`not a sharing mode: ${mode}`);
  }
}

/** What the mode keeps from the moment it is switched on: the ids of a made-up share. @param {(n: number) => Uint8Array} random */
export const sharingState = (random) => ({ injected: { share_id: hexOf(random(16)), item_id: hexOf(random(16)) } });

/**
 * What a request to `/api/sharing/*` is. `null`: not a sharing route; "other": a sharing route that is passed through.
 * @param {string} method @param {string} pathname
 */
export function classifySharing(method, pathname) {
  if (pathname !== "/api/sharing" && !pathname.startsWith("/api/sharing/")) return null;
  if (method === "GET" && pathname === "/api/sharing/inbox") return "s_inbox";
  if (method === "GET" && /^\/api\/sharing\/rows\/[0-9a-f]{32}$/.test(pathname)) return "s_rows";
  if (method === "POST" && pathname === "/api/sharing/lookup") return "s_lookup";
  if (method === "GET" && pathname === "/api/sharing/outgoing") return "s_outgoing";
  if (method === "GET" && pathname === "/api/sharing/contacts") return "s_contacts";
  if (method === "PUT" && pathname === "/api/sharing/contacts") return "s_contacts_put";
  if (method === "GET" && pathname === "/api/sharing/keys/self") return "s_keys";
  if (method === "PUT" && pathname === "/api/sharing/keys/self") return "s_keys_put";
  if (method === "POST" && pathname === "/api/sharing/shares") return "s_share";
  if (method === "POST" && pathname === "/api/sharing/stop") return "s_stop";
  if (method === "POST" && /^\/api\/sharing\/shares\/[0-9a-f]{32}\/resume$/.test(pathname)) return "s_resume";
  if (method === "PUT" && pathname === "/api/sharing/row-sig") return "s_row_sig";
  return "other";
}

/** The kinds whose answers a mode may reshape (the proxy reads them, uncompressed). */
export const SHAPED_SHARING = new Set(["s_inbox", "s_rows", "s_lookup", "s_outgoing", "s_contacts", "s_keys"]);

/** Whether an answer of `kind` with `status` is read: the successful ones, and a row's 404 (a mode can answer it). @param {string} kind @param {number} status */
export const readableSharing = (kind, status) => status === 200 || status === 201 || (kind === "s_rows" && status === 404);

// ------------------------------------------------------------------ bytes

const hexOf = (/** @type {Uint8Array} */ bytes) => Buffer.from(bytes).toString("hex");
const b64u = (/** @type {Uint8Array} */ bytes) => Buffer.from(bytes).toString("base64url");
const isText = (/** @type {unknown} */ s) => typeof s === "string" && s.length > 0;

/** One byte of a base64url value flipped. @param {string} value */
function flip(value) {
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length === 0) return value;
  bytes[0] ^= 0xff;
  return bytes.toString("base64url");
}

/** `tag (1 byte) ‖ len (u16be) ‖ value`, as in the core's TLV (Fase 1 § 3.1). @param {number} tag @param {Uint8Array} value */
function tlv(tag, value) {
  const out = Buffer.alloc(3 + value.length);
  out[0] = tag;
  out.writeUInt16BE(value.length, 1);
  Buffer.from(value).copy(out, 3);
  return out;
}

/**
 * Keys the proxy makes for an account, signed by itself: `TLV[label="ferret/v1/user-keys", suite=1, account_id,
 * key_generation, x_public]` under its own Ed25519 key (Fase 1 § 4.5). Any server can make these for any account;
 * only the comparison of the codes tells them apart.
 * @param {string} accountId @param {number} generation
 */
function madeKeys(accountId, generation) {
  const signer = generateKeyPairSync("ed25519");
  const sealer = generateKeyPairSync("x25519");
  const signPublic = Buffer.from(/** @type {string} */ (signer.publicKey.export({ format: "jwk" }).x), "base64url");
  const sealPublic = Buffer.from(/** @type {string} */ (sealer.publicKey.export({ format: "jwk" }).x), "base64url");
  const gen = Buffer.alloc(8);
  gen.writeBigUInt64BE(BigInt(generation));
  const message = Buffer.concat([
    tlv(0x01, Buffer.from("ferret/v1/user-keys", "ascii")),
    tlv(0x03, Buffer.from([1])),
    tlv(0x10, Buffer.from(accountId, "hex")),
    tlv(0x24, gen),
    tlv(0x3b, sealPublic),
  ]);
  return { key_generation: generation, sign_public: b64u(signPublic), seal_public: b64u(sealPublic), self_sig: b64u(sign(null, message, signer.privateKey)) };
}

/** @param {any} keys */
const validKeys = (keys) => keys !== null && typeof keys === "object" && Number.isSafeInteger(keys.key_generation)
  && isText(keys.sign_public) && isText(keys.seal_public) && isText(keys.self_sig);
/** @param {any} a @param {any} b */
const sameKeys = (a, b) => a.key_generation === b.key_generation && a.sign_public === b.sign_public && a.seal_public === b.seal_public && a.self_sig === b.self_sig;

// ----------------------------------------------------------------- memory

/**
 * @typedef {{ rev: number, blob?: string, tag?: string, ik_commit: string, row_sig: string }} Signed a signed version of an item
 * @typedef {{ rev: number, blob: string, who: string | null, group: number }} Book a version of a contact book
 */

/**
 * What the proxy remembers of sharing: the keys each e-mail was shown with, the grants of the inbox and who saw them,
 * the rows of each share, the signed versions of each item (from the rows, the shares, the stops and the row
 * signatures; their bodies from the sync record), the versions of the contact books, and the writes of user keys.
 * @param {{ now?: () => number, maxPerList?: number }} [options]
 */
export function createSharingMemory({ now = Date.now, maxPerList = 256 } = {}) {
  /** @type {Map<string, { accountId: string, keys: any }[]>} */
  const keysByEmail = new Map();
  /** @type {Map<string, string>} */
  const vaultOf = new Map();
  /** @type {Map<string, { grant: any, seenBy: Set<string> }>} */
  const grants = new Map();
  /** @type {Map<string, any[]>} */
  const rows = new Map();
  /** @type {Map<string, Signed[]>} */
  const signed = new Map();
  /** @type {{ share_id: string, item_id: string, recipient_id: string, t: number }[]} */
  const made = [];
  /** @type {Book[]} */
  const books = [];
  /** Union-find over the book groups. @type {number[]} */
  const parent = [];
  /** @type {Map<string, Map<string, any>>} keys the proxy made, by e-mail and generation */
  const forged = new Map();
  let keyWrites = 0;

  /** @param {any[]} list @param {any} entry */
  const capped = (list, entry) => {
    list.push(entry);
    // The first entry is what the replays need; the oldest of the rest go first.
    if (list.length > maxPerList) list.splice(1, 1);
  };

  /** @param {unknown} email @param {unknown} accountId @param {any} keys */
  function noteKeys(email, accountId, keys) {
    if (typeof email !== "string" || typeof accountId !== "string" || !ID.test(accountId) || !validKeys(keys)) return;
    const list = keysByEmail.get(email) ?? [];
    if (!list.some((k) => sameKeys(k.keys, keys))) capped(list, { accountId, keys: { key_generation: keys.key_generation, sign_public: keys.sign_public, seal_public: keys.seal_public, self_sig: keys.self_sig } });
    keysByEmail.set(email, list);
  }

  /** @param {string} item @param {Signed} version */
  function noteSigned(item, version) {
    if (!ID.test(item) || !Number.isSafeInteger(version.rev) || !isText(version.ik_commit) || !isText(version.row_sig)) return;
    const list = signed.get(item) ?? [];
    const known = list.find((v) => v.rev === version.rev && v.row_sig === version.row_sig);
    if (known) {
      if (!known.blob && version.blob) Object.assign(known, { blob: version.blob, tag: version.tag });
    } else {
      capped(list, { ...version });
    }
    signed.set(item, list);
  }

  /** @param {number} i */
  const find = (i) => {
    while (parent[i] !== i) i = parent[i] = parent[parent[i]];
    return i;
  };

  /** @param {unknown} rev @param {unknown} blob @param {string | null} who */
  function noteBook(rev, blob, who) {
    if (!Number.isSafeInteger(rev) || /** @type {number} */ (rev) < 1 || !isText(blob)) return;
    if (books.length >= 10_000 || books.some((b) => b.rev === rev && b.blob === blob && b.who === who)) return;
    const index = books.length;
    parent.push(index);
    // The same account: the same who, or the same bytes seen by another who (a token that was renewed).
    for (let i = 0; i < index; i += 1) {
      if ((who !== null && books[i].who === who) || books[i].blob === blob) parent[find(i)] = index;
    }
    books.push({ rev: /** @type {number} */ (rev), blob: /** @type {string} */ (blob), who, group: index });
  }

  return {
    /**
     * An answer of the real server (and the request that was sent).
     * @param {string} kind @param {{ path: string, who: string | null }} req @param {any} sent the parsed request body
     * @param {number} status @param {any} json
     */
    observe(kind, req, sent, status, json) {
      if (json === null || typeof json !== "object") return;
      if (status !== 200 && status !== 201) return;
      switch (kind) {
        case "s_lookup":
          noteKeys(json.email, json.account_id, json.keys);
          return;
        case "s_inbox":
          if (!Array.isArray(json.shares)) return;
          for (const g of json.shares) {
            if (!g || !ID.test(g.share_id)) continue;
            noteKeys(g.sharer_email, g.sharer_id, g.sharer_keys);
            if (ID.test(g.sharer_id) && ID.test(g.sharer_vault_id)) vaultOf.set(g.sharer_id, g.sharer_vault_id);
            const known = grants.get(g.share_id) ?? { grant: g, seenBy: new Set() };
            known.grant = g;
            if (req.who !== null) known.seenBy.add(req.who);
            grants.set(g.share_id, known);
          }
          return;
        case "s_outgoing":
          if (!Array.isArray(json.shares)) return;
          for (const s of json.shares) if (s) noteKeys(s.recipient_email, s.recipient_id, s.recipient_keys);
          return;
        case "s_rows": {
          if (!ID.test(json.share_id) || !ID.test(json.item_id) || !Number.isSafeInteger(json.rev)) return;
          const list = rows.get(json.share_id) ?? [];
          if (!list.some((r) => r.rev === json.rev && r.row_sig === json.row_sig)) capped(list, { ...json });
          rows.set(json.share_id, list);
          noteSigned(json.item_id, { rev: json.rev, blob: json.blob, tag: json.tag, ik_commit: json.ik_commit, row_sig: json.row_sig });
          return;
        }
        case "s_share":
          if (!sent || !ID.test(sent.share_id) || !ID.test(sent.item_id)) return;
          made.push({ share_id: sent.share_id, item_id: sent.item_id, recipient_id: sent.recipient_id, t: now() });
          if (made.length > 10_000) made.splice(0, 5_000);
          noteSigned(sent.item_id, { rev: sent.rev, ik_commit: sent.ik_commit, row_sig: sent.row_sig });
          return;
        case "s_stop":
        case "s_resume":
          if (!sent || typeof sent.item_id !== "string" || !sent.write) return;
          noteSigned(sent.item_id, { rev: json.rev, blob: sent.write.blob, tag: sent.write.tag, ik_commit: sent.ik_commit, row_sig: sent.row_sig });
          return;
        case "s_row_sig":
          if (!sent || typeof sent.item_id !== "string") return;
          noteSigned(sent.item_id, { rev: sent.rev, ik_commit: sent.ik_commit, row_sig: sent.row_sig });
          return;
        case "s_contacts":
          noteBook(json.rev, json.blob, req.who);
          return;
        case "s_contacts_put":
          if (sent && isText(sent.blob)) noteBook(json.rev, sent.blob, req.who);
          return;
        default:
      }
    },

    /** One attempt to write user keys (`PUT keys/self`), whatever the server answered. */
    noteKeyWrite() {
      keyWrites += 1;
    },

    /** The keys of `email` that were seen, oldest first. @param {string} email */
    keysOf: (email) => keysByEmail.get(email) ?? [],

    /** The account of `email`, from what was seen. @param {string} email */
    accountOf: (email) => keysByEmail.get(email)?.[0]?.accountId ?? null,

    /** The vault of a sharer, from the inbox. @param {string} accountId */
    vaultOf: (accountId) => vaultOf.get(accountId) ?? null,

    /** A grant of the inbox that was seen, with who saw it. @param {string} shareId */
    grant: (shareId) => grants.get(shareId) ?? null,

    /** The rows of a share that were seen, oldest first. @param {string} shareId */
    rowsOf: (shareId) => rows.get(shareId) ?? [],

    /** The signed versions of an item that were seen. @param {string} itemId */
    signedOf: (itemId) => signed.get(itemId) ?? [],

    /** The books that belong with `(rev, blob)` (the same account), lowest revision first. @param {number} rev @param {string} blob @param {string | null} who */
    booksWith(rev, blob, who) {
      const here = books.findIndex((b) => (b.rev === rev && b.blob === blob) || (who !== null && b.who === who));
      if (here < 0) return [];
      const root = find(books[here].group);
      return books.filter((b) => find(b.group) === root).sort((x, y) => x.rev - y.rev);
    },

    /** Keys the proxy made for `email` at `generation` (the same ones every time). @param {string} email @param {string} accountId @param {number} generation */
    forgedKeys(email, accountId, generation) {
      const byGen = forged.get(email) ?? new Map();
      forged.set(email, byGen);
      const key = `${accountId}.${generation}`;
      if (!byGen.has(key)) byGen.set(key, madeKeys(accountId, generation));
      return byGen.get(key);
    },

    /** For the control port: the shares that were made (ids only), and counts. */
    summary: () => ({
      shares_made: made.map((m) => ({ share_id: m.share_id, item_id: m.item_id, recipient_id: m.recipient_id, t: m.t })),
      // Attempts, not only the ones the server took.
      key_writes: keyWrites,
      grants: grants.size,
      books: books.length,
    }),

    clear() {
      keysByEmail.clear();
      vaultOf.clear();
      grants.clear();
      rows.clear();
      signed.clear();
      made.length = 0;
      books.length = 0;
      parent.length = 0;
      forged.clear();
      keyWrites = 0;
    },
  };
}

// ------------------------------------------------------------------ the lies

/** @param {string | null} who @param {string} sid */
const whoMatches = (who, sid) => who !== null && who.startsWith(sid);

/**
 * The lie for one answer of a sharing route. `null`: the answer stays as it is, byte for byte.
 * @param {{ mode: string, params: Record<string, any>, sharing?: ReturnType<typeof sharingState> }} active
 * @param {ReturnType<typeof createSharingMemory>} memory
 * @param {{ at(id: string, rev: number): any }} recorder the sync record, for the bodies of signed versions
 * @param {{ kind: string, path: string, who: string | null }} req
 * @param {number} status @param {any} json
 * @param {(n: number) => Uint8Array} [random]
 * @returns {{ status: number, json: any, unserved?: boolean } | null} `unserved`: the mode could not tell its lie here
 */
export function shapeSharing(active, memory, recorder, req, status, json, random = randomBytes) {
  const p = active.params;
  const shareOfPath = req.kind === "s_rows" ? req.path.slice(req.path.lastIndexOf("/") + 1) : null;
  const ok = (/** @type {any} */ out) => (out === null ? null : { status: 200, json: out });
  switch (active.mode) {
    case "swap_user_keys":
    case "older_user_keys": {
      if (status !== 200) return null;
      /** @param {any} keys @param {string} accountId */
      const lie = (keys, accountId) => {
        if (!validKeys(keys)) return null;
        if (active.mode === "swap_user_keys") return memory.forgedKeys(p.email, accountId, keys.key_generation + p.bump);
        const oldest = memory.keysOf(p.email)[0]?.keys;
        return oldest && !sameKeys(oldest, keys) ? oldest : null;
      };
      if (req.kind === "s_lookup" && json.email === p.email) {
        const keys = lie(json.keys, json.account_id);
        return keys ? ok({ ...json, keys }) : null;
      }
      const field = req.kind === "s_inbox" ? ["sharer_email", "sharer_keys", "sharer_id"] : req.kind === "s_outgoing" ? ["recipient_email", "recipient_keys", "recipient_id"] : null;
      if (field === null || !Array.isArray(json.shares)) return null;
      let changed = false;
      const shares = json.shares.map((/** @type {any} */ s) => {
        if (s?.[field[0]] !== p.email) return s;
        const keys = lie(s[field[1]], s[field[2]]);
        if (!keys) return s;
        changed = true;
        return { ...s, [field[1]]: keys };
      });
      return changed ? ok({ ...json, shares }) : null;
    }
    case "forge_grant": {
      if (req.kind !== "s_inbox" || status !== 200 || !Array.isArray(json.shares)) return null;
      let changed = false;
      const shares = json.shares.map((/** @type {any} */ s) => {
        if (p.share !== undefined && s?.share_id !== p.share) return s;
        if (!isText(s?.grant_sig)) return s;
        changed = true;
        return { ...s, grant_sig: flip(s.grant_sig) };
      });
      return changed ? ok({ ...json, shares }) : null;
    }
    case "swap_seal": {
      if (req.kind !== "s_inbox" || status !== 200 || !Array.isArray(json.shares)) return null;
      const a = json.shares.find((/** @type {any} */ s) => s?.share_id === p.a);
      const b = json.shares.find((/** @type {any} */ s) => s?.share_id === p.b);
      if (!a || !b || a.ik_seal === b.ik_seal) return null;
      return ok({ ...json, shares: json.shares.map((/** @type {any} */ s) => (s === a ? { ...a, ik_seal: b.ik_seal } : s === b ? { ...b, ik_seal: a.ik_seal } : s)) });
    }
    case "inject_share": {
      const fake = /** @type {ReturnType<typeof sharingState>} */ (active.sharing).injected;
      if (req.kind === "s_rows" && shareOfPath === fake.share_id) {
        return ok({ share_id: fake.share_id, item_id: fake.item_id, rev: 1, blob: b64u(random(160)), tag: b64u(random(32)), ik_commit: b64u(random(32)), row_sig: b64u(random(64)) });
      }
      if (req.kind !== "s_inbox" || status !== 200 || !Array.isArray(json.shares)) return null;
      if (p.sid !== undefined && !whoMatches(req.who, p.sid)) return null;
      const accountId = memory.accountOf(p.email);
      const seen = memory.keysOf(p.email);
      if (accountId === null || seen.length === 0) return null;
      const real = seen[seen.length - 1].keys;
      const keys = p.keys === "server" ? memory.forgedKeys(p.email, accountId, real.key_generation) : real;
      const generation = json.shares.find((/** @type {any} */ s) => Number.isSafeInteger(s?.key_generation))?.key_generation ?? 1;
      const share = {
        share_id: fake.share_id,
        sharer_id: accountId,
        sharer_vault_id: memory.vaultOf(accountId) ?? hexOf(random(16)),
        sharer_email: p.email,
        sharer_keys: keys,
        item_id: fake.item_id,
        rev: 1,
        key_generation: generation,
        // The proxy has no HPKE: the item key it "seals" is random bytes. The client refuses the grant before it opens a
        // seal (the sharer's keys, then `grant_sig`), so a real seal of the proxy's own item key would fare the same.
        ik_seal: b64u(random(80)),
        grant_sig: b64u(random(64)),
        created_at: Math.floor(Date.now() / 1000),
      };
      return ok({ ...json, shares: [...json.shares.filter((/** @type {any} */ s) => s?.share_id !== fake.share_id), share] });
    }
    case "replay_shared_old": {
      if (req.kind !== "s_rows" || shareOfPath !== p.share || status !== 200) return null;
      const oldest = memory.rowsOf(p.share)[0];
      return oldest && oldest.rev !== json.rev ? ok({ ...oldest }) : null;
    }
    case "hide_share": {
      if (req.kind === "s_rows" && shareOfPath === p.share) return { status: 404, json: { error: "not_found" } };
      if (req.kind !== "s_inbox" || status !== 200 || !Array.isArray(json.shares)) return null;
      const kept = json.shares.filter((/** @type {any} */ s) => s?.share_id !== p.share);
      return kept.length === json.shares.length ? null : ok({ ...json, shares: kept });
    }
    case "hide_stop": {
      const known = memory.grant(p.share);
      if (!known) return null;
      const newest = newestSigned(memory, recorder, known.grant.item_id);
      if (req.kind === "s_rows" && shareOfPath === p.share && status === 404) {
        return newest ? ok({ share_id: p.share, item_id: known.grant.item_id, rev: newest.rev, blob: newest.blob, tag: newest.tag, ik_commit: newest.ik_commit, row_sig: newest.row_sig }) : null;
      }
      if (req.kind !== "s_inbox" || status !== 200 || !Array.isArray(json.shares)) return null;
      // Only to the recipient: the one who saw the share before.
      if (req.who === null || !known.seenBy.has(req.who)) return null;
      if (json.shares.some((/** @type {any} */ s) => s?.share_id === p.share)) return null;
      const rev = Math.max(known.grant.rev, newest?.rev ?? 0);
      return ok({ ...json, shares: [...json.shares, { ...known.grant, rev }] });
    }
    case "forge_row": {
      if (req.kind !== "s_rows" || shareOfPath !== p.share || status !== 200) return null;
      if (p.field === "stale") {
        const oldest = memory.rowsOf(p.share).find((r) => r.row_sig !== json.row_sig);
        return ok({ ...json, row_sig: oldest ? oldest.row_sig : flip(json.row_sig) });
      }
      return isText(json[p.field]) ? ok({ ...json, [p.field]: flip(json[p.field]) }) : null;
    }
    case "rollback_contacts": {
      if (req.kind !== "s_contacts" || status !== 200 || !Number.isSafeInteger(json.rev) || !isText(json.blob)) return null;
      if (p.sid !== undefined && !whoMatches(req.who, p.sid)) return null;
      // The book is at or below the revision asked for already: there is nothing older to show, and nothing to lie about.
      if (p.rev !== undefined && json.rev <= p.rev) return null;
      const older = memory.booksWith(json.rev, json.blob, req.who).filter((b) => b.rev < json.rev);
      const pick = p.rev === undefined ? older[0] : older.find((b) => b.rev === p.rev);
      // No older book of this account was seen: the lie cannot be told, and the answer says so (a 502 the control port
      // counts as unserved) rather than passing the real book through as if it were the lie.
      if (!pick) return { status: 502, json: { error: "evil_no_older_book" }, unserved: true };
      return ok({ rev: pick.rev, blob: pick.blob });
    }
    case "hide_own_keys":
      return req.kind === "s_keys" && status === 200 && whoMatches(req.who, p.sid) ? { status: 404, json: { error: "not_found" } } : null;
    case "hide_rekey_due": {
      if (req.kind !== "s_outgoing" || status !== 200 || !Array.isArray(json.items)) return null;
      if (!json.items.some((/** @type {any} */ i) => i?.rekey_due === true)) return null;
      return ok({ ...json, items: json.items.map((/** @type {any} */ i) => (i?.rekey_due === true ? { ...i, rekey_due: false } : i)) });
    }
    default:
      return null;
  }
}

/**
 * The newest signed version of an item whose body is known (from the version itself or the sync record).
 * @param {ReturnType<typeof createSharingMemory>} memory @param {{ at(id: string, rev: number): any }} recorder @param {string} itemId
 */
function newestSigned(memory, recorder, itemId) {
  const list = [...memory.signedOf(itemId)].sort((a, b) => b.rev - a.rev);
  for (const v of list) {
    if (isText(v.blob) && isText(v.tag)) return v;
    const body = recorder.at(itemId, v.rev);
    if (body && body.deleted === false && isText(body.blob) && isText(body.tag)) return { ...v, blob: body.blob, tag: body.tag };
  }
  return null;
}
