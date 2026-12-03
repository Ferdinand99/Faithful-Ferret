// The writer of the popup's edit form (itemWrite.mjs, the `edit` feature): what an item opened for editing shows (names,
// marks, a note's text and a login's notes, a card's holder, brand and expiry, and never a stored password, one-time
// code, card number or security code), the draft a save makes (the web vault's rules, shared/items/draft.mjs), the one
// gate for every write (`editableBy`), the revision a save is made from, a new login, note and card, the move to the
// trash and the Undo that waits for the verified deletion.
//
// The core and the sync engine are fakes here, with the core's draft rules for the keys these tests use (a field sent by
// its id alone keeps its label, kind, value and unknown keys; a key left out keeps what the item has) and the engine's
// trash (an entry only once the server's tombstone is read back). tests/node/itemWrite.test.mjs runs the same writer over
// the real core.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { test } from "node:test";
import { FIELD_LABELS } from "../../src/background/offerWrite.mjs";
import { idOf } from "./offerWriteWorld.mjs";
import { pkg } from "./sessionHelpers.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const webDir = join(here, "..", "..", "..", "web");

/** What is stored and must never come down to the popup. */
const STORED_PASSWORD = "Stored-PASSWORD-never-shown";
const STORED_TOTP = "otpauth://totp/Example:ola?secret=JBSWY3DPEHPK3PXP&issuer=Example";
const STORED_NUMBER = "4111111111111111";
const STORED_CODE = "737";
const STORED = [STORED_PASSWORD, STORED_TOTP, "JBSWY3DPEHPK3PXP", STORED_NUMBER, STORED_CODE];
const TYPED = "Typed-NEW-password-in-form";
const ORIGIN = "https://login.example.net";

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

/** The writer module of the built package (it imports the shared draft rules, which exist only in a build). */
const writerModule = async () => (await pkg()).load("background/itemWrite.mjs");

/**
 * A stored item: the body the fake core keeps and the engine's marks.
 * @param {number} n
 * @param {{ type?: string, name?: string, rev?: number, flags?: Record<string, unknown>, fields?: any[], urls?: Array<[string, string]>, body?: Record<string, unknown> }} [spec]
 */
function stored(n, { type = "login", name = `Item ${n}`, rev = 1, flags = {}, fields, urls = [[`${ORIGIN}/`, "host"]], body = {} } = {}) {
  const own = fields ?? (type === "login"
    ? [
      { id: "username", label: "User name", kind: "text", value: "ola" },
      { id: "password", label: "Password", kind: "password", value: STORED_PASSWORD },
    ]
    : []);
  return {
    id: idOf(n), rev, flags,
    body: { item_type: type, name, favorite: false, fields: own, urls: type === "login" ? urls.map(([url, matching]) => ({ url, matching })) : [], ...body },
  };
}

/** A card with every field of the importer. @param {number} n @param {Record<string, unknown>} [over] */
const card = (n, over = {}) => stored(n, {
  type: "card",
  name: "Visa",
  fields: [
    { id: "cardholder_name", label: "Cardholder name", kind: "text", value: "Ola Normann" },
    { id: "brand", label: "Brand", kind: "text", value: "Visa" },
    { id: "number", label: "Card number", kind: "hidden", value: STORED_NUMBER },
    { id: "exp_month", label: "Expiry month", kind: "text", value: "12" },
    { id: "exp_year", label: "Expiry year", kind: "text", value: "2030" },
    { id: "code", label: "Security code", kind: "hidden", value: STORED_CODE },
  ],
  ...over,
});

/** The core's rule for a draft on an existing body (bindings/wasm/src/item.rs), for the keys these tests use. @param {any} prev @param {any} draft */
function applyDraft(prev, draft) {
  const next = structuredClone(prev);
  for (const [key, value] of Object.entries(draft)) {
    if (key === "fields") {
      next.fields = value.map((/** @type {any} */ f) => {
        const p = prev.fields.find((/** @type {any} */ g) => g.id === f.id);
        return { ...(p ?? {}), id: f.id, label: f.label ?? p?.label ?? "", kind: f.kind ?? p?.kind ?? "text", value: f.value ?? p?.value ?? "" };
      });
    } else if (key === "remove_notes") {
      delete next.notes;
    } else if (key === "remove_totp") {
      delete next.totp;
    } else if (key === "keep_password_history" || key === "item_type") {
      // below, or only for a new item
    } else {
      next[key] = structuredClone(value);
    }
  }
  if (draft.keep_password_history === true) {
    const before = prev.fields.find((/** @type {any} */ f) => f.id === "password")?.value ?? "";
    const after = next.fields.find((/** @type {any} */ f) => f.id === "password")?.value;
    if (before !== "" && before !== after) next.password_history = [{ value: before }, ...(prev.password_history ?? [])];
  }
  return next;
}

/**
 * A fake core and sync engine over `items`. The core answers `reveal_item_notes` and `totp_parse` and notes every method
 * asked for; the engine has the write methods, the trash (an entry is made only when the sync reads the server's tombstone
 * back, `syncNow` while `net.online`) and the `changed` event.
 * @param {ReturnType<typeof stored>[]} items
 */
function world(items) {
  const live = new Map(items.map((i) => [i.id, structuredClone(i)]));
  /** Every method of the core that was asked for. @type {string[]} */
  const asked = [];
  /** Every call of the engine, with a copy of the draft as it was at the call. @type {Array<{ op: string, id?: string, draft?: any, expectedRev?: number }>} */
  const calls = [];
  /** The drafts the engine was given, as given (to see that they are scrubbed afterwards). @type {any[]} */
  const drafts = [];
  /** @type {Map<number, string>} */
  const handles = new Map();
  let nextHandle = 1;
  let created = 0;
  /** The local trash: an entry per verified deletion. @type {Map<string, any>} */
  const trash = new Map();
  /** Tombstones that wait to be sent and read back. @type {Map<string, any>} */
  const outbox = new Map();
  /** @type {Set<(payload: any) => void>} */
  const changed = new Set();
  const net = { online: true };
  const counts = { trash: 0, sync: 0 };
  let stopped = false;
  /** What the engine does before an update (a change from elsewhere arriving). @type {{ beforeUpdate: (id: string) => void, failCreate: string | null }} */
  const hooks = { beforeUpdate: () => {}, failCreate: null };
  const fail = (/** @type {string} */ code) => Object.assign(new Error(code), { code });
  const alive = () => {
    if (stopped) throw fail("stopped");
  };
  const emit = (/** @type {string[]} */ ids) => {
    for (const fn of [...changed]) fn({ ids });
  };
  /** @param {any} it */
  const summaryOf = (it) => ({
    id: it.id,
    rev: it.rev,
    type: it.body.item_type,
    name: it.body.name,
    favorite: it.body.favorite === true,
    username: it.body.fields.find((/** @type {any} */ f) => f.id === "username")?.value ?? "",
    urls: it.body.urls.map((/** @type {any} */ u) => u.url),
    hasTotp: it.body.totp !== undefined,
    passkeySite: it.body.passkey?.rp_id ?? null,
    hasPasskey: it.body.passkey !== undefined,
    pending: it.pending === true,
    readOnly: it.flags.readOnly === true,
    damaged: it.flags.damaged === true,
    quarantined: it.flags.quarantined === true,
    blocked: it.flags.blocked === true,
    conflict: it.flags.conflict === true,
    missingOnServer: it.flags.missingOnServer === true,
    folders: [...(it.body.folders ?? [])],
    ...(it.flags.shared ? { shared: it.flags.shared } : {}),
  });
  /** The engine's refusal of a write to an item it cannot write. @param {any} it */
  const refuse = (it) => {
    for (const [flag, code] of [["blocked", "blocked"], ["damaged", "damaged"], ["quarantined", "quarantined"], ["missingOnServer", "missing_on_server"], ["readOnly", "read_only"], ["shared", "shared_read_only"]]) {
      if (it.flags[flag]) throw fail(code);
    }
  };
  const core = {
    reveal_item_notes: (/** @type {number} */ handle) => String(live.get(/** @type {string} */ (handles.get(handle)))?.body.notes ?? ""),
    totp_parse: (/** @type {string} */ uri) => {
      if (uri.length > 1500) throw fail("too_large"); // the core's own size check (its real limit does not matter here)
      if (!/^otpauth:\/\/totp\/[^?]*\?(?:[^#]*&)?secret=[A-Z2-7]+=*(?:&|$)/.test(uri)) throw fail("malformed_otpauth");
      return { algorithm: "SHA1", digits: 6, period: 30, issuer: null, label: "x" };
    },
  };
  const vault = new Proxy(core, {
    get(target, method) {
      if (typeof method !== "string" || method === "then") return undefined;
      return (/** @type {any[]} */ ...args) => {
        asked.push(method);
        if (stopped) return Promise.reject(fail("vault_locked"));
        const fn = /** @type {any} */ (target)[method];
        if (typeof fn !== "function") return Promise.reject(fail("unknown_method"));
        try {
          return Promise.resolve(fn(...args));
        } catch (error) {
          return Promise.reject(error);
        }
      };
    },
  });
  const engine = {
    list: () => (stopped ? [] : [...live.values()].map(summaryOf)),
    async open(/** @type {string} */ id) {
      alive();
      calls.push({ op: "open", id });
      const it = live.get(id);
      if (!it) throw fail("not_found");
      if (it.flags.damaged) throw fail("damaged");
      const handle = nextHandle;
      nextHandle += 1;
      handles.set(handle, id);
      const view = {
        item_type: it.body.item_type,
        name: it.body.name,
        favorite: it.body.favorite === true,
        // Like the core: a secret kind has no value in the view.
        fields: it.body.fields.map((/** @type {any} */ f) => ({ id: f.id, label: f.label, kind: f.kind, value: ["password", "hidden"].includes(f.kind) ? null : f.value })),
        urls: it.body.urls,
        has_totp: it.body.totp !== undefined,
        has_notes: typeof it.body.notes === "string" && it.body.notes !== "",
        passkey: it.body.passkey ? { rp_id: it.body.passkey.rp_id } : null,
        folders: [...(it.body.folders ?? [])],
        read_only: it.flags.viewReadOnly === true,
      };
      return { handle, view, close: async () => void handles.delete(handle) };
    },
    async create(/** @type {any} */ draft) {
      alive();
      drafts.push(draft);
      calls.push({ op: "create", draft: structuredClone(draft) });
      if (hooks.failCreate !== null) throw fail(hooks.failCreate);
      created += 1;
      const id = idOf(200 + created);
      const { item_type: type, ...rest } = draft;
      live.set(id, { id, rev: 1, flags: {}, pending: true, body: { item_type: type, favorite: false, fields: [], urls: [], ...applyDraft({ fields: [] }, rest) } });
      return id;
    },
    async update(/** @type {string} */ id, /** @type {any} */ draft, /** @type {number} */ expectedRev) {
      alive();
      drafts.push(draft);
      hooks.beforeUpdate(id);
      calls.push({ op: "update", id, draft: structuredClone(draft), expectedRev });
      const it = live.get(id);
      if (!it) throw fail("not_found");
      refuse(it);
      if (it.rev !== expectedRev) throw fail("item_changed");
      it.body = applyDraft(it.body, draft);
      it.rev += 1;
      it.pending = true;
    },
    async remove(/** @type {string} */ id) {
      alive();
      calls.push({ op: "remove", id });
      const it = live.get(id);
      if (!it) throw fail("not_found");
      refuse(it);
      live.delete(id);
      outbox.set(id, it);
    },
    async trash() {
      alive();
      counts.trash += 1;
      return [...trash.values()].map((e) => ({ id: e.id, name: e.body.name, deletedAt: 0, ...(e.body.passkey ? { passkeySite: e.body.passkey.rp_id } : {}) }));
    },
    async restoreFromTrash(/** @type {string} */ id) {
      alive();
      calls.push({ op: "restore", id });
      if (outbox.has(id)) throw fail("busy");
      const entry = trash.get(id);
      if (!entry) throw fail("not_found");
      trash.delete(id);
      live.set(id, { ...entry, rev: entry.rev + 2, pending: true });
    },
    async syncNow() {
      alive();
      counts.sync += 1;
      if (!net.online) return;
      // The server takes the tombstones; the next read of the feed verifies them and makes the trash entries.
      setTimeout(() => verify(), 0);
    },
    on(/** @type {string} */ event, /** @type {(payload: any) => void} */ fn) {
      if (event !== "changed") throw new TypeError(event);
      if (!stopped) changed.add(fn);
      return () => void changed.delete(fn);
    },
    stop() {
      stopped = true;
    },
  };
  /** The server's tombstones are read back and verified: each deleted item gets its trash entry. */
  const verify = () => {
    if (stopped || !net.online) return;
    const ids = [...outbox.keys()];
    for (const id of ids) {
      trash.set(id, outbox.get(id));
      outbox.delete(id);
    }
    if (ids.length > 0) emit(ids);
  };
  return { engine, vault, asked, calls, drafts, handles, live, trash, outbox, net, counts, hooks, changed, emit, verify };
}

/**
 * A writer over a fake world of `items`.
 * @param {ReturnType<typeof stored>[]} items
 * @param {{ language?: "en" | "nb", now?: () => number, sleep?: (ms: number) => Promise<void> }} [options]
 */
async function writerOver(items, options = {}) {
  const { createItemWriter } = await writerModule();
  const w = world(items);
  const writer = createItemWriter({ engine: w.engine, liveClient: { vault: w.vault }, language: options.language ?? "en", ...options });
  return { ...w, writer };
}

/** A fake clock whose sleep moves it on at once. */
function fastClock() {
  const clock = { t: 1_000, slept: /** @type {number[]} */ ([]) };
  return {
    clock,
    now: () => clock.t,
    sleep: async (/** @type {number} */ ms) => {
      clock.slept.push(ms);
      clock.t += ms;
      await tick();
    },
  };
}

/** The draft of the one write the engine was given. @param {{ calls: any[] }} w @param {string} op */
const draftOf = (w, op) => {
  const writes = w.calls.filter((c) => c.op === op);
  assert.equal(writes.length, 1, `one ${op}`);
  return writes[0].draft;
};

const writes = (/** @type {{ calls: any[] }} */ w) => w.calls.filter((c) => ["create", "update", "remove", "restore"].includes(c.op));

// ---------------------------------------------------------------- open

test("open_shows_names_and_flags_and_never_a_stored_secret", async () => {
  const login = stored(1, {
    name: "Example",
    rev: 3,
    fields: [
      { id: "username", label: "User name", kind: "text", value: "ola" },
      { id: "password", label: "Password", kind: "password", value: STORED_PASSWORD },
      { id: "email", label: "E-mail", kind: "email", value: "ola@example.net" },
      { id: "pin", label: "PIN", kind: "hidden", value: "4321" },
    ],
    urls: [[`${ORIGIN}/`, "host"], ["https://example.net/", "domain"]],
    body: { favorite: true, totp: { uri: STORED_TOTP }, notes: "Login notes", passkey: { rp_id: "login.example.net", private_key: "opaque" }, password_history: [{ value: "Older-one" }] },
  });
  const w = await writerOver([login, stored(2, { name: "Bare", fields: [{ id: "username", label: "User name", kind: "text", value: "kari" }] })]);
  const view = await w.writer.open(idOf(1));
  assert.deepEqual(view, {
    rev: 3, type: "login", name: "Example", favorite: true, username: "ola", email: "ola@example.net", url: `${ORIGIN}/`, notes: "Login notes",
    card: null, hasPassword: true, hasTotp: true, hasCardNumber: false, hasCardCode: false, passkeySite: "login.example.net", editable: true, editReason: null,
  });
  // No stored secret, no value of a hidden field, no password of the history.
  const text = JSON.stringify(view);
  for (const secret of [...STORED, "4321", "Older-one", "opaque"]) assert.equal(text.includes(secret), false, secret);
  // The only value the core is asked for is the notes, and every handle is closed again.
  assert.deepEqual(w.asked, ["reveal_item_notes"]);
  assert.equal(w.handles.size, 0);
  // An item without notes, a password or a one-time code: nothing is read out at all, and the marks say so.
  w.asked.length = 0;
  const bare = await w.writer.open(idOf(2));
  assert.deepEqual([bare.notes, bare.hasPassword, bare.hasTotp, bare.passkeySite, bare.email, bare.url], ["", false, false, null, "", `${ORIGIN}/`]);
  assert.deepEqual(w.asked, []);
  // An id that is not one, or an item the vault does not have.
  await assert.rejects(w.writer.open("not-an-id"), { code: "invalid_input" });
  await assert.rejects(w.writer.open(idOf(9)), { code: "not_found" });
  assert.deepEqual(writes(w), []);
});

test("open_of_a_card_never_returns_number_or_code", async () => {
  const w = await writerOver([card(1, { body: { notes: "Card notes the popup does not edit" } })]);
  const view = await w.writer.open(idOf(1));
  assert.deepEqual(view.card, { cardholder_name: "Ola Normann", brand: "Visa", exp_month: "12", exp_year: "2030" });
  assert.deepEqual([view.type, view.hasCardNumber, view.hasCardCode, view.hasPassword, view.notes, view.editable], ["card", true, true, false, null, true]);
  const text = JSON.stringify(view);
  assert.equal(text.includes(STORED_NUMBER), false);
  assert.equal(text.includes(STORED_CODE), false);
  assert.equal(text.includes("Card notes"), false);
  // A card's notes are not part of its form, so they are not even read.
  assert.deepEqual(w.asked, []);
  // A card without a number or a code says so.
  const bare = await writerOver([card(2, { fields: [{ id: "cardholder_name", label: "Cardholder name", kind: "text", value: "Kari" }] })]);
  const shown = await bare.writer.open(idOf(2));
  assert.deepEqual([shown.hasCardNumber, shown.hasCardCode, shown.card], [false, false, { cardholder_name: "Kari", brand: "", exp_month: "", exp_year: "" }]);
});

test("open_reads_a_logins_and_a_notes_text_only_through_reveal_item_notes", async () => {
  // A login's notes are shown and edited too (design document, section 10.11); they are read only here, after the click on Edit.
  const w = await writerOver([stored(1, { body: { notes: "Login notes" } }), stored(2, { type: "note", name: "Recipe", body: { notes: "Flour and water" } })]);
  assert.equal((await w.writer.open(idOf(1))).notes, "Login notes");
  const note = await w.writer.open(idOf(2));
  assert.deepEqual([note.type, note.notes, note.card, note.editable], ["note", "Flour and water", null, true]);
  assert.deepEqual(w.asked, ["reveal_item_notes", "reveal_item_notes"]);
  // Nothing else of the core reads a value out: the module names no other reveal.
  const source = readFileSync(join(here, "..", "..", "src", "background", "itemWrite.mjs"), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "");
  assert.deepEqual([...new Set(source.match(/reveal_[a-z_]+/g))], ["reveal_item_notes"]);
});

// ---------------------------------------------------------------- the gate

test("a_read_only_damaged_quarantined_blocked_conflicted_or_missing_item_is_not_editable", async () => {
  const { editableBy, editReasonOf } = await writerModule();
  const cases = /** @type {Array<[Record<string, unknown>, string, string]>} */ ([
    [{ readOnly: true }, "read_only", "not_editable"],
    [{ damaged: true }, "damaged", "not_editable"],
    [{ quarantined: true }, "quarantined", "not_editable"],
    [{ blocked: true }, "blocked", "not_editable"],
    [{ conflict: true }, "conflict", "not_editable"],
    [{ missingOnServer: true }, "missing", "not_editable"],
    // Reserved for sharing (F12): an item someone else shared with the user is never written from the popup.
    [{ shared: { by: "someone", verified: true }, readOnly: true }, "shared", "shared_read_only"],
    // Shared and nothing else: only the share keeps it from being written (the gate's own rule, not `writable`).
    [{ shared: { by: "someone", verified: true } }, "shared", "shared_read_only"],
  ]);
  for (const [flags, reason, code] of cases) {
    const w = await writerOver([stored(1, { flags, body: { notes: "Private" } })]);
    const view = await w.writer.open(idOf(1));
    assert.deepEqual([view.editable, view.editReason], [false, reason], reason);
    assert.equal(JSON.stringify(view).includes("Private"), false, `${reason}: nothing read out`);
    assert.deepEqual(w.asked, [], reason);
    assert.equal(editableBy(w.engine.list()[0]), false, reason);
    assert.equal(editReasonOf(w.engine.list()[0]), reason, reason);
    await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x" }), { code }, reason);
    await assert.rejects(w.writer.remove({ itemId: idOf(1), rev: 1 }), { code }, reason);
    assert.deepEqual(writes(w), [], reason);
  }
  // A body of a newer schema that the list does not mark yet: the view says so, and nothing is written either.
  const newer = await writerOver([stored(1, { flags: { viewReadOnly: true } })]);
  assert.deepEqual([(await newer.writer.open(idOf(1))).editReason], ["read_only"]);
  await assert.rejects(newer.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x" }), { code: "not_editable" });
  assert.deepEqual(writes(newer), []);
  // The ordinary item passes the gate.
  const plain = await writerOver([stored(1)]);
  assert.equal(editableBy(plain.engine.list()[0]), true);
  assert.equal(editReasonOf(plain.engine.list()[0]), null);
  // `shared: false` or `null` is no share.
  assert.equal(editableBy({ ...plain.engine.list()[0], shared: null }), true);
  assert.equal(editableBy({ ...plain.engine.list()[0], shared: false }), true);
});

test("a_note_and_a_card_are_editable_and_identity_is_web_only", async () => {
  const w = await writerOver([stored(1, { type: "note", body: { notes: "Text" } }), card(2), stored(3, { type: "identity", fields: [{ id: "first_name", label: "First name", kind: "text", value: "Ola" }] })]);
  assert.equal((await w.writer.open(idOf(1))).editable, true);
  assert.equal((await w.writer.open(idOf(2))).editable, true);
  const identity = await w.writer.open(idOf(3));
  assert.deepEqual([identity.editable, identity.editReason, identity.name], [false, "web_only", ""]);
  await assert.rejects(w.writer.save({ itemId: idOf(3), rev: 1 }, { type: "login", name: "x" }), { code: "not_editable" });
  await assert.rejects(w.writer.remove({ itemId: idOf(3), rev: 1 }), { code: "not_editable" });
  // A note edit: the name and the text, nothing else.
  await w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "note", name: "Item 1", notes: "New text" });
  assert.deepEqual(draftOf(w, "update"), { name: "Item 1", favorite: false, notes: "New text" });
  // A card edit with the number and code left empty: neither is sent, so both are kept.
  await w.writer.save({ itemId: idOf(2), rev: 1 }, { type: "card", name: "Visa", card: { cardholder_name: "Kari Normann", brand: "Visa", exp_month: "12", exp_year: "2030" } });
  const cardDraft = w.calls.filter((c) => c.op === "update")[1].draft;
  assert.deepEqual(cardDraft.fields, [{ id: "cardholder_name", value: "Kari Normann" }, { id: "brand" }, { id: "number" }, { id: "exp_month" }, { id: "exp_year" }, { id: "code" }]);
  const after = /** @type {any} */ (w.live.get(idOf(2))).body.fields;
  assert.deepEqual(after.map((/** @type {any} */ f) => f.value), ["Kari Normann", "Visa", STORED_NUMBER, "12", "2030", STORED_CODE]);
  // A type the item does not have is refused.
  await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 2 }, { type: "login", name: "x" }), { code: "invalid_input" });
  // Keys that do not belong to the type are refused, not dropped.
  await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 2 }, { type: "note", name: "x", password: TYPED }), { code: "invalid_input" });
  await assert.rejects(w.writer.save({ itemId: idOf(2), rev: 2 }, { type: "card", name: "x", notes: "x" }), { code: "invalid_input" });
});

test("a_card_number_or_code_of_only_spaces_keeps_the_stored_one", async () => {
  // A number or a security code made only of spaces (or other white space) is a slip, not a value: it is treated as an
  // empty field, so the stored one is kept, as the popup's form leaves it out too.
  const w = await writerOver([card(1)]);
  await w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "card", name: "Visa", card: { cardholder_name: "Ola Normann", brand: "Visa", number: " ", exp_month: "12", exp_year: "2030", code: "\t  " } });
  const draft = w.calls.filter((c) => c.op === "update")[0].draft;
  assert.deepEqual(draft.fields, [{ id: "cardholder_name" }, { id: "brand" }, { id: "number" }, { id: "exp_month" }, { id: "exp_year" }, { id: "code" }]);
  const after = /** @type {any} */ (w.live.get(idOf(1))).body.fields;
  assert.deepEqual(after.map((/** @type {any} */ f) => f.value), ["Ola Normann", "Visa", STORED_NUMBER, "12", "2030", STORED_CODE]);
  // A new card with a number and a code of only spaces gets neither field.
  await w.writer.save(null, { type: "card", name: "Spaces", card: { cardholder_name: "Kari", number: "   ", code: " " } });
  assert.deepEqual(draftOf(w, "create").fields.map((/** @type {any} */ f) => f.id), ["cardholder_name"]);
  // A real number with spaces in it is a value, and goes up as typed.
  await w.writer.save({ itemId: idOf(1), rev: /** @type {any} */ (w.live.get(idOf(1))).rev }, { type: "card", name: "Visa", card: { number: "4111 1111 1111 1111" } });
  const typed = w.calls.filter((c) => c.op === "update")[1].draft;
  assert.equal(typed.fields.find((/** @type {any} */ f) => f.id === "number").value, "4111 1111 1111 1111");
});

test("an_item_with_a_value_over_the_limits_is_not_editable_and_never_clipped", async () => {
  const long = (/** @type {number} */ n) => "x".repeat(n);
  const cases = /** @type {Array<[string, ReturnType<typeof stored>]>} */ ([
    ["name", stored(1, { name: long(513) })],
    ["username", stored(1, { fields: [{ id: "username", label: "", kind: "text", value: long(513) }] })],
    ["email", stored(1, { fields: [{ id: "email", label: "", kind: "email", value: long(513) }] })],
    ["first address", stored(1, { urls: [[`https://example.net/${long(2049)}`, "host"]] })],
    ["login notes", stored(1, { body: { notes: long(16_385) } })],
    ["note text", stored(1, { type: "note", body: { notes: long(16_385) } })],
    ["card holder", card(1, { fields: [{ id: "cardholder_name", label: "", kind: "text", value: long(65) }] })],
    ["card brand", card(1, { fields: [{ id: "brand", label: "", kind: "text", value: long(65) }] })],
    ["card month", card(1, { fields: [{ id: "exp_month", label: "", kind: "text", value: long(65) }] })],
    ["card year", card(1, { fields: [{ id: "exp_year", label: "", kind: "text", value: long(65) }] })],
  ]);
  for (const [what, item] of cases) {
    const w = await writerOver([item]);
    const view = await w.writer.open(idOf(1));
    assert.deepEqual([view.editable, view.editReason], [false, "too_long"], what);
    // Nothing of the long value comes down, clipped or not.
    assert.equal(JSON.stringify(view).includes("xxxxxxxxxx"), false, what);
    // Nor is it written from the form, whatever the form says.
    await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 1 }, { type: item.body.item_type, name: "x" }), { code: "not_editable" }, what);
    assert.deepEqual(writes(w), [], what);
  }
  // At the limits, and with a long second address (the form shows only the first one), it is editable.
  const atLimit = await writerOver([
    stored(1, { name: long(512), fields: [{ id: "username", label: "", kind: "text", value: long(512) }, { id: "email", label: "", kind: "email", value: long(512) }], urls: [[`https://e.net/${long(2048 - 14)}`, "host"], [`https://e.net/${long(5000)}`, "host"]], body: { notes: long(16_384) } }),
    card(2, { fields: [{ id: "cardholder_name", label: "", kind: "text", value: long(64) }] }),
  ]);
  const ok = await atLimit.writer.open(idOf(1));
  assert.equal(ok.editable, true);
  assert.equal(ok.name.length, 512);
  assert.equal(ok.url.length, 2048);
  assert.equal(ok.notes?.length, 16_384);
  assert.equal((await atLimit.writer.open(idOf(2))).editable, true);
  // A hidden field is never shown, so its length does not count (and is never known here).
  const hidden = await writerOver([card(1, { fields: [{ id: "number", label: "", kind: "hidden", value: long(500) }] })]);
  assert.equal((await hidden.writer.open(idOf(1))).editable, true);
});

test("the_limits_count_utf16_units_as_the_schema_does", async () => {
  // A character outside the Basic Multilingual Plane is two UTF-16 units and one code point. The schema of the UI port
  // counts units (`string.length`), so the form's limits do too: a value of `limit / 2 + 1` such characters is over the
  // limit although it has fewer code points than the limit, and is refused for every field the form shows, never clipped.
  const wide = (/** @type {number} */ units) => "\u{1F600}".repeat(Math.ceil(units / 2));
  const cases = /** @type {Array<[string, (n: number) => ReturnType<typeof stored>, number]>} */ ([
    ["name", (n) => stored(1, { name: wide(n) }), 512],
    ["username", (n) => stored(1, { fields: [{ id: "username", label: "", kind: "text", value: wide(n) }] }), 512],
    ["email", (n) => stored(1, { fields: [{ id: "email", label: "", kind: "email", value: wide(n) }] }), 512],
    ["first address", (n) => stored(1, { urls: [[`https://example.net/${wide(n - 20)}`, "host"]] }), 2048],
    ["login notes", (n) => stored(1, { body: { notes: wide(n) } }), 16_384],
    ["note text", (n) => stored(1, { type: "note", body: { notes: wide(n) } }), 16_384],
    ["card holder", (n) => card(1, { fields: [{ id: "cardholder_name", label: "", kind: "text", value: wide(n) }] }), 64],
    ["card brand", (n) => card(1, { fields: [{ id: "brand", label: "", kind: "text", value: wide(n) }] }), 64],
    ["card month", (n) => card(1, { fields: [{ id: "exp_month", label: "", kind: "text", value: wide(n) }] }), 64],
    ["card year", (n) => card(1, { fields: [{ id: "exp_year", label: "", kind: "text", value: wide(n) }] }), 64],
  ]);
  for (const [what, make, limit] of cases) {
    const w = await writerOver([make(limit + 2)]);
    const view = await w.writer.open(idOf(1));
    assert.deepEqual([view.editable, view.editReason], [false, "too_long"], what);
    assert.equal(JSON.stringify(view).includes("\u{1F600}"), false, `${what}: nothing of it comes down`);
    const fits = await writerOver([make(limit)]);
    assert.equal((await fits.writer.open(idOf(1))).editable, true, `${what} at the limit`);
  }
});

// ---------------------------------------------------------------- save an item

test("an_edit_that_changes_only_the_email_sends_every_other_field_by_id", async () => {
  const fields = [
    { id: "username", label: "User name", kind: "text", value: "ola" },
    { id: "password", label: "Password", kind: "password", value: STORED_PASSWORD },
    { id: "email", label: "E-mail", kind: "email", value: "ola@example.net" },
    { id: "pin", label: "PIN", kind: "hidden", value: "4321", extra_field_key: "kept" },
  ];
  const body = { favorite: true, folders: ["Work"], totp: { uri: STORED_TOTP }, notes: "Login notes", passkey: { rp_id: "login.example.net" }, zeta: "unknown key" };
  const w = await writerOver([stored(1, { rev: 4, fields, urls: [[`${ORIGIN}/`, "host"], ["https://example.net/", "domain"]], body })]);
  const view = await w.writer.open(idOf(1));
  const before = structuredClone(/** @type {any} */ (w.live.get(idOf(1))).body);
  // The form as the popup sends it: what it shows, with only the e-mail changed and the write-only fields empty.
  const saved = await w.writer.save({ itemId: idOf(1), rev: view.rev }, {
    type: "login", name: view.name, username: view.username, email: "new@example.net", url: view.url, notes: /** @type {string} */ (view.notes),
  });
  assert.deepEqual(saved, { id: idOf(1), pending: true });
  const update = w.calls.filter((c) => c.op === "update");
  assert.equal(update.length, 1);
  assert.equal(update[0].expectedRev, 4);
  assert.deepEqual(update[0].draft, {
    name: "Item 1",
    // The favourite mark the item has.
    favorite: true,
    fields: [{ id: "username" }, { id: "password" }, { id: "email", value: "new@example.net" }, { id: "pin" }],
    // The first address as it was, the others with their matching.
    urls: [{ url: `${ORIGIN}/`, matching: "host" }, { url: "https://example.net/", matching: "domain" }],
  });
  // No notes (unchanged), no folders, no one-time code, no passkey, no other key.
  const after = structuredClone(/** @type {any} */ (w.live.get(idOf(1))).body);
  after.fields[2].value = "ola@example.net";
  assert.deepEqual(after, before);
});

test("a_new_password_keeps_history_and_an_empty_one_changes_nothing", async () => {
  const w = await writerOver([stored(1)]);
  await w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "Item 1", password: TYPED });
  assert.deepEqual(draftOf(w, "update"), { name: "Item 1", favorite: false, fields: [{ id: "username" }, { id: "password", value: TYPED }], keep_password_history: true });
  const it = /** @type {any} */ (w.live.get(idOf(1)));
  assert.equal(it.body.fields[1].value, TYPED);
  assert.deepEqual(it.body.password_history, [{ value: STORED_PASSWORD }]);
  // An empty password field keeps the stored one: no value, no history mark.
  w.calls.length = 0;
  await w.writer.save({ itemId: idOf(1), rev: 2 }, { type: "login", name: "Item 1", password: "" });
  assert.deepEqual(draftOf(w, "update"), { name: "Item 1", favorite: false, fields: [{ id: "username" }, { id: "password" }] });
  assert.equal(it.body.fields[1].value, TYPED);
  // A login without a password field gets one, with the web vault's label and kind.
  const bare = await writerOver([stored(2, { fields: [{ id: "username", label: "User name", kind: "text", value: "kari" }] })]);
  await bare.writer.save({ itemId: idOf(2), rev: 1 }, { type: "login", name: "Item 2", password: TYPED });
  assert.deepEqual(draftOf(bare, "update").fields, [{ id: "username" }, { id: "password", label: "Password", kind: "password", value: TYPED }]);
});

test("save_with_a_stale_rev_is_refused_as_item_changed", async () => {
  // This device already holds a newer revision: refused before the item is opened, nothing written.
  const w = await writerOver([stored(1, { rev: 2 })]);
  await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x", password: TYPED }), { code: "item_changed" });
  assert.deepEqual(w.calls, []);
  // A change that comes in while the draft is made: the engine refuses it.
  w.hooks.beforeUpdate = () => {
    /** @type {any} */ (w.live.get(idOf(1))).rev = 3;
  };
  await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 2 }, { type: "login", name: "x", password: TYPED }), { code: "item_changed" });
  // A tombstone this device holds: the item is gone from the list, and the edit is item_changed, not "not found".
  const gone = await writerOver([stored(1)]);
  gone.live.delete(idOf(1));
  await assert.rejects(gone.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x" }), { code: "item_changed" });
  await assert.rejects(gone.writer.remove({ itemId: idOf(1), rev: 1 }), { code: "item_changed" });
  // And one that came in between the check and the write.
  const between = await writerOver([stored(1)]);
  between.hooks.beforeUpdate = () => void between.live.delete(idOf(1));
  await assert.rejects(between.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x" }), { code: "item_changed" });
  // A change elsewhere that this device has not seen yet passes this check: the write goes into the outbox with the
  // revision the form was opened at, and the server refuses it as a conflict (the engine's part, section 8.5).
  const unseen = await writerOver([stored(1, { rev: 5 })]);
  const result = await unseen.writer.save({ itemId: idOf(1), rev: 5 }, { type: "login", name: "x", password: TYPED });
  assert.equal(result.pending, true);
  assert.deepEqual(unseen.calls.filter((c) => c.op === "update").map((c) => c.expectedRev), [5]);
  // A target that is not one.
  for (const target of [{ itemId: "x", rev: 1 }, { itemId: idOf(1), rev: 0 }, { itemId: idOf(1), rev: 1.5 }, { itemId: idOf(1) }, "id"]) {
    await assert.rejects(unseen.writer.save(/** @type {any} */ (target), { type: "login", name: "x" }), { code: "invalid_input" }, JSON.stringify(target));
  }
});

test("a_refused_address_is_one_error_and_nothing_is_saved", async () => {
  const w = await writerOver([stored(1)]);
  for (const text of ["otpauth://hotp/Example:ola?secret=JBSWY3DPEHPK3PXP&counter=1", "steam://JBSWY3DPEHPK3PXP", "otpauth://totp/Example?issuer=x", `otpauth://totp/x?secret=${"A".repeat(2000)}`]) {
    await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x", totpSecret: text }), { code: "malformed_otpauth" }, text);
    await assert.rejects(w.writer.save(null, { type: "login", name: "x", totpSecret: text }), { code: "malformed_otpauth" }, text);
  }
  assert.deepEqual(writes(w), []);
  assert.ok(w.asked.every((m) => m === "totp_parse"));
  assert.equal(w.asked.length, 8, "the core checked each one");
});

test("a_bare_secret_becomes_an_address_labelled_with_the_name", async () => {
  const w = await writerOver([stored(1)]);
  await w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "  My: Bank ", totpSecret: " jbsw y3dp ehpk 3pxp " });
  const uri = "otpauth://totp/My%20Bank?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30";
  assert.deepEqual(draftOf(w, "update").totp, { uri });
  assert.equal(draftOf(w, "update").name, "My: Bank");
  // A pasted address keeps what the core reads and loses what it does not (an image of a QR code, a colour).
  const pasted = await writerOver([stored(1)]);
  await pasted.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x", totpSecret: "otpauth://totp/Ex:ola?secret=JBSWY3DPEHPK3PXP&image=https%3A%2F%2Fx&issuer=Ex" });
  assert.deepEqual(draftOf(pasted, "update").totp, { uri: "otpauth://totp/Ex:ola?secret=JBSWY3DPEHPK3PXP&issuer=Ex" });
  // An empty or blank one-time code field keeps the stored code: no `totp` key, no check.
  const kept = await writerOver([stored(1, { body: { totp: { uri: STORED_TOTP } } })]);
  await kept.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x", totpSecret: "   " });
  assert.equal("totp" in draftOf(kept, "update"), false);
  assert.deepEqual(kept.asked, []);
});

test("remove_totp_sends_remove_totp_and_no_address", async () => {
  const w = await writerOver([stored(1, { body: { totp: { uri: STORED_TOTP } } })]);
  await w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x", removeTotp: true, totpSecret: "JBSWY3DPEHPK3PXP" });
  const draft = draftOf(w, "update");
  assert.equal(draft.remove_totp, true);
  assert.equal("totp" in draft, false);
  assert.deepEqual(w.asked, [], "a code that is removed is not checked");
  assert.equal(/** @type {any} */ (w.live.get(idOf(1))).body.totp, undefined);
});

// ---------------------------------------------------------------- new items

test("a_new_login_has_the_web_vault_ids_labels_and_host_matching", async () => {
  const w = await writerOver([]);
  const saved = await w.writer.save(null, { type: "login", name: " GitHub ", username: "ola", email: "ola@example.net", password: TYPED, url: "https://github.com" });
  assert.deepEqual(saved, { id: idOf(201), pending: true });
  assert.deepEqual(draftOf(w, "create"), {
    item_type: "login",
    name: "GitHub",
    favorite: false,
    fields: [
      { id: "username", label: "User name", kind: "text", value: "ola" },
      { id: "email", label: "E-mail", kind: "email", value: "ola@example.net" },
      { id: "password", label: "Password", kind: "password", value: TYPED },
    ],
    urls: [{ url: "https://github.com", matching: "host" }],
  });
  // Norwegian labels in Norwegian; empty fields are not made; no address, no `urls`; a one-time code is checked first.
  const nb = await writerOver([], { language: "nb" });
  await nb.writer.save(null, { type: "login", name: "Konto", username: "", email: "kari@example.net", url: "", totpSecret: "JBSWY3DPEHPK3PXP" });
  assert.deepEqual(draftOf(nb, "create"), {
    item_type: "login",
    name: "Konto",
    favorite: false,
    fields: [{ id: "email", label: "E-post", kind: "email", value: "kari@example.net" }],
    totp: { uri: "otpauth://totp/Konto?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30" },
  });
  assert.deepEqual(nb.asked, ["totp_parse"]);
  // No history mark and no folder on a new item.
  assert.equal("keep_password_history" in draftOf(w, "create"), false);
  assert.equal("folders" in draftOf(w, "create"), false);
});

test("a_new_card_uses_the_card_field_ids", async () => {
  const w = await writerOver([]);
  await w.writer.save(null, { type: "card", name: "Visa", card: { cardholder_name: "Ola Normann", brand: "Visa", number: STORED_NUMBER, exp_month: "12", exp_year: "2030", code: STORED_CODE } });
  assert.deepEqual(draftOf(w, "create"), {
    item_type: "card",
    name: "Visa",
    favorite: false,
    fields: [
      { id: "cardholder_name", label: "Cardholder name", kind: "text", value: "Ola Normann" },
      { id: "brand", label: "Brand", kind: "text", value: "Visa" },
      { id: "number", label: "Card number", kind: "hidden", value: STORED_NUMBER },
      { id: "exp_month", label: "Expiry month", kind: "text", value: "12" },
      { id: "exp_year", label: "Expiry year", kind: "text", value: "2030" },
      { id: "code", label: "Security code", kind: "hidden", value: STORED_CODE },
    ],
  });
  // A card without a brand: no brand field. A key that is not a card field is refused.
  const nb = await writerOver([], { language: "nb" });
  await nb.writer.save(null, { type: "card", name: "Kort", card: { cardholder_name: "Kari", number: "5555" } });
  assert.deepEqual(draftOf(nb, "create").fields, [
    { id: "cardholder_name", label: "Kortholders navn", kind: "text", value: "Kari" },
    { id: "number", label: "Kortnummer", kind: "hidden", value: "5555" },
  ]);
  await assert.rejects(nb.writer.save(null, { type: "card", name: "Kort", card: /** @type {any} */ ({ pin: "1234" }) }), { code: "invalid_input" });
  await assert.rejects(nb.writer.save(null, { type: "card", name: "Kort", card: { number: "1".repeat(65) } }), { code: "invalid_input" });
});

test("a_new_note_has_its_text_and_no_fields", async () => {
  const w = await writerOver([]);
  await w.writer.save(null, { type: "note", name: "Recipe", notes: "Flour and water" });
  assert.deepEqual(draftOf(w, "create"), { item_type: "note", name: "Recipe", favorite: false, notes: "Flour and water" });
  // A login's or a card's keys on a note are refused.
  for (const extra of [{ password: TYPED }, { username: "ola" }, { url: "https://x.example" }, { totpSecret: "JBSWY3DPEHPK3PXP" }, { card: {} }, { removeTotp: true }]) {
    await assert.rejects(w.writer.save(null, { type: "note", name: "x", ...extra }), { code: "invalid_input" }, JSON.stringify(extra));
  }
  // Another type, or a form that is not one.
  for (const form of [{ type: "identity", name: "x" }, { type: "login" }, { type: "login", name: 5 }, null, { type: "login", name: "x", other: 1 }, { type: "login", name: "x", password: "x".repeat(1025) }, { type: "note", name: "x", notes: "x".repeat(16_385) }]) {
    await assert.rejects(w.writer.save(null, /** @type {any} */ (form)), { code: "invalid_input" }, JSON.stringify(form));
  }
  assert.equal(writes(w).length, 1);
});

test("an_empty_name_is_refused", async () => {
  const w = await writerOver([stored(1)]);
  for (const name of ["", "   ", "\n\t"]) {
    await assert.rejects(w.writer.save(null, { type: "login", name, password: TYPED }), { code: "name_required" }, JSON.stringify(name));
    await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name }), { code: "name_required" }, JSON.stringify(name));
  }
  assert.deepEqual(w.calls, []);
});

test("the_draft_is_scrubbed_after_save_and_after_a_refusal", async () => {
  /** @param {any} draft */
  const scrubbed = (draft) => {
    assert.equal(draft.name, "");
    for (const f of draft.fields ?? []) if ("value" in f) assert.equal(f.value, "", f.id);
    if (draft.totp) assert.equal(draft.totp.uri, "");
    if (typeof draft.notes === "string") assert.equal(draft.notes, "");
  };
  const w = await writerOver([stored(1)]);
  await w.writer.save({ itemId: idOf(1), rev: 1 }, { type: "login", name: "x", password: TYPED, totpSecret: "JBSWY3DPEHPK3PXP", notes: "New notes" });
  assert.equal(w.drafts.length, 1);
  // The engine had the values (its copy of the draft at the call), and the draft it was handed is empty now.
  assert.equal(draftOf(w, "update").fields[1].value, TYPED);
  scrubbed(w.drafts[0]);
  // A refusal of the engine: the draft is scrubbed too.
  w.hooks.beforeUpdate = () => {
    /** @type {any} */ (w.live.get(idOf(1))).rev = 9;
  };
  await assert.rejects(w.writer.save({ itemId: idOf(1), rev: 2 }, { type: "login", name: "x", password: TYPED }), { code: "item_changed" });
  assert.equal(w.drafts.length, 2);
  scrubbed(w.drafts[1]);
  // A new item the engine refuses (the vault locked during the write).
  w.hooks.failCreate = "stopped";
  await assert.rejects(w.writer.save(null, { type: "card", name: "Visa", card: { number: STORED_NUMBER, code: STORED_CODE } }), { code: "vault_locked" });
  scrubbed(w.drafts[2]);
  assert.equal(w.drafts[2].fields.length, 2);
});

// ---------------------------------------------------------------- move to trash and undo

test("remove_queues_a_tombstone_and_says_pending", async () => {
  const w = await writerOver([stored(1, { rev: 2, body: { passkey: { rp_id: "login.example.net" } } }), stored(2)]);
  const result = await w.writer.remove({ itemId: idOf(1), rev: 2 });
  assert.deepEqual(result, { pending: true, hasPasskey: true });
  assert.deepEqual(writes(w), [{ op: "remove", id: idOf(1) }]);
  assert.deepEqual(w.engine.list().map((s) => s.id), [idOf(2)], "the item leaves the list");
  assert.deepEqual([...w.outbox.keys()], [idOf(1)], "a tombstone waits in the outbox");
  assert.equal(w.trash.size, 0, "the trash entry comes only with the verified deletion");
  assert.deepEqual(await w.writer.remove({ itemId: idOf(2), rev: 1 }), { pending: true, hasPasskey: false });
  // The revision the form was opened at: a newer one is not deleted.
  const stale = await writerOver([stored(1, { rev: 3 })]);
  await assert.rejects(stale.writer.remove({ itemId: idOf(1), rev: 2 }), { code: "item_changed" });
  assert.deepEqual(writes(stale), []);
  await assert.rejects(stale.writer.remove(/** @type {any} */ (idOf(1))), { code: "invalid_input" });
});

test("undo_restores_from_the_trash_when_the_entry_is_there", async () => {
  const w = await writerOver([stored(1, { name: "Example" })]);
  await w.writer.remove({ itemId: idOf(1), rev: 1 });
  w.verify();
  assert.equal(w.trash.size, 1);
  w.counts.sync = 0;
  await w.writer.undo(idOf(1));
  assert.deepEqual(writes(w).map((c) => c.op), ["remove", "restore"]);
  assert.deepEqual(w.engine.list().map((s) => s.name), ["Example"]);
  assert.equal(w.trash.size, 0);
  assert.equal(w.counts.sync, 0, "no sync was needed");
  assert.equal(w.counts.trash, 1, "the trash was read once");
  assert.equal(w.changed.size, 0, "the writer listens no more");
  // A second Undo: the item is back, so it is no longer in the trash.
  await assert.rejects(w.writer.undo(idOf(1)), { code: "not_in_trash" });
  await assert.rejects(w.writer.undo("x"), { code: "invalid_input" });
});

test("undo_waits_for_the_verified_deletion_and_restores", async () => {
  /** @type {number[]} */
  const asked = [];
  const w = await writerOver([stored(1), stored(2)], {
    now: () => 0,
    // A wait that only an event of the engine ends: no time passes in this test.
    sleep: (ms) => {
      asked.push(ms);
      return new Promise(() => {});
    },
  });
  await w.writer.remove({ itemId: idOf(1), rev: 1 });
  // The server has not answered yet: the tombstone still waits.
  w.net.online = false;
  const undo = w.writer.undo(idOf(1));
  await tick();
  assert.equal(w.counts.sync, 1, "the sync was asked to run");
  const reads = w.counts.trash;
  assert.equal(reads, 1);
  // A change of another item does not make the writer read the trash again.
  w.emit([idOf(2)]);
  await tick();
  assert.equal(w.counts.trash, reads);
  // The deletion is verified: one read of the trash, and the item is restored.
  w.net.online = true;
  w.verify();
  await undo;
  assert.equal(w.counts.trash, reads + 1);
  assert.deepEqual(writes(w).map((c) => c.op), ["remove", "restore"]);
  assert.deepEqual(w.engine.list().map((s) => s.id).sort(), [idOf(1), idOf(2)]);
  // It waited for the whole time that was left, never in short polls.
  assert.deepEqual(asked, [15_000]);
  assert.equal(w.changed.size, 0);
});

test("undo_offline_says_so_and_the_item_stays_in_the_trash", async () => {
  const { UNDO_WAIT_MS } = await writerModule();
  assert.equal(UNDO_WAIT_MS, 15_000);
  const { clock, now, sleep } = fastClock();
  const w = await writerOver([stored(1, { name: "Example" })], { now, sleep });
  await w.writer.remove({ itemId: idOf(1), rev: 1 });
  w.net.online = false;
  const started = clock.t;
  await assert.rejects(w.writer.undo(idOf(1)), { code: "undo_offline" });
  assert.equal(clock.t - started, UNDO_WAIT_MS, "it waited the whole time and no longer");
  assert.ok(w.counts.trash <= 2, `the trash was read ${w.counts.trash} times`);
  assert.deepEqual(writes(w).map((c) => c.op), ["remove"]);
  assert.equal(w.changed.size, 0);
  // Once the deletion is sent and read back, the item is in the trash and stays there.
  w.net.online = true;
  await w.engine.syncNow();
  await tick();
  assert.equal(w.trash.size, 1);
  assert.deepEqual(w.engine.list(), []);
  assert.deepEqual(writes(w).map((c) => c.op), ["remove"]);
});

test("a_lock_between_delete_and_undo_ends_the_undo_and_keeps_the_trash_entry", async () => {
  // The popup closes or the vault locks while the Undo waits: it ends at once, and nothing is restored.
  const waiting = await writerOver([stored(1)], { now: () => 0, sleep: () => new Promise(() => {}) });
  await waiting.writer.remove({ itemId: idOf(1), rev: 1 });
  waiting.net.online = false;
  const stop = new AbortController();
  const undo = waiting.writer.undo(idOf(1), { signal: stop.signal });
  await tick();
  stop.abort();
  await assert.rejects(undo, { code: "vault_locked" });
  assert.equal(waiting.changed.size, 0);
  waiting.net.online = true;
  waiting.verify();
  await tick();
  assert.equal(waiting.trash.size, 1, "the item is in the trash");
  assert.deepEqual(writes(waiting).map((c) => c.op), ["remove"]);
  // Ended before it began: the entry is there, and still nothing is restored.
  const ended = new AbortController();
  ended.abort();
  await assert.rejects(waiting.writer.undo(idOf(1), { signal: ended.signal }), { code: "vault_locked" });
  assert.equal(waiting.trash.size, 1);
  assert.deepEqual(writes(waiting).map((c) => c.op), ["remove"]);
  // The engine stopped by a lock: the trash cannot be read, the answer is vault_locked, and the entry stays.
  waiting.engine.stop();
  await assert.rejects(waiting.writer.undo(idOf(1)), { code: "vault_locked" });
  assert.equal(waiting.trash.size, 1);
  assert.deepEqual(writes(waiting).map((c) => c.op), ["remove"]);
});

test("undo_goes_through_the_one_gate_also_for_a_deleted_item", async () => {
  const { editableBy } = await writerModule();
  // A deleted item has no summary in the list: what the gate is given is the deletion, which passes.
  assert.equal(editableBy({ id: idOf(1), deleted: true }), true);
  const w = await writerOver([stored(1)]);
  await w.writer.remove({ itemId: idOf(1), rev: 1 });
  w.verify();
  await w.writer.undo(idOf(1));
  assert.deepEqual(writes(w).map((c) => c.op), ["remove", "restore"]);
  // An item the list shows again and that the gate refuses (shared with the user, or blocked) is not touched.
  const shared = await writerOver([stored(1, { flags: { shared: { by: "someone", verified: true }, readOnly: true } })]);
  shared.trash.set(idOf(1), shared.live.get(idOf(1)));
  await assert.rejects(shared.writer.undo(idOf(1)), { code: "shared_read_only" });
  // Shared and writable otherwise: the share alone refuses the Undo.
  const sharedOnly = await writerOver([stored(1, { flags: { shared: { by: "someone", verified: true } } })]);
  sharedOnly.trash.set(idOf(1), sharedOnly.live.get(idOf(1)));
  await assert.rejects(sharedOnly.writer.undo(idOf(1)), { code: "shared_read_only" });
  assert.deepEqual(writes(sharedOnly), []);
  const blocked = await writerOver([stored(1, { flags: { blocked: true } })]);
  await assert.rejects(blocked.writer.undo(idOf(1)), { code: "not_editable" });
  assert.deepEqual([...writes(shared), ...writes(blocked)], []);
});

// ---------------------------------------------------------------- labels

test("field_labels_match_the_importer_and_the_web_vault", async () => {
  const { DEFAULT_LABELS } = await import(pathToFileURL(join(webDir, "src", "import", "map.mjs")).href);
  const ids = ["username", "password", "email", "cardholder_name", "brand", "number", "exp_month", "exp_year", "code"];
  for (const lang of /** @type {const} */ (["en", "nb"])) {
    const vault = JSON.parse(readFileSync(join(webDir, "src", "locales", lang, "vault.json"), "utf8"));
    const imported = JSON.parse(readFileSync(join(webDir, "src", "locales", lang, "import.json"), "utf8"));
    /** @type {Record<string, string>} */
    const expected = {};
    for (const id of ids) {
      // The web vault's own edit labels where it has them, the importer's otherwise (the same labels as an item made there).
      expected[id] = vault[`vault.edit.${id}`] ?? imported[`import.label.${id}`];
    }
    assert.deepEqual({ ...FIELD_LABELS[lang] }, expected, lang);
  }
  // In English they are the importer's own defaults, too.
  for (const id of ids) assert.equal(FIELD_LABELS.en[/** @type {keyof typeof FIELD_LABELS.en} */ (id)], DEFAULT_LABELS[id], id);
});

test("undo_of_an_item_that_may_have_been_shared_waits_for_the_sharing_keys", async () => {
  // The engine's seam brings a deleted item back under a fresh item key, which needs the user keys: until they are open the
  // engine holds the restore (and makes it once they are), and Undo says so.
  const w = await writerOver([stored(1, { name: "Example" })]);
  await w.writer.remove({ itemId: idOf(1), rev: 1 });
  w.verify();
  w.engine.restoreFromTrash = async () => {
    throw Object.assign(new Error("sharing_keys"), { code: "sharing_keys" });
  };
  await assert.rejects(w.writer.undo(idOf(1)), { code: "sharing_keys" });
  assert.equal(w.trash.size, 1, "the item stays in the trash");
});
