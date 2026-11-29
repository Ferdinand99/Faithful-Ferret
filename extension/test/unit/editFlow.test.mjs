// The operations of the popup's edit form (editFlow.mjs and its handler), through the real core host, lock, router and
// writer of the built package, over a fake core and a fake sync engine:
//
// - an edit reference comes from a reference of the page's own session and is bound to that session, the item and the
//   revision it was opened at; it dies with the lock, the page session, its fifteen minutes, a save that went through and
//   `item_changed`; a save without one only makes a new item;
// - an Undo reference is the session's own and good for one Undo, which the end of the page session or a lock ends;
// - the preview of a one-time code answers the facts and the code, never the secret, with one reason for every refusal,
//   at most five times a second per session, and says when the code names the signed-in server;
// - a new login is filled in from the tab's top frame as the browser lists it, never from an address of the popup;
// - every type refuses `not_available` without the feature and `vault_locked` while the vault is locked, moves the
//   deadline of the lock, and comes only from a top-level page of the extension; no content script reaches the writer;
// - nothing the user typed reaches `storage.*` or the console.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { domainToUnicode, pathToFileURL } from "node:url";
import { after, test } from "node:test";
import { build } from "../../scripts/build.mjs";
import { encode } from "../../src/shared/protocol.mjs";
import { createAlarmsAndIdle, createClock, createFakeClient, createSessionStorage } from "./backgroundHelpers.mjs";
import { makeRoot } from "./buildHelpers.mjs";
import { contentScriptSender, createFakeBrowser, extensionPageSender } from "./fakeBrowser.mjs";
import { idOf } from "./itemHelpers.mjs";
import { pkg, portPair } from "./sessionHelpers.mjs";

const S1 = "1".repeat(32);
const S2 = "2".repeat(32);
const ORIGIN = "https://login.example.net";
const SERVER_HOST = "vault.example.com";
const TAB = 7;

// What is stored and never comes down to the popup.
const STORED_PASSWORD = "Stored5Password8NeverDown";
const STORED_SECRET = "GEZDGNBVGY3TQOJQ";
const STORED_NUMBER = "4111222233334444";
const STORED_CODE = "Stored-Cvc-913";
// What the user types into the form (the needles of the leak test).
const TYPED_PASSWORD = "Typed7Password3Needle9q";
const TYPED_SECRET = "JBSWY3DPEHPK3PXQ";
const TYPED_URI_SECRET = "MFRGGZDFMZTWQ2LK";
const TYPED_NUMBER = "4000123412341234";
const TYPED_CODE = "Typed-Cvc-8x2";

/** The six types of the feature, with a body each that the schema takes. */
const SAMPLES = Object.freeze(/** @type {Array<[string, Record<string, unknown>]>} */ ([
  ["item_edit_open", { ref: "a".repeat(32) }],
  ["item_save", { type: "login", name: "Sample" }],
  ["item_new_prefill", { tab_id: TAB }],
  ["item_delete", { edit_id: "b".repeat(32) }],
  ["item_undo", { undo_id: "c".repeat(32) }],
  ["totp_preview", { totp_secret: "JBSWY3DPEHPK3PXP", name: "Sample" }],
]));
const EDIT_TYPES = SAMPLES.map(([type]) => type);

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const fail = (/** @type {string} */ code) => Object.assign(new Error(code), { code });
/** @param {Uint8Array} bytes */
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

// ---------------------------------------------------------------- items

/**
 * A stored item: its body as the fake core keeps it, its revision and the engine's marks.
 * @param {number} n @param {{ type?: string, name?: string, rev?: number, flags?: Record<string, unknown>, fields?: any[], body?: Record<string, unknown> }} [spec]
 */
function stored(n, { type = "login", name = `Item ${n}`, rev = 1, flags = {}, fields, body = {} } = {}) {
  const own = fields ?? (type === "login"
    ? [
      { id: "username", label: "User name", kind: "text", value: "anna" },
      { id: "password", label: "Password", kind: "password", value: STORED_PASSWORD },
    ]
    : []);
  return {
    id: idOf(n), rev, flags, pending: false,
    body: { item_type: type, name, favorite: false, fields: own, urls: type === "login" ? [{ url: `${ORIGIN}/`, matching: "host" }] : [], ...body },
  };
}

/** A card with every field of the importer. @param {number} n */
const card = (n) => stored(n, {
  type: "card",
  name: "Visa",
  fields: [
    { id: "cardholder_name", label: "Cardholder name", kind: "text", value: "Anna Berg" },
    { id: "brand", label: "Brand", kind: "text", value: "Visa" },
    { id: "number", label: "Card number", kind: "hidden", value: STORED_NUMBER },
    { id: "exp_month", label: "Expiry month", kind: "text", value: "12" },
    { id: "exp_year", label: "Expiry year", kind: "text", value: "2030" },
    { id: "code", label: "Security code", kind: "hidden", value: STORED_CODE },
  ],
});

/** The core's rule for a draft on an existing body, for the keys these tests use. @param {any} prev @param {any} draft */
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
    } else if (key !== "keep_password_history" && key !== "item_type") {
      next[key] = structuredClone(value);
    }
  }
  return next;
}

// ---------------------------------------------------------------- the world

/** The test variant's package with the feature off, built once for this file. @type {Promise<{ dir: string, load: (path: string) => Promise<any> }> | null} */
let offBuilt = null;
/** @type {(() => void) | null} */
let offCleanup = null;
const offPkg = () => {
  offBuilt ??= (async () => {
    const env = makeRoot();
    offCleanup = env.cleanup;
    const result = await build({ root: env.root, webRoot: env.webRoot, out: env.out, wasmTar: env.tarPath, manifest: "mv2", variant: "test", features: ["save", "unlock", "passkeys"] });
    return { dir: result.dir, load: (/** @type {string} */ path) => import(pathToFileURL(join(result.dir, ...path.split("/"))).href) };
  })();
  return offBuilt;
};
after(() => offCleanup?.());

/** Spies on a storage area: every call and its arguments. @param {any} area @param {any[]} calls @param {string} name */
const spied = (area, calls, name) =>
  new Proxy(area, {
    get(target, key) {
      const value = target[key];
      if (typeof value !== "function") return value;
      return (/** @type {unknown[]} */ ...args) => {
        calls.push({ area: name, method: String(key), args: structuredClone(args) });
        return value.apply(target, args);
      };
    },
  });

/**
 * The background as main.mjs wires it for the edit form, over a fake core and engine: the core host, the lock, the
 * router with the list's and the edit form's handlers, the fill flow (whose references the edit form reads) and the edit
 * flow and writer through the package's generated `edit.gen.mjs`, so a package with the feature off has neither.
 * @param {{ items?: ReturnType<typeof stored>[], off?: boolean }} [options]
 */
async function editWorld({ items = [stored(1)], off = false } = {}) {
  const { load, dir } = await (off ? offPkg() : pkg());
  const [{ createCoreHost, CORE_OPS }, { createLock, LOCK_AT_KEY, LOCK_EXEMPT }, { createRouter }, { createFillHost }, gen, ui, search, itemEdit] = await Promise.all([
    load("background/coreHost.mjs"),
    load("background/lock.mjs"),
    load("background/router.mjs"),
    load("background/fillFlow.mjs"),
    load("background/edit.gen.mjs"),
    load("pages/ui.mjs"),
    load("background/handlers/search.handler.mjs"),
    load("background/handlers/itemEdit.handler.mjs"),
  ]);
  const fake = createFakeBrowser();
  const clock = createClock(1_763_800_000_000);

  // ------------------------------------------------------------ the engine
  const live = new Map(items.map((i) => [i.id, structuredClone(i)]));
  /** Every write of the engine, with a copy of the draft as it was given. @type {any[]} */
  const calls = [];
  /** @type {Map<number, string>} */
  const handles = new Map();
  let nextHandle = 1;
  let created = 0;
  /** @type {Map<string, any>} */
  const trash = new Map();
  /** @type {Map<string, any>} */
  const outbox = new Map();
  /** @type {Set<(payload: any) => void>} */
  const changed = new Set();
  const net = { online: false };
  /** @param {any} it */
  const summaryOf = (it) => ({
    id: it.id, rev: it.rev, type: it.body.item_type, name: it.body.name, favorite: it.body.favorite === true,
    username: it.body.fields.find((/** @type {any} */ f) => f.id === "username")?.value ?? "",
    urls: it.body.urls.map((/** @type {any} */ u) => u.url), hasTotp: it.body.totp !== undefined,
    passkeySite: it.body.passkey?.rp_id ?? null, hasPasskey: it.body.passkey !== undefined, pending: it.pending === true,
    readOnly: it.flags.readOnly === true, damaged: it.flags.damaged === true, quarantined: it.flags.quarantined === true,
    blocked: it.flags.blocked === true, conflict: it.flags.conflict === true, missingOnServer: it.flags.missingOnServer === true,
    folders: [],
  });
  const verify = () => {
    const ids = [...outbox.keys()];
    for (const id of ids) {
      trash.set(id, outbox.get(id));
      outbox.delete(id);
    }
    if (ids.length > 0) for (const fn of [...changed]) fn({ ids });
  };
  const engine = {
    list: () => [...live.values()].map(summaryOf),
    async open(/** @type {string} */ id) {
      const it = live.get(id);
      if (!it) throw fail("not_found");
      const handle = nextHandle++;
      handles.set(handle, id);
      const view = {
        item_type: it.body.item_type, name: it.body.name, favorite: it.body.favorite === true,
        fields: it.body.fields.map((/** @type {any} */ f) => ({ id: f.id, label: f.label, kind: f.kind, value: ["password", "hidden"].includes(f.kind) ? null : f.value })),
        urls: it.body.urls, has_totp: it.body.totp !== undefined, has_notes: typeof it.body.notes === "string" && it.body.notes !== "",
        passkey: it.body.passkey ? { rp_id: it.body.passkey.rp_id } : null, folders: [], read_only: false,
      };
      return { handle, view, close: async () => void handles.delete(handle) };
    },
    async create(/** @type {any} */ draft) {
      calls.push({ op: "create", draft: structuredClone(draft) });
      created += 1;
      const id = idOf(200 + created);
      const { item_type: type, ...rest } = draft;
      live.set(id, { id, rev: 1, flags: {}, pending: true, body: { item_type: type, favorite: false, fields: [], urls: [], ...applyDraft({ fields: [] }, rest) } });
      return id;
    },
    async update(/** @type {string} */ id, /** @type {any} */ draft, /** @type {number} */ expectedRev) {
      calls.push({ op: "update", id, draft: structuredClone(draft), expectedRev });
      const it = live.get(id);
      if (!it) throw fail("not_found");
      if (it.rev !== expectedRev) throw fail("item_changed");
      it.body = applyDraft(it.body, draft);
      it.rev += 1;
      it.pending = true;
    },
    async remove(/** @type {string} */ id) {
      calls.push({ op: "remove", id });
      const it = live.get(id);
      if (!it) throw fail("not_found");
      live.delete(id);
      outbox.set(id, it);
    },
    async trash() {
      return [...trash.values()].map((e) => ({ id: e.id, name: e.body.name, deletedAt: 0 }));
    },
    async restoreFromTrash(/** @type {string} */ id) {
      calls.push({ op: "restore", id });
      const entry = trash.get(id);
      if (!entry) throw fail("not_found");
      trash.delete(id);
      live.set(id, { ...entry, rev: entry.rev + 2, pending: true });
    },
    async syncNow() {
      if (net.online) setTimeout(verify, 0);
    },
    on(/** @type {string} */ event, /** @type {(payload: any) => void} */ fn) {
      if (event !== "changed") throw new TypeError(event);
      changed.add(fn);
      return () => void changed.delete(fn);
    },
  };

  // ------------------------------------------------------------ the core
  /** The throwaway items of the preview: handle -> address. @type {Map<number, string>} */
  const throwaway = new Map();
  /** @type {Map<string, string>} */
  const sealed = new Map();
  const client = createFakeClient({
    vault: {
      ferret_aaguid: () => new Uint8Array(16),
      reveal_item_notes: (/** @type {number} */ handle) => String(live.get(/** @type {string} */ (handles.get(handle)))?.body.notes ?? ""),
      totp_parse: (/** @type {string} */ uri) => {
        if (uri.length > 1500) throw fail("too_large");
        const match = /^otpauth:\/\/totp\/([^?#]*)\?([^#]*)$/.exec(uri);
        if (!match) throw fail("malformed_otpauth");
        const params = new URLSearchParams(match[2]);
        if (params.has("counter") || !/^[A-Z2-7]+=*$/.test(params.get("secret") ?? "")) throw fail("malformed_otpauth");
        const path = decodeURIComponent(match[1]);
        const colon = path.indexOf(":");
        return {
          issuer: params.get("issuer") ?? (colon > 0 ? path.slice(0, colon) : null),
          label: colon > 0 ? path.slice(colon + 1) : path,
          digits: Number(params.get("digits") ?? 6),
          period: Number(params.get("period") ?? 30),
          algorithm: params.get("algorithm") ?? "SHA1",
        };
      },
      encrypt_item: (/** @type {Uint8Array} */ itemId, /** @type {number} */ _rev, /** @type {any} */ body) => {
        const envelope = `env-${hex(itemId)}`;
        sealed.set(envelope, String(body?.totp?.uri ?? ""));
        return { envelope, tag: "tag" };
      },
      open_item: (/** @type {Uint8Array} */ _id, /** @type {number} */ _rev, /** @type {string} */ envelope) => {
        const handle = 9000 + throwaway.size + sealed.size;
        throwaway.set(handle, /** @type {string} */ (sealed.get(envelope)));
        sealed.delete(envelope);
        return handle;
      },
      close_item: (/** @type {number} */ handle) => void throwaway.delete(handle),
      totp_code: (/** @type {number} */ handle, /** @type {number} */ seconds) => {
        if (!throwaway.has(handle)) throw fail("invalid_handle");
        return { code: "246810", seconds_left: 30 - (seconds % 30) };
      },
      page_origin: (/** @type {string} */ url) => {
        const parsed = new URL(url);
        if (!/^https?:$/.test(parsed.protocol)) throw fail("malformed_origin");
        return parsed.origin;
      },
      display_host: (/** @type {string} */ url) => {
        const host = new URL(url).hostname;
        return { a_label: host, unicode: domainToUnicode(host) };
      },
    },
  });

  // ------------------------------------------------------------ the browser
  /** The frames of each tab as `webNavigation` lists them. @type {Map<number, any[]>} */
  const tabFrames = new Map();
  /** Every tab the background asked the browser about. @type {number[]} */
  const navCalls = [];
  const webNavigation = {
    async getAllFrames(/** @type {{ tabId: number }} */ { tabId }) {
      navCalls.push(tabId);
      return structuredClone(tabFrames.get(tabId) ?? []);
    },
  };
  /** Every call of `storage.*`. @type {any[]} */
  const storageCalls = [];
  const storageSession = spied(createSessionStorage(), storageCalls, "session");
  const storageLocal = spied(createSessionStorage(), storageCalls, "local");
  const events = createAlarmsAndIdle();

  // ------------------------------------------------------------ the background
  /** @type {any} */
  let coreHost = null;
  const state = { syncRunning: true };
  const fillHost = createFillHost({
    syncHost: { engine: () => (coreHost?.state() === "unlocked" && state.syncRunning ? engine : null) },
    clipboard: { copy: async () => {} },
    scripting: { executeScript: async () => [] },
    tabs: { sendMessage: async () => undefined, create: async () => ({}) },
    source: null,
    now: clock.now,
    editableBy: gen.editableBy,
    editReasonOf: gen.editReasonOf,
  });
  /** Every call of the writer. @type {Array<{ op: string, args: any[] }>} */
  const writerCalls = [];
  /** @type {any} */
  let writer = null;
  const syncHost = {
    itemWriter() {
      if (coreHost?.state() !== "unlocked" || !state.syncRunning || typeof gen.createItemWriter !== "function") return null;
      if (writer === null) {
        const real = gen.createItemWriter({ engine, liveClient: coreHost.liveClient({ open: true }), language: "en" });
        writer = Object.fromEntries(["open", "save", "remove", "undo"].map((op) => [op, (/** @type {any[]} */ ...args) => {
          writerCalls.push({ op, args: op === "undo" ? [args[0]] : structuredClone(args) });
          return real[op](...args);
        }]));
      }
      return writer;
    },
  };
  const editFlow = gen.createEditFlow
    ? gen.createEditFlow({ refs: fillHost.refs, syncHost, webNavigation, serverHosts: async () => [SERVER_HOST, SERVER_HOST], now: clock.now })
    : null;
  const probes = {
    unlock_probe: {
      vault: false,
      worker: "none",
      run: async (/** @type {any} */ _c, /** @type {any} */ _a, /** @type {any} */ ctx) => {
        ctx.setUnlocked();
        return { ok: true };
      },
    },
  };
  coreHost = createCoreHost({ createClient: () => client, now: clock.now, ops: { ...fillHost.ops, ...(editFlow?.ops ?? {}), ...probes }, names: [...CORE_OPS, "unlock_probe"] });
  coreHost.onLocked(() => {
    writer = null;
  });
  fillHost.attach(coreHost);
  editFlow?.attach(coreHost);
  const lock = createLock({ alarms: events.alarms, idle: events.idle, storageSession, storageLocal, now: clock.now, coreHost });
  /** The session of the last port the router opened. */
  let lastSession = "";
  const router = createRouter({
    runtime: fake.runtime,
    lock,
    coreHost,
    handlers: [search.default, itemEdit.default],
    onSessionEnd: (/** @type {string} */ session) => {
      fillHost.endSession(session);
      editFlow?.endSession(session);
    },
    random: (/** @type {Uint8Array} */ bytes) => {
      globalThis.crypto.getRandomValues(bytes);
      lastSession = hex(bytes);
      return bytes;
    },
  });

  /** An extension page joined by a UI port: its `request`, its session and what the background sent it. */
  const popup = (path = "pages/popup.html") => {
    /** @type {ReturnType<typeof portPair> | null} */
    let pair = null;
    let session = "";
    const connection = ui.connectUi({
      connect: (/** @type {{ name: string }} */ { name }) => {
        pair = portPair(name, extensionPageSender(fake, path));
        router.onConnect(pair.background);
        session = lastSession;
        return pair.page;
      },
    });
    return {
      request: connection.request,
      close: connection.close,
      session: () => session,
      received: () => pair?.fromBackground ?? [],
    };
  };

  return {
    load,
    dir,
    fake,
    clock,
    client,
    engine,
    live,
    calls,
    handles,
    throwaway,
    trash,
    net,
    verify,
    tabFrames,
    navCalls,
    storageCalls,
    storageSession,
    storageLocal,
    fillHost,
    refs: fillHost.refs,
    editFlow,
    writerCalls,
    coreHost,
    lock,
    router,
    state,
    popup,
    itemEdit: itemEdit.default,
    LOCK_AT_KEY,
    LOCK_EXEMPT,
    /** Calls an operation of the core host. @param {string} op @param {any} args */
    call: (op, args) => coreHost.call(op, args),
    /** Opens the vault (no key: the fake core needs none). */
    async open() {
      await coreHost.call("unlock_probe");
      lock.touch();
      await tick();
    },
    /** A reference to item `n` for a session, as a search gives it. @param {string} session @param {number} n */
    copyRef: (session, n) => fillHost.refs.issue(session, "copy", { purpose: "copy", itemId: idOf(n) }),
    /** Waits until `condition()` holds. @param {() => unknown} condition @param {string} what */
    async until(condition, what) {
      for (let i = 0; i < 400; i += 1) {
        if (await condition()) return;
        await new Promise((resolve) => setTimeout(resolve, 1));
      }
      throw new Error(`never: ${what}`);
    },
  };
}

/** The writes the engine was given. @param {{ calls: any[] }} w */
const writes = (w) => w.calls.filter((c) => ["create", "update", "remove", "restore"].includes(c.op));

/** Opens item `n` for editing in `session` and returns the edit reference. @param {any} w @param {string} session @param {number} n */
async function editIdOf(w, session, n) {
  const opened = /** @type {any} */ (await w.call("item_edit_open", { session, ref: w.copyRef(session, n) }));
  assert.equal(opened.ok, true, JSON.stringify(opened));
  assert.equal(opened.editable, true, JSON.stringify(opened));
  return /** @type {string} */ (opened.edit_id);
}

/** A preview a second after the last one (so the limit of five a second does not decide). @param {any} w @param {string} totp @param {string} [name] @param {string} [session] */
async function preview(w, totp, name = "Example", session = S1) {
  w.clock.advance(1000);
  return /** @type {any} */ (await w.call("totp_preview", { session, totp_secret: totp, name }));
}

/** Whether `needle` is anywhere in `value`: in a string, nested, or in its JSON text. @param {unknown} value @param {string} needle */
function holds(value, needle) {
  const escaped = JSON.stringify(needle).slice(1, -1);
  /** @param {unknown} v @param {number} depth @returns {boolean} */
  const walk = (v, depth) => {
    if (depth > 12) return false;
    if (typeof v === "string") return v.includes(needle) || v.includes(escaped);
    if (v instanceof Uint8Array) return new TextDecoder().decode(v).includes(needle);
    if (Array.isArray(v)) return v.some((x) => walk(x, depth + 1));
    if (v !== null && typeof v === "object") return Object.entries(v).some(([k, x]) => k.includes(needle) || walk(x, depth + 1));
    return false;
  };
  if (walk(value, 0)) return true;
  try {
    return JSON.stringify(value)?.includes(escaped) === true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- the edit reference

test("edit_open_takes_a_fill_or_copy_ref_of_this_session_only", async () => {
  const w = await editWorld({ items: [stored(1, { name: "Example", body: { notes: "A note" } }), stored(2)] });
  await w.open();
  const copyRef = w.copyRef(S1, 1);
  const fillRef = w.refs.issue(S1, "fill", { purpose: "fill", itemId: idOf(2), tabId: TAB, frames: [{ frameId: 0, origin: ORIGIN }] });
  const opened = /** @type {any} */ (await w.call("item_edit_open", { session: S1, ref: copyRef }));
  assert.match(opened.edit_id, /^[0-9a-f]{32}$/);
  assert.deepEqual({ ...opened, edit_id: "x" }, {
    ok: true, edit_id: "x", type: "login", name: "Example", editable: true, username: "anna", email: "", url: `${ORIGIN}/`,
    has_password: true, has_totp: false, notes: "A note",
  });
  // A fill reference opens the form too (to edit is not to fill).
  assert.equal((/** @type {any} */ (await w.call("item_edit_open", { session: S1, ref: fillRef }))).editable, true);
  // Another session's reference, an unknown one and an edit reference are no reference to open.
  for (const [session, ref] of [[S2, copyRef], [S2, fillRef], [S1, "f".repeat(32)], [S1, opened.edit_id], [S1, 42]]) {
    assert.deepEqual(await w.call("item_edit_open", { session, ref }), { ok: false, reason: "not_found" }, `${session} ${ref}`);
  }
  assert.deepEqual(w.writerCalls.map((c) => c.op), ["open", "open"]);

  // Through the popup: a search's reference opens the form on that page only.
  const page = w.popup();
  const other = w.popup();
  const { handles } = /** @type {any} */ (await page.request("search", { query: "Example" }));
  const viewed = /** @type {any} */ (await page.request("item", { ref: handles[0].ref }));
  assert.deepEqual([viewed.editable, viewed.edit_reason], [true, undefined], "the item view says it can be edited");
  const form = /** @type {any} */ (await page.request("item_edit_open", { ref: handles[0].ref }));
  assert.deepEqual([form.ok, form.editable, form.name], [true, true, "Example"]);
  assert.deepEqual(await other.request("item_edit_open", { ref: handles[0].ref }), { ok: false, reason: "not_found" });
  // And the edit reference of one page is worth nothing on the other.
  assert.deepEqual(await other.request("item_save", { edit_id: form.edit_id, type: "login", name: "Taken" }), { ok: false, reason: "item_changed" });
  assert.deepEqual(writes(w), []);
});

test("an_edit_id_is_bound_to_the_rev_it_was_opened_at", async () => {
  const w = await editWorld({ items: [stored(1, { rev: 3 }), stored(2, { rev: 5 })] });
  await w.open();
  // The save writes from the revision the form was opened at.
  const first = await editIdOf(w, S1, 1);
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: first, type: "login", name: "Renamed" }), { ok: true, pending: true, ref: w.copyRef(S1, 1) });
  assert.deepEqual(writes(w).map((c) => [c.op, c.id, c.expectedRev]), [["update", idOf(1), 3]]);
  // A change made elsewhere after the form opened: nothing is written over it.
  const second = await editIdOf(w, S1, 1);
  /** @type {any} */ (w.live.get(idOf(1))).rev = 9;
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: second, type: "login", name: "Over it" }), { ok: false, reason: "item_changed" });
  assert.deepEqual(writes(w).length, 1);
  // ... and `item_changed` ends that reference: opening again is the way on.
  /** @type {any} */ (w.live.get(idOf(1))).rev = 4;
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: second, type: "login", name: "Over it" }), { ok: false, reason: "item_changed" });
  // The type is bound too, and a refusal of that kind leaves the reference.
  const typed = await editIdOf(w, S1, 2);
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: typed, type: "note", name: "A note" }), { ok: false, reason: "invalid_input" });
  // The deletion goes from that revision as well: (item, revision) of the reference.
  /** @type {any} */ (w.live.get(idOf(2))).rev = 6;
  assert.deepEqual(await w.call("item_delete", { session: S1, edit_id: typed }), { ok: false, reason: "item_changed" });
  assert.equal(w.live.has(idOf(2)), true, "a newer revision is not deleted unseen");
  const fresh = await editIdOf(w, S1, 2);
  const deleted = /** @type {any} */ (await w.call("item_delete", { session: S1, edit_id: fresh }));
  assert.deepEqual({ ...deleted, undo_id: "x" }, { ok: true, undo_id: "x", pending: true, has_passkey: false });
  assert.deepEqual(w.writerCalls.filter((c) => c.op === "remove").map((c) => c.args), [[{ itemId: idOf(2), rev: 5 }], [{ itemId: idOf(2), rev: 6 }]]);
  assert.deepEqual(writes(w).map((c) => c.op), ["update", "remove"]);
});

test("an_edit_id_dies_with_the_lock_and_the_popup_session", async () => {
  const w = await editWorld();
  await w.open();
  // A lock (and a new unlock) leaves no reference.
  const before = await editIdOf(w, S1, 1);
  await w.coreHost.lock("manual");
  await w.open();
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: before, type: "login", name: "After lock" }), { ok: false, reason: "item_changed" });
  assert.deepEqual(await w.call("item_delete", { session: S1, edit_id: before }), { ok: false, reason: "item_changed" });
  // The end of the page session ends its references, and only its own.
  const mine = await editIdOf(w, S1, 1);
  const theirs = await editIdOf(w, S2, 1);
  w.editFlow.endSession(S1);
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: mine, type: "login", name: "Gone" }), { ok: false, reason: "item_changed" });
  // A refusal the form can fix (no name) keeps the reference for the next try.
  assert.deepEqual(await w.call("item_save", { session: S2, edit_id: theirs, type: "login", name: "  " }), { ok: false, reason: "name_required" });
  assert.deepEqual(await w.call("item_save", { session: S2, edit_id: theirs, type: "login", name: "Kept" }), { ok: true, pending: true, ref: w.copyRef(S2, 1) });
  // Through a port: the page closes, and what it was given goes with it.
  const page = w.popup();
  const { handles } = /** @type {any} */ (await page.request("search", { query: "" }));
  const form = /** @type {any} */ (await page.request("item_edit_open", { ref: handles[0].ref }));
  const session = page.session();
  page.close();
  await w.until(() => w.refs.get(session, handles[0].ref) === null, "the page's session ends");
  assert.deepEqual(await w.call("item_save", { session, edit_id: form.edit_id, type: "login", name: "Closed" }), { ok: false, reason: "item_changed" });
  assert.deepEqual(writes(w).map((c) => c.op), ["update"]);
});

test("an_edit_id_dies_after_fifteen_minutes", async () => {
  const w = await editWorld();
  const { EDIT_ID_TTL_MS, UNDO_ID_TTL_MS, PREVIEW_PER_SECOND } = await w.load("background/editFlow.mjs");
  assert.deepEqual([EDIT_ID_TTL_MS, UNDO_ID_TTL_MS, PREVIEW_PER_SECOND], [900_000, 300_000, 5]);
  await w.open();
  const kept = await editIdOf(w, S1, 1);
  w.clock.advance(EDIT_ID_TTL_MS - 1);
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: kept, type: "login", name: "In time" }), { ok: true, pending: true, ref: w.copyRef(S1, 1) });
  const late = await editIdOf(w, S1, 1);
  w.clock.advance(EDIT_ID_TTL_MS);
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: late, type: "login", name: "Too late" }), { ok: false, reason: "item_changed" });
  const lateDelete = await editIdOf(w, S1, 1);
  w.clock.advance(EDIT_ID_TTL_MS);
  assert.deepEqual(await w.call("item_delete", { session: S1, edit_id: lateDelete }), { ok: false, reason: "item_changed" });
  // The Undo reference lives five minutes.
  const forUndo = await editIdOf(w, S1, 1);
  const { undo_id: undoId } = /** @type {any} */ (await w.call("item_delete", { session: S1, edit_id: forUndo }));
  w.clock.advance(UNDO_ID_TTL_MS);
  assert.deepEqual(await w.call("item_undo", { session: S1, undo_id: undoId }), { ok: false, reason: "not_in_trash" });
  assert.deepEqual(writes(w).map((c) => c.op), ["update", "remove"]);
  assert.deepEqual(w.writerCalls.filter((c) => c.op === "undo"), [], "a reference out of time never reaches the writer");
});

test("a_second_save_with_the_same_edit_id_is_refused", async () => {
  const w = await editWorld();
  await w.open();
  const id = await editIdOf(w, S1, 1);
  assert.equal((/** @type {any} */ (await w.call("item_save", { session: S1, edit_id: id, type: "login", name: "Once" }))).ok, true);
  assert.deepEqual(await w.call("item_save", { session: S1, edit_id: id, type: "login", name: "Twice" }), { ok: false, reason: "item_changed" });
  assert.deepEqual(await w.call("item_delete", { session: S1, edit_id: id }), { ok: false, reason: "item_changed" });
  // Two at once: the first takes the reference, the second finds none.
  const both = await editIdOf(w, S1, 1);
  const answers = /** @type {any[]} */ (await Promise.all([
    w.call("item_save", { session: S1, edit_id: both, type: "login", name: "First" }),
    w.call("item_save", { session: S1, edit_id: both, type: "login", name: "Second" }),
  ]));
  assert.deepEqual(answers.map((a) => a.ok).sort(), [false, true]);
  assert.deepEqual(answers.find((a) => !a.ok), { ok: false, reason: "item_changed" });
  assert.deepEqual(writes(w).map((c) => c.op), ["update", "update"]);
});

test("a_save_without_an_edit_id_only_makes_a_new_item", async () => {
  const w = await editWorld();
  await w.open();
  const saved = /** @type {any} */ (await w.call("item_save", { session: S1, type: "login", name: "New one", username: "anna", password: TYPED_PASSWORD, url: "https://new.example/" }));
  assert.deepEqual(writes(w).map((c) => c.op), ["create"]);
  assert.deepEqual(w.writerCalls.find((c) => c.op === "save")?.args[0], null, "no target: a new item");
  // Its reference shows and copies the new item; it never fills.
  assert.deepEqual(w.refs.get(S1, saved.ref), { purpose: "copy", itemId: idOf(201) });
  assert.deepEqual(saved, { ok: true, pending: true, ref: saved.ref });
  // The message cannot name an item or a revision: the schema has no such key.
  for (const key of ["id", "item_id", "rev", "itemId"]) {
    assert.throws(() => encode("item_save", { type: "login", name: "x", [key]: key === "rev" ? 1 : idOf(1) }), Error, key);
  }
  // A key of another type's form is the writer's to refuse: nothing is written.
  assert.deepEqual(await w.call("item_save", { session: S1, type: "login", name: "Mixed", card_number: TYPED_NUMBER }), { ok: false, reason: "invalid_input" });
  assert.deepEqual(writes(w).map((c) => c.op), ["create"]);
});

test("item_edit_open_shows_a_note_text_and_card_facts_and_never_a_stored_secret", async () => {
  const w = await editWorld({
    items: [
      stored(1, { body: { totp: { uri: `otpauth://totp/x?secret=${STORED_SECRET}` }, passkey: { rp_id: "login.example.net" } } }),
      stored(2, { type: "note", name: "Note", body: { notes: "The note's text" } }),
      card(3),
      stored(4, { flags: { blocked: true }, body: { notes: "Not read" } }),
      stored(5, { type: "identity", fields: [{ id: "first_name", label: "First name", kind: "text", value: "Anna" }] }),
    ],
  });
  await w.open();
  const login = /** @type {any} */ (await w.call("item_edit_open", { session: S1, ref: w.copyRef(S1, 1) }));
  assert.deepEqual([login.has_password, login.has_totp, login.passkey_site], [true, true, "login.example.net"]);
  const note = /** @type {any} */ (await w.call("item_edit_open", { session: S1, ref: w.copyRef(S1, 2) }));
  assert.deepEqual({ ...note, edit_id: "x" }, { ok: true, edit_id: "x", type: "note", name: "Note", editable: true, notes: "The note's text" });
  const shown = /** @type {any} */ (await w.call("item_edit_open", { session: S1, ref: w.copyRef(S1, 3) }));
  assert.deepEqual({ ...shown, edit_id: "x" }, {
    ok: true, edit_id: "x", type: "card", name: "Visa", editable: true, card_holder: "Anna Berg", card_brand: "Visa", card_exp_month: "12",
    card_exp_year: "2030", has_card_number: true, has_card_code: true,
  });
  // An item that cannot be edited here says why, and gets no reference.
  assert.deepEqual(await w.call("item_edit_open", { session: S1, ref: w.copyRef(S1, 4) }), { ok: true, type: "login", editable: false, edit_reason: "blocked" });
  assert.deepEqual(await w.call("item_edit_open", { session: S1, ref: w.copyRef(S1, 5) }), { ok: true, type: "identity", editable: false, edit_reason: "web_only" });
  // Nothing stored and secret came down, through the port either.
  const page = w.popup();
  const { handles } = /** @type {any} */ (await page.request("search", { query: "" }));
  for (const h of handles) await page.request("item_edit_open", { ref: h.ref });
  for (const secret of [STORED_PASSWORD, STORED_SECRET, STORED_NUMBER, STORED_CODE, "Not read"]) {
    assert.equal(holds([login, note, shown, page.received()], secret), false, secret);
  }
  // The item view gives the same gate: only with the feature on.
  const blocked = /** @type {any} */ (await page.request("item", { ref: handles.find((/** @type {any} */ h) => h.name === "Item 4").ref }));
  assert.deepEqual([blocked.editable, blocked.edit_reason], [false, "blocked"]);
});

test("item_edit_open_never_clips_a_value_and_refuses_one_over_its_limit_as_too_long", async () => {
  // The writer already refuses a stored value over the form's limits. The edit flow holds to the same rule for whatever
  // its writer gives it, and counts as the schema of the UI port counts (UTF-16 units, not code points): a value that does
  // not fit is never clipped (an untouched, clipped name would overwrite the stored one), the item is `too_long`, and no
  // edit reference is made for it.
  const { load } = await pkg();
  const gen = await load("background/edit.gen.mjs");
  const wide = (/** @type {number} */ units) => "\u{1F600}".repeat(Math.ceil(units / 2));
  /** @type {any} */
  let view = null;
  const flow = gen.createEditFlow({
    refs: { get: () => ({ purpose: "copy", itemId: idOf(1) }), issue: () => "r".repeat(32) },
    syncHost: { itemWriter: () => ({ open: async () => structuredClone(view) }) },
    webNavigation: { getAllFrames: async () => [] },
  });
  const open = () => flow.ops.item_edit_open.run({}, { session: S1, ref: "a".repeat(32) });
  const login = { rev: 1, type: "login", name: "x", username: "", email: "", url: "", notes: "", hasPassword: false, hasTotp: false, passkeySite: null, editable: true, editReason: null };
  const note = { rev: 1, type: "note", name: "x", notes: "", editable: true, editReason: null };
  const cardView = { rev: 1, type: "card", name: "x", card: { cardholder_name: "", brand: "", exp_month: "", exp_year: "" }, hasCardNumber: true, hasCardCode: true, editable: true, editReason: null };
  const cases = /** @type {Array<[string, any, (v: any, s: string) => void, string, number]>} */ ([
    ["name", login, (v, s) => (v.name = s), "name", 512],
    ["username", login, (v, s) => (v.username = s), "username", 512],
    ["email", login, (v, s) => (v.email = s), "email", 512],
    ["url", login, (v, s) => (v.url = s), "url", 2048],
    ["login notes", login, (v, s) => (v.notes = s), "notes", 16_384],
    ["note text", note, (v, s) => (v.notes = s), "notes", 16_384],
    ["card holder", cardView, (v, s) => (v.card.cardholder_name = s), "card_holder", 64],
    ["card brand", cardView, (v, s) => (v.card.brand = s), "card_brand", 64],
    ["card month", cardView, (v, s) => (v.card.exp_month = s), "card_exp_month", 64],
    ["card year", cardView, (v, s) => (v.card.exp_year = s), "card_exp_year", 64],
  ]);
  for (const [what, base, set, key, limit] of cases) {
    for (const long of ["y".repeat(limit + 1), wide(limit + 2)]) {
      view = structuredClone(base);
      set(view, long);
      const reply = /** @type {any} */ (await open());
      assert.deepEqual(reply, { ok: true, type: base.type, editable: false, edit_reason: "too_long" }, `${what} (${long.length} units)`);
    }
    // At the limit, in units, the value comes down whole, and the answer passes the schema of the port.
    view = structuredClone(base);
    set(view, wide(limit));
    const reply = /** @type {any} */ (await open());
    assert.equal(reply.editable, true, what);
    assert.equal(reply[key], wide(limit), `${what}: not clipped`);
    assert.doesNotThrow(() => encode("item_edit_open", reply, { id: "ui1", reply: true }), what);
  }
  // Through the real writer and the port as well: over-long notes are refused, and nothing of them comes down.
  const w = await editWorld({ items: [stored(1, { body: { notes: wide(16_386) } })] });
  await w.open();
  const page = w.popup();
  const { handles } = /** @type {any} */ (await page.request("search", { query: "" }));
  assert.deepEqual(await page.request("item_edit_open", { ref: handles[0].ref }), { ok: true, type: "login", editable: false, edit_reason: "too_long" });
});

// ---------------------------------------------------------------- Undo

test("undo_takes_only_an_undo_id_of_this_session", async () => {
  const w = await editWorld({ items: [stored(1), stored(2), stored(3)] });
  await w.open();
  const { undo_id: undoId } = /** @type {any} */ (await w.call("item_delete", { session: S1, edit_id: await editIdOf(w, S1, 1) }));
  assert.match(undoId, /^[0-9a-f]{32}$/);
  // Another session cannot use it, and does not use it up.
  assert.deepEqual(await w.call("item_undo", { session: S2, undo_id: undoId }), { ok: false, reason: "not_in_trash" });
  // An edit reference is not an Undo reference.
  const editId = await editIdOf(w, S1, 2);
  assert.deepEqual(await w.call("item_undo", { session: S1, undo_id: editId }), { ok: false, reason: "not_in_trash" });
  assert.deepEqual(w.writerCalls.filter((c) => c.op === "undo"), []);
  // The session's own: back from the trash once the deletion is verified, and only once.
  w.net.online = true;
  assert.deepEqual(await w.call("item_undo", { session: S1, undo_id: undoId }), { ok: true });
  assert.equal(w.live.has(idOf(1)), true);
  assert.deepEqual(await w.call("item_undo", { session: S1, undo_id: undoId }), { ok: false, reason: "not_in_trash" });
  assert.deepEqual(w.writerCalls.filter((c) => c.op === "undo").map((c) => c.args), [[idOf(1)]]);

  // An Undo that waits for the server ends with the page session: nothing is restored (F8).
  w.net.online = false;
  const { undo_id: waiting } = /** @type {any} */ (await w.call("item_delete", { session: S1, edit_id: editId }));
  const pending = w.call("item_undo", { session: S1, undo_id: waiting });
  await w.until(() => w.writerCalls.filter((c) => c.op === "undo").length === 2, "the Undo waits");
  w.editFlow.endSession(S1);
  assert.deepEqual(await pending, { ok: false, reason: "vault_locked" });
  w.verify();
  assert.equal(w.live.has(idOf(2)), false, "the item stays in the trash");
  assert.equal(w.trash.has(idOf(2)), true);

  // And with the lock.
  const { undo_id: locked } = /** @type {any} */ (await w.call("item_delete", { session: S2, edit_id: await editIdOf(w, S2, 3) }));
  const before = w.call("item_undo", { session: S2, undo_id: locked });
  await w.until(() => w.writerCalls.filter((c) => c.op === "undo").length === 3, "the second Undo waits");
  await w.coreHost.lock("manual");
  await assert.rejects(before, { code: "vault_locked" });
  w.verify();
  assert.equal(w.live.has(idOf(3)), false);
  assert.deepEqual(writes(w).map((c) => c.op), ["remove", "restore", "remove", "remove"]);
});

// ---------------------------------------------------------------- the preview

test("preview_returns_the_facts_and_the_code_and_never_the_secret", async () => {
  const w = await editWorld();
  await w.open();
  const uri = `otpauth://totp/Example:anna?secret=${TYPED_URI_SECRET}&issuer=Example&digits=6&period=30&algorithm=SHA1&image=https%3A%2F%2Fx.example%2Fi.png`;
  const reply = await preview(w, uri);
  assert.deepEqual({ ...reply, seconds_left: "x" }, { ok: true, issuer: "Example", label: "anna", digits: 6, period: 30, algorithm: "SHA1", code: "246810", seconds_left: "x", own_host: false });
  assert.ok(Number.isSafeInteger(reply.seconds_left) && reply.seconds_left >= 1 && reply.seconds_left <= 30);
  // A bare secret, in lower case with spaces: the name of the item is its label.
  const bare = await preview(w, TYPED_SECRET.toLowerCase().replace(/(.{4})/g, "$1 "), "My bank");
  assert.deepEqual([bare.ok, bare.label, bare.issuer, bare.code], [true, "My bank", undefined, "246810"]);
  // The core was given the address; the answer carries neither it nor the secret, and the throwaway item is closed.
  const parsed = w.client.calls.filter((c) => c.method === "totp_parse").map((c) => c.args[0]);
  assert.deepEqual(parsed, [uri.replace("&image=https%3A%2F%2Fx.example%2Fi.png", ""), `otpauth://totp/My%20bank?secret=${TYPED_SECRET}&algorithm=SHA1&digits=6&period=30`]);
  for (const needle of [TYPED_SECRET, TYPED_URI_SECRET, "otpauth"]) assert.equal(holds([reply, bare], needle), false, needle);
  assert.equal(w.throwaway.size, 0, "the throwaway item is closed");
  assert.deepEqual(writes(w), [], "nothing is written");
  // Through the popup, the same.
  const page = w.popup();
  w.clock.advance(1000);
  const shown = /** @type {any} */ (await page.request("totp_preview", { totp_secret: TYPED_SECRET, name: "My bank" }));
  assert.deepEqual([shown.ok, shown.code, shown.label], [true, "246810", "My bank"]);
  assert.equal(holds(page.received(), TYPED_SECRET), false);
});

test("preview_shortens_a_long_label_to_whole_characters_within_the_schema", async () => {
  // The label and the issuer are facts to read, not values to write back, so a long one is shortened: by UTF-16 units as
  // the schema counts them, and never in the middle of a character.
  const w = await editWorld();
  await w.open();
  const wide = (/** @type {number} */ units) => "\u{1F600}".repeat(Math.ceil(units / 2));
  const reply = await preview(w, `otpauth://totp/${wide(600)}?secret=${TYPED_SECRET}`);
  assert.equal(reply.ok, true);
  assert.equal(reply.label, wide(512));
  const odd = await preview(w, `otpauth://totp/a${wide(600)}?secret=${TYPED_SECRET}`);
  assert.equal(odd.label, `a${wide(510)}`, "the pair that would be cut in two is left out");
  const page = w.popup();
  w.clock.advance(1000);
  const shown = /** @type {any} */ (await page.request("totp_preview", { totp_secret: `otpauth://totp/${wide(600)}?secret=${TYPED_SECRET}`, name: "x" }));
  assert.deepEqual([shown.ok, shown.label], [true, wide(512)]);
});

test("preview_refuses_hotp_steam_and_oversized_input_with_one_reason", async () => {
  const w = await editWorld();
  await w.open();
  const cases = [
    `otpauth://hotp/Example?secret=${TYPED_SECRET}&counter=1`,
    `otpauth://totp/Example?secret=${TYPED_SECRET}&counter=1`,
    "steam://ABCDEFGH",
    `otpauth://totp/Example?secret=${"A".repeat(2100)}`, // over the form's limit
    `otpauth://totp/Example?secret=${TYPED_SECRET}&issuer=${"I".repeat(1600)}`, // within it, too large for the core
    `otpauth://totp/Example?secret=${TYPED_SECRET}&digits=9`, // facts outside what the form shows
    `otpauth://totp/Example?secret=${TYPED_SECRET}&algorithm=MD5`,
    "not-a-code!",
    "   ",
  ];
  for (const text of cases) assert.deepEqual(await preview(w, text), { ok: false, reason: "malformed_otpauth" }, text.slice(0, 40));
  // A name over its limit as well.
  assert.deepEqual(await preview(w, TYPED_SECRET, "n".repeat(513)), { ok: false, reason: "malformed_otpauth" });
  // The popup gets the one reason too, and has one text for it.
  const page = w.popup();
  w.clock.advance(1000);
  assert.deepEqual(await page.request("totp_preview", { totp_secret: "steam://ABCDEFGH", name: "x" }), { ok: false, reason: "malformed_otpauth" });
  const en = JSON.parse(readFileSync(join(w.dir, "locales.en.json"), "utf8"));
  assert.equal(en["edit.totp.invalid"], en["edit.error.malformed_otpauth"]);
  assert.equal(w.throwaway.size, 0);
});

test("preview_warns_when_the_issuer_names_the_signed_in_server", async () => {
  const w = await editWorld();
  await w.open();
  assert.equal((await preview(w, `otpauth://totp/x?secret=${TYPED_SECRET}&issuer=Ferret%20(${SERVER_HOST})`)).own_host, true, "the issuer");
  assert.equal((await preview(w, `otpauth://totp/Vault.Example.com:anna?secret=${TYPED_SECRET}`)).own_host, true, "the issuer of the label, any case");
  assert.equal((await preview(w, TYPED_SECRET, `Sign-in ${SERVER_HOST}`)).own_host, true, "a bare secret labelled with the name");
  assert.equal((await preview(w, `otpauth://totp/Example:anna?secret=${TYPED_SECRET}&issuer=Example`)).own_host, false, "another site");
});

test("preview_is_throttled_at_five_per_second", async () => {
  const w = await editWorld();
  await w.open();
  const ask = (/** @type {string} */ session) => w.call("totp_preview", { session, totp_secret: TYPED_SECRET, name: "x" }).then((/** @type {any} */ r) => (r.ok ? "ok" : r.reason));
  const parses = () => w.client.calls.filter((c) => c.method === "totp_parse").length;
  const first = [];
  for (let i = 0; i < 6; i += 1) first.push(await ask(S1));
  assert.deepEqual(first, ["ok", "ok", "ok", "ok", "ok", "throttled"]);
  assert.equal(parses(), 5, "a refused preview never reaches the core");
  // Per session.
  assert.equal(await ask(S2), "ok");
  w.clock.advance(999);
  assert.equal(await ask(S1), "throttled");
  w.clock.advance(1);
  assert.equal(await ask(S1), "ok");
  // The handler's text for it.
  const page = w.popup();
  const answers = [];
  for (let i = 0; i < 6; i += 1) answers.push(await page.request("totp_preview", { totp_secret: TYPED_SECRET, name: "x" }));
  assert.deepEqual(answers.at(-1), { ok: false, reason: "throttled" });
});

// ---------------------------------------------------------------- the prefill

test("prefill_takes_the_top_frame_from_web_navigation_not_from_the_popup", async () => {
  const w = await editWorld();
  await w.open();
  w.tabFrames.set(TAB, [
    { frameId: 0, parentFrameId: -1, url: "https://www.example.com/login?next=/home", documentId: "doc-1" },
    { frameId: 3, parentFrameId: 0, url: "https://evil.example/frame", documentId: "doc-3" },
  ]);
  const expected = { ok: true, name: "example.com", url: "https://www.example.com", host: "www.example.com" };
  // An address passed along is not read: the background asks the browser.
  assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: TAB, url: "https://evil.example/" }), expected);
  assert.deepEqual(w.navCalls, [TAB]);
  // The message has no place for one.
  assert.throws(() => encode("item_new_prefill", { tab_id: TAB, url: "https://evil.example/" }));
  const page = w.popup();
  assert.deepEqual(await page.request("item_new_prefill", { tab_id: TAB }), expected);
  // A top frame the browser lists twice, or one that failed to load, fills nothing in.
  w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url: "https://www.example.com/" }, { frameId: 0, parentFrameId: -1, url: "https://evil.example/" }]);
  assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: TAB }), { ok: true });
  w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url: "https://www.example.com/", errorOccurred: true }]);
  assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: TAB }), { ok: true });
  // Nothing was written: the prefill only fills the form.
  assert.deepEqual(writes(w), []);
});

test("prefill_is_empty_for_a_tab_without_a_web_page_and_unicode_for_an_idn_host", async () => {
  const w = await editWorld();
  await w.open();
  for (const url of ["about:blank", "about:newtab", "moz-extension://4d2f6a1e/pages/popup.html", "file:///home/anna/a.html", "data:text/html,x"]) {
    w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url }]);
    assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: TAB }), { ok: true }, url);
  }
  assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: 99 }), { ok: true }, "a tab with no frames");
  w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url: "https://www.bücher.example/shop" }]);
  assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: TAB }), {
    ok: true, name: "bücher.example", url: "https://www.xn--bcher-kva.example", host: "www.bücher.example",
  });
});

test("prefill_of_an_http_page_keeps_http", async () => {
  const w = await editWorld();
  await w.open();
  w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url: "http://intranet.example:8080/app/login" }]);
  assert.deepEqual(await w.call("item_new_prefill", { session: S1, tab_id: TAB }), { ok: true, name: "intranet.example", url: "http://intranet.example:8080", host: "intranet.example" });
});

// ---------------------------------------------------------------- the guards

test("every_edit_op_refuses_not_available_without_the_feature", async () => {
  // A package with the feature off: its generated module gives nothing, its handler refuses every type first.
  const off = await editWorld({ off: true });
  const gen = await off.load("background/edit.gen.mjs");
  assert.deepEqual({ ...gen }, { createItemWriter: null, editableBy: null, editReasonOf: null, createEditFlow: null });
  assert.equal(off.editFlow, null);
  await off.open();
  const page = off.popup();
  for (const [type, body] of SAMPLES) await assert.rejects(page.request(type, body), { code: "not_available" }, type);
  // Even a call that a port got through to the handler (a top-level page of the extension, an open vault).
  /** @type {unknown[]} */
  const called = [];
  for (const type of EDIT_TYPES) {
    const ctx = {
      channel: "ui", type, sender: extensionPageSender(off.fake, "pages/popup.html"), session: S1, state: () => "unlocked",
      runtime: { id: off.fake.runtime.id, getURL: (/** @type {string} */ p) => off.fake.runtime.getURL(p) },
      call: async (/** @type {unknown[]} */ ...args) => called.push(args),
    };
    await assert.rejects(Promise.resolve().then(() => off.itemEdit.handle({}, ctx)), { code: "not_available" }, type);
  }
  assert.deepEqual(called, []);
  // The core host of that package has no such operation.
  for (const type of EDIT_TYPES) await assert.rejects(off.call(type, { session: S1 }), { code: "unknown_core_op" }, type);
  // And the item view says nothing of editing.
  const { handles } = /** @type {any} */ (await page.request("search", { query: "" }));
  const viewed = /** @type {any} */ (await page.request("item", { ref: handles[0].ref }));
  assert.equal(viewed.ok, true);
  assert.equal("editable" in viewed || "edit_reason" in viewed, false);
  // With the feature on, the same view says it.
  const on = await editWorld();
  await on.open();
  const onPage = on.popup();
  const onHandles = /** @type {any} */ (await onPage.request("search", { query: "" })).handles;
  assert.equal((/** @type {any} */ (await onPage.request("item", { ref: onHandles[0].ref }))).editable, true);
});

test("every_edit_op_refuses_a_locked_vault", async () => {
  const w = await editWorld();
  await w.open();
  w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url: "https://www.example.com/" }]);
  const page = w.popup();
  const { handles } = /** @type {any} */ (await page.request("search", { query: "" }));
  await w.coreHost.lock("manual");
  const writerBefore = w.writerCalls.length;
  const coreBefore = w.client.calls.length;
  const bodies = new Map(SAMPLES);
  bodies.set("item_edit_open", { ref: handles[0].ref });
  for (const [type, body] of bodies) await assert.rejects(page.request(type, body), { code: "vault_locked" }, type);
  // The operations themselves need the open vault too.
  for (const type of EDIT_TYPES) await assert.rejects(w.call(type, { session: S1, ...bodies.get(type) }), { code: "vault_locked" }, type);
  assert.equal(w.writerCalls.length, writerBefore);
  assert.equal(w.client.calls.length, coreBefore);
  assert.deepEqual(w.navCalls, []);
  assert.deepEqual(writes(w), []);
});

test("edit_ops_move_the_lock_deadline", async () => {
  const w = await editWorld();
  for (const type of EDIT_TYPES) assert.equal(w.LOCK_EXEMPT.includes(type), false, type);
  await w.open();
  w.tabFrames.set(TAB, [{ frameId: 0, parentFrameId: -1, url: "https://www.example.com/" }]);
  const page = w.popup();
  const lockAt = async () => /** @type {number} */ ((await w.storageSession.get(w.LOCK_AT_KEY))[w.LOCK_AT_KEY]);
  for (const [type, body] of SAMPLES) {
    const before = await lockAt();
    w.clock.advance(30_000);
    await page.request(type, body);
    await w.until(async () => (await lockAt()) === before + 30_000, `${type} moves the deadline`);
  }
});

test("edit_ops_come_only_from_a_top_level_extension_page_and_no_content_script_reaches_the_writer", async () => {
  const w = await editWorld();
  await w.open();
  const before = w.writerCalls.length;
  // A content script: none of the types is a content type, so the router drops the message and nothing runs.
  for (const [type, body] of SAMPLES) {
    const raw = JSON.stringify({ v: 1, id: "m1", type, body });
    assert.equal(await w.router.onMessage(raw, contentScriptSender(w.fake, `${ORIGIN}/login`)), undefined, type);
    assert.equal(await w.router.onMessage(encode(type, body), contentScriptSender(w.fake, `${ORIGIN}/login`)), undefined, type);
  }
  // A sender the handler does not trust, whatever port it came on: refused before anything is called.
  /** @type {unknown[]} */
  const called = [];
  const runtime = { id: w.fake.runtime.id, getURL: (/** @type {string} */ p) => w.fake.runtime.getURL(p) };
  const senders = [
    extensionPageSender(w.fake, "pages/popup.html", { tab: { id: TAB }, frameId: 2 }),
    contentScriptSender(w.fake, `${ORIGIN}/login`),
    { id: "other@example.org", url: "moz-extension://0000/pages/popup.html", frameId: 0 },
  ];
  for (const sender of senders) {
    for (const type of EDIT_TYPES) {
      const ctx = { channel: "ui", type, sender, session: S1, runtime, state: () => "unlocked", call: async (/** @type {unknown[]} */ ...args) => called.push(args) };
      await assert.rejects(Promise.resolve().then(() => w.itemEdit.handle({}, ctx)), { code: "not_available" }, `${type} ${sender.url}`);
    }
    // ... and on the content channel.
    await assert.rejects(Promise.resolve().then(() => w.itemEdit.handle({}, { channel: "content", type: "item_save", sender, state: () => "unlocked", call: async () => called.push(1) })), { code: "not_available" });
  }
  assert.deepEqual(called, []);
  assert.equal(w.writerCalls.length, before);
  // In the package, the writer is reached only through the sync's `itemWriter()`: the sync makes it, the entry hands the
  // edit flow that one function, and the edit flow calls it; no content script imports any module of the edit path.
  /** @param {string} dir @returns {string[]} */
  const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
  const files = walk(w.dir).map((f) => f.slice(w.dir.length + 1).replace(/\\/g, "/")).filter((f) => f.endsWith(".mjs") && !f.includes("test-only/"));
  const naming = files.filter((f) => /\bitemWriter\s*\(/.test(readFileSync(join(w.dir, f), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")));
  assert.deepEqual(naming.sort(), ["background/editFlow.mjs", "background/main.mjs", "background/sync.mjs"]);
  const main = readFileSync(join(w.dir, "background", "main.mjs"), "utf8");
  const wired = main.split("\n").map((line) => line.trim()).filter((line) => !line.startsWith("//") && line.includes("itemWriter("));
  assert.deepEqual(wired, ["syncHost: { itemWriter: () => syncHost.itemWriter() },"]);
  for (const f of files.filter((p) => p.startsWith("content/"))) {
    const text = readFileSync(join(w.dir, f), "utf8");
    assert.equal(/editFlow|itemWrite|edit\.gen|sync\.mjs|itemEdit/.test(text), false, f);
  }
});

test("the_handler_has_a_text_for_every_reason_it_answers", async () => {
  const w = await editWorld();
  const [{ ITEM_WRITE_ERRORS }, { REASONS, reasonOf }] = await Promise.all([w.load("background/itemWrite.mjs"), w.load("background/handlers/itemEdit.handler.mjs")]);
  // The writer's codes and the preview's limit, and nothing else: every other code is `internal`.
  assert.deepEqual([...REASONS].sort(), [...ITEM_WRITE_ERRORS, "throttled"].sort());
  for (const lang of ["en", "nb"]) {
    const texts = JSON.parse(readFileSync(join(w.dir, `locales.${lang}.json`), "utf8"));
    for (const reason of REASONS) assert.ok(texts[`edit.error.${reason}`], `${lang}: ${reason}`);
  }
  assert.deepEqual(["locked", "worker_failed", "stopped", "kdf_out_of_memory", "not_offered", 42].map(reasonOf), ["vault_locked", "vault_locked", "vault_locked", "internal", "internal", "internal"]);
});

// ---------------------------------------------------------------- nothing typed is kept

test("typed_secrets_never_reach_storage_or_console", async () => {
  const w = await editWorld({ items: [stored(1), card(2)] });
  const methods = /** @type {const} */ (["log", "info", "warn", "error", "debug", "trace"]);
  /** @type {unknown[]} */
  const logged = [];
  const saved = Object.fromEntries(methods.map((m) => [m, console[m]]));
  for (const m of methods) console[m] = (/** @type {unknown[]} */ ...args) => void logged.push(args);
  const CONTROL = "Control-Needle-Seen-By-The-Spy";
  /** @type {ReturnType<typeof w.popup>} */
  let page;
  try {
    console.warn("control", { nested: [JSON.stringify({ value: CONTROL })] });
    await w.open();
    page = w.popup();
    const { handles } = /** @type {any} */ (await page.request("search", { query: "" }));
    const loginForm = /** @type {any} */ (await page.request("item_edit_open", { ref: handles.find((/** @type {any} */ h) => h.type === "login").ref }));
    assert.equal((/** @type {any} */ (await page.request("item_save", { edit_id: loginForm.edit_id, type: "login", name: "Item 1", password: TYPED_PASSWORD, totp_secret: TYPED_SECRET }))).ok, true);
    assert.equal((/** @type {any} */ (await page.request("item_save", { type: "login", name: "New", password: TYPED_PASSWORD, totp_secret: `otpauth://totp/New?secret=${TYPED_URI_SECRET}` }))).ok, true);
    const cardForm = /** @type {any} */ (await page.request("item_edit_open", { ref: handles.find((/** @type {any} */ h) => h.type === "card").ref }));
    assert.equal((/** @type {any} */ (await page.request("item_save", { edit_id: cardForm.edit_id, type: "card", name: "Visa", card_number: TYPED_NUMBER, card_code: TYPED_CODE }))).ok, true);
    assert.equal((/** @type {any} */ (await page.request("item_save", { type: "card", name: "New card", card_number: TYPED_NUMBER, card_code: TYPED_CODE, card_holder: "Anna Berg" }))).ok, true);
    w.clock.advance(1000);
    assert.equal((/** @type {any} */ (await page.request("totp_preview", { totp_secret: TYPED_SECRET, name: "x" }))).ok, true);
    // A refused save carries its typed values too.
    assert.equal((/** @type {any} */ (await page.request("item_save", { type: "login", name: " ", password: TYPED_PASSWORD }))).ok, false);
    await new Promise((resolve) => setTimeout(resolve, 20));
  } finally {
    for (const m of methods) console[m] = saved[m];
  }
  const needles = [TYPED_PASSWORD, TYPED_SECRET, TYPED_URI_SECRET, TYPED_NUMBER, TYPED_CODE];
  // The controls: the spies saw the background's own writes and the test's own line, and the search finds a needle
  // nested and JSON-encoded; and the typed values did go where they belong (the engine's drafts).
  assert.ok(w.storageCalls.some((c) => c.area === "session" && c.method === "set" && holds(c.args, w.LOCK_AT_KEY)), "the storage spy saw the lock's writes");
  assert.equal(holds(logged, CONTROL), true, "the console spy saw the planted line");
  assert.equal(holds([{ deep: [JSON.stringify({ x: JSON.stringify(TYPED_PASSWORD) })] }], TYPED_PASSWORD), true);
  for (const needle of [TYPED_PASSWORD, TYPED_NUMBER, TYPED_CODE]) assert.equal(holds(w.calls, needle), true, `the engine got ${needle}`);
  for (const needle of needles) {
    assert.equal(holds(w.storageCalls, needle), false, `storage: ${needle}`);
    assert.equal(holds(logged, needle), false, `console: ${needle}`);
    // Never back down to the page either.
    assert.equal(holds(/** @type {any} */ (page).received(), needle), false, `reply: ${needle}`);
  }
});
