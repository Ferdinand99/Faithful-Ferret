// Checks on the release packages (pkg-web and pkg-node, built without
// `test-support`): what they export, what returns bytes, how big they are.
// Run: node --test tests/node/
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { root } from "./paths.mjs";

const pkg = (dir, file) => join(root, "bindings", "wasm", dir, file);
const dts = readFileSync(pkg("pkg-node", "ferret_core_wasm.d.ts"), "utf8");
const wasmBytes = readFileSync(pkg("pkg-web", "ferret_core_wasm_bg.wasm"));

/** `{ methods: ["Vault.open_item", ...], returns: Map(name -> type) }` from the .d.ts. */
function readDts(text) {
  const entries = new Map();
  let current = null;
  for (const line of text.split("\n")) {
    const klass = /^export class (\w+)/.exec(line);
    if (klass) {
      current = klass[1];
      continue;
    }
    if (line.startsWith("}")) current = null;
    const method = /^\s+(\w+)\((.*)\): (.+);$/.exec(line);
    const fn = /^export function (\w+)\((.*)\): (.+);$/.exec(line);
    if (current && method && method[1] !== "free") entries.set(`${current}.${method[1]}`, method[3]);
    else if (!current && fn) entries.set(fn[1], fn[3]);
  }
  return entries;
}

const exportsOf = readDts(dts);

test("the .d.ts is read", () => {
  assert.ok(exportsOf.size > 50, `${exportsOf.size} exports`);
  assert.ok(exportsOf.has("Vault.open_item"));
  assert.ok(exportsOf.has("UnlockJob.login_start"));
  assert.ok(exportsOf.has("argon2_export_key"));
});

test("exports_list_is_exactly_the_documented_one", () => {
  // Every function and method of the release package, by name. A new export
  // fails this test until it is listed here on purpose (and, if it returns
  // bytes or starts with `reveal_`, in the lists of the tests below).
  const documented = [
    "argon2_export_key", "argon2_pin_key", "check_code", "check_master_password", "display_host", "ferret_aaguid", "generate_passphrase",
    "generate_password", "import_header",
    "page_origin", "prf_salt_new", "same_site", "setup_qr_build", "setup_qr_parse", "sync_memory_new", "sync_memory_prune", "totp_parse",
    "UnlockJob.change_password", "UnlockJob.clear", "UnlockJob.confirm_password", "UnlockJob.create_account", "UnlockJob.login_finish",
    "UnlockJob.login_start", "UnlockJob.pin_unlock", "UnlockJob.reauth_grant", "UnlockJob.recover",
    "UnlockJob.recover_done", "UnlockJob.recover_sign", "UnlockJob.register_finish",
    "UnlockJob.register_start", "UnlockJob.rekey", "UnlockJob.unlock_password", "UnlockJob.unlock_prf",
    "UnlockJob.unlock_recovery", "Vault.accept_older_state", "Vault.accept_rows", "Vault.auth_public_key",
    "Vault.auth_sign", "Vault.check_server_methods", "Vault.clear_setup_secrets", "Vault.close_item",
    "Vault.context", "Vault.copy_item", "Vault.encrypt_item", "Vault.export_abort", "Vault.export_begin",
    "Vault.export_finish", "Vault.import_close", "Vault.import_open", "Vault.import_seal",
    "Vault.import_view", "Vault.is_locked", "Vault.item_field_equals", "Vault.item_view", "Vault.items_with_field_value", "Vault.lock", "Vault.make_checkpoint",
    "Vault.make_tombstone", "Vault.manifest_add_method", "Vault.manifest_remove_method", "Vault.match_page",
    "Vault.open_item",
    "Vault.passkey_candidates", "Vault.passkey_create", "Vault.passkey_create_abort", "Vault.passkey_create_confirm", "Vault.passkey_get",
    "Vault.passkey_import",
    "Vault.passkey_site", "Vault.prf_methods",
    "Vault.rekey_abort", "Vault.rekey_commit", "Vault.renew_recovery", "Vault.renew_recovery_after_restore", "Vault.reveal_emergency_sheet", "Vault.reveal_item_field",
    "Vault.reveal_item_notes", "Vault.reveal_password_history", "Vault.reveal_plain_export", "Vault.reveal_recovery_code",
    "Vault.reveal_secret_key_code", "Vault.reveal_totp_secret", "Vault.seed_pinned", "Vault.totp_code",
    "Vault.verify_checkpoint", "Vault.verify_recovery_setup", "Vault.verify_secret_key_entry",
    "Vault.verify_tombstone", "Vault.wrap_pin", "Vault.wrap_pin_key", "Vault.wrap_prf",
    // Sharing (delivery 2).
    "Vault.sharing_record_open", "Vault.sharing_record_seal", "Vault.user_keys_action", "Vault.user_keys_open",
    "Vault.user_keys_new", "Vault.user_keys_rotate", "Vault.user_keys_commit", "Vault.contacts_open",
    "Vault.contacts_list", "Vault.contact_candidate", "Vault.contact_confirm", "Vault.contact_remove",
    "Vault.contacts_floor", "Vault.contacts_rebase", "Vault.contacts_seal", "Vault.contacts_commit", "Vault.contacts_rollback",
    "Vault.share_seal", "Vault.row_sign", "Vault.rekey_item", "Vault.share_open", "Vault.open_shared_item",
    "Vault.share_close", "Vault.sharing_record_seal_floor", "Vault.sharing_floor_commit",
  ];
  assert.deepEqual([...exportsOf.keys()].sort(), [...documented].sort());
  // A new recovery key returns the public request values, never the key itself.
  assert.match(dts, /renew_recovery\(pinned: any, current: any, manifest: any\): any;/);
  assert.match(dts, /renew_recovery_after_restore\(pinned: any, current: any, manifest: any\): any;/);
  // The copy of an item is a method of the vault that returns the sealed row, not bytes.
  assert.match(dts, /copy_item\(handle: number, new_item_id: Uint8Array, now_ms: number, device\?: string \| null\): any;/);
});

test("the_export_list_has_the_four_new_names", () => {
  // The page address functions of the core: one method of the vault and three
  // functions that need no state.
  for (const name of ["Vault.match_page", "page_origin", "same_site", "display_host"]) {
    assert.ok(exportsOf.has(name), name);
  }
  // None of them is a reveal method: the allowlist stays as it is.
  for (const name of ["match_page", "page_origin", "same_site", "display_host"]) {
    assert.ok(!name.startsWith("reveal_"), name);
  }
});

test("same_site_and_display_host_are_exported_and_typed", () => {
  assert.match(dts, /export function same_site\(a: string, b: string\): boolean;/);
  assert.match(dts, /export function display_host\(page_url: string\): any;/);
  assert.match(dts, /export function page_origin\(page_url: string\): string;/);
  assert.match(dts, /match_page\(page_url: string, handles: Uint32Array\): any;/);
  // None of them returns bytes: no key, no secret.
  for (const name of ["Vault.match_page", "page_origin", "same_site", "display_host"]) {
    assert.ok(!/Uint8Array/.test(exportsOf.get(name)), name);
  }
});

test("wasm_exports_have_no_test_support", () => {
  for (const file of ["pkg-web", "pkg-node"]) {
    const module = new WebAssembly.Module(readFileSync(pkg(file, "ferret_core_wasm_bg.wasm")));
    const names = WebAssembly.Module.exports(module).map((e) => e.name);
    assert.ok(names.length > 60);
    const bad = names.filter((n) => /(^|_)test_|replay/.test(n));
    assert.deepEqual(bad, [], `${file} exports test-support functions`);
  }
  assert.ok(!/test_|replay|TestServer/.test(dts), "the .d.ts of the release names no test support");
});

test("reveal_allowlist_matches_exports", () => {
  const allowlist = readFileSync(join(root, "bindings", "wasm", "reveal-allowlist.txt"), "utf8")
    .split("\n")
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean)
    .sort();
  const exported = [...exportsOf.keys()]
    .map((k) => k.split(".").pop())
    .filter((n) => n.startsWith("reveal_"))
    .sort();
  assert.deepEqual(exported, allowlist);
  assert.ok(allowlist.length >= 4);
  // And none of them is a function that needs no vault: they are methods.
  for (const name of allowlist) {
    assert.ok([...exportsOf.keys()].some((k) => k === `Vault.${name}`), name);
  }
});

// Every export that returns a `Uint8Array`, and why it is not a key. A new one
// fails this test until it is listed here with a reason.
const BYTES_ALLOWED = {
  "Vault.auth_public_key": "pk_a, a public key",
  "Vault.auth_sign": "a signature (64 bytes), public",
  "Vault.export_finish": "the encrypted export file: ciphertext, to be saved",
  "UnlockJob.login_start": "KE1, a message of the OPAQUE protocol, public",
  "UnlockJob.register_start": "the OPAQUE registration request, public",
  "UnlockJob.recover_sign": "a signature (64 bytes), public",
  "UnlockJob.reauth_grant":
    "the one-time token for a plaintext export: a bearer permission that a fresh sign-in makes, not a key; the vault keeps a copy and the export uses it up",
  ferret_aaguid: "the AAGUID of Ferret, public (it is in every passkey response)",
  prf_salt_new: "the PRF salt of a new passkey registration: 32 random bytes, public (stored with the wrap)",
  sync_memory_new: "an empty rollback memory: item ids and revision numbers, public",
  "Vault.verify_checkpoint": "the updated rollback memory: item ids and revision numbers, public",
  "Vault.accept_older_state": "the new rollback memory: item ids and revision numbers, public",
  "Vault.accept_rows": "the new rollback memory: item ids and revision numbers, public",
  argon2_export_key:
    "K_exp: wraps the content key of one export file; it crosses between the job worker and the vault worker once and is wiped; it is not a vault key",
  "Vault.sharing_record_seal":
    "the device's sharing record sealed under K_record (a key derived from VK): ciphertext, stored at rest on the device",
  "Vault.sharing_record_seal_floor":
    "the same sealed record with a shared item's floor raised: ciphertext, stored at rest on the device",
};

test("no_export_returns_key_bytes", () => {
  const returning = [...exportsOf.entries()]
    .filter(([, type]) => /Uint8Array/.test(type))
    .map(([name]) => name)
    .sort();
  assert.deepEqual(returning, Object.keys(BYTES_ALLOWED).sort());
  for (const [name, why] of Object.entries(BYTES_ALLOWED)) assert.ok(why.length > 10, name);
  // The handoff of the old design is gone.
  for (const name of exportsOf.keys()) assert.ok(!/handoff/i.test(name), name);
  assert.ok(!/Handoff|adopt_handoff/.test(dts));
});

test("the_export_list_has_the_new_signatures", () => {
  // The PIN: the rule is an argument of the wrap and of the unlock, the device
  // secret is not, and the second half of setting a PIN takes the 32 bytes of
  // KEK_pin that the job worker made. Unlock with a passkey takes the record
  // of the device and nothing about a first use.
  assert.ok(dts.includes("wrap_pin(pin: Uint8Array, method_id: Uint8Array, rule: any): any;"), "wrap_pin(pin: Uint8Array, method_id: Uint8Array, rule: any): any;");
  assert.ok(dts.includes("wrap_pin_key(key: Uint8Array, device_salt: Uint8Array, method_id: Uint8Array): any;"), "wrap_pin_key(key: Uint8Array, device_salt: Uint8Array, method_id: Uint8Array): any;");
  assert.ok(dts.includes("pin_unlock(pin: Uint8Array, pinned: any, pin_wrap: any, rule: any): any;"), "pin_unlock(pin: Uint8Array, pinned: any, pin_wrap: any, rule: any): any;");
  assert.ok(dts.includes("unlock_prf(server_url: string, ctx: any, prf_output: Uint8Array, prf_wrap: any, pinned: any): any;"), "unlock_prf(server_url: string, ctx: any, prf_output: Uint8Array, prf_wrap: any, pinned: any): any;");
  assert.ok(dts.includes("export function argon2_pin_key(pin: Uint8Array, rule: any): any;"), "export function argon2_pin_key(pin: Uint8Array, rule: any): any;");
  assert.ok(!dts.includes("kek_dev_pin"), "no device secret in the binding");
  // The passkey candidates take the whole request of passkey_get (the core checks it before it answers); the site takes the RP ID or none.
  assert.ok(dts.includes("passkey_candidates(caller: any, request: any): any;"), "passkey_candidates(caller: any, request: any): any;");
  assert.ok(dts.includes("passkey_site(caller: any, rp_id?: string | null): any;"), "passkey_site(caller: any, rp_id?: string | null): any;");
  assert.ok(dts.includes("passkey_get(handle: number, request: any, caller: any, uv: any): any;"), "passkey_get is unchanged");
  // The import takes the draft of a new item and the passkey of another program; it returns the sealed item and the notes.
  assert.ok(dts.includes("passkey_import(item_id: Uint8Array, rev: number, draft: any, passkey: any, now_ms: number): any;"), "passkey_import(item_id: Uint8Array, rev: number, draft: any, passkey: any, now_ms: number): any;");
});

// `argon2_pin_key` returns an object that holds `KEK_pin`, so the check for a
// `Uint8Array` return type does not see it. It is listed here with its reason,
// and the one place in the source that puts a key into a reply is this one.
const KEYS_IN_OBJECTS = {
  argon2_pin_key:
    "KEK_pin (32 bytes): the PIN's Argon2id runs in the job worker and only this key crosses to the vault worker, which wraps the vault key with it; both copies are wiped; it is not a vault key",
};

test("only_the_pin_key_object_holds_a_key", () => {
  const dir = join(root, "bindings", "wasm", "src");
  const where = readdirSync(dir)
    .filter((f) => f.endsWith(".rs") && f !== "vector_ops.rs")
    .filter((f) => readFileSync(join(dir, f), "utf8").includes('set("key", '));
  assert.deepEqual(where, ["pin.rs"]);
  for (const [name, why] of Object.entries(KEYS_IN_OBJECTS)) {
    assert.ok(exportsOf.has(name) && why.length > 10, name);
    assert.ok(!/Uint8Array/.test(exportsOf.get(name)), `${name} returns an object`);
  }
});

test("every_secret_taking_export_copies_into_a_wiped_buffer", () => {
  // The glue wipes the arguments it knows are secret; each secret argument of
  // the exports has to be in its table.
  const source = readFileSync(join(root, "bindings", "wasm", "js", "protocol.mjs"), "utf8");
  for (const method of [
    "login_start", "register_start", "pin_unlock", "unlock_prf", "wrap_pin", "wrap_pin_key", "argon2_pin_key", "wrap_prf",
    "export_finish", "import_open", "argon2_export_key", "check_master_password", "reveal_plain_export",
  ]) {
    assert.ok(new RegExp(`\\b${method}:`).test(source), method);
  }
});

test("wasm_memory_maximum_is_1_gib", () => {
  // The memory section of the module: limits with a maximum.
  let p = 8;
  const leb = () => {
    let r = 0;
    let shift = 0;
    let b;
    do {
      b = wasmBytes[p++];
      r += (b & 0x7f) * 2 ** shift;
      shift += 7;
    } while (b & 0x80);
    return r;
  };
  let limits = null;
  while (p < wasmBytes.length && !limits) {
    const id = wasmBytes[p++];
    const size = leb();
    const end = p + size;
    if (id === 5) {
      leb(); // one memory
      const flags = wasmBytes[p++];
      const min = leb();
      const max = flags & 1 ? leb() : null;
      limits = { min, max };
    }
    p = end;
  }
  assert.ok(limits, "the module defines its memory");
  assert.equal(limits.max * 65536, 1024 * 1024 * 1024);
});

test("wasm_size_budget", () => {
  const raw = statSync(pkg("pkg-web", "ferret_core_wasm_bg.wasm")).size;
  console.log(`# wasm size: ${raw} bytes (${(raw / 1024 / 1024).toFixed(2)} MiB) of 2 MiB`);
  assert.ok(raw <= 2 * 1024 * 1024, `${raw} bytes`);
  assert.equal(raw, statSync(pkg("pkg-node", "ferret_core_wasm_bg.wasm")).size);
});

test("u32_args_table_matches_the_rust_signatures", async () => {
  // wasm-bindgen types both u32 and f64 as `number` in the .d.ts, so the
  // table of the u32 parameters is compared with the Rust signatures: every
  // exported `pub fn` with a `u32` or `Option<u32>` parameter has its place
  // in `U32_ARGS`, and the table has nothing else.
  const { U32_ARGS } = await import("../../bindings/wasm/js/protocol.mjs");
  const { readdirSync } = await import("node:fs");
  const dir = join(root, "bindings", "wasm", "src");
  const found = {};
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".rs") && f !== "vector_ops.rs")) {
    const text = readFileSync(join(dir, file), "utf8");
    for (const m of text.matchAll(/^\s*pub fn (\w+)\(([^)]*)\)/gm)) {
      // The parameters, without `self`; commas inside <> do not split.
      const params = [];
      let depth = 0;
      let current = "";
      for (const ch of m[2]) {
        if (ch === "<") depth++;
        if (ch === ">") depth--;
        if (ch === "," && depth === 0) {
          params.push(current.trim());
          current = "";
        } else current += ch;
      }
      if (current.trim()) params.push(current.trim());
      // `self`, and the Vault that the dispatcher puts first (the client does not pass it).
      const args = params.filter((p) => !/^(&?(mut )?self\b|vault: &(mut )?Vault)/.test(p));
      args.forEach((p, index) => {
        const type = p.split(":").slice(1).join(":").trim();
        if (type === "u32" || type === "Option<u32>") {
          (found[m[1]] ??= []).push([index, type !== "u32"]);
        }
      });
    }
  }
  assert.deepEqual(found, U32_ARGS);
});

test("u32_list_and_string_args_tables_match_the_rust_signatures", async () => {
  // A list of `u32` (`Vec<u32>`) and a `&str` are typed `Uint32Array` and
  // `string` in the .d.ts, but `wasm-bindgen` coerces what it is given, so
  // each position has its check in `protocol.mjs`.
  const { U32_LIST_ARGS, STRING_ARGS } = await import("../../bindings/wasm/js/protocol.mjs");
  const { readdirSync } = await import("node:fs");
  const dir = join(root, "bindings", "wasm", "src");
  const lists = {};
  const strings = {};
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".rs") && f !== "vector_ops.rs")) {
    const text = readFileSync(join(dir, file), "utf8");
    for (const m of text.matchAll(/^\s*pub fn (\w+)\(([^)]*)\)/gm)) {
      const params = [];
      let depth = 0;
      let current = "";
      for (const ch of m[2]) {
        if (ch === "<") depth++;
        if (ch === ">") depth--;
        if (ch === "," && depth === 0) {
          params.push(current.trim());
          current = "";
        } else current += ch;
      }
      if (current.trim()) params.push(current.trim());
      params
        .filter((p) => !/^(&?(mut )?self\b|vault: &(mut )?Vault)/.test(p))
        .forEach((p, index) => {
          const type = p.split(":").slice(1).join(":").trim();
          if (type === "Vec<u32>") (lists[m[1]] ??= []).push(index);
          if (type === "&str" && ["match_page", "page_origin", "same_site", "display_host"].includes(m[1])) {
            (strings[m[1]] ??= []).push([index, false]);
          }
        });
    }
  }
  assert.deepEqual(lists, U32_LIST_ARGS);
  for (const [method, positions] of Object.entries(strings)) {
    assert.deepEqual(STRING_ARGS[method], positions, method);
  }
});

test("bool_args_table_matches_the_rust_signatures", async () => {
  // A `bool` is typed `boolean` in the .d.ts, but `wasm-bindgen` coerces any
  // truthy value, so each position that decides what the user is told has its
  // check in `protocol.mjs`. A new `bool` parameter fails here until it is
  // listed (or listed as a position that needs no check, with a reason).
  const { BOOL_ARGS } = await import("../../bindings/wasm/js/protocol.mjs");
  const { readdirSync } = await import("node:fs");
  const dir = join(root, "bindings", "wasm", "src");
  const found = {};
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".rs") && f !== "vector_ops.rs")) {
    const text = readFileSync(join(dir, file), "utf8");
    for (const m of text.matchAll(/^\s*pub fn (\w+)\(([^)]*)\)/gm)) {
      const params = [];
      let depth = 0;
      let current = "";
      for (const ch of m[2]) {
        if (ch === "<") depth++;
        if (ch === ">") depth--;
        if (ch === "," && depth === 0) {
          params.push(current.trim());
          current = "";
        } else current += ch;
      }
      if (current.trim()) params.push(current.trim());
      params
        .filter((p) => !/^(&?(mut )?self\b|vault: &(mut )?Vault)/.test(p))
        .forEach((p, index) => {
          if (p.split(":").slice(1).join(":").trim() === "bool") (found[m[1]] ??= []).push(index);
        });
    }
  }
  assert.deepEqual(Object.fromEntries(Object.entries(found).filter(([m]) => m in BOOL_ARGS)), BOOL_ARGS);
  // Every export that takes a `bool` is checked, so a new one has to be listed
  // in `BOOL_ARGS` (a decision, not an oversight).
  const unchecked = Object.keys(found).filter((m) => !(m in BOOL_ARGS)).sort();
  assert.deepEqual(unchecked, []);
});

test("every_secret_argument_is_a_bytes_argument_and_every_key_is_listed", async () => {
  const { SECRET_ARGS, TEXT_ARGS, BYTES_ARGS } = await import("../../bindings/wasm/js/protocol.mjs");
  // Each secret position must be type-checked as a Uint8Array at the worker,
  // and each text position is a password: not all-zero checked, but typed.
  for (const [method, positions] of Object.entries(SECRET_ARGS)) {
    const checked = (BYTES_ARGS[method] ?? []).map(([i]) => i).sort();
    assert.deepEqual(checked, [...positions].sort(), method);
  }
  for (const [method, positions] of Object.entries(TEXT_ARGS)) {
    for (const i of positions) {
      const entry = (BYTES_ARGS[method] ?? []).find(([index]) => index === i);
      assert.ok(entry, `${method}[${i}] is text and is typed`);
      assert.equal(entry[2], false, `${method}[${i}]: a password is not rejected for being zero bytes`);
    }
  }
  // The keys that are refused when all zero: PRF output, K_exp, the device PIN
  // key, the export token.
  const zeroRefused = Object.entries(BYTES_ARGS)
    .flatMap(([method, list]) => list.filter(([, , zero]) => zero).map(([i]) => `${method}:${i}`))
    .sort();
  assert.deepEqual(zeroRefused, [
    "export_begin:3", "export_finish:0", "import_open:1", "reveal_plain_export:3", "unlock_prf:2",
    "wrap_pin_key:0", "wrap_prf:2",
  ]);
});

test("f64_args_table_matches_the_rust_signatures", async () => {
  // wasm-bindgen types f64 as `number`, like u32: the table of the f64
  // parameters is compared with the Rust signatures, so a new one cannot go
  // unchecked in JavaScript.
  const { F64_ARGS } = await import("../../bindings/wasm/js/protocol.mjs");
  const { readdirSync } = await import("node:fs");
  const dir = join(root, "bindings", "wasm", "src");
  const found = {};
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".rs") && f !== "vector_ops.rs")) {
    const text = readFileSync(join(dir, file), "utf8");
    for (const m of text.matchAll(/^\s*pub fn (\w+)\(([^)]*)\)/gm)) {
      const params = [];
      let depth = 0;
      let current = "";
      for (const ch of m[2]) {
        if (ch === "<") depth++;
        if (ch === ">") depth--;
        if (ch === "," && depth === 0) {
          params.push(current.trim());
          current = "";
        } else current += ch;
      }
      if (current.trim()) params.push(current.trim());
      params
        .filter((p) => !/^(&?(mut )?self\b|vault: &(mut )?Vault)/.test(p))
        .forEach((p, index) => {
          if (p.split(":").slice(1).join(":").trim() === "f64") (found[m[1]] ??= []).push(index);
        });
    }
  }
  const table = Object.fromEntries(
    Object.entries(F64_ARGS).map(([method, list]) => [method, list.map(([i]) => i)]),
  );
  assert.deepEqual(found, table);
  for (const list of Object.values(F64_ARGS)) {
    for (const [, kind] of list) assert.ok(["u64", "seconds", "millis"].includes(kind));
  }
});

test("the_plain_export_and_the_passkey_wrap_take_their_new_arguments", () => {
  // The .d.ts of the release names the token and the AAGUID arguments.
  assert.match(dts, /reveal_plain_export\(rows: any, format: string, include_passkeys: boolean, token: Uint8Array \| null \| undefined, now_ms: number\): string/);
  assert.match(dts, /wrap_prf\([^)]*aaguid: Uint8Array, stored_credential_ids: any\)/);
  assert.match(dts, /passkey_create_confirm\(pending: number\)/);
  assert.match(dts, /passkey_create_abort\(pending: number\)/);
  assert.match(dts, /reauth_grant\(vault: Vault, pw_wrap: any, now_ms: number\): Uint8Array/);
  assert.match(dts, /export function ferret_aaguid\(\): Uint8Array/);
});

test("the_export_list_has_the_new_names", () => {
  // The generator (two functions that need no vault), the comparison of a
  // field with a candidate (two methods) and the one new reveal method.
  for (const name of [
    "generate_password", "generate_passphrase", "Vault.item_field_equals", "Vault.items_with_field_value",
    "Vault.reveal_password_history",
  ]) {
    assert.ok(exportsOf.has(name), name);
  }
  // The comparison answers a boolean or handles, never bytes or text.
  assert.match(dts, /item_field_equals\(handle: number, field_id: string, candidate: string\): boolean;/);
  assert.match(dts, /items_with_field_value\(handles: Uint32Array, field_id: string, candidate: string\): Uint32Array;/);
  assert.match(dts, /reveal_password_history\(handle: number, index: number\): string;/);
});

test("generate_functions_are_exported_and_typed", () => {
  assert.match(dts, /export function generate_password\(options: any\): any;/);
  assert.match(dts, /export function generate_passphrase\(options: any\): any;/);
  for (const name of ["generate_password", "generate_passphrase"]) {
    assert.ok(!/Uint8Array/.test(exportsOf.get(name)), name);
  }
});

test("reveal_allowlist_has_reveal_password_history_and_nothing_else_new", () => {
  const allowlist = readFileSync(join(root, "bindings", "wasm", "reveal-allowlist.txt"), "utf8")
    .split("\n")
    .map((l) => l.replace(/#.*/, "").trim())
    .filter(Boolean)
    .sort();
  assert.deepEqual(allowlist, [
    "reveal_emergency_sheet", "reveal_item_field", "reveal_item_notes", "reveal_password_history",
    "reveal_plain_export", "reveal_recovery_code", "reveal_secret_key_code", "reveal_totp_secret",
  ]);
});

// The size of the release module (pkg-web, after wasm-opt) before the password
// generator, its word list, the field comparison and the password history were
// added: v0.7.0 with its dependency updates, built with the pinned toolchain.
// It is the base of a cumulative ceiling (below), not the budget of one
// feature: a feature that grows the module sets a new baseline in its own pull
// request and states its growth there, and only a reviewer raises the ceiling,
// in the pull request that crosses it.
const WASM_BYTES_BEFORE_GENERATOR = 1_330_115;

// The size of the release module before the import of a passkey
// (`Vault.passkey_import` and the core's `passkey_import` with its JWK reader):
// the module of main at that point.
const WASM_BYTES_BEFORE_PASSKEY_IMPORT = 1_436_892;

// The size of the release module before sharing (delivery 2): the module of
// the sharing branch with the core of sharing in place and no binding of it
// yet, so nothing of HPKE or X25519 was linked.
const WASM_BYTES_BEFORE_SHARING = 1_452_954;

test("wasm_size_grows_by_less_than_20_kib", () => {
  // The growth of the passkey import, up to the module before sharing (the
  // next feature with its own budget, below), which is fixed from then on.
  const growth = WASM_BYTES_BEFORE_SHARING - WASM_BYTES_BEFORE_PASSKEY_IMPORT;
  console.log(`# wasm growth of the passkey import: ${growth} bytes (${(growth / 1024).toFixed(1)} KiB)`);
  assert.ok(growth < 20 * 1024, `${growth} bytes`);
});

test("wasm_size_sharing_grows_by_less_than_200_kib", () => {
  // The bindings of sharing link HPKE (RFC 9180), X25519 and the sharing
  // module of the core into the release module. The budget was first 60 KiB.
  // The bindings measured 126.4 KiB (about 75 KiB for the exports and their
  // serde code, 25 KiB for the core's sharing module, 12 KiB of cryptography
  // and 10 KiB of allocator code), and by a decision of 2026-11-30 the budget
  // is 140 KiB. By a decision of 2026-12-02 it is 200 KiB (204,800 bytes): the
  // contact book's prune of deleted items and the "Keep mine" that keeps an
  // item's shares came after the 140 KiB, and the budget leaves room for the
  // fixes of the sharing review.
  const raw = statSync(pkg("pkg-web", "ferret_core_wasm_bg.wasm")).size;
  const growth = raw - WASM_BYTES_BEFORE_SHARING;
  console.log(`# wasm growth over the module before sharing: ${growth} bytes (${(growth / 1024).toFixed(1)} KiB)`);
  assert.ok(growth < 200 * 1024, `${growth} bytes`);
});

// The cumulative ceiling over the module before the generator. It was 100 KiB;
// the passkey candidates crossed it, and the reviewer of that pull request
// raised it to 120 KiB. Sharing (delivery 2) crossed 120 KiB: by a decision of
// 2026-11-30 the ceiling is 260 KiB from then on (sharing measured 126.4 KiB,
// 246.4 KiB in all), and sharing has its own budget of 140 KiB above (the other
// option, a second module for sharing, was not taken). By a decision of
// 2026-12-02 the sharing budget is 200 KiB and this ceiling 320 KiB (327,680
// bytes), raised by the same 59 KiB so the sharing budget can be used. Each
// feature has its own test above, with its own baseline.
test("wasm_size_grows_by_less_than_320_kib", () => {
  const raw = statSync(pkg("pkg-web", "ferret_core_wasm_bg.wasm")).size;
  const growth = raw - WASM_BYTES_BEFORE_GENERATOR;
  console.log(`# wasm growth over the module before the generator: ${growth} bytes (${(growth / 1024).toFixed(1)} KiB)`);
  assert.ok(growth < 320 * 1024, `${growth} bytes`);
});

test("the_binding_asks_the_core_only_for_the_validated_candidates", () => {
  // The core has a narrow `passkey_candidates` that looks at the RP ID and the
  // allow list only, and `passkey_candidates_for`, which checks the whole
  // request first. The chooser must never be built on the narrow one.
  const dir = join(root, "bindings", "wasm", "src");
  // Every mention of the name that is not the _for form, whatever the line
  // break or an alias (use ... as pc), apart from the binding's own method.
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".rs"))) {
    const text = readFileSync(join(dir, file), "utf8")
      .split("\n")
      .filter((l) => !/^\s*\/\//.test(l))
      .join("\n")
      .replace(/pub fn passkey_candidates\(/g, "")
      // The name of the vector operation (a string, not a call).
      .replace(/"passkey_candidates"/g, "");
    assert.deepEqual(text.match(/\bpasskey_candidates\b(?!_for)/g) ?? [], [], `${file} names the narrow passkey_candidates`);
  }
  const source = readFileSync(join(dir, "passkey.rs"), "utf8");
  assert.ok(/passkey_candidates_for\(&ctx, &req, &refs\)/.test(source));
});
