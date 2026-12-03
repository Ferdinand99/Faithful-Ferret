import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CONTENT_TYPES,
  EDIT_LIMITS,
  EDIT_REASONS,
  FORBIDDEN_KEYS,
  MAX_MESSAGE_BYTES,
  PROTOCOL_VERSION,
  ProtocolError,
  PUSH_TYPES,
  REFUSAL_REASONS,
  REFUSED,
  UI_PORT,
  UI_TYPES,
  decode,
  encode,
  encodeRefusal,
} from "../../src/shared/protocol.mjs";
import { boolean, keysOf, object, string, walk } from "../../src/shared/schema.mjs";

/** @param {Record<string, unknown>} over */
function envelope(over = {}) {
  return JSON.stringify({ v: 1, id: "req-1", type: "lock", body: {}, ...over });
}

/** @param {() => unknown} fn @param {string} code */
function refuses(fn, code) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof ProtocolError, "a ProtocolError");
    assert.equal(err.code, code);
    return true;
  });
}

const frameReport = {
  request_id: "r1",
  self_origin: "https://example.com",
  fields: [
    { kind: "username", id: "f1" },
    { kind: "password", id: "f2" },
  ],
};
const fillField = {
  request_id: "r1",
  field: "password",
  value: "correct horse",
  expect: { origin: "https://example.com", frameUrl: "https://example.com/login" },
};

test("constants have the agreed values", () => {
  assert.equal(PROTOCOL_VERSION, 1);
  assert.equal(MAX_MESSAGE_BYTES, 65_536);
  assert.equal(UI_PORT, "ferret-ui");
});

test("encode and decode round-trip on every table", () => {
  const raw = encode("frame_report", frameReport, { id: "abc" });
  assert.deepEqual(decode(raw, CONTENT_TYPES), {
    id: "abc",
    type: "frame_report",
    body: frameReport,
  });
  const push = encode("fill_field", fillField);
  assert.equal(decode(push, PUSH_TYPES).body.value, "correct horse");
  const reply = encode("state", { state: "locked" }, { id: "s1", reply: true });
  assert.deepEqual(decode(reply, UI_TYPES, { reply: true }).body, { state: "locked" });
  assert.match(JSON.parse(encode("lock", {})).id, /^[A-Za-z0-9_-]{1,64}$/);
});

test("encode refuses a body that does not fit its schema", () => {
  refuses(() => encode("nope", {}), "unknown_type");
  refuses(() => encode("lock", { extra: 1 }), "bad_shape");
  refuses(() => encode("lock", {}, { id: "bad id" }), "bad_shape");
  // A content type has no reply.
  refuses(() => encode("frame_report", frameReport, { reply: true }), "unknown_type");
});

test("decode_refuses_unknown_types_extra_keys_wrong_version_and_oversized_messages", () => {
  // Unknown types, also names that exist on Object.prototype.
  for (const type of ["nope", "__proto__", "constructor", "toString", "hasOwnProperty", ""]) {
    refuses(() => decode(envelope({ type }), UI_TYPES), "unknown_type");
  }
  // Extra keys, in the envelope and in the body.
  refuses(() => decode(envelope({ extra: 1 }), UI_TYPES), "bad_shape");
  refuses(() => decode(envelope({ body: { extra: 1 } }), UI_TYPES), "bad_shape");
  refuses(
    () => decode('{"v":1,"id":"a","type":"lock","body":{"__proto__":{}}}', UI_TYPES),
    "bad_shape",
  );
  refuses(
    () => decode('{"v":1,"id":"a","type":"lock","body":{"constructor":1}}', UI_TYPES),
    "bad_shape",
  );
  // A missing key.
  for (const key of ["v", "id", "type", "body"]) {
    const parsed = JSON.parse(envelope());
    delete parsed[key];
    refuses(() => decode(JSON.stringify(parsed), UI_TYPES), "bad_shape");
  }
  // The version.
  refuses(() => decode(envelope({ v: 2 }), UI_TYPES), "bad_version");
  refuses(() => decode(envelope({ v: 0 }), UI_TYPES), "bad_version");
  refuses(() => decode(envelope({ v: -1 }), UI_TYPES), "bad_version");
  refuses(() => decode(envelope({ v: "1" }), UI_TYPES), "bad_shape");
  refuses(() => decode(envelope({ v: 1.5 }), UI_TYPES), "bad_shape");
  refuses(() => decode(envelope({ v: null }), UI_TYPES), "bad_shape");
  // A newer version is refused as such, also with a type we do not know.
  refuses(() => decode(envelope({ v: 2, type: "nope" }), UI_TYPES), "bad_version");
  // Size: by length, and by bytes for multi-byte text.
  refuses(() => decode("x".repeat(MAX_MESSAGE_BYTES + 1), UI_TYPES), "too_large");
  const wide = "é".repeat(MAX_MESSAGE_BYTES / 2);
  assert.ok(wide.length < MAX_MESSAGE_BYTES);
  refuses(() => decode(envelope({ body: { query: wide } }), UI_TYPES), "too_large");
  // Not a message.
  for (const raw of [undefined, null, 1, {}, [], "", "{", "null", "[]", "1", '"x"']) {
    refuses(() => decode(/** @type {any} */ (raw), UI_TYPES), "bad_shape");
  }
  refuses(() => decode(envelope({ id: "has space" }), UI_TYPES), "bad_shape");
  refuses(() => decode(envelope({ id: "a".repeat(65) }), UI_TYPES), "bad_shape");
  refuses(() => decode(envelope({ id: 1 }), UI_TYPES), "bad_shape");
  refuses(() => decode(envelope({ type: 1 }), UI_TYPES), "bad_shape");
  // The same message passes when it is right.
  assert.equal(decode(envelope(), UI_TYPES).type, "lock");
});

test("an error never carries the value that caused it", () => {
  const secret = "Z".repeat(2000);
  try {
    decode(envelope({ type: "unlock", body: { mp: secret } }), UI_TYPES);
    assert.fail("should refuse");
  } catch (err) {
    assert.ok(err instanceof ProtocolError);
    assert.ok(!err.message.includes("ZZZ"));
    assert.equal(err.path, "body.mp");
  }
});

test("a_content_type_on_the_ui_port_and_a_ui_type_from_a_content_script_are_both_refused", () => {
  const content = encode("frame_report", frameReport);
  const result = encode("fill_result", { request_id: "r1", ok: true });
  const ui = encode("lock", {});
  const fill = encode("fill", { ref: "h1", tab_id: 1, frame_id: 0 });
  const push = encode("fill_field", fillField);
  // A content type on the UI port.
  refuses(() => decode(content, UI_TYPES), "unknown_type");
  refuses(() => decode(result, UI_TYPES), "unknown_type");
  // A UI type from a content script.
  refuses(() => decode(ui, CONTENT_TYPES), "unknown_type");
  refuses(() => decode(fill, CONTENT_TYPES), "unknown_type");
  // The push type is not accepted on either inbound channel.
  refuses(() => decode(push, UI_TYPES), "unknown_type");
  refuses(() => decode(push, CONTENT_TYPES), "unknown_type");
  // And the inbound types are not accepted by a content script.
  refuses(() => decode(ui, PUSH_TYPES), "unknown_type");
  refuses(() => decode(content, PUSH_TYPES), "unknown_type");
  // A content type has no reply on any table.
  refuses(() => decode(content, CONTENT_TYPES, { reply: true }), "unknown_type");
  // No name is in two tables.
  const names = [UI_TYPES, CONTENT_TYPES, PUSH_TYPES].flatMap((t) => Object.keys(t));
  assert.equal(new Set(names).size, names.length);
});

test("fill_field_is_the_only_type_with_a_value_and_it_holds_one_value", () => {
  /** @type {string[]} */
  const holders = [];
  for (const table of [UI_TYPES, CONTENT_TYPES, PUSH_TYPES]) {
    for (const [type, def] of Object.entries(table)) {
      for (const schema of [def.request, def.reply]) {
        if (schema && keysOf(schema).includes("value")) holders.push(type);
      }
    }
  }
  // The generator's reply carries the value the core has just made, for the popup to show, and the offer's "Show" the
  // password of one offer, on a click; nothing else does.
  assert.deepEqual(holders.sort(), ["fill_field", "generate", "offer_reveal"]);

  // The body holds one value: one string, no array, nothing nested but `expect`.
  const def = /** @type {any} */ (PUSH_TYPES.fill_field.request);
  /** @type {string[]} */
  const arrays = [];
  walk(def, (node, path) => {
    if (node.kind === "array") arrays.push(path);
  });
  assert.deepEqual(arrays, []);
  assert.deepEqual(Object.keys(def.shape), ["request_id", "field", "value", "expect"]);
  assert.equal(def.shape.value.kind, "string");

  const ok = decode(encode("fill_field", fillField), PUSH_TYPES);
  assert.equal(ok.body.value, "correct horse");
  const raw = (/** @type {unknown} */ body) =>
    JSON.stringify({ v: 1, id: "a", type: "fill_field", body });
  refuses(() => decode(raw({ ...fillField, value: ["a", "b"] }), PUSH_TYPES), "bad_shape");
  refuses(() => decode(raw({ ...fillField, value: { a: "b" } }), PUSH_TYPES), "bad_shape");
  refuses(() => decode(raw({ ...fillField, values: ["a"] }), PUSH_TYPES), "bad_shape");
  refuses(() => decode(raw({ ...fillField, other: "b" }), PUSH_TYPES), "bad_shape");
  refuses(() => decode(raw({ ...fillField, value: "x".repeat(2049) }), PUSH_TYPES), "bad_shape");
  refuses(() => decode(raw({ ...fillField, field: "vk" }), PUSH_TYPES), "bad_shape");
  const noExpect = /** @type {any} */ ({ ...fillField });
  delete noExpect.expect;
  refuses(() => decode(raw(noExpect), PUSH_TYPES), "bad_shape");
});

test("a content script cannot send a message type that carries a value", () => {
  // The two content types carry ids, a flag, one origin, a length and the names of classes of characters, nothing else.
  assert.deepEqual(keysOf(CONTENT_TYPES.frame_report.request).sort(), [
    "fields",
    "forbid",
    "group",
    "id",
    "kind",
    "max",
    "request_id",
    "self_origin",
  ]);
  assert.deepEqual(keysOf(CONTENT_TYPES.fill_result.request).sort(), [
    "ok",
    "reason",
    "request_id",
  ]);
});

test("a_refusal_is_a_typed_reply_with_a_reason_from_a_fixed_list", () => {
  assert.equal(REFUSED, "refused");
  assert.deepEqual([...REFUSAL_REASONS], ["vault_locked", "not_available", "invalid_input", "internal_error"]);
  assert.equal(Object.isFrozen(REFUSAL_REASONS), true);
  for (const reason of REFUSAL_REASONS) {
    const raw = encodeRefusal("req-9", reason);
    // The page decodes it like any other reply of the UI channel.
    assert.deepEqual(decode(raw, UI_TYPES, { reply: true }), { id: "req-9", type: "refused", body: { reason } });
  }
  // A reason from anywhere else is sent as internal_error, never passed on.
  for (const reason of ["bad_credentials", "worker_failed", "hunter2", "", "VAULT_LOCKED", "vault_locked ", "x".repeat(5000)]) {
    assert.equal(JSON.parse(encodeRefusal("req-9", reason)).body.reason, "internal_error");
  }
  refuses(() => encodeRefusal("not an id!", "vault_locked"), "bad_shape");
  // The body has the reason and nothing else; the checker refuses more or less.
  for (const body of [{}, { reason: "vault_locked", extra: 1 }, { reason: "other" }, { reason: 5 }, null]) {
    refuses(() => decode(envelope({ type: "refused", body }), UI_TYPES, { reply: true }), "bad_shape");
  }
});

test("refused_is_not_a_request_or_a_content_type", () => {
  const raw = encodeRefusal("req-9", "vault_locked");
  // As a request, on any channel.
  for (const table of [UI_TYPES, CONTENT_TYPES, PUSH_TYPES]) refuses(() => decode(raw, table), "unknown_type");
  // As a reply, only on the UI channel.
  refuses(() => decode(raw, CONTENT_TYPES, { reply: true }), "unknown_type");
  refuses(() => decode(raw, PUSH_TYPES, { reply: true }), "unknown_type");
  // No table has a type of that name, and nothing can encode one.
  for (const table of [UI_TYPES, CONTENT_TYPES, PUSH_TYPES]) assert.equal(Object.hasOwn(table, REFUSED), false);
  refuses(() => encode("refused", { reason: "vault_locked" }), "unknown_type");
  refuses(() => encode("refused", { reason: "vault_locked" }, { reply: true }), "unknown_type");
  // The size limit applies to it as to everything.
  refuses(() => decode(" ".repeat(MAX_MESSAGE_BYTES + 1) + raw, UI_TYPES, { reply: true }), "too_large");
});

test("a_frame_id_of_the_size_firefox_gives_to_sub_frames_is_accepted", () => {
  // Measured in Firefox 153 and 159: the first sub-frame of a tab has frame id 17179869185.
  const raw = encode("fill", { ref: "h1", tab_id: 1, frame_id: 17_179_869_185 });
  assert.equal(decode(raw, UI_TYPES).body.frame_id, 17_179_869_185);
  refuses(() => encode("fill", { ref: "h1", tab_id: 1, frame_id: Number.MAX_SAFE_INTEGER + 2 }), "bad_shape");
  refuses(() => encode("fill", { ref: "h1", tab_id: 1, frame_id: -1 }), "bad_shape");
});

test("the_frame_id_bounds_are_exact_and_only_whole_numbers_pass", () => {
  const max = Number.MAX_SAFE_INTEGER;
  for (const ok of [0, 1, 2_147_483_648, 17_179_869_185, max]) {
    assert.equal(decode(encode("candidates", { tab_id: 1, frame_id: ok }), UI_TYPES).body.frame_id, ok, String(ok));
  }
  for (const bad of [max + 1, max + 2, -1, 1.5, Number.NaN, Infinity, "17179869185", null, undefined, 1e300]) {
    refuses(() => encode("candidates", { tab_id: 1, frame_id: /** @type {any} */ (bad) }), "bad_shape");
  }
  // From the wire: a number that JSON cannot hold exactly is not a safe integer, so it is refused as well.
  const wire = (/** @type {string} */ frame) => `{"v":1,"id":"a1","type":"candidates","body":{"tab_id":1,"frame_id":${frame}}}`;
  assert.equal(decode(wire("9007199254740991"), UI_TYPES).body.frame_id, max);
  refuses(() => decode(wire("9007199254740993"), UI_TYPES), "bad_shape");
  refuses(() => decode(wire("17179869185.5"), UI_TYPES), "bad_shape");
  // The tab id keeps its 32-bit bound: Firefox tab ids are small counters.
  refuses(() => encode("candidates", { tab_id: 2_147_483_648, frame_id: 0 }), "bad_shape");
});

// ------------------------------------------------------------------------- the `edit` feature: editing items in the popup

/** A raw UI message of `type` with `body`, for decode. @param {string} type @param {unknown} body */
const ui = (type, body) => JSON.stringify({ v: 1, id: "a", type, body });

test("limits_refuse_a_name_url_or_note_that_is_too_long", () => {
  // The limits of the form (design document, section 10.11): what the user typed goes up within them, and what the
  // background sends down for editing too. One over is refused, the limit itself passes.
  assert.deepEqual({ ...EDIT_LIMITS }, { name: 512, email: 512, username: 512, password: 1024, url: 2048, totp: 2048, notes: 16_384, card: 64 });
  const save = { type: "login", name: "Netflix" };
  /** @type {[string, number][]} */
  const fields = [
    ["name", EDIT_LIMITS.name], ["email", EDIT_LIMITS.email], ["username", EDIT_LIMITS.username], ["password", EDIT_LIMITS.password],
    ["url", EDIT_LIMITS.url], ["totp_secret", EDIT_LIMITS.totp], ["notes", EDIT_LIMITS.notes],
    ["card_holder", EDIT_LIMITS.card], ["card_brand", EDIT_LIMITS.card], ["card_number", EDIT_LIMITS.card],
    ["card_exp_month", EDIT_LIMITS.card], ["card_exp_year", EDIT_LIMITS.card], ["card_code", EDIT_LIMITS.card],
  ];
  for (const [key, max] of fields) {
    const type = key.startsWith("card_") ? "card" : "login";
    assert.equal(decode(ui("item_save", { ...save, type, [key]: "x".repeat(max) }), UI_TYPES).body[key].length, max, key);
    refuses(() => decode(ui("item_save", { ...save, type, [key]: "x".repeat(max + 1) }), UI_TYPES), "bad_shape");
  }
  // A typed secret is never empty: an empty field is left out and keeps the stored one.
  for (const key of ["password", "totp_secret", "card_number", "card_code"]) {
    refuses(() => decode(ui("item_save", { ...save, [key]: "" }), UI_TYPES), "bad_shape");
  }
  // A shown field may be emptied (the user cleared it): the empty text is a change.
  for (const key of ["email", "username", "url", "notes", "card_holder", "card_brand", "card_exp_month", "card_exp_year"]) {
    assert.equal(decode(ui("item_save", { ...save, [key]: "" }), UI_TYPES).body[key], "", key);
  }
  // Only the three types the popup makes or edits, and no other key.
  for (const type of ["identity", "other", "Login", ""]) refuses(() => decode(ui("item_save", { ...save, type }), UI_TYPES), "bad_shape");
  for (const key of ["id", "item_id", "rev", "folders", "favorite", "passkey", "fields", "value", "secret"]) {
    refuses(() => decode(ui("item_save", { ...save, [key]: "x" }), UI_TYPES), "bad_shape");
  }
  refuses(() => decode(ui("item_save", { type: "login" }), UI_TYPES), "bad_shape");
  // The preview: the pasted text and the name it is labelled with.
  assert.equal(decode(ui("totp_preview", { totp_secret: "x".repeat(EDIT_LIMITS.totp), name: "n".repeat(EDIT_LIMITS.name) }), UI_TYPES).type, "totp_preview");
  refuses(() => decode(ui("totp_preview", { totp_secret: "x".repeat(EDIT_LIMITS.totp + 1), name: "n" }), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("totp_preview", { totp_secret: "x", name: "n".repeat(EDIT_LIMITS.name + 1) }), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("totp_preview", { totp_secret: "", name: "n" }), UI_TYPES), "bad_shape");
  // What goes down for editing has the same limits.
  /** @type {[string, number][]} */
  const shown = [["name", EDIT_LIMITS.name], ["email", EDIT_LIMITS.email], ["username", EDIT_LIMITS.username], ["url", EDIT_LIMITS.url], ["notes", EDIT_LIMITS.notes],
    ["card_holder", EDIT_LIMITS.card], ["card_brand", EDIT_LIMITS.card], ["card_exp_month", EDIT_LIMITS.card], ["card_exp_year", EDIT_LIMITS.card]];
  for (const [key, max] of shown) {
    assert.equal(decode(ui("item_edit_open", { ok: true, [key]: "x".repeat(max) }), UI_TYPES, { reply: true }).body[key].length, max, key);
    refuses(() => decode(ui("item_edit_open", { ok: true, [key]: "x".repeat(max + 1) }), UI_TYPES, { reply: true }), "bad_shape");
  }
  // The prefill from the tab: a name and an address within the same limits.
  assert.equal(decode(ui("item_new_prefill", { ok: true, name: "n".repeat(EDIT_LIMITS.name), url: "u".repeat(EDIT_LIMITS.url) }), UI_TYPES, { reply: true }).type, "item_new_prefill");
  refuses(() => decode(ui("item_new_prefill", { ok: true, url: "u".repeat(EDIT_LIMITS.url + 1) }), UI_TYPES, { reply: true }), "bad_shape");
  // A note at its limit fits in one message.
  assert.ok(encode("item_save", { type: "note", name: "n".repeat(EDIT_LIMITS.name), notes: "x".repeat(EDIT_LIMITS.notes) }).length < MAX_MESSAGE_BYTES);
});

test("an_edit_id_and_an_undo_id_have_the_shape_of_a_ref", () => {
  for (const [type, key] of [["item_save", "edit_id"], ["item_delete", "edit_id"], ["item_undo", "undo_id"]]) {
    const base = type === "item_save" ? { type: "login", name: "n" } : {};
    assert.equal(decode(ui(type, { ...base, [key]: "a".repeat(64) }), UI_TYPES).body[key], "a".repeat(64), type);
    assert.equal(decode(ui(type, { ...base, [key]: "Ab_-9" }), UI_TYPES).body[key], "Ab_-9", type);
    for (const bad of ["", "a".repeat(65), "has space", "a/b", 1, null]) refuses(() => decode(ui(type, { ...base, [key]: bad }), UI_TYPES), "bad_shape");
  }
  // A new item carries no reference; a delete and an Undo always do.
  assert.equal(decode(ui("item_save", { type: "note", name: "n" }), UI_TYPES).body.edit_id, undefined);
  refuses(() => decode(ui("item_delete", {}), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("item_undo", {}), UI_TYPES), "bad_shape");
  // The replies hand out the same shape, and an edit reference never travels in the open reply of an Undo.
  assert.equal(decode(ui("item_edit_open", { ok: true, edit_id: "e".repeat(64) }), UI_TYPES, { reply: true }).body.edit_id.length, 64);
  assert.equal(decode(ui("item_delete", { ok: true, undo_id: "u".repeat(64) }), UI_TYPES, { reply: true }).body.undo_id.length, 64);
  refuses(() => decode(ui("item_undo", { ok: true, undo_id: "u1" }), UI_TYPES, { reply: true }), "bad_shape");
  refuses(() => decode(ui("item_edit_open", { ok: true, edit_id: "e".repeat(65) }), UI_TYPES, { reply: true }), "bad_shape");
});

test("the_edit_reply_carries_note_text_and_card_facts_but_never_number_or_code", () => {
  // What the popup gets to edit (design document, section 10.11): names, the first address, marks, a note's text and a
  // login's notes, and a card's holder, brand and expiry. Never a stored password, one-time code secret, card number or
  // security code: those are write-only, and only marks say that they exist.
  assert.deepEqual(keysOf(UI_TYPES.item_edit_open.reply).sort(), [
    "card_brand", "card_exp_month", "card_exp_year", "card_holder", "edit_id", "edit_reason", "editable", "email",
    "has_card_code", "has_card_number", "has_password", "has_totp", "name", "notes", "ok", "passkey_site", "reason", "type", "url", "username",
  ]);
  const card = {
    ok: true, edit_id: "e1", type: "card", name: "Visa", card_holder: "Anna Berg", card_brand: "Visa", card_exp_month: "04", card_exp_year: "2029",
    has_card_number: true, has_card_code: true, editable: true,
  };
  assert.deepEqual(decode(ui("item_edit_open", card), UI_TYPES, { reply: true }).body, card);
  const note = { ok: true, edit_id: "e2", type: "note", name: "Wi-Fi", notes: "Door code is on the fridge.\nGuest network: Ferret.", editable: true };
  assert.deepEqual(decode(ui("item_edit_open", note), UI_TYPES, { reply: true }).body, note);
  // Positive control: a planted stored value is refused, in each spelling it could have.
  for (const key of ["card_number", "card_code", "number", "code", "password", "totp_secret", "totp", "value", "secret", "cvv", "pin"]) {
    refuses(() => decode(ui("item_edit_open", { ...card, [key]: "4111111111111111" }), UI_TYPES, { reply: true }), "bad_shape");
  }
  // The marks are marks: a value in their place is refused.
  for (const key of ["has_card_number", "has_card_code", "has_password", "has_totp", "editable"]) {
    for (const bad of ["4111111111111111", "123", 1, null]) refuses(() => decode(ui("item_edit_open", { ...card, [key]: bad }), UI_TYPES, { reply: true }), "bad_shape");
  }
  // Why an item is not editable, from a fixed list (`shared` is kept for sharing and not used before it).
  assert.deepEqual([...EDIT_REASONS], ["read_only", "damaged", "quarantined", "blocked", "conflict", "missing", "web_only", "too_long", "shared"]);
  for (const why of EDIT_REASONS) {
    assert.equal(decode(ui("item_edit_open", { ok: true, editable: false, edit_reason: why }), UI_TYPES, { reply: true }).body.edit_reason, why);
    assert.equal(decode(ui("item", { ok: true, editable: false, edit_reason: why }), UI_TYPES, { reply: true }).body.edit_reason, why);
  }
  for (const why of ["readonly", "locked", "", "not_found"]) {
    refuses(() => decode(ui("item_edit_open", { ok: true, editable: false, edit_reason: why }), UI_TYPES, { reply: true }), "bad_shape");
    refuses(() => decode(ui("item", { ok: true, editable: false, edit_reason: why }), UI_TYPES, { reply: true }), "bad_shape");
  }
});

test("no_item_or_copy_reply_carries_a_hidden_field", () => {
  // The view of an item and the answer of a copy carry names and marks only (design document, section 10.1): no stored
  // password, code, card number or security code, and no note text either (that goes down only in the reply of
  // `item_edit_open`, after the click on Edit).
  assert.deepEqual(keysOf(UI_TYPES.item.reply).sort(), ["copyable", "edit_reason", "editable", "email", "favorite", "key_warnings", "name", "ok", "reason", "shareable", "shared_by", "shared_out", "type", "urls", "username", "why"]);
  assert.deepEqual(keysOf(UI_TYPES.copy.reply).sort(), ["ok", "reason"]);
  const view = { ok: true, name: "Netflix", username: "anna", type: "login", favorite: false, urls: ["https://netflix.com"], copyable: ["username", "password"], editable: true };
  assert.deepEqual(decode(ui("item", view), UI_TYPES, { reply: true }).body, view);
  for (const key of ["password", "value", "code", "totp_secret", "card_number", "card_code", "number", "notes", "fields", "secret", "has_password"]) {
    refuses(() => decode(ui("item", { ...view, [key]: "x" }), UI_TYPES, { reply: true }), "bad_shape");
    refuses(() => decode(ui("copy", { ok: true, [key]: "x" }), UI_TYPES, { reply: true }), "bad_shape");
  }
});

test("card_number_and_card_code_are_forbidden_elsewhere", () => {
  // Both names are forbidden in every schema, and the one place that may carry them is the request of `item_save`: what the
  // user typed into a card's form, up to the background, never down.
  assert.ok(FORBIDDEN_KEYS.includes("card_number") && FORBIDDEN_KEYS.includes("card_code"));
  /** @type {string[]} */
  const holders = [];
  for (const [channel, table] of Object.entries({ ui: UI_TYPES, content: CONTENT_TYPES, push: PUSH_TYPES })) {
    for (const [type, def] of Object.entries(table)) {
      for (const [direction, schema] of [["request", def.request], ["reply", def.reply]]) {
        if (!schema) continue;
        for (const key of keysOf(schema)) if (key === "card_number" || key === "card_code") holders.push(`${channel}/${type}/${direction}/${key}`);
      }
    }
  }
  assert.deepEqual(holders.sort(), ["ui/item_save/request/card_code", "ui/item_save/request/card_number"]);
  const card = { type: "card", name: "Visa", card_number: "4111111111111111", card_code: "123" };
  assert.deepEqual(decode(ui("item_save", card), UI_TYPES).body, card);
  for (const key of ["card_number", "card_code"]) {
    refuses(() => decode(ui("item_save", { ok: true, [key]: "4111" }), UI_TYPES, { reply: true }), "bad_shape");
    refuses(() => decode(ui("item_new_prefill", { tab_id: 1, [key]: "4111" }), UI_TYPES), "bad_shape");
    refuses(() => decode(ui("totp_preview", { totp_secret: "JBSWY3DP", name: "n", [key]: "4111" }), UI_TYPES), "bad_shape");
    refuses(() => decode(ui("item_delete", { ok: true, [key]: "4111" }), UI_TYPES, { reply: true }), "bad_shape");
    refuses(() => decode(ui("search", { query: "q", [key]: "4111" }), UI_TYPES), "bad_shape");
    refuses(() => decode(JSON.stringify({ v: 1, id: "a", type: "frame_report", body: { request_id: "r", self_origin: "https://a.example", fields: [], [key]: "4111" } }), CONTENT_TYPES), "bad_shape");
  }
  // A content script has no type of the feature at all: an edit is asked for from Ferret's own pages only.
  for (const type of ["item_edit_open", "item_save", "item_new_prefill", "item_delete", "item_undo", "totp_preview"]) {
    refuses(() => decode(ui(type, {}), CONTENT_TYPES), "unknown_type");
    refuses(() => decode(ui(type, {}), PUSH_TYPES), "unknown_type");
  }
});

test("note_text_and_card_details_go_down_only_in_the_reply_of_item_edit_open", () => {
  // Amended GC 94 and section 10.11: a note's text, a login's notes and a card's holder, brand and expiry are sent to a page
  // only in the reply of `item_edit_open`, after the click on Edit. They go up only in the request of `item_save`.
  const KEYS = ["notes", "card_holder", "card_brand", "card_exp_month", "card_exp_year"];
  /**
   * Where each of the keys is, as channel/type/direction.
   * @param {Record<string, Record<string, { request?: any, reply?: any }>>} tables
   */
  const holdersIn = (tables) => {
    /** @type {string[]} */
    const out = [];
    for (const [channel, table] of Object.entries(tables)) {
      for (const [type, def] of Object.entries(table)) {
        for (const [direction, schema] of [["request", def.request], ["reply", def.reply]]) {
          if (!schema) continue;
          for (const key of keysOf(schema)) if (KEYS.includes(key)) out.push(`${channel}/${type}/${direction}`);
        }
      }
    }
    return [...new Set(out)].sort();
  };
  const tables = { ui: UI_TYPES, content: CONTENT_TYPES, push: PUSH_TYPES };
  assert.deepEqual(holdersIn(tables), ["ui/item_edit_open/reply", "ui/item_save/request"]);
  // Positive control: a reply or a push that carried one would be found.
  const planted = {
    ...tables,
    ui: { ...UI_TYPES, item: { request: UI_TYPES.item.request, reply: object({ ok: boolean(), notes: string({ max: 10 }) }) } },
    push: { ...PUSH_TYPES, planted: { request: object({ card_brand: string({ max: 10 }) }) } },
  };
  assert.deepEqual(holdersIn(planted), ["push/planted/request", "ui/item/reply", "ui/item_edit_open/reply", "ui/item_save/request"]);
});

// ------------------------------------------------------------------------------------------------ sharing

/** The types of sharing from the extension's pages (spec Fase 1 § 10.1). */
const SHARING_TYPES = [
  "sharing_codes", "sharing_lookup", "sharing_waiting", "sharing_compare", "sharing_confirm", "share_open", "share_create", "share_outgoing", "share_stop_preview",
  "share_stop", "share_resume", "sharing_overview", "sharing_remove", "sharing_dismiss", "sharing_rotate", "sharing_accept_restore",
];
const REF32 = "ab".repeat(16);
const CODE30 = "12345 67890 12345 67890 12345 67890";

test("sharing_types_are_ui_only_and_refuse_unknown_keys", () => {
  for (const type of SHARING_TYPES) {
    assert.ok(Object.hasOwn(UI_TYPES, type), type);
    // A content script and a push have none of them.
    refuses(() => decode(ui(type, {}), CONTENT_TYPES), "unknown_type");
    refuses(() => decode(ui(type, {}), PUSH_TYPES), "unknown_type");
  }
  const requests = {
    sharing_lookup: { email: "kari@example.test" },
    sharing_waiting: { automatic: true },
    sharing_compare: { sender_ref: REF32 },
    sharing_confirm: { candidate_id: REF32, verdict: "match" },
    share_open: { ref: "h1" },
    share_create: { dialog_id: REF32, contact_id: REF32 },
    share_outgoing: {},
    share_stop_preview: { share_refs: [REF32] },
    share_stop: { stop_id: REF32 },
    share_resume: { share_ref: REF32 },
    sharing_overview: { automatic: true },
    sharing_remove: { contact_id: REF32 },
    sharing_dismiss: { ended_ref: REF32 },
    sharing_rotate: {},
    sharing_accept_restore: { epoch: 3 },
  };
  for (const [type, body] of Object.entries(requests)) {
    assert.deepEqual(decode(ui(type, body), UI_TYPES).body, body, type);
    // An unknown key is refused, and so is anything that could name an account, a share or an item.
    for (const key of ["account_id", "share_id", "item_id", "sharer_id", "keys", "extra"]) refuses(() => decode(ui(type, { ...body, [key]: "x" }), UI_TYPES), "bad_shape");
  }
  // References are 16 bytes of hex, nothing else; a verdict is one of two words; a stop names 1 to 10 shares.
  for (const id of ["AB".repeat(16), "ab".repeat(15), "ab".repeat(17), "zz".repeat(16)]) refuses(() => decode(ui("share_resume", { share_ref: id }), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("sharing_confirm", { candidate_id: REF32, verdict: "yes" }), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("share_stop_preview", { share_refs: [] }), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("share_stop_preview", { share_refs: Array(11).fill(REF32) }), UI_TYPES), "bad_shape");
  refuses(() => decode(ui("sharing_lookup", { email: "x".repeat(255) }), UI_TYPES), "bad_shape");
});

test("the_new_forbidden_keys_are_in_no_schema", () => {
  const NEW = ["ik_seal", "grant_sig", "keys_wrap", "seed_s", "seed_x"];
  for (const key of NEW) assert.ok(FORBIDDEN_KEYS.includes(key), key);
  /** @type {string[]} */
  const holders = [];
  for (const [channel, table] of Object.entries({ ui: UI_TYPES, content: CONTENT_TYPES, push: PUSH_TYPES })) {
    for (const [type, def] of Object.entries(table)) {
      for (const schema of [def.request, def.reply]) if (schema) for (const key of keysOf(schema)) if (NEW.includes(key)) holders.push(`${channel}/${type}/${key}`);
    }
  }
  assert.deepEqual(holders, []);
  // The same loop finds one where it is planted (positive control), and the codec refuses them in a message.
  /** @param {Record<string, any>} table */
  const holdersOf = (table) => Object.entries(table).flatMap(([type, def]) => [def.request, def.reply].filter(Boolean).flatMap((schema) => keysOf(schema).filter((key) => NEW.includes(key)).map((key) => `${type}/${key}`)));
  assert.deepEqual(holdersOf(UI_TYPES), []);
  const planted = { ...UI_TYPES, share_stop: { request: UI_TYPES.share_stop.request, reply: object({ ok: boolean(), ik_seal: string({ max: 8 }) }) } };
  assert.deepEqual(holdersOf(planted), ["share_stop/ik_seal"]);
  for (const key of NEW) {
    refuses(() => decode(ui("share_stop", { ok: true, [key]: "AAAA" }), UI_TYPES, { reply: true }), "bad_shape");
    refuses(() => decode(ui("sharing_lookup", { email: "a@example.test", [key]: "AAAA" }), UI_TYPES), "bad_shape");
  }
});

test("the_sharing_code_shape_is_six_groups_of_five_digits", () => {
  const reply = (/** @type {unknown} */ code) => ui("sharing_lookup", { ok: true, candidate_id: REF32, email: "kari@example.test", sharing_code: code, state: "unknown" });
  assert.equal(decode(reply(CODE30), UI_TYPES, { reply: true }).body.sharing_code, CODE30);
  for (const code of ["12345 67890 12345 67890 12345", "1234567890123456789012345678901234", "12345-67890-12345-67890-12345-67890", "abcde 67890 12345 67890 12345 67890", ` ${CODE30}`, `${CODE30} `, "12345  67890 12345 67890 12345 6789"]) {
    refuses(() => decode(reply(code), UI_TYPES, { reply: true }), "bad_shape");
  }
  // The same shape in every answer that carries a code.
  for (const [type, body] of [
    ["sharing_compare", { ok: true, candidate_id: REF32, email: "a@example.test", sharing_code: "1", state: "unknown" }],
    ["sharing_codes", { ok: true, own: "1", own_state: "open", contacts: [] }],
  ]) refuses(() => decode(ui(/** @type {string} */ (type), body), UI_TYPES, { reply: true }), "bad_shape");
});
