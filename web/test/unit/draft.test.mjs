// The draft rules that the web vault's edit form and the extension's popup share (items/draft.mjs): what a form becomes in the
// core's own key names, and the scrub that empties a draft after the save.
import assert from "node:assert/strict";
import { test } from "node:test";
import { CARD_FIELDS as IMPORTER_CARD_FIELDS } from "../../src/import/map.mjs";
import { CARD_FIELDS, itemDraft, scrubDraft } from "../../src/items/draft.mjs";

const PASSWORD = "pw-SECRET-1";
const NUMBER = "4242424242424242";
const CODE = "123";

const LABELS = Object.freeze({
  username: "User name", password: "Password", email: "E-mail",
  cardholder_name: "Cardholder name", brand: "Brand", number: "Card number", exp_month: "Expiry month", exp_year: "Expiry year", code: "Security code",
});

/** A login as item_view shows it: the password and the PIN have no value. */
const LOGIN_FIELDS = Object.freeze([
  { id: "username", label: "User name", kind: "text", value: "ada" },
  { id: "password", label: "Password", kind: "password", value: null },
  { id: "pin", label: "PIN", kind: "hidden", value: null },
]);
const LOGIN_URLS = Object.freeze([{ url: "https://bank.example", matching: "domain" }, { url: "https://second.example", matching: "host" }]);

/** @param {Record<string, unknown>} [over] */
const editLogin = (over = {}) => ({ isNew: false, type: "login", loginRows: true, fields: LOGIN_FIELDS, urls: LOGIN_URLS, hasNotes: false, ...over });
/** @param {Record<string, unknown>} [over] */
const newItem = (type, over = {}) => ({ isNew: true, type, loginRows: type === "login", fields: [], urls: [], hasNotes: false, ...over });
/** What the web vault's form gives for an untouched login. @param {Record<string, unknown>} [over] */
const untouched = (over = {}) => ({ name: "Bank", favorite: false, username: "ada", password: "", url: "https://bank.example", totpUri: null, removeTotp: false, notes: null, folders: null, ...over });

test("an_unchanged_form_names_every_field_by_id_only", () => {
  const draft = itemDraft(editLogin(), untouched(), LABELS);
  assert.deepEqual(draft, {
    name: "Bank",
    favorite: false,
    fields: [{ id: "username" }, { id: "password" }, { id: "pin" }],
    urls: [{ url: "https://bank.example", matching: "domain" }, { url: "https://second.example", matching: "host" }],
  });
});

test("a_typed_password_on_an_edit_sets_keep_password_history", () => {
  const draft = itemDraft(editLogin(), untouched({ password: PASSWORD }), LABELS);
  assert.equal(draft.keep_password_history, true);
  assert.deepEqual(draft.fields, [{ id: "username" }, { id: "password", value: PASSWORD }, { id: "pin" }]);
});

test("a_new_item_never_sets_keep_password_history", () => {
  const draft = itemDraft(newItem("login"), untouched({ name: " Bank ", username: "ada", password: PASSWORD, url: "https://bank.example", favorite: true }), LABELS);
  assert.ok(!("keep_password_history" in draft));
  assert.deepEqual(draft, {
    name: "Bank",
    favorite: true,
    item_type: "login",
    fields: [
      { id: "username", label: "User name", kind: "text", value: "ada" },
      { id: "password", label: "Password", kind: "password", value: PASSWORD },
    ],
    urls: [{ url: "https://bank.example", matching: "host" }],
  });
});

test("a_cleared_username_is_sent_empty_and_an_untouched_one_goes_by_id_only", () => {
  const cleared = itemDraft(editLogin(), untouched({ username: "" }), LABELS);
  assert.deepEqual(cleared.fields?.[0], { id: "username", value: "" });
  const kept = itemDraft(editLogin(), untouched(), LABELS);
  assert.deepEqual(kept.fields?.[0], { id: "username" });
  // An item without a user name gets no empty field for an empty input.
  const none = itemDraft(editLogin({ fields: [LOGIN_FIELDS[1]] }), untouched({ username: "" }), LABELS);
  assert.deepEqual(none.fields, [{ id: "password" }]);
});

test("an_email_typed_on_an_item_without_one_adds_an_email_field_of_kind_email", () => {
  const draft = itemDraft(editLogin(), untouched({ email: "ada@example.com" }), LABELS);
  assert.deepEqual(draft.fields, [
    { id: "username" }, { id: "password" }, { id: "pin" },
    { id: "email", label: "E-mail", kind: "email", value: "ada@example.com" },
  ]);
  // One that the item has is changed in place, and an unchanged one goes by id only.
  const withEmail = editLogin({ fields: [...LOGIN_FIELDS, { id: "email", label: "E-mail", kind: "email", value: "ada@example.com" }] });
  assert.deepEqual(itemDraft(withEmail, untouched({ email: "ada@example.org" }), LABELS).fields?.[3], { id: "email", value: "ada@example.org" });
  assert.deepEqual(itemDraft(withEmail, untouched({ email: "ada@example.com" }), LABELS).fields?.[3], { id: "email" });
});

test("an_email_left_out_of_the_form_is_not_touched", () => {
  const withEmail = editLogin({ fields: [...LOGIN_FIELDS, { id: "email", label: "E-mail", kind: "email", value: "ada@example.com" }] });
  const draft = itemDraft(withEmail, untouched(), LABELS);
  assert.deepEqual(draft.fields, [{ id: "username" }, { id: "password" }, { id: "pin" }, { id: "email" }]);
  // Nor is an e-mail field added to an item without one.
  assert.ok(!itemDraft(editLogin(), untouched(), LABELS).fields?.some((f) => f.id === "email"));
});

test("the_first_url_is_replaced_and_the_rest_kept_with_their_matching", () => {
  const draft = itemDraft(editLogin(), untouched({ url: " https://bank.example/new " }), LABELS);
  assert.deepEqual(draft.urls, [{ url: "https://bank.example/new", matching: "domain" }, { url: "https://second.example", matching: "host" }]);
  // An emptied first address goes; the rest stay.
  assert.deepEqual(itemDraft(editLogin(), untouched({ url: "" }), LABELS).urls, [{ url: "https://second.example", matching: "host" }]);
  // An address left out of the form changes nothing.
  const { url: _url, ...noUrl } = untouched();
  assert.ok(!("urls" in itemDraft(editLogin(), noUrl, LABELS)));
});

test("a_new_url_gets_host_matching", () => {
  const draft = itemDraft(editLogin({ urls: [] }), untouched({ url: "https://new.example" }), LABELS);
  assert.deepEqual(draft.urls, [{ url: "https://new.example", matching: "host" }]);
  // A new login without an address has no urls key at all; an edit always says what its addresses are.
  assert.ok(!("urls" in itemDraft(newItem("login"), untouched({ url: "" }), LABELS)));
  assert.deepEqual(itemDraft(editLogin({ urls: [] }), untouched({ url: "" }), LABELS).urls, []);
});

test("a_draft_never_has_a_folders_key_unless_folders_were_given", () => {
  assert.ok(!("folders" in itemDraft(editLogin(), untouched(), LABELS)));
  const { folders: _folders, ...noFolders } = untouched();
  assert.ok(!("folders" in itemDraft(editLogin(), noFolders, LABELS)));
  const folders = ["Work"];
  assert.equal(itemDraft(editLogin(), untouched({ folders }), LABELS).folders, folders);
  assert.deepEqual(itemDraft(editLogin(), untouched({ folders: [] }), LABELS).folders, []);
});

test("remove_totp_wins_over_a_typed_address", () => {
  const uri = "otpauth://totp/Bank:ada?secret=JBSWY3DPEHPK3PXP&issuer=Bank";
  const removed = itemDraft(editLogin(), untouched({ totpUri: uri, removeTotp: true }), LABELS);
  assert.equal(removed.remove_totp, true);
  assert.ok(!("totp" in removed));
  const set = itemDraft(editLogin(), untouched({ totpUri: uri }), LABELS);
  assert.deepEqual(set.totp, { uri });
  assert.ok(!("remove_totp" in set));
  assert.ok(!("totp" in itemDraft(editLogin(), untouched(), LABELS)));
});

test("a_card_draft_uses_the_importers_field_ids_and_kinds", () => {
  // One list of card fields: the importer's ids and kinds, brand included, in its order.
  assert.deepEqual(CARD_FIELDS.map((f) => [...f]), IMPORTER_CARD_FIELDS.map(([, id, kind]) => [id, kind]));
  assert.ok(Object.isFrozen(CARD_FIELDS));
  const card = { cardholder_name: "Ada Lovelace", brand: "Visa", number: NUMBER, exp_month: "12", exp_year: "2030", code: CODE };
  const draft = itemDraft(newItem("card"), { name: "Visa", favorite: false, card }, LABELS);
  assert.deepEqual(draft, {
    name: "Visa",
    favorite: false,
    item_type: "card",
    fields: CARD_FIELDS.map(([id, kind]) => ({ id, label: LABELS[/** @type {keyof typeof LABELS} */ (id)], kind, value: card[/** @type {keyof typeof card} */ (id)] })),
  });
});

test("a_card_edit_sends_number_and_code_only_when_typed", () => {
  const start = {
    isNew: false, type: "card", loginRows: false, urls: [], hasNotes: false,
    fields: [
      { id: "cardholder_name", label: "Cardholder name", kind: "text", value: "Ada Lovelace" },
      { id: "brand", label: "Brand", kind: "text", value: "Visa" },
      { id: "number", label: "Card number", kind: "hidden", value: null },
      { id: "exp_month", label: "Expiry month", kind: "text", value: "12" },
      { id: "exp_year", label: "Expiry year", kind: "text", value: "2030" },
      { id: "code", label: "Security code", kind: "hidden", value: null },
    ],
  };
  const shown = { cardholder_name: "Ada Lovelace", brand: "Visa", exp_month: "12", exp_year: "2030" };
  const kept = itemDraft(start, { name: "Visa", favorite: false, card: { ...shown, number: "", code: "" } }, LABELS);
  assert.deepEqual(kept.fields, CARD_FIELDS.map(([id]) => ({ id })), "an empty number and code keep the stored ones");
  const typed = itemDraft(start, { name: "Visa", favorite: false, card: { ...shown, exp_year: "2031", number: NUMBER, code: "" } }, LABELS);
  assert.deepEqual(typed.fields, [
    { id: "cardholder_name" }, { id: "brand" }, { id: "number", value: NUMBER }, { id: "exp_month" }, { id: "exp_year", value: "2031" }, { id: "code" },
  ]);
  assert.ok(!("keep_password_history" in typed), "a card number is no password");
  // A cleared holder is sent empty, like a cleared user name.
  assert.deepEqual(itemDraft(start, { name: "Visa", favorite: false, card: { ...shown, cardholder_name: "" } }, LABELS).fields?.[0], { id: "cardholder_name", value: "" });
  // A card form leaves the login parts alone.
  assert.ok(!("urls" in typed) && !("totp" in typed) && !("remove_totp" in typed));
});

test("a_note_edit_replaces_the_text_and_an_emptied_one_sends_remove_notes", () => {
  const start = { isNew: false, type: "note", loginRows: false, fields: [], urls: [], hasNotes: true };
  assert.deepEqual(itemDraft(start, { name: "Memo", favorite: false, notes: "new text" }, LABELS), { name: "Memo", favorite: false, notes: "new text" });
  assert.deepEqual(itemDraft(start, { name: "Memo", favorite: false, notes: "" }, LABELS), { name: "Memo", favorite: false, remove_notes: true });
  // Notes that were not loaded, or left out of the form, are not touched.
  assert.deepEqual(itemDraft(start, { name: "Memo", favorite: false, notes: null }, LABELS), { name: "Memo", favorite: false });
  assert.deepEqual(itemDraft(start, { name: "Memo", favorite: false }, LABELS), { name: "Memo", favorite: false });
  // Empty notes on an item that had none: nothing to remove.
  assert.deepEqual(itemDraft({ ...start, hasNotes: false }, { name: "Memo", favorite: false, notes: "" }, LABELS), { name: "Memo", favorite: false });
});

test("a_note_draft_has_no_login_fields", () => {
  // The web vault's form always gives its login inputs; a note leaves them out of the draft.
  const draft = itemDraft(newItem("note"), untouched({ name: "Memo", username: "ada", password: PASSWORD, url: "https://bank.example", totpUri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", notes: "text" }), LABELS);
  assert.deepEqual(draft, { name: "Memo", favorite: false, item_type: "note", notes: "text" });
});

test("a_web_vault_edit_of_an_identity_is_byte_for_byte_the_same", () => {
  // An identity has no login rows in the web vault's form: its fields, addresses and code are left as they are.
  const start = {
    isNew: false, type: "identity", loginRows: false, hasNotes: true, urls: [{ url: "https://id.example", matching: "host" }],
    fields: [{ id: "first_name", label: "First name", kind: "text", value: "Ada" }, { id: "email", label: "E-mail", kind: "email", value: "ada@example.com" }],
  };
  const form = untouched({ name: " Ada ", favorite: true, username: "", password: "", url: "", notes: "", folders: ["Family"] });
  assert.equal(JSON.stringify(itemDraft(start, form, LABELS)), JSON.stringify({ name: "Ada", favorite: true, remove_notes: true, folders: ["Family"] }));
  // An identity that has a user name shows the login rows (the web vault's rule), and keeps every field by id.
  const withLogin = { ...start, loginRows: true, fields: [...start.fields, { id: "username", label: "User name", kind: "text", value: "ada" }] };
  assert.equal(
    JSON.stringify(itemDraft(withLogin, untouched({ name: "Ada", username: "ada", url: "https://id.example" }), LABELS)),
    JSON.stringify({ name: "Ada", favorite: false, fields: [{ id: "first_name" }, { id: "email" }, { id: "username" }], urls: [{ url: "https://id.example", matching: "host" }] }));
});

test("scrub_empties_every_value", () => {
  const folders = ["Work"];
  const draft = itemDraft(newItem("login"), untouched({
    name: "Bank", username: "ada", password: PASSWORD, totpUri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", notes: "notes-SECRET", folders,
  }), LABELS);
  const card = itemDraft(newItem("card"), { name: "Visa", favorite: false, card: { number: NUMBER, code: CODE } }, LABELS);
  scrubDraft(draft);
  scrubDraft(card);
  assert.equal(draft.name, "");
  assert.ok(draft.fields?.every((f) => f.value === ""));
  assert.equal(draft.notes, "");
  assert.equal(draft.totp?.uri, "");
  assert.deepEqual(draft.folders, []);
  assert.equal(folders.length, 0, "the list itself is emptied, not a copy");
  assert.ok(card.fields?.every((f) => f.value === ""));
  const text = JSON.stringify([draft, card]);
  for (const secret of [PASSWORD, NUMBER, "notes-SECRET", "JBSWY3DPEHPK3PXP", "ada", "Bank", "Visa"]) assert.ok(!text.includes(secret), secret);
  // A draft by ids only has nothing to empty and stays as it is.
  const ids = itemDraft(editLogin(), untouched(), LABELS);
  scrubDraft(ids);
  assert.deepEqual(ids.fields, [{ id: "username" }, { id: "password" }, { id: "pin" }]);
});
