// Every text in every language the extension ships (src/locales/<lang>/<feature>.json): each language has every key of
// every feature that English has, and no other, each text keeps the placeholders of the English one (`{name}`, the form the
// catalog fills in), and no text is empty. English is the reference: a key that is added to English and not to another
// language fails here, in the change that adds it.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { extensionRoot } from "./buildHelpers.mjs";

const LOCALES = join(extensionRoot, "src", "locales");
/** The placeholders of the catalog (as web/src/i18n.mjs fills them in). */
const PLACEHOLDER = /\{([A-Za-z0-9_]+)\}/g;

/** @typedef {Record<string, Record<string, Record<string, string>>>} Catalogs language -> feature file -> key -> text */

/** The catalogs of the tree, by language and by feature file. @returns {Catalogs} */
function readCatalogs() {
  /** @type {Catalogs} */
  const out = {};
  for (const lang of readdirSync(LOCALES).sort()) {
    out[lang] = {};
    for (const name of readdirSync(join(LOCALES, lang)).sort()) {
      out[lang][name] = JSON.parse(readFileSync(join(LOCALES, lang, name), "utf8"));
    }
  }
  return out;
}

/** The placeholders of a text, sorted, each as often as it occurs. @param {string} text */
const placeholders = (text) => [...text.matchAll(PLACEHOLDER)].map((m) => m[1]).sort();

/**
 * What is wrong with a set of catalogs, against English.
 * @param {Catalogs} catalogs
 * @returns {{ missing: string[], extra: string[], placeholders: string[], empty: string[] }}
 */
function problems(catalogs) {
  const en = catalogs.en ?? {};
  const out = { missing: /** @type {string[]} */ ([]), extra: /** @type {string[]} */ ([]), placeholders: /** @type {string[]} */ ([]), empty: /** @type {string[]} */ ([]) };
  for (const [lang, files] of Object.entries(catalogs)) {
    for (const [name, entries] of Object.entries(files)) {
      for (const [key, text] of Object.entries(entries)) {
        if (typeof text !== "string" || text.trim() === "") out.empty.push(`${lang}/${name}: ${key}`);
      }
    }
    if (lang === "en") continue;
    for (const [name, entries] of Object.entries(en)) {
      for (const [key, text] of Object.entries(entries)) {
        const other = files[name]?.[key];
        if (other === undefined) {
          out.missing.push(`${lang}/${name}: ${key}`);
          continue;
        }
        if (typeof other === "string" && placeholders(other).join(",") !== placeholders(text).join(",")) {
          out.placeholders.push(`${lang}/${name}: ${key} has {${placeholders(other).join("}, {")}} for {${placeholders(text).join("}, {")}}`);
        }
      }
    }
    for (const [name, entries] of Object.entries(files)) {
      for (const key of Object.keys(entries)) if (en[name]?.[key] === undefined) out.extra.push(`${lang}/${name}: ${key}`);
    }
  }
  return out;
}

test("every_language_has_every_key_of_every_feature", () => {
  const catalogs = readCatalogs();
  const langs = Object.keys(catalogs);
  // The languages the extension ships today; a new folder is checked the same way.
  assert.ok(langs.includes("en") && langs.includes("nb"), langs.join(", "));
  for (const lang of langs) assert.match(lang, /^[a-z]{2}(?:-[A-Z]{2})?$/);
  // The same feature files in every language, and the same keys in each.
  const files = Object.keys(catalogs.en);
  assert.ok(files.includes("edit.json") && files.includes("popup.json"), files.join(", "));
  for (const lang of langs) assert.deepEqual(Object.keys(catalogs[lang]), files, lang);
  const found = problems(catalogs);
  assert.deepEqual(found.missing, [], "a key English has and another language lacks");
  assert.deepEqual(found.extra, [], "a key another language has and English lacks");

  // The check finds a gap (so the empty answer above means something).
  const planted = structuredClone(catalogs);
  delete planted.nb["edit.json"]["edit.undo"];
  planted.nb["popup.json"]["popup.probe_only"] = "x";
  const probe = problems(planted);
  assert.deepEqual(probe.missing, ["nb/edit.json: edit.undo"]);
  assert.deepEqual(probe.extra, ["nb/popup.json: popup.probe_only"]);
});

test("every_text_keeps_the_placeholders_of_english", () => {
  const catalogs = readCatalogs();
  assert.deepEqual(problems(catalogs).placeholders, []);
  // The texts with a placeholder are found and compared (a lost, a renamed and an extra one), in any order.
  const planted = structuredClone(catalogs);
  planted.nb["edit.json"]["edit.prefill"] = "Fylt inn fra fanen";
  planted.nb["edit.json"]["edit.trashed"] = "{navn} er flyttet til papirkurven";
  planted.nb["edit.json"]["edit.title"] = "Rediger {name} {name}";
  assert.deepEqual(problems(planted).placeholders.sort(), [
    "nb/edit.json: edit.prefill has {} for {host}",
    "nb/edit.json: edit.title has {name}, {name} for {name}",
    "nb/edit.json: edit.trashed has {navn} for {name}",
  ]);
  // Order does not matter.
  assert.deepEqual(placeholders("{b} and {a}"), placeholders("{a} or {b}"));
});

test("no_text_is_empty", () => {
  const catalogs = readCatalogs();
  assert.deepEqual(problems(catalogs).empty, []);
  const planted = structuredClone(catalogs);
  planted.nb["edit.json"]["edit.save"] = " ";
  planted.en["edit.json"]["edit.cancel"] = "";
  assert.deepEqual(problems(planted).empty.sort(), ["en/edit.json: edit.cancel", "nb/edit.json: edit.save"]);
});

test("the_edit_texts_of_the_sketches_are_there", () => {
  const { en, nb } = readCatalogs();
  const edit = { en: en["edit.json"], nb: nb["edit.json"] };
  // Every key of the feature's catalog starts with `edit.` (the build refuses anything else too).
  for (const lang of /** @type {const} */ (["en", "nb"])) {
    for (const key of Object.keys(edit[lang])) assert.match(key, /^edit\.[a-z_.]+$/, `${lang}: ${key}`);
  }
  // The texts of the approved sketches, word for word in English and in natural Norwegian.
  /** @type {[string, string, string][]} */
  const sketch = [
    ["edit.trash", "Move to trash", "Flytt til papirkurven"],
    ["edit.undo", "Undo", "Angre"],
    ["edit.prefill", "Filled in from the open tab: {host}", "Fylt inn fra fanen: {host}"],
    ["edit.password.history", "The old password goes to the item's history when you save.", "Det gamle passordet går til historikken når du lagrer."],
    ["edit.open", "Edit", "Rediger"],
    ["edit.title", "Edit {name}", "Rediger {name}"],
    ["edit.cancel", "Cancel", "Avbryt"],
    ["edit.save", "Save", "Lagre"],
    ["edit.new.title.login", "New login", "Ny innlogging"],
    ["edit.type.login", "Login", "Innlogging"],
    ["edit.type.note", "Note", "Notat"],
    ["edit.type.card", "Card", "Kort"],
    ["edit.totp", "One-time code (TOTP)", "Engangskode (TOTP)"],
    ["edit.totp.preview", "Preview: {code}", "Forhåndsvisning: {code}"],
    ["edit.totp.remove", "Remove code", "Fjern kode"],
    ["edit.totp.add", "+ Add a one-time code", "+ Legg til engangskode"],
    ["edit.url", "Website", "Nettsted"],
    ["edit.trashed", "{name} moved to trash", "{name} er flyttet til papirkurven"],
    ["edit.trashed_body", "It stays in the trash for 30 days.", "Det ligger i papirkurven i 30 dager."],
    // The texts of the plan's decisions (UK134, UK136, UK139, UK141).
    ["edit.password.unchanged", "Unchanged", "Uendret"],
    ["edit.totp.kept", "The stored code is kept", "Den lagrede koden beholdes"],
    ["edit.changed", "Changed elsewhere", "Endret et annet sted"],
    ["edit.open_again", "Open again", "Åpne på nytt"],
    ["edit.pending", "Waiting for sync", "Venter på synk"],
    ["edit.web_vault", "Edit this in the web vault", "Endre dette i webhvelvet"],
    ["edit.error.undo_offline", "Can't undo without a network. The item is in the trash of the web vault for 30 days once the deletion is sent.",
      "Kan ikke angre uten nett. Elementet ligger i papirkurven i webhvelvet i 30 dager når slettingen er sendt."],
    // A card's number and security code are write-only, like the password.
    ["edit.card.unchanged", "Unchanged", "Uendret"],
  ];
  for (const [key, english, norwegian] of sketch) {
    assert.equal(edit.en[key], english, `en: ${key}`);
    assert.equal(edit.nb[key], norwegian, `nb: ${key}`);
  }
  // Every reason an item is not editable and every refusal of the feature has its text.
  for (const why of ["read_only", "damaged", "quarantined", "blocked", "conflict", "missing", "web_only", "too_long", "shared"]) {
    assert.ok(edit.en[`edit.reason.${why}`], why);
  }
  for (const code of ["internal", "invalid_input", "item_changed", "name_required", "malformed_otpauth", "too_large", "throttled", "not_found",
    "not_editable", "too_long", "shared_read_only", "not_available", "vault_locked", "not_in_trash", "undo_offline"]) {
    assert.ok(edit.en[`edit.error.${code}`], code);
  }
  // Every refusal of a pasted one-time code is one text (UK140).
  assert.equal(edit.en["edit.error.too_large"], edit.en["edit.error.malformed_otpauth"]);
  assert.equal(edit.nb["edit.error.too_large"], edit.nb["edit.error.malformed_otpauth"]);
});
