// The design document states the rules of sharing single items (delivery 2 of
// several accounts): the constructions, the routes a device token may call, and
// what the extension's pages may and may not receive. The code that follows is
// held to these sentences, so a change to them is a change of design.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { repoRoot } from "./buildHelpers.mjs";

/** The design document, with its line ends made plain. */
const spec = readFileSync(join(repoRoot, "docs", "design", "phase-1-security-design.md"), "utf8").replace(/\r\n/g, "\n");

/** The text of one section, from its heading to the next heading of the same or a higher level. @param {string} heading */
function section(heading) {
  const start = spec.indexOf(heading);
  assert.ok(start >= 0, `${heading} is there`);
  const level = /^#+/.exec(heading)?.[0].length ?? 2;
  const rest = spec.slice(start + heading.length);
  const next = rest.search(new RegExp(String.raw`\n#{1,${level}} `));
  return next < 0 ? rest : rest.slice(0, next);
}

test("the_sharing_constructions_are_in_the_spec", () => {
  const keys = section("### 4.5 Derivations from VK and signing keys");
  for (const rule of [
    "| `K_contacts` | `ferret/v1/contacts` |",
    'keys_wrap = AEAD(VK, nonce, pt = seed_s ‖ seed_x,\n              aad = TLV[ label="ferret/v1/user-keys/wrap", suite, account_id, vault_id,\n                         vk_epoch, key_generation ])           # 24 + 64 + 16 = 104 bytes',
    'self_sig  = Ed25519.Sign(sk_s, TLV[ label="ferret/v1/user-keys", suite, account_id,\n                                      key_generation, x_public = pk_x ])',
    'fp   = SHA-256(TLV[ label="ferret/v1/user-key-fp", suite, account_id,\n                      s_public = pk_s, x_public = pk_x ])',
    "= u40be(fp[5i .. 5i+5]) mod 100 000, with leading zeros",
    'aad = TLV[ label="ferret/v1/contacts", suite, account_id, vault_id, vk_epoch, rev ])',
    "stores exactly `rev = base_rev + 1`",
    "**The browser extension never makes user keys**",
  ]) {
    assert.ok(keys.includes(rule), rule);
  }
  // The note of delivery 1 is replaced, not kept beside the construction.
  assert.equal(spec.includes("*(note for delivery 1, 2026-11-27)*"), false);

  const items = section("### 4.4 Item keys");
  for (const rule of [
    'info = TLV[ label="ferret/v1/share/info", suite ],',
    'aad  = TLV[ label="ferret/v1/share", suite, account_id (the sharer),',
    "pt   = IK)                       # enc (32) ‖ ct (32) ‖ tag (16) = 80 bytes",
    'TLV[ label="ferret/v1/share-grant", suite, account_id (the sharer), vault_id,',
    "hash = SHA-256(ik_seal) ])",
    "**IK is never wrapped to an unconfirmed key.**",
    "**Only IK crosses accounts.**",
    // Every row a recipient may open is signed by the sharer, over the blob and its tag.
    "**The sharer signs every shared row.**",
    'TLV[ label="ferret/v1/shared-row", suite, account_id (the sharer), vault_id,\n                     item_id, rev, key_generation (the sharer\'s),\n                     hash = SHA-256(blob ‖ tag) ])',
    "refuses a row without a signature (`shared_row_unsigned`) or with a wrong one (`shared_row_invalid`), keeping the last good version.",
  ]) {
    assert.ok(items.includes(rule), rule);
  }

  const tags = section("### 3.1 Encoding rules (apply everywhere)");
  for (const row of [
    "| 0x15 | `recipient_id` (delivery 2) | 16 bytes |",
    "| 0x16 | `share_id` (delivery 2) | 16 bytes |",
    "| 0x24 | `key_generation` (delivery 2) | u64be |",
    "| 0x3A | `s_public` (delivery 2: `pk_s`) | 32 bytes |",
    "| 0x3B | `x_public` (delivery 2: `pk_x`) | 32 bytes |",
  ]) {
    assert.ok(tags.includes(row), row);
  }
  assert.ok(section("## 3. Primitives and libraries").includes("KEM `0x0020`, KDF `0x0001`, AEAD `0x0003`"), "the HPKE suite");

  // A recipient cannot change the item for anyone: that is a rule of A11, not a known limit.
  assert.ok(
    section("### 2.2 Attackers and what they must not achieve").includes(
      "so even together with the server she cannot show anyone a version the sharer did not write;",
    ),
    "A11",
  );
  assert.equal(spec.includes("Several recipients of one item cannot check each other"), false, "the old limit is gone");
  // The core's rekey refuses an account with user keys unless the sharing parts come along.
  assert.ok(
    section("### 4.7 Full rekey (F-03)").includes(
      "The core's rekey (`UnlockedVault::rekey`) refuses an account that has user keys unless the call carries these parts.",
    ),
    "4.7",
  );
});

test("the_extensions_sharing_routes_and_messages_are_in_the_spec", () => {
  const api = section("### 8.2 API (behind an access token, or a session cookie for the web vault)");
  assert.ok(
    api.includes(
      "Only `PUT /api/sharing/keys/self`, the signed upload of the user keys (§ 4.6), takes the session cookie alone. With `GET /api/vault/policy`, which takes a token too (§ 4.6, § 11) and which the list above leaves out, **21 routes take a token**; every other route still refuses one.",
    ),
    "20 token routes",
  );

  const shared = section("### 8.9 Shared items");
  for (const rule of [
    "a page of the extension gets finished strings (`sharing_code`), never a public key or a fingerprint.",
    "neither is the default, neither has the focus when the step opens, and Enter presses neither.",
    "Only received items carry `shared`",
    "The client refuses a stop with `sync_pending`",
    "**A remaining recipient whose key has changed or is not confirmed** cannot be resealed, so the client moves her share into `stop` as well",
  ]) {
    assert.ok(shared.includes(rule), rule);
  }

  const start = spec.indexOf("## 10. Browser extension");
  const messages = spec.slice(start, spec.indexOf("\n2. **Autofill**", start));
  for (const rule of [
    "`sharing_codes` answers `{own, contacts: [{email, sharing_code, state}]}`, so the key name `code` stays forbidden.",
    "`ik_seal`, `grant_sig`, `keys_wrap`, `seed_s` and `seed_x` are forbidden key names in every message, and no reply to an extension page carries a stored secret.",
  ]) {
    assert.ok(messages.includes(rule), rule);
  }

  assert.ok(section("### 2.4 The web vault's trust boundary (maintainer's decision, 2026-10-27)").includes("**trusted place to confirm a contact**"));
});
