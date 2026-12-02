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
    // The keys are made and rotated in the web vault or the extension.
    "After every unlock, in the **web vault or the browser extension**",
    "- **Rotation.** The user can replace their user keys with \"Replace my sharing keys\", which asks first, in the web vault or the extension",
    // The floors of the shares live in the book, and a rollback of the book is described as it is.
    "**The floors of the shares live in the book.**",
    "It never confirms a key the user never confirmed, because only a client with VK can seal a book.",
    "The comparison step asks for all 30 digits",
    // The floors belong to the accepted restore epoch, so a restore does not freeze an item.
    "**The floors belong to a restore epoch:**",
    // A rotation cannot be rolled back on a device that has seen it, nor for a contact.
    "**The own keys are pinned:**",
    "A **lower** generation than the pinned one is no change but an attack",
    // The device keeps what it must hold against the server.
    "- **The device's sharing record.**",
    // The pins follow the accepted restore epoch: after a restore the devices rotate forward.
    "**After a restore the user accepts**",
    "it **rotates forward**, with fresh seeds at a generation above its pin",
    "the server replaces the row with any higher generation",
    // Floors of a lower epoch never come back in a merge.
    "**Merging across epochs:**",
    // The record names contacts and items, so it is sealed at rest.
    "| `K_record` | `ferret/v1/sharing-record` |",
    "**sealed at rest** under `K_record`",
    // A restored book cannot bring back an older contact key as confirmed on a device that saw the newer one.
    "**Contact generations are pinned on the device too.**",
    // The forward rotation has one target, and inside one epoch the same events are an attack.
    "The target is the pinned generation + 1, or the shown generation + 1 when that is higher.",
    "a device that has a pin treats a `404` in the same accepted restore epoch as an attack or a denial",
    // The record is resealed across a rekey, never left behind in silence.
    "**Across a rekey** (§ 4.7) the record is resealed, never left behind",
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
    'ik_commit = HKDF-SHA256(salt = none, ikm = IK, info = "ferret/v1/ik-commit", L = 32)',
    'TLV[ label="ferret/v1/shared-row", suite, account_id (the sharer), vault_id,\n                       item_id, rev, key_generation (the sharer\'s),\n                       hash = SHA-256(blob ‖ tag ‖ ik_commit) ])',
    "and the recipient keeps the last good version (§ 8.9).",
    // No unsigned window: the newest signed revision counts until a newer one is signed.
    "The server keeps one signature per shared item, for the newest revision that has one",
    // Every path that could bring back an IK a former recipient holds re-keys first.
    "**Every path that could leave a former recipient holding the current IK re-keys before the next write is shared:**",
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
      "so even together with the server a recipient cannot show anyone a version the sharer did not write;",
    ),
    "A11",
  );
  assert.equal(spec.includes("Several recipients of one item cannot check each other"), false, "the old limit is gone");
  // A device token reaches the challenge only for the upload of the user keys.
  assert.ok(
    section("### 4.6 Sensitive operations and signed proofs (F-15, F-05, F-07)").includes(
      "| `POST` | `/api/auth/challenge` | full or reset session, or a device token (for `user-keys.put` only; delivery 2) |",
    ),
    "the challenge row",
  );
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
      "With `GET /api/vault/policy`, which takes a token too (§ 4.6, § 11) and which the list above leaves out, **23 routes take a token**; every other route still refuses one.",
    ),
    "23 token routes",
  );

  const shared = section("### 8.9 Shared items");
  for (const rule of [
    "a page of the extension gets finished strings (`sharing_code`), never a public key or a fingerprint.",
    "neither is the default, neither has the focus when the step opens, and Enter presses neither.",
    "Only received items carry `shared`",
    "The client refuses a stop with `sync_pending`",
    "**A remaining recipient whose key has changed or who is not confirmed** cannot be resealed, so the client moves that share into `stop` as well",
    // A refusal keeps the last good version and the floor; a share that disappears keeps its floor.
    "a refusal never removes an item and never lowers a floor.",
    "**A share that disappears keeps its floor:**",
    // The recipients hear of a revision only once it is signed.
    "A plain write that is not signed yet sends none.",
    // The IK that a restore brings back is replaced before the item is shared again.
    "**Both re-key the item:**",
    // Only live items are re-keyed; a tombstone ends its shares.
    "A tombstone is never re-keyed.",
  ]) {
    assert.ok(shared.includes(rule), rule);
  }

  const start = spec.indexOf("## 10. Browser extension");
  const messages = spec.slice(start, spec.indexOf("\n2. **Autofill**", start));
  for (const rule of [
    "`sharing_codes` answers `{own, own_state, contacts: [{email, sharing_code, state}]}`",
    "so the key name `code` stays forbidden.",
    "`ik_seal`, `grant_sig`, `keys_wrap`, `seed_s` and `seed_x` are forbidden key names in every message, and no reply to an extension page carries a stored secret.",
  ]) {
    assert.ok(messages.includes(rule), rule);
  }

  const trust = section("### 2.4 The web vault's trust boundary (maintainer's decision, 2026-10-27)");
  assert.ok(trust.includes("**trusted place to confirm a contact**"));
  assert.ok(trust.includes("**That protects only what the extension made or confirmed itself.**"), "the honest limit of the trusted place");
});
