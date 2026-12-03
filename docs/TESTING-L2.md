# Testing sharing between accounts

This milestone lets an account share one item with another account on the same server, in the web vault and in the Firefox
extension. Before the first share the two people compare a 30-digit **sharing code** each, in person or on a call. The
recipient sees and uses the item (password, one-time code, passkey, filling in the extension) but cannot change or delete it;
the sharer's edits reach them within seconds; "Stop sharing" works at any time, gives the item a new item key and removes it
from the recipient's devices at their next contact. Each account has **sharing keys** of its own, which either client can
replace ("Replace my sharing keys"). The new cryptography is X25519 and HPKE (RFC 9180) from the `hpke` crate; no existing
route, wire shape, envelope or event changes, and older clients keep working.

This file lists what is tested automatically, what is not, and how two people check the rest by hand after the release (about
two and a half hours, in parts). `docs/design/phase-1-security-design.md` (sections 4.4, 4.5, 8.8 "Sharing" and 8.9) says what
the feature promises and where its limits are; `docs/OPERATIONS.md` ("Sharing between accounts") is the operator's view.

The checks by hand run on the instance you use, after the release, with the signed build. Take a backup of the server first
and check that it can be read. Two accounts take part: **A** (the sharer, an administrator) and **B** (the recipient, an
invited account), each with the web vault and the extension in a Firefox profile of their own. Work only on items whose names
start with `L2-test`, and do not share a real item until the checks are done.

## Automated tests

| What | What it checks | Command |
| --- | --- | --- |
| Core (C, C-full) | The user keys, the sharing code, the contact book with its floors and own shares, the device's sharing record, a share, the row signature, the re-key and the rules of who may be sealed to, the opening of a shared row, the rekey guard, the RFC 9180 vectors; plus `fmt`, `clippy -D warnings` native and `wasm32`, `cargo doc` and `cargo deny` | `scripts/lanbox.sh test --manifest-path crates/ferret-core/Cargo.toml --locked` (C-full: the CI list of `ci.yml`, with `cargo deny` and `scripts/lanbox-vectors.sh`) |
| The WASM binding (WB) | The release and test builds, the exports list, the sharing calls over the real core (`tests/node/sharing.test.mjs`), and the size budgets: sharing grows the module by less than 200 KiB, and everything since the generator by less than 320 KiB (the decision of 2026-12-02) | `scripts/lanbox-wasm.sh`, then `node --test tests/node/*.test.mjs` in the builder image |
| Vectors | `vectorgen check`, the vectors natively and through the WASM build (`vectors/internal/sharing_*.json`, `vectors/external/rfc9180-hpke.json`) | `scripts/lanbox-vectors.sh` |
| Supply chain | `cargo deny` (root and server), `cargo vet --locked` (two exemptions: `hpke`, `x25519-dalek`), the four lockfiles and the third-party notices | `cargo deny --all-features check`, `cargo vet --locked`, `crates/ferret-server/check-lock.sh`, `ct/check-lock.sh`, `scripts/notices.sh --check` in the builder image |
| Server (S, S-full) | The migration `0011_sharing.sql` from a 0.13 database, the twelve routes, their answers and order of checks, the signatures, the limits (10 per item, 1 000 each way, 200 per pair), the lookup's canary, the device token on every sharing route, deletion and disable, the restore's pause, and the isolation matrix | `cargo test --manifest-path crates/ferret-server/Cargo.toml --locked` with and without `--features e2e-clock,quick-unlock,passkey-import`, plus `fmt`, `clippy -D warnings` (both feature sets) and `cargo deny` with the server's config |
| Web vault (W, W-full) | Unit tests of the feed, the share and stop flows, the sharer's upkeep, the contact book, the user keys, the Sharing page and dialog, the item view of a received item, the store `shared` and its IndexedDB upgrade to version 4, the engine's "Keep mine" seam, and the lying server's modes; then every Playwright spec in Chromium, Firefox and WebKit | `scripts/lanbox-web.sh --wasm tree` |
| Extension (X) | Unit tests of the sharing messages (no key material in any reply, the forbidden keys, the references), the background's flows, the Sharing page and the share dialog, items shared with the user (fill, copy, passkeys), the "Keep mine" seam, and the design sentences the code is held to (`sharingSpec.test.mjs`); lint of both manifests | `scripts/lanbox-ext.sh unit --wasm tree`, `scripts/lanbox-ext.sh lint` |
| End-to-end, the sharing step (E-L2) | Specs 35 and 36 below, in Chromium, Firefox and WebKit, each on a fresh stack | `FERRET_L2_EXTENSION=0 scripts/lanbox-ferret-e2e-gate.sh l2`, then `scripts/lanbox-ferret-test.sh e2e-down` |
| End-to-end, the extension (XL2), Release and ESR, MV2 and MV3 | Specs 73 and 74 below, a stack per channel, with the passkey fixture | `FERRET_L2_WEB=0 scripts/lanbox-ferret-e2e-gate.sh l2` (or `scripts/lanbox-ext.sh e2e --grep <names> --wasm tree --passkey-rp --channel <c> --manifest <m>`) |
| The whole end-to-end gate | Every step of `scripts/lanbox-ferret-e2e-gate.sh` (the main scenarios, restart, limits, m2, m3, m5a, l1 and l2) in the three browsers | `scripts/lanbox-ferret-e2e-gate.sh --parallel` (the main scenarios, restart, m2, m3 and limits), then `--parallel m5a`, `--parallel l1` and `--parallel l2`, with `FERRET_WASM_SOURCE=tree` until the package release |
| The upgrade drill (UP) | The released image by digest and signature, data put in with it (two accounts, a device with tokens, a passkey method, a PIN rule, an open tab of the old web vault), a backup, then this build on the same data: nothing is lost, the two accounts share at once, and an old client of each side behaves as § 8.8 says | `scripts/lanbox-ferret-test.sh upgrade-drill v0.14.0` (and `v0.13.0`) |
| The scripts | `shellcheck` on the gate, stack and drill scripts; the gate's list of extension tests matches specs 73 and 74 | `scripts/check-ferret-test-stack.sh`, `shellcheck` in a pinned container |

**Which WASM package.** Until the WASM package of this release was published, the web vault's and the extension's runs, the
end-to-end stacks and the drill built the package from the tree (`--wasm tree`, `FERRET_WASM_SOURCE=tree`,
`FERRET_UPGRADE_WASM_TREE=1`), because the lock (`web/wasm.lock.json`) named the package of the previous release, which has
none of the sharing calls. The lock now names the package of 0.15.0, which has them, so the extension's release build, its
lint and its release check run in full; the web vault's suite, step `l2`, the extension's specs and the drill ran once more
**on the lock** (none of those variables set), and only that run is evidence for the released build. A drill run with
`FERRET_UPGRADE_WASM_TREE=1` says `NOT a gate result` on its last line.

### The core and binding tests

| File | What it shows |
| --- | --- |
| `crates/ferret-core/tests/sharing.rs` | The user keys (seeds sealed under VK, the self-signature, the pin of the own keys per restore epoch and the forward rotation), the sharing code and its vectors, the contact book (100 contacts, the floors per restore epoch, the merge across epochs, the byte rule), the contact pins (an older generation refused, `contact_key_older`; a removal and a newer book without the contact let the pin go), and the device's sharing record |
| `crates/ferret-core/tests/share.rs` | A share and its grant, the opening order of a received row (confirmed sharer, grant, row signature and `ik_commit`, floor, body), the stop and the re-key with a fresh item key (also for an item of a newer schema), the own shares in the book: a re-key seals only to shares the book vouches for at the key of the row this device opened (`a_rekey_seals_only_to_the_users_own_shares`, `a_lagging_device_seals_nothing_to_a_stopped_share_whatever_key_the_server_names`, `a_stale_entry_of_a_stopped_share_never_moves_to_a_later_key`, `a_paused_share_listed_as_active_later_is_not_sealed_to_without_continue_sharing`), a re-key the server never took (`prev_commit`), "Keep mine" over the server's row, and the prune of deleted items |
| `crates/ferret-core/tests/rekey.rs`, `keys.rs` | The core's rekey refuses an account with user keys unless it carries the sharing parts; `K_contacts` and `K_record` |
| `tests/node/sharing.test.mjs` | The same rules through the WASM binding, as the clients call it: `share_seal`, `rekey_item`, `contact_confirm`, `contact_remove`, `contacts_seal`, the held server row of "Keep mine" |
| `tests/node/exports.test.mjs` | The exports list and the two size budgets |

### The server tests

| File | What it shows |
| --- | --- |
| `sharing_keys.rs` | `PUT /api/sharing/keys/self`: the signed `user-keys.put` with a session or a device token (the nonce bound to the device), no fresh re-authentication, the self-signature, any higher generation for a rotation, `409` for one that is not higher, `400` for a missing proof header, `rekey_due` on every shared item at a rotation, and `Sec-Fetch-Site` and `Ferret-Protocol` on the cookie routes |
| `sharing_contacts.rs` | The contact book at exactly `base_rev + 1`, `409 {current_rev}`, the size limit, the write gate, the lookup (an exact e-mail, the same `404` for unknown, disabled and own, 20 a minute over session and tokens, the e-mail never in a path or a log) |
| `sharing_shares.rs` | A share's checks in order, the limits (10, 1 000 each way, 200 per pair), the row signature, the outgoing list and `PUT row-sig` |
| `sharing_stop.rs` | A stop and a re-key in one transaction: `stop` of active and paused shares, `reseal` exactly the other active ones, `409 shares_changed`, the request hash of the `idem`, a recipient who cannot write the sharer's item by any route |
| `sharing_inbox.rs` | The inbox (active shares, the newest signed revision, current keys), `GET rows` with `row_unsigned`, and one `404` for every share that is not the caller's |
| `sharing_lifecycle.rs` | Disable keeps the shares; deletion ends them both ways, marks received items `rekey_due` and writes `shares_ended`; a restore pauses every share; resume; the counts of the deletion page |
| `schema.rs`, `restore.rs`, `accounts_matrix.rs` | `0011_sharing.sql` keeps every row of a 0.13 database; a 0.13 backup set restores with empty sharing tables; no sharing route crosses accounts |

### The end-to-end specs

| Spec | Tests | What it shows |
| --- | --- | --- |
| `35-sharing` | `both_compare_codes_and_the_first_share_arrives`, `an_edit_by_the_sharer_reaches_the_recipient_within_five_seconds`, `the_recipient_signs_in_with_password_and_totp_of_the_shared_item`, `a_share_from_an_unverified_sender_waits_on_the_sharing_page`, `keep_mine_on_another_device_of_the_sharer_keeps_the_share_and_the_recipient_sees_the_kept_version`, `stop_sharing_removes_it_from_the_recipients_list_and_storage`, `new_keys_show_as_key_changed_and_a_share_the_re_key_ends_is_named` | The whole path in the web vault between two browser contexts: the comparison, the first share, an edit within five seconds, a sign-in with the shared password and code, a waiting share, "Keep mine" on a second device of the sharer that keeps the share, a stop that leaves nothing in the recipient's list or store, and new keys that end a share, named |
| `36-sharing-evil` | `a_swapped_key_shows_another_code_and_sharing_stops_at_not_matching`, `a_swapped_key_after_verification_says_key_changed_on_both_sides`, `a_forged_or_swapped_grant_never_opens`, `an_injected_share_never_reaches_the_list_or_autofill`, `an_old_revision_is_refused_and_the_newest_seen_stays`, `a_hidden_stop_keeps_the_item_but_the_rekeyed_rows_do_not_open`, `a_rolled_back_contact_book_unverifies_and_never_verifies`, `older_keys_are_refused_and_never_offered_for_a_comparison`, `a_fake_404_of_the_own_keys_makes_no_new_keys` | A lying proxy in front of the real server (`web/test/e2e-stack/evil/sharing.mjs`), which proves each lie was told: swapped and older keys, forged and swapped grants, a made-up share, old and forged rows, a hidden stop, a rolled-back book and hidden own keys |
| `73-sharing-manage.e2e` (extension) | `the_extension_makes_its_user_keys_with_its_device_token`, `both_confirm_codes_in_the_extension_and_the_first_share_arrives`, `not_matching_in_the_extension_adds_no_contact`, `stop_from_the_extension_removes_the_item_at_the_recipient_and_offers_a_new_password`, `sharing_offline_in_the_extension_says_so`, `no_reply_carries_key_material`, `the_extension_and_the_web_vault_show_the_same_codes_for_both`, `not_matching_in_the_extension_adds_no_contact_and_sharing_is_refused`, `a_swapped_key_shows_another_code_in_the_extension_too`, `a_share_made_in_the_extension_stops_in_the_web_vault_and_the_other_way`, `leak_tap_finds_no_item_password_after_the_sharing_flows`, `remove_and_compare_again_after_older_keys`, `a_rolled_back_contact_book_never_confirms_again_in_the_extension`, `replace_my_sharing_keys_in_the_extension_and_the_contact_compares_again` | Sharing from the extension's pages: keys made with the device token, the comparison, a share and a stop both ways between the clients, the lying server's swapped and older keys and rolled-back book, "Remove on this device", a rotation, and no key material or item password in any message, request, console line or store |
| `74-shared.e2e` (extension) | `the_recipient_fills_password_and_totp_from_a_shared_item`, `offline_with_pin_the_shared_item_still_fills`, `a_made_up_share_or_a_forged_row_never_fills`, `a_stopped_share_disappears_from_the_popup_and_storage`, `both_people_sign_in_with_the_same_passkey` | Items shared with the user in the extension: filling the password and the code, offline with a PIN, a made-up share and a forged row that never fill, a stop that removes the item, and one passkey for two people |
| `phase-upgrade-before`, `phase-upgrade-after` | `they_share_at_once_after_the_upgrade`, `a_release_extension_of_the_recipient_shows_nothing_wrong`, `a_release_client_of_the_sharer_edits_and_deletes_a_shared_item_without_breaking_the_share`, `the_first_unlock_creates_user_keys_once_per_account` and the earlier ones | The upgrade from the release: nothing lost, keys made once at the first unlock, a share at once, and the old clients of each side |

## Not tested, and known limits

- **The restore drill is by hand.** No automated test restores a server while a share is paused: "Continue sharing" against
  a real paused share, a share stopped after the backup that comes back paused, and the automatic re-key after an accepted
  restore are checks 7 and 8 below (the server and core rules are unit-tested: `sharing_lifecycle.rs`, `share.rs`).
- **"Keep mine" and Undo on a shared item in the extension** are tested at unit level (`sharedKeep.test.mjs`,
  `sharerSide.test.mjs`) and in the web vault end to end (35); no end-to-end test can see which item key a version went up
  under. Check 6 below looks at what the people see.
- **A withheld `rekey_due`** after the deletion of a recipient's account has a lying-server mode and unit tests, not an end-to-end
  test; the design states the limit (section 8.8).
- **The lying server against the extension as recipient** covers a made-up share and a forged row (74); the rest of 36 runs in
  the web vault only.
- **Screen readers** hear the sharing code digit by digit, group by group (a hidden text beside the groups); no automated test
  runs a screen reader. Check 10 does.
- **The split view, a stale book and the other residuals of section 8.8** need a server that lies to one device of the sharer
  over time; they are argued in the design and covered by core tests, not by an end-to-end test.
- **Chromium** and mobile clients are not targets of this milestone.
- **Test stacks made by earlier builds of this branch** hold contact books whose own-share entries are 56 or 88 bytes; the
  released format refuses them (`malformed_contact_book`). Reset such a stack (`scripts/lanbox-ferret-test.sh e2e-down`, then a
  fresh one) before testing. No release ever wrote them.

## Checks by hand after the release

**You need:**

- the instance you use, after the release, with a backup taken and checked first;
- two people, A and B, each with an account on it (B invited by A), the web vault, and the signed extension of the release in a
  Firefox profile of their own (Release; ESR too if you have it), signed in and with a PIN;
- a way to talk that does not go through Ferret (in person, or a phone call);
- an authenticator app with a test entry (any `otpauth://` link you make up), and a site where you can make a test passkey (for
  example a public WebAuthn demo page);
- for check 10: Windows with NVDA (free), or another screen reader you use.

### 1. Before (about 10 minutes)

1. Both extensions show the release's version under About; both unlock, and filling works as before.
2. A and B each open the web vault and **Sharing**. *Expected:* each sees "Your sharing code" (six groups of five digits) once
   the keys are made; no error.
3. A opens **Sharing** in the extension (settings). *Expected:* the same code as in A's web vault.
4. A makes `L2-test login` (user name, password, a website, a one-time code from the test entry, a note), `L2-test second`
   and `L2-test passkey` (a passkey made on the demo site with Ferret).

### 2. Contacts and the comparison (about 15 minutes)

1. A, web vault, Sharing, "Add contact", B's e-mail, "Look up". *Expected:* the comparison shows the code this vault computed
   for B and A's own code, with "All 30 digits match" and "They don't match" of equal weight, neither focused.
2. On the call, B reads their own code. Press "They don't match" first. *Expected:* nothing is added ("Nothing was added…").
3. Look up again; this time compare all 30 digits and press "All 30 digits match". *Expected:* B is under Contacts,
   "Confirmed".
4. B does the same for A, **in the extension** (Sharing, "Add contact"). *Expected:* the extension shows A's code as A's web vault
   shows it, and A is confirmed; in B's web vault A is listed as confirmed too.
5. A looks up an e-mail that has no account. *Expected:* "There is no account with that e-mail address on this server that you can share with.", and nothing more is said about the address.

### 3. Share and use (about 20 minutes)

1. A opens `L2-test login` in the web vault, "Share", B. *Expected:* the summary "Share “L2-test login” with <B>: they can see and
   use the password, the one-time code and the passkey, but not change the item. Everything in the item is shared, also notes
   and earlier passwords."; after "Share", "Shared with 1" on the item.
2. B's web vault: within a few seconds the item is in the list, marked "Shared by <A>", and under the filter "Shared with me".
   *Expected:* read only: no Edit, Delete, Move or Favourite; no folders or earlier passwords; `#/edit/<id>` goes back to the view.
3. B's extension: on the item's website, fill. *Expected:* the shared password and one-time code fill, and the popup marks the
   item "Shared by <A>". **This is the autofill of a share the extension got from its own feed.**
4. A shares `L2-test passkey` with B **from the extension** (popup, the item, "Share"). B signs in on the demo site with it from
   B's extension. *Expected:* the chooser lists it, marked as shared by A, and the sign-in works; A can still sign in too.
5. A edits the user name of `L2-test login`. *Expected:* B's web vault and extension show the new value within seconds.
6. B tries to save a new password for the shared site. *Expected:* no "Update" offer for the shared item; a new password is
   offered as a new item of B's own.
7. B, offline, unlocks the extension with the PIN. *Expected:* the shared item still fills.

### 4. Stop sharing (about 15 minutes)

1. A, web vault, Sharing, "You share", `L2-test login` with B, "Stop sharing", confirm. *Expected:* "<B> has seen the
   password. Change it at the service." with "Change password now".
2. B, at the next contact (or within seconds): *Expected:* the item is gone from B's list, search and extension popup; filling
   on the site offers it no more.
3. A shares `L2-test second` with B **from the extension**, then stops it **from the web vault**; then the other way round.
   *Expected:* both stops reach B.
4. A shares `L2-test login` with B again. *Expected:* B sees the item at its newest version (with the edit of 3.5), never an older
   one.

### 5. Keys replaced (about 20 minutes)

1. B, web vault, Sharing, "Replace my sharing keys", confirm. *Expected:* a new code; "Your sharing keys were replaced. Read
   your new code to your contacts."
2. A, Sharing: *Expected:* B shows "Key changed", and the item shared with B is marked; nothing new is shared with B until
   the codes are compared again.
3. A compares B's new code ("Compare codes again", all 30 digits) and confirms. *Expected:* B's mark goes; the share with B
   works again (B sees A's next edit).
4. A, **in the extension**, Sharing, "Replace my sharing keys". *Expected:* the same as 1, and the extension names any share
   that could not be sealed to again. B, on the Sharing page, sees A's key changed and compares again; A's shares open for B
   once B confirms.
5. A, web vault, Sharing, after 4. *Expected:* A's own code in the web vault equals the one the extension showed after the
   rotation.

### 6. "Keep mine" and Undo on a shared item (about 20 minutes)

1. A shares `L2-test login` with B (if not already). A takes the extension offline, edits the user name there and saves
   ("Saved. Waiting to sync."). Meanwhile A edits the same item's note in the web vault. Then A takes the extension online.
   *Expected:* a conflict; A chooses "Keep mine" in the extension's conflict card.
2. *Expected:* B sees the kept version within seconds; the share with B stays (no "could not confirm" note on A's Sharing
   page; B's item is not "Last version that checked out").
3. A stops sharing `L2-test second` with B, then deletes `L2-test second` in the extension and presses "Undo" within 10 s.
   *Expected:* the item is back in A's popup and web vault, **not shared with anyone** (the deletion ended its shares), and B
   never sees it again; A can share it anew.
4. A deletes `L2-test passkey` in the web vault, then restores it from the trash. *Expected:* back, not shared; B's chooser no
   longer lists it.

### 7. Restore of the server (optional, about 30 minutes, operator)

Only if you accept that the server goes back to a backup: every device signs in again, and everything written after the backup
is gone. Do it right after taking the backup, with only `L2-test` items changed in between.

1. With `L2-test login` shared with B and `L2-test second` shared with B, take a backup (Backup page, "Take a backup now") and
   check it.
2. A stops the share of `L2-test second`.
3. Restore that backup (`docs/OPERATIONS.md`, "Restore"). *Expected:* the command prints "… N shares paused …".
4. A and B sign in again and accept the older state. *Expected:* A sees "The server was restored. 2 shares wait: review
   them"; B sees neither item (paused shares are not shown).
5. **The share stopped after the backup comes back paused, never active:** B does not see `L2-test second`. A, Sharing, its
   row: "Stop sharing". *Expected:* it stays gone for B.
6. A, `L2-test login`, "Continue sharing". *Expected:* B sees the item again, at its newest version; A's Sharing page shows the
   share as active.

### 8. Older clients (optional, about 15 minutes)

Only if you keep a Firefox profile with the previous release's signed extension and automatic updates off.

1. B signs that extension in. *Expected:* it works as before, shows no shared item and nothing wrong.
2. A edits a shared item with the previous extension. *Expected:* the share does not break; B sees the edit once A's web vault
   (or a current extension) has synced and signed it.

### 9. Leftovers and the administrator's view (about 5 minutes)

1. A, admin pages, Users. *Expected:* no share or shared item is shown for any account.
2. A, Users, B, the deletion step (do not delete). *Expected:* "Sharing: it shares N items with M people, and has received K."
   with B's counts.

### 10. A screen reader on the codes (about 10 minutes)

Start NVDA, open Sharing in the web vault, and move to "Your sharing code" with the arrow keys.

1. *Expected:* NVDA reads "Your sharing code:" and then the 30 digits one by one, with a pause between groups; it does not read
   five-digit numbers as numbers.
2. Open "Add contact", look up B, and move through the comparison. *Expected:* both codes are read the same way; the two buttons
   are announced as buttons, neither is pressed by Enter alone when the step opens.
3. The same in the extension's Sharing page. Note what NVDA says when it differs.

### 11. Clean up (about 5 minutes)

1. A stops every share of `L2-test` items, then deletes them (they stay 30 days in the trash). A and B may keep each other as
   contacts.

## If something is wrong after the upgrade

Stop the checks at once and do not share a real item. Leave the item that failed as it is, and note the time, the check and
what you saw. The backup from before the deployment and the previous image (and the previous signed extension) are kept, so the
server and the extension can be rolled back (`docs/OPERATIONS.md`, "Rolling back and the browser's database": a rollback to a
build before sharing needs the vault address's site data cleared in each browser, because IndexedDB went to version 4).
