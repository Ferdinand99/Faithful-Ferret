// Editing in the extension end to end (U6, the `edit` feature; design document, section 10.11): a real Firefox with the extension
// signed in to the end-to-end stack, the web vault of the same account open in a tab of its own, and the real popup in a window
// of its own driven as a person drives it. Every case is checked in the web vault, the other client of the same account:
//
// - an_edit_in_the_extension_shows_in_the_web_vault_within_two_seconds: a changed user name and e-mail are on the web vault's
//   open item page within two seconds of Save;
// - the_old_password_shows_under_previous_passwords_in_the_web_vault: a new password is the item's password there, and the old one
//   is under "Previous passwords";
// - an_edit_keeps_what_the_web_vault_shows_and_the_form_does_not: the second address, the folder, the notes, a custom field and the
//   favourite mark are still there after an edit of the user name and the first address;
// - a_totp_added_in_the_extension_gives_the_same_code_in_both: a pasted secret's preview, the popup's code and the web vault's code
//   are the RFC 6238 code of the secret;
// - a_new_login_card_and_note_show_in_the_web_vault: "+ New" through the background (a login filled in from the open tab, with its
//   generated password; a note; a card), each with its fields in the web vault;
// - a_note_and_a_card_edited_in_the_extension_show_in_the_web_vault and a_card_edit_keeps_number_and_code: a note's new text and a
//   card's new holder and expiry; a card number and security code left empty keep the stored ones, a typed number replaces it;
// - undo_right_after_delete_brings_the_item_back: "Move to trash", then "Undo" on the line over the list: the item is back in the
//   popup and in the web vault, not in its trash;
// - delete_offline_then_online_puts_the_item_in_the_web_vault_trash: without a network "Undo" says it cannot, and where the item
//   is; with the network back the item is in the web vault's trash;
// - an_edit_offline_waits_and_goes_out_after_unlock: a save without a network says it waits, survives a lock, and goes out after
//   the unlock;
// - an_edit_against_a_web_vault_edit_shows_the_conflict_card_and_loses_nothing: an edit made while the extension could not see the
//   web vault's change of the same item becomes a conflict; the popup shows both versions, the server keeps the web vault's
//   version until "Keep mine";
// - a_second_account_in_the_web_vault_never_sees_the_edit: the stack's second account (76-second-account's setup, in Chromium)
//   has the item neither in its feed nor in its list;
// - leak_tap_finds_no_typed_secret_after_an_edit: a typed password, a pasted one-time-code secret, a typed card number and security
//   code and a typed note text are found only in the popup's `item_save` and `totp_preview` requests: in no reply or other message
//   of the background (leakTap), in no request the browser sent (the address or body), in no console line, in no storage of the
//   extension, not in the browser's session store (its state read while each form holds the values and after the popup closed:
//   the store's files are compressed, so the raw file scan cannot see into them), in no file of the profile and in no page (the
//   popup's form is empty after the saves); every scan has a control it must find (a typed text field of a web page for the
//   session store, a request with a control text for the network). The password and the note text start with the stack-log sentinel prefix, so the run's scan of the stack's logs
//   looks for them too. No password is shown in the web vault in this case.
//
// The cases are in editCases.mjs. The runner gives each spec file at most ten minutes, so they run in four files, each with one
// browser per channel (one world) and its cases in the order above: this one (the first four), 53-edit-items (the new items, the
// note and the card), 53-edit-trash (delete and Undo, offline, the conflict) and 53-edit-leak (the second account and the leak
// scan). Each case makes its own items with the test build's probe (through the extension's sync engine), with this run's names.
import { after } from "node:test";
import { editSuite } from "./editCases.mjs";
import { stopFixtures } from "./harness.mjs";

after(() => stopFixtures());

editSuite("u6_edit_end_to_end", [
  "an_edit_in_the_extension_shows_in_the_web_vault_within_two_seconds",
  "the_old_password_shows_under_previous_passwords_in_the_web_vault",
  "an_edit_keeps_what_the_web_vault_shows_and_the_form_does_not",
  "a_totp_added_in_the_extension_gives_the_same_code_in_both",
]);
