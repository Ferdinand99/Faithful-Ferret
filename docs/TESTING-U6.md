# Testing editing in the extension

This milestone lets the Firefox extension's popup edit an item, make a new one and move one to the trash, without opening the web
vault. A login's name, e-mail, user name, password, first address, one-time code and notes can be changed; so can a note's name and
text and a card's name, holder, brand, expiry, number and security code. "+ New" makes a login (filled in from the open tab, with a
generated password), a note or a card. "Move to trash" asks nothing and offers "Undo" for 10 seconds. Every write goes through the
sync engine the extension already has, as a write of the web vault does: nothing changes on the server, in the core or in the item
format.

This file lists what is tested automatically, what is not, and how a person checks the rest by hand after the release (about an
hour and a half). `docs/EXTENSION-FIREFOX.md` ("The `edit` feature") describes what the popup does;
`docs/design/phase-1-security-design.md` (section 10, item 11, and section 8.8, "Editing in the extension") says what the feature
promises and where its limits are.

The checks by hand run on the instance you use, after the release, with the signed build. Take a backup of the server first and
check that it can be read. Work only on items whose names start with `U6-test`, and do not touch real items until the checks are
done.

## Automated tests

| What | What it checks | Command |
| --- | --- | --- |
| Extension unit tests and type check | The writer (the draft, the one gate for writes, the revision a save is made from, delete and Undo), the background's operations (the edit reference, the one-time code preview, the prefill from the tab), the form (what it shows and sends, the masked fields, the wipe on save, cancel and lock), the line with "Undo", a search that would land after an item's view, a form or a row's menu opened (it is dropped, and the box's text is the next list's query), the message schemas (no stored secret in any reply), every text in every language | `scripts/lanbox-ext.sh unit --wasm tree` |
| The writer over the real core | An edit keeps folders, notes, a passkey, custom fields and unknown keys; a new password goes to the history; a card edit with the number and code left empty keeps both | `scripts/lanbox.sh --exec sh -c 'scripts/build-wasm.sh && scripts/build-wasm.sh --test && node --test tests/node/*.test.mjs'` (`itemWrite.test.mjs`, `editFlow.test.mjs`) |
| The web vault | The shared draft and one-time code modules give the web vault the same drafts as before | `scripts/lanbox-web.sh --wasm tree unit` |
| The Firefox suite, Release and ESR, MV2 and MV3 | The form in the popup's own frame: the layout and scrolling, the order of Tab, Enter saves and never deletes, the masked fields, Firefox offers to save nothing of a login or a card (with a control that is offered) | `scripts/lanbox-ext.sh firefox --grep edit --wasm tree --channel <c> --manifest <m>` |
| The end-to-end suite, Release and ESR, MV2 and MV3 | The specs 53-edit* and 82 below, and the conflict case of 31, against a stack of their own | `scripts/lanbox-ext.sh e2e --grep edit --wasm tree --channel <c> --manifest <m>` |
| The release check | A release package has the feature on, with every file of it; a test build with the feature off holds no file, handler or control of it | `scripts/lanbox-ext.sh lint`, and the unit tests above |

### The end-to-end specs of editing

The cases of 53 are in `extension/test/firefox/editCases.mjs` and run in four files, each with a browser of its own, because the
runner gives a spec file at most ten minutes.

| Spec | Tests | What it shows |
| --- | --- | --- |
| `53-edit.e2e` | `an_edit_in_the_extension_shows_in_the_web_vault_within_two_seconds` | A changed user name and e-mail are on the web vault's open item page within two seconds of Save |
| `53-edit.e2e` | `the_old_password_shows_under_previous_passwords_in_the_web_vault` | The new password is the item's password, and the old one is under "Previous passwords" |
| `53-edit.e2e` | `an_edit_keeps_what_the_web_vault_shows_and_the_form_does_not` | After an edit of the user name and the first address: the second address, the folder, the notes, a custom field and the favourite mark are still there, and no field went or came |
| `53-edit.e2e` | `a_totp_added_in_the_extension_gives_the_same_code_in_both` | A pasted secret's preview, the popup's code and the web vault's code are the RFC 6238 code of the secret; the popup never holds the secret |
| `53-edit-items.e2e` | `a_new_login_card_and_note_show_in_the_web_vault` | "+ New" through the background, about a web page: the login is filled in from the tab and gets a generated password; a note and a card; each has its fields in the web vault |
| `53-edit-items.e2e` | `a_note_and_a_card_edited_in_the_extension_show_in_the_web_vault`, `a_card_edit_keeps_number_and_code` | A note's new text and a card's new holder and expiry; a number and code left empty (or only spaces) keep the stored ones, a typed number replaces it |
| `53-edit-trash.e2e` | `undo_right_after_delete_brings_the_item_back` | "Move to trash", then "Undo": the item is back in the popup and in the web vault, not in its trash |
| `53-edit-trash.e2e` | `delete_offline_then_online_puts_the_item_in_the_web_vault_trash` | Without a network "Undo" says it cannot and where the item is; with the network back the item is in the web vault's trash |
| `53-edit-trash.e2e` | `an_edit_offline_waits_and_goes_out_after_unlock` | A save without a network says it waits, survives a lock, sends nothing while locked, and goes out after the unlock |
| `53-edit-trash.e2e` | `an_edit_against_a_web_vault_edit_shows_the_conflict_card_and_loses_nothing` | An edit made while the extension could not see the web vault's change of the same item becomes a conflict: the popup shows both versions, and the server keeps the web vault's version until "Keep mine" |
| `53-edit-leak.e2e` | `a_second_account_in_the_web_vault_never_sees_the_edit` | The stack's second account has the edited item neither in its feed nor in its list |
| `53-edit-leak.e2e` | `leak_tap_finds_no_typed_secret_after_an_edit` | A typed password, a pasted one-time code secret, a typed card number and security code and a typed note text are found only in the popup's `item_save` and `totp_preview` requests: in no reply or other message of the background, in no request the browser sent, in no console line, in no storage of the extension, not in the browser's session store (its state read while each form holds the typed values, and again after the popup closed; the files themselves are compressed), in no file of the browser profile, and not in the popup's page after the saves. Each scan has a control it must find: the background's own control messages and the `item_save` request, a request whose address and body hold a control text, a console line, the server's host in storage, a typed text field of a web page in the session store, and a folder with the needles for the file scan. The run also greps the stack's logs for the typed password and note |
| `82-u6-end-to-end.e2e` | `full_u6_flow_end_to_end` | In one go: "+ New" from a web page, the web vault shows it; an edit of the e-mail, the password and a one-time code, the web vault shows them; "Move to trash" and "Undo"; "Move to trash" again, the web vault's trash has it, and its "Restore" brings it back to the popup |

## Not tested, and known limits

- **Screen readers are not tested automatically.** The secret fields are text fields whose characters are hidden on screen, not
  password fields (see below); check 7 is the one place where a screen reader is tried on them.
- **Input methods, dragging a selection and the Linux primary selection** are not tested: they are the known costs of the masked
  fields (design document, section 8.8).
- **The two seconds** of the first end-to-end case are measured on the build host's stack, from the click on Save to the web vault's
  page; a slower network or server takes longer.
- **The network capture reads request bodies the browser can read again**; responses are not read. A typed value never travels in an
  answer to the browser by design, and the message watch covers the background's replies.
- **Firefox's card capture has no control.** It runs on web pages only, so on the popup's page the check of Firefox's offers can
  fail only for its password manager (which has a control); the card offers are checked as a belt.
- **A draft in the popup is lost when the popup closes.** That is by design, and not a finding.
- **Chromium** and mobile browsers are not targets of this milestone.

## Why the secret fields are not password fields

Firefox's password manager offers to save any field that ever was a password field into the browser's own store when its form is
sent, whatever its `autocomplete` says. The popup's form would then put a vault's password into the browser. The password, the
one-time code, the card number and the security code are therefore text fields whose characters the style sheet hides, with
`autocomplete="off"`. That costs some of what a password field gives: a screen reader may read a masked field's value aloud (check 7
finds out), an input method for Chinese, Japanese or Korean shows what is composed in plain text, a selected value can be dragged
out, and on Linux it goes into the primary selection.

## Checks by hand after the release

**You need:**

- the instance you use, after the release, with a backup taken and checked first;
- the signed extension of the release, updated in Firefox (Release, and ESR if you have it);
- the web vault of the same account in a tab of the same Firefox;
- an authenticator app on your phone, and a test entry in it for check 3 (any `otpauth://` link you make up, or one a demo page
  gives you);
- for check 7: Windows with NVDA (free), or another screen reader you use.

### 1. Before (about 5 minutes)

1. The extension's About page shows the release's version; it unlocks, and filling works as before.
2. In the web vault, make `U6-test login` with a user name, a password, two websites, a folder and a note.

### 2. Edit a login (about 15 minutes)

1. Popup, the item, "Edit".
   *Expected:* Name, E-mail, User name, Password (empty, "Unchanged"), One-time code, Website, Notes; "Move to trash" at the bottom.
2. Change the e-mail and the user name, and save.
   *Expected:* the web vault shows the change within a few seconds; the second website, the folder and the note are still there.
3. "Generate".
   *Expected:* the new password shows; the eye hides it. Save: the web vault shows the new password, and "Previous passwords" has the
   old one.
4. Edit again and save without touching the password.
   *Expected:* the password is unchanged, and there is no new line under "Previous passwords".
5. Change the first website.
   *Expected:* filling works on the new site, and the second website is unchanged.
6. Type `U6-test` quickly into the search and, at once, open a row's menu and "View", then "Edit".
   *Expected:* the item's view and then the form stay; the list is not built again over them. Back in the list, it shows what the
   search box holds.

### 3. One-time codes (about 10 minutes)

1. Paste an `otpauth://` link into the code field.
   *Expected:* the issuer, the digits and the period show, and the preview is the code your authenticator app shows.
2. Paste only the secret.
   *Expected:* the same code. Save: the item's view shows the code with its countdown.
3. Paste an `otpauth://hotp/` link, or nonsense.
   *Expected:* one error text, and nothing is saved.
4. Paste a link whose issuer is the host of your Ferret server.
   *Expected:* the warning about the Ferret account's own second factor shows.
5. "Remove code", then "Keep"; then "Remove code" again and save.
   *Expected:* "Keep" takes it back; after the save the code is gone.

### 4. New items (about 10 minutes)

1. Open a web page, then the popup, "+ New", Login.
   *Expected:* "Filled in from the open tab: <host>", the name and the website are filled in, and a password is generated. Name it
   `U6-test new` and save: it shows in the web vault.
2. The same on a tab that is not a web page (for example `about:addons`).
   *Expected:* nothing is filled in, and there is no line about the tab.
3. A note `U6-test note` and a card `U6-test card` (with a made-up number).
   *Expected:* both show in the web vault with the right fields.
4. Edit `U6-test card`: change the holder and leave the number and the security code empty.
   *Expected:* the web vault shows the new holder, and the number and code as they were.

### 5. Delete and Undo (about 10 minutes)

1. `U6-test new`, "Edit", "Move to trash".
   *Expected:* no question; the list shows the line with "Undo".
2. "Undo" within 10 seconds.
   *Expected:* the item is back in the popup and in the web vault.
3. Delete it again and let the line go.
   *Expected:* the web vault's trash has it; restore it there.
4. Turn the network off, delete `U6-test note`, "Undo".
   *Expected:* the text says that it cannot without a network, and where the item will be. Turn the network on: the item is in the web
   vault's trash.

### 6. Conflict, offline and lock (about 10 minutes)

1. Without a network, change the user name of `U6-test login`.
   *Expected:* "Saved. Waiting for sync." With the network back, the change reaches the web vault.
2. Open the popup, press "Open in a window" at its top (a click elsewhere closes a toolbar popup, and its draft with it), open
   the edit form of `U6-test login` there and change the user name. Then change the same item in the web vault tab, save it there,
   and save in the popup's window.
   *Expected, one of the two:* "Changed elsewhere" with "Open again" (the extension had already seen the web vault's change), or
   the save goes through and the item then shows a conflict: the popup's sync line offers to review it, and the conflict card shows
   both versions (the extension had not seen the change yet). Either way nothing is overwritten: in the conflict card choose the
   version to keep.
3. Type in the form and lock from the popup.
   *Expected:* the form is empty after the unlock.
4. An item in conflict, or one saved by a newer version.
   *Expected:* no "Edit", and the reason is shown.

### 7. A screen reader on the secret fields (about 10 minutes)

With NVDA (or the screen reader you use) running, open an edit form and move to the password field with Tab.

1. Type a made-up password.
   *Expected, and note what happens:* NVDA should not read the characters you type. Write down whether it reads them, says "star" or
   nothing, or reads the letters.
2. Move away and back to the field (Tab, Shift+Tab), and read the current line (NVDA+Up arrow).
   *Expected, and note what happens:* NVDA says the field is hidden ("The text is hidden.") and does not read the value.
3. Press "Show password", then read the field again.
   *Expected:* NVDA says the text is shown and may read the value now.
4. The same for the one-time code field and a card's number.

If NVDA reads a hidden value aloud, that is a finding: report it, and the design document's section 8.8 and this file are updated
to say so.

### 8. Languages and channels (about 5 minutes)

1. Firefox in Norwegian: every new text is in Norwegian. In English: every one is in English.
2. (Optional) Checks 2.2 and 5.2 in Firefox ESR.

### 9. Clean up (about 5 minutes)

1. Delete every `U6-test` item in the web vault (they stay in the trash for 30 days).

## If something is wrong after the update

1. Stop the checks at once, and touch no real item.
2. Keep the `U6-test` item that went wrong as it is (do not delete or restore it), and note the time, the check and what you saw.
3. Report it before you go on. The backup taken before the update and the previous release are kept, so the server and the
   extension can go back to them; nothing is rolled back by hand on the server without that report.

## Results of a test run

Keep these lines with the release notes of the run:

| Check | Date | Who | Result |
| --- | --- | --- | --- |
| Unit tests, type check, `tests/node`, web vault |  |  |  |
| Firefox suite, Release and ESR, MV2 and MV3 |  |  |  |
| End-to-end suite, Release and ESR, MV2 and MV3 |  |  |  |
| Release check |  |  |  |
| Check 1, before |  |  |  |
| Check 2, edit a login |  |  |  |
| Check 3, one-time codes |  |  |  |
| Check 4, new items |  |  |  |
| Check 5, delete and Undo |  |  |  |
| Check 6, conflict, offline and lock |  |  |  |
| Check 7, a screen reader |  |  |  |
| Check 8, languages and channels |  |  |  |
| Check 9, clean up |  |  |  |
