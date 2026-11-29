// Editing in the extension end to end (U6), part of 53-edit.e2e.spec.mjs, which says what every case shows: the new login,
// note and card made with "+ New", and a note and a card edited in the popup.
// The cases are in editCases.mjs; this file runs them in a browser of its own per channel, so that no spec file takes more than the
// runner's ten minutes.
import { after } from "node:test";
import { editSuite } from "./editCases.mjs";
import { stopFixtures } from "./harness.mjs";

after(() => stopFixtures());

editSuite("u6_edit_items", [
  "a_new_login_card_and_note_show_in_the_web_vault",
  "a_note_and_a_card_edited_in_the_extension_show_in_the_web_vault",
  "a_card_edit_keeps_number_and_code",
]);
