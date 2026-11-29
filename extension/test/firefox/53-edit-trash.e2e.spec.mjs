// Editing in the extension end to end (U6), part of 53-edit.e2e.spec.mjs, which says what every case shows: "Move to
// trash" and "Undo", a deletion and an edit without a network, and an edit that meets a web vault edit of the same item.
// The cases are in editCases.mjs; this file runs them in a browser of its own per channel, so that no spec file takes more than the
// runner's ten minutes.
import { after } from "node:test";
import { editSuite } from "./editCases.mjs";
import { stopFixtures } from "./harness.mjs";

after(() => stopFixtures());

editSuite("u6_edit_trash", [
  "undo_right_after_delete_brings_the_item_back",
  "delete_offline_then_online_puts_the_item_in_the_web_vault_trash",
  "an_edit_offline_waits_and_goes_out_after_unlock",
  "an_edit_against_a_web_vault_edit_shows_the_conflict_card_and_loses_nothing",
]);
