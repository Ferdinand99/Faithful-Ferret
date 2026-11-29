// Editing in the extension end to end (U6), part of 53-edit.e2e.spec.mjs, which says what every case shows: the stack's
// second account never sees an edit, and the leak scan of what was typed.
// The cases are in editCases.mjs; this file runs them in a browser of its own per channel, so that no spec file takes more than the
// runner's ten minutes.
import { after } from "node:test";
import { editSuite } from "./editCases.mjs";
import { stopFixtures } from "./harness.mjs";

after(() => stopFixtures());

editSuite("u6_edit_leak", [
  "a_second_account_in_the_web_vault_never_sees_the_edit",
  "leak_tap_finds_no_typed_secret_after_an_edit",
]);
