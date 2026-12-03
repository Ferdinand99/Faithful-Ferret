// The share dialog and "Stop sharing" (spec Fase 1 § 8.9 "Making a share", "Stopping a share, and re-keying"): a share is
// sealed only to a person confirmed with exactly the keys the server shows (the comparison of all 30 digits comes first
// otherwise); the dialog says what the person gets; each refusal of the server or the core has its own text; the dialog
// is modal for the keyboard; and a stop says that the person has seen the password, with "Change password now".
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { ApiError } from "../../src/api.mjs";
import { createI18n } from "../../src/i18n.mjs";
import { SHARE_ERRORS, shareDialog, shareErrorText, stopDialog } from "../../src/views/shareDialog.mjs";
import { web } from "./helpers.mjs";
import { all, click, coded, fire, find, settle, submit, textOf, withDom } from "./vaultHelpers.mjs";

function catalog(lang) {
  const dir = join(web, "src", "locales", lang);
  const out = {};
  for (const name of readdirSync(dir)) Object.assign(out, JSON.parse(readFileSync(join(dir, name), "utf8")));
  return out;
}
const t = createI18n({ en: catalog("en") }, "en").t;
const nb = createI18n({ en: catalog("en"), nb: catalog("nb") }, "nb");

const OWN = "11111 22222 33333 44444 55555 66666";
const CODE = "12345 67890 13579 24680 11223 34455";
const KEYS = { key_generation: 1, sign_public: "S", seal_public: "X", self_sig: "G" };

/** A dialog over fakes. `state` is what the lookup says of the person. */
function dialog({ state = "unknown", lookupError = null, shareError = null, confirmError = null, online = true } = {}) {
  const calls = [];
  const host = globalThis.document.createElement("div");
  let focused = null;
  const opener = { focus: () => (focused = "opener") };
  const made = shareDialog({
    t, host, name: "Netflix", opener,
    own: () => OWN,
    online: () => online,
    lookup: async (email) => {
      calls.push(`lookup ${email}`);
      if (lookupError) throw lookupError;
      return { code: CODE, state, email, accountId: "b2".repeat(16), pending: { number: 3, email, accountId: "b2".repeat(16), keys: KEYS } };
    },
    confirm: async (pending) => {
      calls.push(`confirm ${pending.number}`);
      if (confirmError) throw confirmError;
    },
    share: async (recipient) => {
      calls.push(`share ${recipient.accountId}`);
      if (shareError) throw shareError;
    },
  });
  return { host, calls, made, focused: () => focused };
}

/** Types the e-mail and presses Next. */
async function next(host, email = "ingrid@example.test") {
  find(host, "share-email").value = email;
  await submit(find(host, "share-form"));
  await settle();
}

test("the_share_dialog_needs_a_verified_contact_before_it_seals", async () => {
  await withDom(async () => {
    // A person not confirmed yet: the comparison comes first, and nothing is sealed before "All 30 digits match".
    const d = dialog({ state: "unknown" });
    const box = find(d.host, "share-dialog");
    assert.equal(box.getAttribute("role"), "dialog");
    assert.equal(box.getAttribute("aria-modal"), "true");
    assert.ok(box.getAttribute("aria-labelledby"));
    await next(d.host);
    assert.ok(find(d.host, "compare-step"), "the comparison of the codes");
    assert.equal(find(d.host, "compare-theirs").getAttribute("data-code"), CODE);
    assert.equal(find(d.host, "share-confirm"), null, "no Share before the codes are compared");
    assert.ok(!d.calls.some((c) => c.startsWith("share")));

    // "They don't match": back to the e-mail, nothing stored, nothing sealed.
    await click(find(d.host, "compare-no-match"));
    await settle();
    assert.ok(find(d.host, "share-form"));
    assert.ok(textOf(find(d.host, "share-error")).includes("Nothing was added"));
    assert.ok(!d.calls.some((c) => c.startsWith("confirm") || c.startsWith("share")));

    // "All 30 digits match": confirmed, then the summary says what she gets, then Share seals.
    await next(d.host);
    await click(find(d.host, "compare-match"));
    await settle();
    assert.deepEqual(d.calls.filter((c) => !c.startsWith("lookup")), ["confirm 3"]);
    const summary = textOf(find(d.host, "share-summary"));
    assert.ok(summary.includes("Share “Netflix” with ingrid@example.test: they can see and use the password, the one-time code and the passkey, but not change the item."), summary);
    assert.ok(summary.includes("Everything in the item is shared, also notes and earlier passwords."));
    await click(find(d.host, "share-confirm"));
    await settle();
    assert.equal(d.calls.at(-1), `share ${"b2".repeat(16)}`);
    assert.ok(textOf(find(d.host, "share-done")).includes("“Netflix” is shared with ingrid@example.test."));

    // A person confirmed with these keys goes straight to the summary.
    const v = dialog({ state: "verified" });
    await next(v.host);
    assert.equal(find(v.host, "compare-step"), null);
    assert.ok(find(v.host, "share-summary"));
    assert.ok(!v.calls.some((c) => c.startsWith("confirm")));

    // A changed key says so, and asks for all 30 digits again.
    const c = dialog({ state: "changed" });
    await next(c.host);
    assert.ok(textOf(find(c.host, "compare-changed")).includes("has changed"));

    // Offline: the dialog says that sharing needs the server, and looks nothing up.
    const off = dialog({ online: false });
    assert.ok(textOf(find(off.host, "share-error")).includes("needs a connection"));
    assert.deepEqual(off.calls, []);
  });
});

test("each_refusal_of_the_share_has_its_text", async () => {
  await withDom(async () => {
    const texts = new Map();
    for (const [code, error] of [
      ["no_sharing_keys", new ApiError(409, "no_sharing_keys")],
      ["not_found", new ApiError(404, "not_found")],
      ["key_changed", new ApiError(409, "key_changed")],
      ["quota_exceeded", new ApiError(413, "quota_exceeded")],
    ]) {
      // The lookup's refusals stay on the e-mail step; the share's on the summary.
      const at = code === "no_sharing_keys" || code === "not_found" ? "lookup" : "share";
      const d = dialog({ state: "verified", ...(at === "lookup" ? { lookupError: error } : { shareError: error }) });
      await next(d.host);
      if (at === "share") {
        await click(find(d.host, "share-confirm"));
        await settle();
      }
      const text = textOf(find(d.host, "share-error")).trim();
      assert.notEqual(text, "", code);
      assert.equal(find(d.host, "share-error").getAttribute("role"), "alert", "an error is read out");
      texts.set(code, text);
    }
    assert.equal(new Set(texts.values()).size, 4, "four refusals, four texts");
    // A person who just joined has no sharing keys until their vault opens once: the text says what has to happen.
    assert.ok(texts.get("no_sharing_keys").includes("no sharing keys"));
    assert.ok(texts.get("no_sharing_keys").includes("They need to open their vault once before you can share with them."));
    assert.ok(texts.get("not_found").includes("no account"));
    assert.ok(texts.get("key_changed").includes("has changed"));
    assert.ok(texts.get("quota_exceeded").includes("at most 10 people"));
    // The core's refusal of older keys, and a full record: their own texts too.
    assert.ok(shareErrorText(t, coded("contact_key_older"), { email: "x@example.test" }).includes("older keys"));
    assert.ok(shareErrorText(t, coded("record_full")).includes("record of sharing is full"));
    assert.ok(shareErrorText(t, coded("sync_pending")).startsWith("Sync first"));
    // An error the page does not know is a calm general text, never the error's own message.
    assert.equal(shareErrorText(t, new Error("ingrid@example.test secret")), t("sharing.error.unknown"));
    // Every code has an English and a Norwegian text.
    for (const code of SHARE_ERRORS) {
      assert.notEqual(t(`sharing.error.${code}`), `sharing.error.${code}`, code);
      nb.t(`sharing.error.${code}`);
    }
    assert.deepEqual(nb.missing, []);
  });
});

test("the_share_dialog_keeps_the_focus_and_escape_closes_it", async () => {
  await withDom(async () => {
    const d = dialog();
    const box = find(d.host, "share-dialog");
    await fire(box, "keydown", { key: "Escape" });
    assert.equal(find(d.host, "share-dialog"), null, "Escape closes it");
    assert.equal(d.focused(), "opener", "the focus goes back to the Share button");
  });
});

test("stopping_offers_to_change_the_password", async () => {
  await withDom(async () => {
    const host = globalThis.document.createElement("div");
    const went = [];
    let stopped = 0;
    const done = stopDialog({
      t, host, name: "Netflix", email: "ingrid@example.test",
      stop: async () => {
        stopped += 1;
        return { ended: ["kari@example.test"] };
      },
      changePassword: () => went.push("change"),
    });
    await settle();
    // First the question; nothing is stopped before the answer.
    const ask = find(host, "dialog");
    assert.ok(textOf(ask).includes("Stop sharing “Netflix” with ingrid@example.test?"));
    assert.equal(stopped, 0);
    await click(find(ask, "dialog-confirm"));
    assert.equal(await done, true);
    assert.equal(stopped, 1);
    const result = find(host, "stop-dialog");
    assert.ok(textOf(find(result, "stop-done")).includes("ingrid@example.test has seen the password. Change it at the service."));
    assert.deepEqual(all(result, "stop-ended-too").map((n) => textOf(n).trim()), ["The share with kari@example.test ends too: their key has changed."]);
    const change = find(result, "stop-change-password");
    assert.equal(textOf(change).trim(), "Change password now");
    await click(change);
    assert.deepEqual(went, ["change"]);

    // Cancel: nothing is stopped.
    const host2 = globalThis.document.createElement("div");
    let never = 0;
    const no = stopDialog({ t, host: host2, name: "Netflix", email: "ingrid@example.test", stop: async () => ({ ended: [never++] }) });
    await settle();
    await click(find(host2, "dialog-cancel"));
    assert.equal(await no, false);
    assert.equal(never, 0);

    // A refusal ("Sync first") is said, and the person is not told to change anything.
    const host3 = globalThis.document.createElement("div");
    const refused = stopDialog({ t, host: host3, name: "Netflix", email: "ingrid@example.test", stop: async () => { throw coded("sync_pending"); } });
    await settle();
    await click(find(host3, "dialog-confirm"));
    assert.equal(await refused, false);
    assert.ok(textOf(find(host3, "stop-error")).startsWith("Sync first"));
    assert.equal(find(host3, "stop-change-password"), null);
  });
});

test("the_share_dialog_makes_the_page_inert_and_tab_goes_round_inside", async () => {
  await withDom(async () => {
    const page = globalThis.document.createElement("div");
    const before = globalThis.document.createElement("button");
    const host = globalThis.document.createElement("div");
    const after = globalThis.document.createElement("button");
    for (const node of [before, after]) node.removeAttribute = (name) => node.attributes.delete(name);
    page.appendChild(before);
    page.appendChild(host);
    page.appendChild(after);
    const made = shareDialog({
      t, host, name: "Netflix", own: () => OWN, online: () => true,
      lookup: async () => ({}), confirm: async () => {}, share: async () => {},
    });
    assert.equal(before.getAttribute("inert"), "", "what is outside the dialog cannot be used while it is open");
    assert.equal(after.getAttribute("inert"), "");
    // Tab from the last control goes to the first, Shift+Tab from the first to the last.
    const box = find(host, "share-dialog");
    const focusable = [find(box, "dialog-close"), find(box, "share-email"), find(box, "share-next"), find(box, "share-cancel")];
    let focused = null;
    for (const node of focusable) node.focus = () => (focused = node);
    globalThis.document.activeElement = focusable.at(-1);
    let e = await fire(box, "keydown", { key: "Tab" });
    assert.equal(focused, focusable[0]);
    assert.equal(e.prevented, true);
    globalThis.document.activeElement = focusable[0];
    e = await fire(box, "keydown", { key: "Tab", shiftKey: true });
    assert.equal(focused, focusable.at(-1));
    assert.equal(e.prevented, true);
    // Closed: the page can be used again.
    made.close();
    assert.equal(before.getAttribute("inert"), null);
    assert.equal(after.getAttribute("inert"), null);
  });
});

test("the_core_s_refusals_and_keys_that_are_not_open_have_their_own_texts", () => {
  assert.ok(shareErrorText(t, coded("contact_unverified"), { email: "x@example.test" }).includes("You have not confirmed x@example.test"));
  assert.ok(shareErrorText(t, coded("contact_key_changed"), { email: "x@example.test" }).includes("has changed"));
  // On these pages nothing waits for the keys: the text says to try again, not that the choice is kept.
  for (const code of ["sharing_keys", "user_keys_missing"]) {
    const text = shareErrorText(t, coded(code));
    assert.equal(text, "Waiting for the sharing keys. Try again in a moment.");
    assert.ok(!text.includes("kept"));
  }
});

test("what_the_page_draws_again_behind_an_open_dialog_is_inert_too", async () => {
  await withDom(async () => {
    const page = globalThis.document.createElement("div");
    const host = globalThis.document.createElement("div");
    page.appendChild(host);
    const made = shareDialog({
      t, host, name: "Netflix", own: () => OWN, online: () => true,
      lookup: async () => ({}), confirm: async () => {}, share: async () => {},
    });
    // The page behind is drawn again (a card comes in) while the dialog is open, and the dialog moves to its next step.
    const card = globalThis.document.createElement("section");
    card.removeAttribute = (name) => card.attributes.delete(name);
    page.appendChild(card);
    made.show(globalThis.document.createElement("p"));
    assert.equal(card.getAttribute("inert"), "", "the new card cannot be used either");
    made.close();
    assert.equal(card.getAttribute("inert"), null, "and is given back when the dialog closes");
  });
});
