// The Sharing page (spec Fase 1 § 8.9 "The Sharing page, in both clients"; § 4.5 for the codes and the states): the
// own code in six groups, the contacts with their codes, "Add contact" with the comparison of all 30 digits ("They
// don't match" adds nothing), "Waiting for you", the choices held for the sharing keys, "You share" with "Stop sharing"
// and "Continue sharing", and the notes of what the feed found. Nothing on it is a key: codes are finished strings.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { createI18n } from "../../src/i18n.mjs";
import { sharingView } from "../../src/views/sharing.mjs";
import { codeGroups, spokenCode } from "../../src/views/sharingCode.mjs";
import route from "../../src/routes/sharing.route.mjs";
import { MAX_STATE_LOOKUPS, sharingData } from "../../src/views/sharedSource.mjs";
import { web } from "./helpers.mjs";
import { all, click, find, settle, submit, textOf, withDom } from "./vaultHelpers.mjs";

/** Every catalog of a language, merged as the build does. */
function catalog(lang) {
  const dir = join(web, "src", "locales", lang);
  const out = {};
  for (const name of readdirSync(dir)) Object.assign(out, JSON.parse(readFileSync(join(dir, name), "utf8")));
  return out;
}
const en = createI18n({ en: catalog("en") }, "en");
const t = en.t;

const OWN = "11111 22222 33333 44444 55555 66666";
const INGRID_CODE = "12345 67890 13579 24680 11223 34455";
const KARI_CODE = "99999 88888 77777 66666 55555 44444";
const NETFLIX = "ab".repeat(16);
const BANK = "cd".repeat(16);

/** The page's data over fakes that record what they were asked. */
function fakeData(over = {}) {
  const calls = [];
  const listeners = new Set();
  let contacts = [{ accountId: "a1".repeat(16), email: "kari@example.test", keyGeneration: 1, verifiedAt: 1_790_000_000_000, code: KARI_CODE, here: true, refused: false }];
  const data = {
    calls,
    own: () => ({ code: OWN, error: null }),
    contacts: async () => {
      calls.push("contacts");
      return contacts;
    },
    lookup: async (email) => {
      calls.push(`lookup ${email}`);
      return { code: INGRID_CODE, state: "unknown", email, accountId: "b2".repeat(16), pending: { number: 7, code: INGRID_CODE, email, accountId: "b2".repeat(16), keys: { key_generation: 1 } } };
    },
    confirm: async (pending) => {
      calls.push(`confirm ${pending.email} ${pending.number}`);
      contacts = [...contacts, { accountId: pending.accountId, email: pending.email, keyGeneration: 1, verifiedAt: 1_790_000_000_000, code: pending.code, here: true, refused: false }];
    },
    remove: async (id) => calls.push(`remove ${id}`),
    waiting: () => [
      { shareId: "s1", sharerEmail: "per@example.test", state: "unverified", code: "share_unverified" },
      { shareId: "s2", sharerEmail: "per@example.test", state: "unverified", code: "share_unverified" },
      { shareId: "s3", sharerEmail: "ola@example.test", state: "key_older", code: "contact_key_older" },
    ],
    outgoing: async () => {
      calls.push("outgoing");
      return [
        { shareId: "o1", itemId: NETFLIX, recipient: { accountId: "b2".repeat(16), email: "ingrid@example.test", keyGeneration: 1 }, paused: false, createdAt: 1 },
        { shareId: "o2", itemId: BANK, recipient: { accountId: "a1".repeat(16), email: "kari@example.test", keyGeneration: 1 }, paused: true, createdAt: 2 },
      ];
    },
    itemName: (id) => (id === NETFLIX ? "Netflix" : id === BANK ? "Bank" : null),
    stop: async (itemId, ids) => {
      calls.push(`stop ${itemId} ${ids.join(",")}`);
      return { ended: [] };
    },
    resume: async (id) => {
      calls.push(`resume ${id}`);
      return { ended: [] };
    },
    rotate: async () => {
      calls.push("rotate");
      return { code: OWN, ended: [] };
    },
    dismissEnded: () => {},
    held: () => ["Mail"],
    health: () => ({ restored: [], bookCode: null, recordUnreadable: false, recordFull: false, refused: 0, offline: false, ended: [] }),
    online: () => true,
    refresh: async () => calls.push("refresh"),
    on: (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    emit: () => [...listeners].forEach((fn) => fn()),
    ...over,
  };
  return data;
}

async function page(over = {}) {
  const data = fakeData(over);
  const go = [];
  const root = sharingView({ t, data, go: (path) => go.push(path), locale: "en" });
  await root.ready;
  await settle();
  return { root, data, go };
}

test("the_sharing_page_shows_the_own_code_contacts_waiting_and_outgoing", async () => {
  await withDom(async () => {
    const { root } = await page();
    // The own code: six groups, and a text that reads the digits one by one.
    const own = find(root, "own-code");
    assert.equal(own.getAttribute("data-code"), OWN);
    assert.deepEqual(all(own, "code-group").map((g) => textOf(g).trim()), OWN.split(" "));
    assert.ok(textOf(own).includes(spokenCode(codeGroups(OWN))), "a screen reader hears the digits one by one");
    assert.ok(textOf(root).includes("Your sharing code"));

    // The contacts, each with its code.
    const contact = find(root, "contact");
    assert.ok(textOf(contact).includes("kari@example.test"));
    assert.equal(find(contact, "contact-code").getAttribute("data-code"), KARI_CODE);
    assert.equal(textOf(find(contact, "contact-state")).trim(), "Confirmed");

    // Waiting for you: one line per sender and state, with "Confirm" only where a comparison can help.
    const waiting = all(root, "waiting-share");
    assert.equal(waiting.length, 2);
    assert.ok(textOf(waiting[0]).includes("Confirm per@example.test to see 2 shared items"));
    assert.ok(find(waiting[0], "waiting-confirm"));
    assert.equal(waiting[1].getAttribute("data-state"), "key_older");
    assert.equal(find(waiting[1], "waiting-confirm"), null, "older keys are refused: never offered to confirm");

    // The choices held for the sharing keys are listed.
    assert.ok(textOf(find(root, "held")).includes("Waiting for the sharing keys"));
    assert.deepEqual(all(root, "held-choice").map((n) => textOf(n).trim()), ["Mail"]);

    // You share: per item and person, "Stop sharing" on each, "Continue sharing" on the paused one.
    const items = all(root, "outgoing-item");
    assert.deepEqual(items.map((n) => n.getAttribute("data-item")), [NETFLIX, BANK]);
    assert.ok(textOf(items[0]).includes("Netflix") && textOf(items[0]).includes("ingrid@example.test"));
    assert.equal(all(items[0], "outgoing-resume").length, 0);
    assert.equal(find(items[1], "outgoing-share").getAttribute("data-paused"), "true");
    assert.ok(find(items[1], "outgoing-resume"));
    assert.equal(all(root, "outgoing-stop").length, 2);
    assert.ok(find(root, "rotate-keys"), "Replace my sharing keys");
    assert.ok(textOf(root).includes("Replace my sharing keys"));
  });
});

test("confirming_a_code_adds_the_contact_and_not_matching_adds_nothing", async () => {
  await withDom(async () => {
    const { root, data } = await page();
    const input = find(root, "add-email");
    input.value = "ingrid@example.test";
    await submit(find(root, "add-form"));
    await settle();
    // The comparison: both codes, two buttons of equal weight, neither the default.
    const step = find(root, "compare-step");
    assert.equal(find(step, "compare-theirs").getAttribute("data-code"), INGRID_CODE);
    assert.equal(find(step, "compare-own").getAttribute("data-code"), OWN);
    const match = find(step, "compare-match");
    const noMatch = find(step, "compare-no-match");
    assert.equal(textOf(match).trim(), "All 30 digits match");
    assert.equal(textOf(noMatch).trim(), "They don't match");
    assert.equal(match.getAttribute("class"), noMatch.getAttribute("class"), "equal weight");
    assert.equal(match.getAttribute("type"), "button");
    assert.equal(noMatch.getAttribute("type"), "button");
    assert.equal(all(step, "add-form").length, 0, "the step is not a form: Enter presses neither");

    // "They don't match": nothing is stored.
    await click(noMatch);
    await settle();
    assert.equal(find(root, "compare-step"), null);
    assert.ok(!data.calls.some((c) => c.startsWith("confirm")), "nothing was confirmed");
    assert.ok(textOf(find(root, "sharing-message")).includes("Nothing was added"));
    assert.equal(all(root, "contact").length, 1);

    // Again, and "All 30 digits match": the contact is confirmed with the candidate the user compared, and listed.
    input.value = "ingrid@example.test";
    await submit(find(root, "add-form"));
    await settle();
    await click(find(root, "compare-match"));
    await settle();
    assert.ok(data.calls.includes("confirm ingrid@example.test 7"));
    assert.ok(data.calls.includes("refresh"), "the waiting shares of that person are read again");
    assert.deepEqual(all(root, "contact").map((n) => textOf(n).includes("ingrid@example.test")), [false, true]);
    assert.ok(textOf(find(root, "sharing-message")).includes("ingrid@example.test is confirmed."));
  });
});

test("the_sharing_page_says_what_the_feed_and_the_keys_found", async () => {
  await withDom(async () => {
    const { root } = await page({
      own: () => ({ code: null, error: "user_keys_older" }),
      health: () => ({ restored: ["per@example.test"], bookCode: "contacts_older", recordUnreadable: false, recordFull: true, refused: 1, offline: false }),
    });
    const notes = textOf(find(root, "sharing-notes"));
    assert.ok(notes.includes("The data of per@example.test was restored."));
    assert.ok(notes.includes("older contact book"));
    assert.ok(notes.includes("older or other sharing keys"));
    assert.ok(notes.includes("about 900 shared items"));
    assert.ok(notes.includes("did not check out"));
    assert.equal(find(root, "own-code"), null, "no code from keys the device refused");
  });
});

test("the_sharing_route_needs_an_open_vault", async () => {
  assert.equal(route.path, "/sharing");
  assert.equal(route.menu, "account");
  assert.equal(route.title, "sharing.title");
  assert.equal(t("sharing.title"), "Sharing");
});

test("a_share_a_re_key_ended_is_named_until_it_is_dismissed", async () => {
  await withDom(async () => {
    let ended = [{ shareId: "e1", email: "ingrid@example.test", name: "Netflix" }];
    const dismissed = [];
    const { root } = await page({
      health: () => ({ restored: [], bookCode: null, recordUnreadable: false, recordFull: false, refused: 0, offline: false, ended }),
      dismissEnded: (id) => {
        dismissed.push(id);
        ended = ended.filter((e) => e.shareId !== id);
      },
      rotate: async () => ({ code: OWN, ended: ["kari@example.test"] }),
    });
    const endedNotes = () => all(root, "sharing-note").filter((n) => n.getAttribute("data-note") === "ended");
    assert.equal(endedNotes().length, 1);
    assert.ok(textOf(endedNotes()[0]).includes("The share of “Netflix” with ingrid@example.test ended: their key has changed."));
    await click(find(endedNotes()[0], "ended-dismiss"));
    assert.deepEqual(dismissed, ["e1"]);
    assert.equal(endedNotes().length, 0);

    // A rotation names the shares its re-keys ended.
    const rotating = click(find(root, "rotate-keys")); // waits for the answer to the question
    await settle();
    await click(find(root, "dialog-confirm"));
    await rotating;
    await settle();
    assert.ok(textOf(find(root, "sharing-message")).includes("The share with kari@example.test ends too: their key has changed."));
  });
});

test("a_contact_with_new_keys_says_key_changed_and_offers_to_compare_again", async () => {
  await withDom(async () => {
    const { root } = await page({ contactStates: async (contacts) => new Map(contacts.map((c) => [c.accountId, "changed"])) });
    await settle();
    const contact = find(root, "contact");
    assert.equal(contact.getAttribute("data-state"), "changed");
    assert.equal(textOf(find(contact, "contact-state")).trim(), "Key changed");
    assert.ok(textOf(find(contact, "contact-changed")).includes("kari@example.test has new keys."));
    assert.equal(textOf(find(contact, "contact-compare-again")).trim(), "Compare codes again");
  });
});

test("contact_states_come_from_the_keys_the_server_shows_and_a_few_lookups", async () => {
  const contact = (id, email) => ({ accountId: id, email, keyGeneration: 1, verifiedAt: 1, code: OWN, here: true, refused: false });
  const kari = contact("1".repeat(32), "kari@example.test");
  const per = contact("2".repeat(32), "per@example.test");
  const ola = contact("3".repeat(32), "ola@example.test");
  const many = Array.from({ length: MAX_STATE_LOOKUPS + 3 }, (_, i) => contact(`4${String(i).padStart(31, "0")}`, `x${i}@example.test`));
  const looked = [];
  const env = {
    api: {
      post: async (_path, body) => {
        const { email } = JSON.parse(typeof body === "string" ? body : new TextDecoder().decode(body));
        looked.push(email);
        return { account_id: "9".repeat(32), email, keys: { key_generation: 2, sign_public: "AA", seal_public: "AA", self_sig: "AA" } };
      },
    },
    client: {
      vault: {
        contact_candidate: async (_pub, email) => ({ code: OWN, state: email === "kari@example.test" ? "changed" : "verified", pending: 1 }),
      },
    },
  };
  const sync = {
    sharing: () => env,
    sharedFeed: () => ({ list: () => [], health: () => ({ waiting: [{ shareId: "s", sharerId: per.accountId, state: "key_changed" }] }), onChange: () => () => {} }),
    outgoing: () => null,
  };
  const data = sharingData({ sync, engine: { list: () => [] } });
  const outgoing = [{
    shareId: "o", itemId: "i", paused: false, createdAt: 1,
    recipient: { accountId: kari.accountId, email: kari.email, keyGeneration: 1, keys: { key_generation: 2, sign_public: "AA", seal_public: "AA", self_sig: "AA" } },
  }];
  const states = await data.contactStates([kari, per, ola, ...many], outgoing);
  assert.equal(states.get(kari.accountId), "changed", "a recipient's keys from the outgoing list, compared by the core");
  assert.equal(states.get(per.accountId), "changed", "a sharer whose key the feed found changed");
  assert.equal(states.get(ola.accountId), "verified", "another contact is looked up");
  assert.ok(!looked.includes(kari.email) && !looked.includes(per.email), "no look-up where the keys are known");
  assert.equal(looked.length, MAX_STATE_LOOKUPS, "at most a few look-ups per visit");
});
