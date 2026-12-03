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
import { MAX_STATE_CANDIDATES, MAX_STATE_LOOKUPS, sharingData } from "../../src/views/sharedSource.mjs";
import { ApiError } from "../../src/api.mjs";
import { web } from "./helpers.mjs";
import { all, click, FakeElement, find, settle, submit, textOf, withDom } from "./vaultHelpers.mjs";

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
    remove: async (id, options) => calls.push(options?.freeRoom === true ? `remove-room ${id}` : `remove ${id}`),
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
    assert.ok(notes.includes("record of sharing is full"));
    assert.ok(notes.includes("did not check out"));
    assert.equal(find(root, "own-code"), null, "no code from keys the device refused");
  });
});

test("the_sharing_page_says_when_the_contact_book_does_not_open_and_names_a_share_the_user_never_made", async () => {
  await withDom(async () => {
    const { root } = await page({
      health: () => ({
        restored: [], bookCode: "decrypt", recordUnreadable: false, recordFull: false, refused: 0, offline: false,
        ended: [{ shareId: "u1", email: "cid@example.test", name: "Netflix", why: "unknown" }],
      }),
    });
    const notes = textOf(find(root, "sharing-notes"));
    assert.ok(notes.includes("could not be opened on this device"), notes);
    assert.ok(notes.includes("could not confirm as yours"), notes);
    assert.ok(!notes.includes("that you never made"), "never says the user did not make a share");
    assert.ok(notes.includes("cid@example.test"), notes);
  });
});

test("the_sharing_page_says_when_an_item_with_more_than_ten_shares_was_left_as_it_is", async () => {
  await withDom(async () => {
    const { root } = await page({
      health: () => ({ restored: [], bookCode: null, recordUnreadable: false, recordFull: false, refused: 0, offline: false, ended: [], overfull: 1 }),
    });
    const notes = textOf(find(root, "sharing-notes"));
    assert.ok(notes.includes("more than 10 shares"), notes);
  });
});

test("a_restore_the_sync_took_by_itself_is_offered_and_accepted_only_by_the_user", async () => {
  await withDom(async () => {
    /** @type {number | null} */
    let offer = 4;
    let accepted = 0;
    /** @type {unknown[]} */
    const asked = [];
    const { root } = await page({
      health: () => ({ restored: [], bookCode: null, recordUnreadable: false, recordFull: false, refused: 0, offline: false, ended: [], restoreOffer: offer }),
      acceptRestore: async (/** @type {unknown} */ epoch) => {
        asked.push(epoch);
        accepted += 1;
        offer = null;
      },
    });
    const note = all(root, "sharing-note").find((n) => n.getAttribute("data-note") === "restore_offer");
    assert.ok(textOf(note).includes("Accept it only if you know that the server was restored"), textOf(note));
    assert.equal(accepted, 0, "nothing is accepted by itself");
    await click(find(note, "restore-accept"));
    await settle();
    assert.equal(accepted, 1);
    assert.deepEqual(asked, [4], "the click names the epoch the notice showed");
    assert.equal(all(root, "sharing-note").filter((n) => n.getAttribute("data-note") === "restore_offer").length, 0);
  });
});

test("a_full_record_names_who_uses_the_most_room_and_offers_removing_them", async () => {
  await withDom(async () => {
    const many = [
      { accountId: "a1".repeat(16), email: "kari@example.test", keyGeneration: 1, verifiedAt: 1, code: KARI_CODE, here: true, refused: false, room: 12 },
      { accountId: "b2".repeat(16), email: "ola@example.test", keyGeneration: 1, verifiedAt: 1, code: KARI_CODE, here: true, refused: false, room: 300 },
      { accountId: "c3".repeat(16), email: "per@example.test", keyGeneration: 1, verifiedAt: 1, code: KARI_CODE, here: true, refused: false, room: 0 },
    ];
    const { root, data } = await page({
      contacts: async () => many,
      health: () => ({ restored: [], bookCode: null, recordUnreadable: false, recordFull: true, refused: 0, offline: false, ended: [], crowded: ["b2".repeat(16)] }),
    });
    const notes = all(root, "sharing-note");
    const full = notes.find((n) => n.getAttribute("data-note") === "record_full");
    assert.ok(textOf(full).includes("record of sharing is full"), textOf(full));
    // The ones that use room, the most first; nobody who uses none.
    assert.deepEqual(all(full, "contact-remove").map((b) => b.getAttribute("data-account")), ["b2".repeat(16), "a1".repeat(16)]);
    assert.ok(!textOf(full).includes("Stop sharing"), "no advice that frees nothing");
    // A contact whose room is spent on shares that are all still shared is named, with "Remove".
    const crowded = notes.find((n) => n.getAttribute("data-note") === "crowded");
    assert.ok(textOf(crowded).includes("ola@example.test shares more items with you"), textOf(crowded));
    assert.equal(find(crowded, "contact-remove").getAttribute("data-account"), "b2".repeat(16));
    assert.equal(data.calls.filter((c) => c.startsWith("remove")).length, 0, "nothing is removed without the user");
    // The removal to make room says that the protection of the person's items starts again, and frees the room.
    const removing = click(find(crowded, "contact-remove"));
    await settle();
    assert.ok(textOf(find(root, "dialog")).includes("the protection against older versions of those items starts again"), textOf(find(root, "dialog")));
    await click(find(root, "dialog-confirm"));
    await removing;
    await settle();
    assert.deepEqual(data.calls.filter((c) => c.startsWith("remove")), [`remove-room ${"b2".repeat(16)}`]);
    // An ordinary "Remove" says that the protection is kept.
    assert.ok(t("sharing.contacts.remove_body", { email: "ola@example.test" }).includes("keeps its protection against older versions"));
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

test("the_states_are_asked_once_per_visit_and_never_while_comparing", async () => {
  await withDom(async () => {
    // Once per visit: a reload after a confirmation asks no more.
    const asked = [];
    const { root } = await page({ contactStates: async (contacts) => {
      asked.push(contacts.length);
      return new Map();
    } });
    await settle();
    assert.equal(asked.length, 1, "the visit asked once");
    find(root, "add-email").value = "ingrid@example.test";
    await submit(find(root, "add-form"));
    await settle();
    await click(find(root, "compare-match"));
    await settle();
    assert.ok(textOf(find(root, "sharing-message")).includes("ingrid@example.test is confirmed."));
    assert.equal(asked.length, 1, "the reload after the confirmation asked nothing");

    // A check still running when the user opens a comparison is told to stop, so the comparison's candidate stays.
    let options = null;
    let finish = () => {};
    // (Built here, not with `page()`: the page's first reload waits for this check.)
    const second = { root: sharingView({ t, data: fakeData({ contactStates: (_contacts, _outgoing, opts) => {
      options = opts;
      return new Promise((resolve) => {
        finish = () => resolve(new Map());
      });
    } }), locale: "en" }) };
    await settle();
    assert.equal(options.stop(), false);
    find(second.root, "add-email").value = "ingrid@example.test";
    await submit(find(second.root, "add-form"));
    await settle();
    assert.ok(find(second.root, "compare-step"));
    assert.equal(options.stop(), true, "a comparison is open: the check stops");
    finish();
    await settle();
    assert.ok(find(second.root, "compare-step"), "and the comparison is still there");
  });
});

test("dismiss_moves_the_focus_to_the_next_note_or_the_heading", async () => {
  await withDom(async () => {
    let ended = [{ shareId: "e1", email: "ingrid@example.test", name: "Netflix" }, { shareId: "e2", email: "kari@example.test", name: "Bank" }];
    const { root } = await page({
      health: () => ({ restored: [], bookCode: null, recordUnreadable: false, recordFull: false, refused: 0, offline: false, ended }),
      dismissEnded: (id) => {
        ended = ended.filter((e) => e.shareId !== id);
      },
    });
    let focused = null;
    const saved = FakeElement.prototype.focus;
    FakeElement.prototype.focus = function focus() {
      focused = this;
    };
    try {
      await click(all(root, "ended-dismiss")[0]);
      assert.equal(focused?.getAttribute("data-role"), "ended-dismiss", "the next note's Dismiss");
      assert.ok(textOf(focused.parentNode.parentNode).includes("kari@example.test"));
      await click(find(root, "ended-dismiss"));
      assert.equal(focused?.getAttribute("data-role"), "sharing-heading", "then the heading");
      assert.equal(focused.getAttribute("tabindex"), "-1", "which can take the focus");
    } finally {
      if (saved === undefined) delete FakeElement.prototype.focus;
      else FakeElement.prototype.focus = saved;
    }
  });
});

test("a_visit_s_state_check_leaves_the_user_s_lookup_and_comparison_alone", async () => {
  const contact = (id, email) => ({ accountId: id, email, keyGeneration: 1, verifiedAt: 1, code: OWN, here: true, refused: false });
  const keys = { key_generation: 2, sign_public: "AA", seal_public: "AA", self_sig: "AA" };
  /** A server that allows 20 look-ups a minute, and a core that keeps 16 candidates and drops them all at the 17th. */
  function world({ throttleFirst = false } = {}) {
    let budget = 20;
    let throttled = throttleFirst;
    const candidates = new Map();
    let next = 1;
    const looked = [];
    const env = {
      api: {
        post: async (_path, body) => {
          const { email } = JSON.parse(typeof body === "string" ? body : new TextDecoder().decode(body));
          if (throttled || budget === 0) {
            throttled = false;
            throw new ApiError(429, "throttled", 60);
          }
          budget -= 1;
          looked.push(email);
          return { account_id: "9".repeat(32), email, keys };
        },
      },
      client: {
        vault: {
          contact_candidate: async (_pub, email) => {
            if (candidates.size >= 16) candidates.clear();
            const pending = next++;
            candidates.set(pending, email);
            return { code: OWN, state: "verified", pending };
          },
        },
      },
    };
    const sync = { sharing: () => env, sharedFeed: () => ({ list: () => [], health: () => ({ waiting: [] }), onChange: () => () => {} }), outgoing: () => null };
    return { env, data: sharingData({ sync, engine: { list: () => [] } }), candidates, looked, budget: () => budget };
  }
  const shown = Array.from({ length: 12 }, (_, i) => contact(`5${String(i).padStart(31, "0")}`, `shown${i}@example.test`));
  const others = Array.from({ length: 12 }, (_, i) => contact(`6${String(i).padStart(31, "0")}`, `other${i}@example.test`));
  const outgoing = shown.map((c, i) => ({ shareId: `s${i}`, itemId: "i", paused: false, createdAt: 1, recipient: { accountId: c.accountId, email: c.email, keyGeneration: 1, keys } }));

  // The user has a comparison open; the visit's check runs; the comparison's candidate is still there, and her next look-up works.
  const w = world();
  const mine = await w.data.lookup("ingrid@example.test");
  await w.data.contactStates([...shown, ...others], outgoing);
  assert.ok(w.candidates.has(mine.pending.number), "the open comparison's candidate survives the check");
  assert.ok(w.candidates.size <= 1 + MAX_STATE_CANDIDATES, "the check made at most a few candidates");
  assert.ok(w.looked.length - 1 <= MAX_STATE_LOOKUPS, "and at most a few look-ups");
  assert.ok(w.budget() >= 20 - 1 - MAX_STATE_LOOKUPS);
  const again = await w.data.lookup("per@example.test");
  assert.equal(again.email, "per@example.test", "the user's own look-up right after the visit works");

  // A 429 to the check's look-ups ends it quietly: no error, no more look-ups.
  const t2 = world({ throttleFirst: true });
  const states = await t2.data.contactStates(others, null);
  assert.equal(states.size, 0);
  assert.deepEqual(t2.looked, [], "nothing more was asked after the 429");

  // `stop` ends the check at once.
  const t3 = world();
  let left = 2;
  await t3.data.contactStates(others, null, { stop: () => left-- <= 0 });
  assert.equal(t3.looked.length, 2);
});

test("provisional_keys_say_why_rotation_upkeep_and_held_choices_wait", async () => {
  await withDom(async () => {
    // Keys opened from the device's copy (GET keys/self did not reach the server): the code shows, and the page says what waits.
    const { root } = await page({ own: () => ({ code: OWN, error: null, provisional: true }) });
    assert.ok(find(root, "own-code"), "the code from the kept copy is shown");
    const note = textOf(find(root, "own-provisional"));
    assert.ok(note.includes("the server has not confirmed them yet"), note);
    assert.ok(note.includes("replacing your sharing keys"), note);
    assert.ok(note.includes("choices that wait for the sharing keys"), note);
  });
  await withDom(async () => {
    // Keys the server answered: no such note (the positive control of the check above).
    const { root } = await page({});
    assert.equal(find(root, "own-provisional"), null);
  });
  // The data layer says so from the sync service's keys.
  const sync = { sharing: () => ({ keys: { code: OWN, error: null, offline: true } }), sharedFeed: () => null };
  assert.deepEqual(sharingData({ sync, engine: { list: () => [] } })?.own(), { code: OWN, error: null, provisional: true });
  const fresh = { sharing: () => ({ keys: { code: OWN, error: null, offline: false } }), sharedFeed: () => null };
  assert.deepEqual(sharingData({ sync: fresh, engine: { list: () => [] } })?.own(), { code: OWN, error: null });
});

test("a_confirmation_the_core_refuses_as_older_keys_says_to_remove_the_contact_first", async () => {
  await withDom(async () => {
    const { root } = await page({
      confirm: async () => {
        throw Object.assign(new Error("contact_key_older"), { code: "contact_key_older" });
      },
    });
    find(root, "add-email").value = "ingrid@example.test";
    await submit(find(root, "add-form"));
    await settle();
    await click(find(root, "compare-match"));
    await settle();
    const message = textOf(find(root, "sharing-message"));
    assert.ok(message.includes("remove the contact first"), message);
    assert.ok(message.includes("backup"), message);
  });
  // Both languages have the text, with the same placeholder.
  const nb = catalog("nb");
  assert.ok(nb["sharing.error.contact_key_older_confirm"]?.includes("{email}"));
  assert.ok(catalog("en")["sharing.error.contact_key_older_confirm"]?.includes("{email}"));
});

test("a_share_that_ended_elsewhere_leaves_you_share_when_the_sharer_side_reads_it_again", async () => {
  await withDom(async () => {
    // The sharer's side read the list last with both shares; then another client deleted the Netflix item, and its next read
    // (at the sync, or after the `shared` event) has only the Bank share. The page follows it without a reload.
    let known = null;
    const { root, data } = await page({ outgoingNow: () => known });
    assert.deepEqual(all(root, "outgoing-item").map((n) => n.getAttribute("data-item")), [NETFLIX, BANK]);
    const outgoingReads = data.calls.filter((c) => c === "outgoing").length;
    known = [{ shareId: "o2", itemId: BANK, recipient: { accountId: "a1".repeat(16), email: "kari@example.test", keyGeneration: 1 }, paused: true, createdAt: 2 }];
    data.emit();
    await settle();
    assert.deepEqual(all(root, "outgoing-item").map((n) => n.getAttribute("data-item")), [BANK], "the ended share left the page");
    assert.equal(data.calls.filter((c) => c === "outgoing").length, outgoingReads, "no request of its own: the side's last read");
    // A change that leaves the list as it was draws nothing again: the button under the pointer stays the same element.
    const stop = find(root, "outgoing-stop");
    known = [...known];
    data.emit();
    await settle();
    assert.equal(find(root, "outgoing-stop"), stop);
  });
});

test("the_sharing_data_follows_the_sharer_side_s_last_read", () => {
  const list = [{ shareId: "o1" }];
  const data = sharingData({
    sync: { sharing: () => ({ keys: { code: OWN, error: null } }), sharedFeed: () => null, outgoing: () => list },
    engine: { list: () => [] },
  });
  assert.equal(data?.outgoingNow?.(), list);
});

test("a_waiting_share_whose_last_good_copy_stays_says_so", async () => {
  await withDom(async () => {
    const { root } = await page({
      waiting: () => [
        { shareId: "s1", sharerEmail: "per@example.test", state: "key_changed", code: "share_key_changed", kept: true },
        { shareId: "s2", sharerEmail: "ola@example.test", state: "refused", code: "decrypt", kept: true },
        { shareId: "s3", sharerEmail: "ola@example.test", state: "refused", code: "decrypt", kept: false },
      ],
    });
    const rows = all(root, "waiting-share");
    assert.equal(rows.length, 3);
    assert.equal(rows[0].getAttribute("data-kept"), "true");
    assert.ok(textOf(rows[0]).includes("The last version of what they share that checked out is still shown, marked."));
    assert.ok(find(rows[0], "waiting-confirm"), "a changed key can be compared again");
    assert.ok(textOf(rows[1]).includes("The last version of it that did is still shown, marked."));
    assert.ok(textOf(rows[2]).includes("could not be checked and stays hidden"), "a share that never opened stays hidden");
  });
});

test("a_person_without_sharing_keys_yet_is_told_to_open_their_vault_once", async () => {
  await withDom(async () => {
    const { root } = await page({
      lookup: async () => {
        throw new ApiError(409, "no_sharing_keys");
      },
    });
    const input = find(root, "add-email");
    input.value = "new@example.test";
    await submit(find(root, "add-form"));
    await settle();
    assert.equal(textOf(find(root, "sharing-message")).trim(), "new@example.test has no sharing keys yet. They need to open their vault once before you can share with them.");
    assert.equal(find(root, "compare-step"), null, "no comparison without keys");
  });
});

test("the_text_for_no_sharing_keys_says_the_same_in_both_languages", () => {
  const nb = createI18n({ nb: catalog("nb") }, "nb").t;
  assert.ok(t("sharing.error.no_sharing_keys", { email: "x" }).includes("They need to open their vault once before you can share with them."));
  assert.ok(nb("sharing.error.no_sharing_keys", { email: "x" }).includes("De må åpne hvelvet sitt én gang før du kan dele med dem."));
});

test("an_older_read_of_the_sharer_side_never_replaces_the_page_s_own_newer_one", async () => {
  await withDom(async () => {
    const both = [
      { shareId: "o1", itemId: NETFLIX, recipient: { accountId: "b2".repeat(16), email: "ingrid@example.test", keyGeneration: 1 }, paused: false, createdAt: 1 },
      { shareId: "o2", itemId: BANK, recipient: { accountId: "a1".repeat(16), email: "kari@example.test", keyGeneration: 1 }, paused: true, createdAt: 2 },
    ];
    // The page's own read already lacks the Netflix share (stopped here); the side's last read is older and still has it.
    const { root, data } = await page({ outgoing: async () => [both[1]], outgoingNow: () => both });
    assert.deepEqual(all(root, "outgoing-item").map((n) => n.getAttribute("data-item")), [BANK]);
    data.emit();
    await settle();
    assert.deepEqual(all(root, "outgoing-item").map((n) => n.getAttribute("data-item")), [BANK], "the stopped share does not come back");
  });
});

test("remove_on_this_device_is_offered_from_the_refusal_of_older_keys", async () => {
  await withDom(async () => {
    const ola = "c3".repeat(16);
    const { root, data } = await page({
      lookup: async () => {
        throw Object.assign(new Error("contact_key_older"), { code: "contact_key_older", accountId: ola, email: "ola@example.test" });
      },
    });
    const input = find(root, "add-email");
    input.value = "ola@example.test";
    await submit(find(root, "add-form"));
    await settle();
    assert.equal(find(root, "compare-step"), null, "older keys are never offered for a comparison");
    const offer = find(root, "contact-forget");
    assert.ok(textOf(offer).includes("If ola@example.test restored their account from a backup, remove the contact here and compare all 30 digits again."));
    const button = find(offer, "contact-forget-here");
    assert.equal(button.getAttribute("aria-label"), "Remove ola@example.test on this device");
    // Asked first; then the shared removal (which forgets a contact only this device still holds), and said.
    const removing = click(button); // waits for the answer to the question
    await settle();
    assert.ok(find(root, "dialog"), "asked first");
    // The question says that the protection for the person's items is kept: this removal frees no room.
    assert.ok(textOf(find(root, "dialog")).includes("This device keeps its protection against older versions of the items ola@example.test shares with you"), textOf(find(root, "dialog")));
    await click(find(root, "dialog-confirm"));
    await removing;
    await settle();
    assert.ok(data.calls.includes(`remove ${ola}`));
    assert.equal(textOf(find(root, "sharing-message")).trim(), "ola@example.test was removed. Look them up again and compare all 30 digits.");
    assert.equal(find(root, "contact-forget"), null);
  });
});

test("the_texts_of_remove_on_this_device_say_the_same_in_both_languages", () => {
  const nb = createI18n({ nb: catalog("nb") }, "nb").t;
  for (const key of ["sharing.contacts.forget_here", "sharing.contacts.forget_here_body", "sharing.contacts.forget_here_button", "sharing.contacts.forget_here_label", "sharing.contacts.forget_here_title", "sharing.contacts.forget_here_done"]) {
    assert.notEqual(t(key, { email: "x" }), key, key);
    assert.notEqual(nb(key, { email: "x" }), key, key);
  }
});
