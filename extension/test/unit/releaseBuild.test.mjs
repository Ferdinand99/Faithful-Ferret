// scripts/release-build.sh, the release build of the CI jobs: while the lock is older than the release that has the sharing
// calls, a refusal for those calls only is skipped and said (status 10); a refusal for the calls of the unlock or the passkeys
// feature is a failure (status 3) however old the lock is, and so is any refusal once the lock has caught up.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { extensionRoot } from "./buildHelpers.mjs";

/** A stand-in build that says `message` on stderr and ends with `status`. */
const fakeBuild = (/** @type {string} */ message, /** @type {number} */ status) => `echo ${JSON.stringify(`build: ${message}`)} >&2; exit ${status}`;

const SHARING = "wasm package: a release has sharing, which needs a package that has what it calls, and this one (lock 0.12.0) lacks pkg-web/ferret_core_wasm.js: share_open; move web/wasm.lock.json to a release that has them";
const UNLOCK = "wasm package: a release with the unlock feature on needs a package that has what it calls, and this one (lock 0.12.0) lacks pkg-web/ferret_core_wasm.js: pin_unlock; move web/wasm.lock.json to a release that has them";
const PASSKEYS = "wasm package: a release with the passkeys feature on needs a package that has what it calls, and this one (lock 0.12.0) lacks pkg-web/ferret_core_wasm.js: passkey_site; move web/wasm.lock.json to a release that has them";

/** Runs the script with a stand-in build and a lock of `version`. */
function run(/** @type {string} */ build, /** @type {string} */ version) {
  const dir = mkdtempSync(join(tmpdir(), "ferret-release-build-"));
  try {
    const lock = join(dir, "wasm.lock.json");
    writeFileSync(lock, JSON.stringify({ version, url: "https://example.invalid/x.tar.gz", sha256: "0".repeat(64) }));
    const r = spawnSync("bash", [join(extensionRoot, "scripts", "release-build.sh"), "mv3"], {
      encoding: "utf8",
      env: { ...process.env, FERRET_RELEASE_BUILD_CMD: build, FERRET_RELEASE_LOCK: lock },
    });
    return { status: r.status, err: r.stderr };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("only_a_refusal_for_the_sharing_calls_is_skipped_while_the_lock_is_behind", () => {
  const sharing = run(fakeBuild(SHARING, 3), "0.12.0");
  assert.equal(sharing.status, 10, sharing.err);
  assert.match(sharing.err, /::warning title=No release package::/);
  assert.match(sharing.err, /a release has sharing/, "the build's own words are passed on");
  for (const message of [UNLOCK, PASSKEYS]) {
    const other = run(fakeBuild(message, 3), "0.12.0");
    assert.equal(other.status, 3, `${message.slice(0, 60)}: ${other.err}`);
    assert.doesNotMatch(other.err, /::warning/);
  }
});

test("a_refusal_once_the_lock_has_caught_up_and_any_other_failure_are_failures", () => {
  assert.equal(run(fakeBuild(SHARING, 3), "0.15.0").status, 3);
  assert.equal(run(fakeBuild("something else broke", 1), "0.12.0").status, 1);
  assert.equal(run("exit 0", "0.12.0").status, 0);
});
