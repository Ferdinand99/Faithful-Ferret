// Helpers for the build tests: a tar.gz writer and a throwaway copy of the
// extension's build inputs with a fake WASM package, so no test needs the
// network. Not a test file (the runner picks up *.test.mjs only).
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { PASSKEY_WASM_EXPORTS, sha256, SHARING_WASM_EXPORTS, UNLOCK_WASM_EXPORTS, WASM_FILES } from "../../scripts/build.mjs";

/** The real extension folder. */
export const extensionRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
/** The repository root. */
export const repoRoot = resolve(extensionRoot, "..");

/** @param {number} n @param {number} width */
const octal = (n, width) => `${n.toString(8).padStart(width - 1, "0")}\0`;

/**
 * A .tar.gz with one top-level folder, as the release archive has.
 * @param {Record<string, string | Buffer>} files path inside the folder -> bytes
 * @returns {Buffer}
 */
export function makeTar(files) {
  /** @type {Buffer[]} */
  const blocks = [];
  for (const [path, content] of Object.entries(files)) {
    const body = Buffer.from(content);
    const header = Buffer.alloc(512);
    header.write(`pkg/${path}`, 0, "utf8");
    header.write(octal(0o644, 8), 100);
    header.write(octal(0, 8), 108);
    header.write(octal(0, 8), 116);
    header.write(octal(body.length, 12), 124);
    header.write(octal(0, 12), 136);
    header.write("        ", 148);
    header.write("0", 156);
    header.write("ustar\0", 257);
    header.write("00", 263);
    let sum = 0;
    for (const b of header) sum += b;
    header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
    blocks.push(header, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

/**
 * The sources that import a shared file, as empty modules: a test that builds
 * with a list of its own (or none) plants these so the build finds no import
 * outside the package.
 * @type {Record<string, string>}
 */
export const WITHOUT_SHARED_IMPORTS = Object.freeze({
  "src/pages/about.mjs": "export {};\n",
  "src/pages/captureSettings.mjs": "export {};\n",
  "src/pages/conflictCard.mjs": "export {};\n",
  "src/pages/codeCard.mjs": "export {};\n",
  "src/pages/copyMenu.mjs": "export {};\n",
  "src/pages/generatorView.mjs": "export {};\n",
  "src/pages/credits.mjs": "export {};\n",
  "src/pages/grant.mjs": "export {};\n",
  "src/pages/offerCards.mjs": "export {};\n",
  "src/pages/olderState.mjs": "export {};\n",
  "src/pages/page.mjs": "export {};\n",
  "src/pages/pinUnlockView.mjs": "export {};\n",
  "src/pages/popup.mjs": "export {};\n",
  "src/pages/popupList.mjs": "export {};\n",
  "src/pages/popupTabs.mjs": "export {};\n",
  "src/pages/providerSettings.mjs": "export {};\n",
  "src/pages/settings.mjs": "export {};\n",
  "src/pages/settingsParts.mjs": "export {};\n",
  "src/pages/settingsView.mjs": "export {};\n",
  "src/pages/sharingView.mjs": "export {};\n",
  "src/pages/shareDialog.mjs": "export {};\n",
  "src/pages/unlockDialog.mjs": "export {};\n",
  "src/pages/unlockSettings.mjs": "export {};\n",
  "src/pages/unlockWindow.mjs": "export {};\n",
  "src/pages/unlockWindowFlow.mjs": "export {};\n",
  "src/pages/signin.mjs": "export {};\n",
  "src/background/session.mjs": "export {};\n",
  "src/background/pinSession.mjs": "export {};\n",
  "src/background/sync.mjs": "export {};\n",
  "src/background/shareFlow.mjs": "export {};\n",
  "src/background/passkeyWrite.mjs": "export {};\n",
  "src/pages/passkey.mjs": "export {};\n",
  "src/pages/passkeyChooser.mjs": "export {};\n",
  "src/pages/passkeyVerify.mjs": "export {};\n",
  "src/pages/popupPasskeys.mjs": "export {};\n",
  // The `edit` feature, which a release has on since its gate.
  "src/background/editFlow.mjs": "export {};\n",
  "src/background/itemWrite.mjs": "export {};\n",
  "src/pages/itemForm.mjs": "export {};\n",
  "src/pages/trashToast.mjs": "export {};\n",
});

/**
 * The files of a fake WASM package. With `unlock` (the default) the stand-ins hold what the build looks for in a package
 * that has the functions the unlock feature calls, with `passkeys` (the default) what the passkey provider calls, and with
 * `sharing` (the default) what sharing calls; without one they are a package from before it (`unlock` without `passkeys` is
 * the package of 0.11.0, `sharing` off the package of 0.12.0 to 0.14.0).
 * @param {{ unlock?: boolean, passkeys?: boolean, sharing?: boolean }} [options]
 * @returns {Record<string, string>}
 */
export function wasmFiles({ unlock = true, passkeys = true, sharing = true } = {}) {
  return Object.fromEntries(WASM_FILES.map((p) => [p, `// fake ${p}\n${unlock ? standInFor(p, UNLOCK_WASM_EXPORTS) : ""}${passkeys ? standInFor(p, PASSKEY_WASM_EXPORTS) : ""}${sharing ? standInFor(p, SHARING_WASM_EXPORTS) : ""}`]));
}

/**
 * A function or a method of each name that the build looks for in a file of the package (a constant in the client).
 * @param {string} path
 * @param {Readonly<Record<string, readonly string[]>>} table
 */
function standInFor(path, table) {
  const names = table[path] ?? [];
  return names.map((name) => (path.endsWith("client.mjs") ? `const ${name} = async () => {};\n` : `export function ${name}() {}\n`)).join("");
}

/**
 * A copy of the build inputs under a fresh temp folder, with a fake web/wasm.lock.json
 * and the matching archive. Remember to call `cleanup()`.
 * @param {Record<string, string | null>} [extra] path below extension/ -> text (null removes the file)
 * @returns {{ root: string, webRoot: string, out: string, tarPath: string, dir: string, cleanup: () => void }}
 */
export function makeRoot(extra = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ferret-ext-"));
  const root = join(dir, "extension");
  const webRoot = join(dir, "web");
  mkdirSync(webRoot, { recursive: true });
  for (const name of ["manifest", "src", "icons", "shared.json", "package.json"]) {
    cpSync(join(extensionRoot, name), join(root, name), { recursive: true });
  }
  // The shared files come from the real web/src (the pages import them), so the copy is byte-equal to its source.
  cpSync(join(repoRoot, "web", "src"), join(webRoot, "src"), { recursive: true });
  // The release check needs the list of internal host names.
  mkdirSync(join(root, "test", "fixtures"), { recursive: true });
  cpSync(join(extensionRoot, "test", "fixtures", "hosts.json"), join(root, "test", "fixtures", "hosts.json"));
  for (const [path, text] of Object.entries(extra)) {
    const file = join(root, ...path.split("/"));
    if (text === null) {
      rmSync(file, { force: true });
    } else {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, text);
    }
  }
  const tar = makeTar(wasmFiles());
  const tarPath = join(dir, "wasm.tar.gz");
  writeFileSync(tarPath, tar);
  writeFileSync(
    join(webRoot, "wasm.lock.json"),
    `${JSON.stringify({ version: "0.0.0", url: "https://example.invalid/wasm.tar.gz", sha256: sha256(tar) })}\n`,
  );
  return { root, webRoot, out: join(dir, "out"), tarPath, dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}
