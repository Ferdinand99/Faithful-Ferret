import assert from "node:assert/strict";
import { test } from "node:test";
import { importsOf, readGraph, reach } from "./importGraph.mjs";

test("import_graph_reads_static_dynamic_side_effect_and_re_export_specifiers", () => {
  const source = [
    'import a from "./a.mjs";',
    "import { b, c as d } from '../b.mjs';",
    'import * as e from "./e.mjs";',
    'import "./side.mjs";',
    'export { f } from "./f.mjs";',
    'export * from "./g.mjs";',
    'export * as h from "./h.mjs";',
    'const x = await import("./dyn.mjs");',
    "import(\n  './dyn2.mjs',\n  { with: { type: 'json' } });",
    "const url = import.meta.url;",
    '// import nope from "./comment.mjs";',
    '/* import("./block.mjs") */',
    'const text = "import q from \\"./string.mjs\\"";',
  ].join("\n");
  assert.deepEqual(importsOf(source), {
    specifiers: ["./a.mjs", "../b.mjs", "./e.mjs", "./side.mjs", "./f.mjs", "./g.mjs", "./h.mjs", "./dyn.mjs", "./dyn2.mjs"],
    hidden: 0,
  });
});

test("an_import_the_reader_cannot_resolve_is_hidden_and_fails_closed", () => {
  const cases = {
    "a computed argument": "export const load = (p) => import(p);",
    "a concatenation": 'export const load = (p) => import("../js/" + p);',
    "a template argument": "export const load = (p) => import(`../js/${p}.mjs`);",
    "an import inside a template literal": 'export const text = `${await import("../background/coreHost.mjs")}`;',
    "an import inside a string": 'export const text = "import(\\"../x.mjs\\")";',
    "an import after a regular expression with a quote": "const quote = /[\"']/;\nexport const load = () => import('../y.mjs');\nconst more = `${import('../z.mjs')}`;",
  };
  for (const [label, source] of Object.entries(cases)) {
    assert.ok(importsOf(source).hidden > 0, label);
  }
  // Comments and an ordinary literal do not trip it.
  assert.equal(importsOf('// import(x)\n/* import(y) */\nexport const a = () => import("./ok.mjs");').hidden, 0);
});

test("the_graph_resolves_paths_and_marks_bare_specifiers_and_pages", () => {
  const files = new Map([
    ["pages/a.mjs", Buffer.from('import "../shared/s.mjs";\nimport x from "pkg";\n')],
    ["shared/s.mjs", Buffer.from('export * from "./t.mjs";\n')],
    ["shared/t.mjs", Buffer.from("export const t = 1;\n")],
    ["pages/a.html", Buffer.from('<script type="module" src="a.mjs"></script>')],
  ]);
  const graph = readGraph(files);
  assert.deepEqual(graph.edges.get("pages/a.mjs"), [
    { specifier: "../shared/s.mjs", target: "shared/s.mjs" },
    { specifier: "pkg", target: null },
  ]);
  assert.deepEqual(graph.scripts.get("pages/a.html"), ["pages/a.mjs"]);
  assert.deepEqual([...reach(graph.edges, ["pages/a.mjs"])].sort(), ["pages/a.mjs", "shared/s.mjs", "shared/t.mjs"]);
});

test("the_codes_on_the_page_come_from_the_background_only", async () => {
  // The trusted display (spec Fase 1 § 2.4, § 8.9): a page of the extension shows the sharing codes the background's core
  // computed, as finished strings. No page reaches the WASM client, the flows of sharing (which hold the keys' bytes), or a
  // hash function it could compute a code or a fingerprint with.
  const { readdirSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { pkg } = await import("./sessionHelpers.mjs");
  const { dir } = await pkg();
  /** @param {string} at @returns {string[]} */
  const walk = (at) => readdirSync(at, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(at, e.name)) : [join(at, e.name)]));
  const files = new Map(walk(dir).map((f) => [f.slice(dir.length + 1).replace(/\\/g, "/"), readFileSync(f)]));
  const graph = readGraph(files, { skip: (/** @type {string} */ p) => p.startsWith("pkg-web/") || p.startsWith("js/") });
  const roots = [...graph.scripts].filter(([page]) => page.startsWith("pages/")).flatMap(([, scripts]) => scripts);
  assert.ok(roots.includes("pages/settings.mjs") && roots.includes("pages/popup.mjs"), "the pages are found");
  const reached = reach(graph.edges, roots);
  /** What a page must not reach, or name. */
  const forbidden = (/** @type {string} */ path) =>
    path.startsWith("js/") || path.startsWith("pkg-web/") || path.startsWith("background/") ||
    ["shared/flows/contacts.mjs", "shared/flows/share.mjs", "shared/flows/userKeys.mjs", "shared/sync/shared.mjs"].includes(path);
  const bad = [...reached].filter(forbidden);
  // The code (comments left out) of every page names neither the client nor a sharing call of the core; and what the pages of
  // sharing reach (the settings page and the popup) hashes nothing. (The passkey and unlock windows hash the extension's id for
  // WebAuthn; they show no sharing code.)
  const code = (/** @type {string} */ path) => (files.get(path)?.toString("utf8") ?? "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/[^\n]*/g, "$1");
  for (const path of reached) {
    if (/\bclient\.mjs\b|contact_candidate|user_keys_open|user_keys_new|share_seal|rekey_item/.test(code(path))) bad.push(`${path}: names the client or a sharing call of the core`);
  }
  for (const path of reach(graph.edges, ["pages/settings.mjs", "pages/popup.mjs"])) {
    if (/crypto\.subtle|\bdigest\(|createHash/.test(code(path))) bad.push(`${path}: hashes`);
  }
  assert.deepEqual(bad, []);
  // Positive control: the check finds a page that imports a flow of sharing, or hashes.
  const planted = new Map(files);
  planted.set("pages/settings.mjs", Buffer.from(`${files.get("pages/settings.mjs")}\nimport "../shared/flows/contacts.mjs";\n`));
  const reachedPlanted = reach(readGraph(planted, { skip: (/** @type {string} */ p) => p.startsWith("pkg-web/") || p.startsWith("js/") }).edges, roots);
  assert.ok([...reachedPlanted].some(forbidden));
  assert.ok(/crypto\.subtle/.test("await crypto.subtle.digest('SHA-256', bytes)"));
});
