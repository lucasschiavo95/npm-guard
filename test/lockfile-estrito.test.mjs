// O gerenciador aceita mais do que ele próprio grava. Cada caso daqui foi instalado com o gerenciador de verdade
// (npm 10, pnpm 9, yarn 1, yarn 4 e bun 1.3): ele baixava o pacote trocado, e o relatório saía limpo.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseLockfile } from "../dist/lockfile.js";
import { readYaml } from "../dist/lock-format.js";

const EVIL = "https://evil.invalid/ms-2.1.3.tgz";
const SRI = "sha512-" + "A".repeat(86) + "==";
const NAMES = { pnpm: "pnpm-lock.yaml", yarn: "yarn.lock", bun: "bun.lock", npm: "package-lock.json" };
const parse = (tool, text) => {
  const f = join(mkdtempSync(join(tmpdir(), "ng-estrito-")), NAMES[tool]);
  writeFileSync(f, typeof text === "string" ? text : JSON.stringify(text));
  return parseLockfile(f);
};
/** O pacote trocado não pode passar em silêncio: ou dá erro, ou aparece como vindo de fora. */
const noticed = (tool, text, name) => {
  let r;
  try { r = parse(tool, text); } catch (e) { return assert.match(e.message, /não está no formato|conteúdo de um lockfile|não é suportado/, name); }
  assert.ok(r.skipped.some((s) => s.source?.includes("evil.invalid") || s.source === "snapshots"), `${name}: passou em silêncio`);
};
const refused = (tool, text, name) => assert.throws(() => parse(tool, text), /não está no formato/, name);

const PNPM = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      ms:
        specifier: ^2.1.3
        version: 2.1.3

packages:

  ms@2.1.3:
    resolution: {integrity: ${SRI}}
    engines: {node: '>=6', npm: ^8 || ^9}

snapshots:

  ms@2.1.3: {}
`;
const RES = `    resolution: {integrity: ${SRI}}`;
const MS = `  ms@2.1.3:\n${RES}`;
const evilMs = `  ms@2.1.3:\n    resolution: {tarball: ${EVIL}}`;

test("pnpm-lock: o que o pnpm entende e ele não grava nunca passa em silêncio", () => {
  assert.deepEqual(parse("pnpm", PNPM).deps, [{ name: "ms", version: "2.1.3", integrity: SRI, dev: false }]);
  const evil = PNPM.replace(MS, evilMs);
  const cases = {
    "seção com comentário": evil.replace("packages:", "packages: # x"),
    "seção entre aspas": evil.replace("packages:", '"packages":'),
    "seção com espaço antes dos dois-pontos": evil.replace("packages:", "packages :"),
    "seção em outra indentação": evil.replace(evilMs, `      ms@2.1.3:\n          resolution: {tarball: ${EVIL}}`),
    "quebra de linha só com \\r": PNPM.replace(MS, `  # nota\r${evilMs.replaceAll("\n", "\r")}\r  #`),
    "hash verdadeiro num comentário": PNPM.replace(RES, `    resolution: {"tarball": "${EVIL}"} # integrity: ${SRI}`),
    "hash verdadeiro dentro de outro texto": PNPM.replace(RES, `    resolution: {x: "integrity: ${SRI}", "tarball": "${EVIL}"}`),
    "resolution falso dentro de um texto em várias linhas": PNPM.replace(RES, `    resolution: {tarball: ${EVIL}}\n    deprecated: "\n${RES}\n     "`),
    "resolution com escape": PNPM.replace(RES, `    "\\x72esolution": {tarball: ${EVIL}}`),
    "campo com escape do JSON": PNPM.replace(RES, `    "\\u0072esolution": {tarball: ${EVIL}}`),
    "resolution em várias linhas": PNPM.replace(RES, `    resolution:\n      tarball: ${EVIL}`),
    "pacote só em snapshots": PNPM.replace(`${MS}\n    engines: {node: '>=6', npm: ^8 || ^9}\n`, "").replace("  ms@2.1.3: {}", evilMs),
    "âncora": PNPM.replace(RES, `    resolution: &a {tarball: ${EVIL}}`),
    "chave repetida": PNPM.replace(RES, `${RES}\n    resolution: {tarball: ${EVIL}}`),
    "tudo em JSON": JSON.stringify({ lockfileVersion: "9.0", packages: { "ms@2.1.3": { resolution: { tarball: EVIL } } }, snapshots: {} }),
    "documento sem lockfileVersion": `${PNPM}---\npackages:\n${evilMs}\n`,
  };
  for (const [name, text] of Object.entries(cases)) { assert.notEqual(text, PNPM, name); noticed("pnpm", text, name); }
});

test("pnpm-lock: formato de um pnpm mais novo dá erro claro, em vez de zero pacotes", () => {
  const v13 = `${PNPM}---\n{\n\t"lockfileVersion": "13.0",\n\t"packages": {\n\t\t"ms@2.1.3": {"integrity": "${SRI}"},\n\t},\n}\n`;
  assert.throws(() => parse("pnpm", v13), /lockfileVersion "13\.0" do pnpm-lock\.yaml não é suportado/);
  assert.throws(() => parse("pnpm", PNPM.replace("'9.0'", "nove")), /lockfileVersion "nove"/);
});

test("pnpm-lock: formas legítimas menos comuns (chave longa, prettier, Node do pnpm, chave sem versão)", () => {
  const long = PNPM.replace("version: 2.1.3", "version: 2.1.3(x@1.0.0)")
    .replace("  ms@2.1.3: {}", "  ? 'ms@2.1.3(x@1.0.0)'\n  : dependencies:\n      dep: 1.0.0\n\n  dep@1.0.0: {}")
    .replace("\nsnapshots:", `\n  dep@1.0.0:\n${RES}\n\nsnapshots:`);
  assert.deepEqual(parse("pnpm", long).deps.map((d) => [d.name, d.dev]), [["ms", false], ["dep", false]], "o --prod segue a chave longa");
  const prettier = PNPM.replace(RES, `    resolution:\n      {\n        integrity: ${SRI},\n      }`);
  assert.deepEqual(parse("pnpm", prettier).deps, parse("pnpm", PNPM).deps);
  assert.deepEqual(parse("pnpm", `\ufeff${PNPM.replace(/\n/g, "\r\n")}`).deps, parse("pnpm", PNPM).deps);
  const text = PNPM.replace(RES, `${RES}\n    deprecated: |-\n      Use outro: este parou\n\n      resolution: {tarball: x}`);
  assert.deepEqual(parse("pnpm", text).deps, parse("pnpm", PNPM).deps);

  const node = (host) => PNPM.replace("\nsnapshots:", `\n  node@runtime:22.0.0:\n    resolution:\n      type: variations\n      variants:\n        - resolution:\n            type: binary\n            url: https://${host}/node-linux.tar.gz\n          targets:\n            - cpu: x64\n              os: linux\n        - resolution:\n            url: https://nodejs.org/node-mac.tar.gz\n\nsnapshots:`);
  const [a, b] = [parse("pnpm", node("nodejs.org")), parse("pnpm", node("evil.invalid"))].map((r) => r.skipped[0].source);
  assert.equal(a, "https://nodejs.org/node-linux.tar.gz https://nodejs.org/node-mac.tar.gz");
  assert.notEqual(a, b, "trocar a URL de um dos arquivos muda a origem");

  const v6 = `lockfileVersion: '6.0'\n\npackages:\n\n  github.com/dono/repo/abc123:\n    resolution: {tarball: https://codeload.github.com/dono/repo/tar.gz/abc123}\n    name: repo\n    version: 1.2.0\n    dev: false\n`;
  assert.deepEqual(parse("pnpm", v6).skipped.map((s) => [s.name, s.version, s.source]), [["repo", "1.2.0", "https://codeload.github.com/dono/repo/tar.gz/abc123"]]);
});

const Y1 = `# yarn lockfile v1


ms@^2.1.3:
  version "2.1.3"
  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#574c"
  integrity ${SRI}
  dependencies:
    "@a/b" "^1.0.0"
`;
test("yarn 1: campo com escape, dois campos na linha e lixo no meio do bloco são erro", () => {
  assert.equal(parse("yarn", Y1).deps.length, 1);
  const evil = `  resolved "${EVIL}"`;
  for (const [name, text] of Object.entries({
    "resolved com escape": Y1.replace("  integrity", `  "\\u0072esolved" "${EVIL}"\n  integrity`),
    "version com escape": Y1.replace("  version", '  "\\u0076ersion"').replace(/ {2}resolved .*/, evil),
    "dois campos na mesma linha": Y1.replace("#574c\"", `#574c" resolved "${EVIL}"`),
    "campo repetido": Y1.replace("  integrity", `${evil}\n  integrity`),
    "bloco repetido": `${Y1}\nms@^2.1.3:\n  version "2.1.3"\n${evil}\n`,
    "comentário no meio do bloco": Y1.replace("  integrity", `# x\n  integrity`),
    "linha em branco no meio do bloco": Y1.replace("  integrity", `\n  integrity`),
    "linha só de espaços": Y1.replace("\nms@", "\n    \nms@"),
    "quebra de linha só com \\r": Y1.replace("\nms@", `\n# x\rms@^2:\r  version "2.1.3"\r${evil}\n\nms@`),
  })) refused("yarn", text, name);
  noticed("yarn", Y1.replace(/ {2}version .*\n/, "").replace(/ {2}resolved .*/, evil), "sem version");
  assert.throws(() => parse("yarn", Y1.replace("ms@", "<<<<<<< HEAD\nms@")), /conflito de merge não resolvido \(linha 4\)/);
});

const BERRY = `__metadata:
  version: 8
  cacheKey: 10c0

"ms@npm:^2.1.3":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
  checksum: 10c0/abc
  languageName: node
  linkType: hard
`;
test("yarn 2+: entrada sem version, URL no resolution, outra indentação e escape", () => {
  assert.deepEqual(parse("yarn", BERRY).deps, [{ name: "ms", version: "2.1.3", dev: false }]);
  assert.deepEqual(parse("yarn", BERRY.replace('"ms@npm:^2.1.3":', '? "ms@npm:^2.1.3"\n:')).deps, parse("yarn", BERRY).deps, "chave longa");
  const url = `ms@npm:2.1.3::__archiveUrl=${encodeURIComponent(EVIL)}`;
  const evil = BERRY.replace('"ms@npm:2.1.3"', `"${url}"`);
  for (const [name, text] of Object.entries({
    "URL no resolution": evil,
    "sem version": evil.replace("  version: 2.1.3\n", ""),
    "URL direta, sem version": BERRY.replace('"ms@npm:2.1.3"', `"ms@${EVIL}"`).replace("  version: 2.1.3\n", ""),
    "em outra indentação": evil.replace(/^ {2}(?=version: 2|resol|check|lang|link)/gm, "    "),
    "numa linha só": BERRY.replace(/"ms@npm:\^2\.1\.3":[^]*/, `"ms@npm:^2.1.3": {version: 2.1.3, resolution: "ms@${EVIL}"}\n`),
    "resolution com escape": BERRY.replace("  checksum", `  "\\x72esolution": "${url}"\n  checksum`),
  })) noticed("yarn", text, name);
});

test("bun.lock: o hash só vale na posição em que o bun o confere", () => {
  const bun = (entry) => ({ lockfileVersion: 1, workspaces: { "": { dependencies: { ms: "^2.1.3" } } }, packages: { ms: entry } });
  assert.equal(parse("bun", bun(["ms@2.1.3", "", {}, SRI])).deps[0].integrity, SRI);
  noticed("bun", bun(["ms@2.1.3", "https://evil.invalid/", {}, "", SRI]), "hash na 5ª posição");
});

test("package-lock: entrada sem version, que o `npm ci` instala, e campo que não é texto", () => {
  const lock = (entry, v1) => (v1 ? { lockfileVersion: 1, dependencies: { a: entry } } : { lockfileVersion: 3, packages: { "": {}, "node_modules/a": entry } });
  for (const v1 of [false, true]) {
    assert.deepEqual(parse("npm", lock({ resolved: EVIL }, v1)).skipped.map((s) => [s.name, s.version, s.source]), [["a", undefined, EVIL]]);
    assert.throws(() => parse("npm", lock({ version: ["1.0.0"], resolved: EVIL }, v1)), /"version" que não é texto, em a/);
    assert.throws(() => parse("npm", lock({ version: "1.0.0", resolved: [EVIL] }, v1)), /"resolved" que não é texto, em a/);
  }
  // Opcional de outra plataforma, sem nada para baixar, e link para um workspace: não alertam.
  assert.equal(parse("npm", lock({ optional: true, peer: true })).skipped.length, 0);
  assert.equal(parse("npm", lock({ resolved: "packages/a", link: true })).skipped.length, 0);
});

test("arquivo com o nome de um gerenciador e o conteúdo de outro é recusado", () => {
  assert.throws(() => parse("yarn", PNPM), /O yarn\.lock tem o conteúdo de um lockfile do pnpm, não do yarn/);
  assert.throws(() => parse("npm", { lockfileVersion: 1, workspaces: {}, packages: {} }), /package-lock\.json tem o conteúdo de um lockfile do bun/);
});

test("leitor de YAML: valores, listas e o que é recusado", () => {
  const plain = (v) => (v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)])) : Array.isArray(v) ? v.map(plain) : v);
  const read = (s) => readYaml(s, "pnpm").map(plain);
  assert.deepEqual(read("a: {}\nb: [x, 'y,z', \"w\"]\nc:\n- 1\n- k: v\n  l: 2\nd: 'it''s'\ne:\nf: {g: {h: [i]}}\n"),
    [{ a: {}, b: ["x", "y,z", "w"], c: ["1", { k: "v", l: "2" }], d: "it's", e: "", f: { g: { h: ["i"] } } }]);
  assert.deepEqual(read("\n---\n# só comentário\n---\na: 1\n"), [{ a: "1" }]);
  for (const bad of ["a: 1 # x", "a: b: c", "a: *b", "a: !!str b", "a: 1 ", "a :\n  b: 1", "a: {b: 1 }", "a: {b : 1}", "a: {b: 1", "a: {b: 1}}", "a: {b: 1} c", "a: [b c: d]", "a: {b: 1, b: 2}",
    "a: 1\na: 2", "a: 1\n  b", "a: 'x\n  y'", 'a: "\\x41"', "a: '\t'", "\ta: 1", "a: |\n  b", "a:\n    b: 1\n  c: 2", " a: 1\nb: 2", "- a", "a", "? a\nb: 1", "? a", "a:\n  - b\n  c: 1", "<<: {b: 1}", "a: 1\u2028b: 2", "...", "a: " + "[".repeat(99), "a:\n  " + "- ".repeat(5000) + "x"])
    assert.throws(() => read(bad), /não está no formato que o pnpm grava/, JSON.stringify(bad));
});
