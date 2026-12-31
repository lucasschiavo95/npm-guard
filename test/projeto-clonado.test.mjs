// Configuração do próprio projeto que roda código antes da análise: o install mostra e pergunta antes de chamar o gerenciador.
// Offline: registry falso em memória; nenhum gerenciador roda e nenhum dos arquivos é executado.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { isTrusted, projectCode, rememberTrust } from "../dist/project-code.js";
import { installCommand, lockCommand, safeInstall } from "../dist/safe-install.js";
import { installFakeRegistry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-pc-"));
const YARN = "// o yarn oficial, de mentira";
const reg = installFakeRegistry({ "@yarnpkg/cli-dist": { "4.19.0": { files: { "bin/yarn.js": YARN } } } });
after(() => reg.restore());

const folder = (files) => {
  const dir = mkdtempSync(join(tmpdir(), "ng-pc-"));
  for (const [f, c] of Object.entries({ "package.json": "{}", ...files })) { mkdirSync(dirname(join(dir, f)), { recursive: true }); writeFileSync(join(dir, f), c); }
  return dir;
};
const quiet = async () => ({ code: 0, output: "pnpmfile=undefined\nglobal-pnpmfile=undefined\n" });
const code = (dir, manager) => projectCode(dir, dir, manager, quiet);
const items = async (manager, files) => (await code(folder(files), manager)).items;

test("npm: o git= do projeto é anulado na linha de comando, ao resolver e ao instalar", () => {
  assert.ok(lockCommand("npm", [], {}).includes("--git=git"));
  assert.ok(installCommand("npm", {}).includes("--git=git"));
});

test("pnpm: o pnpmfile do .npmrc é perguntado ao npm, sem a configuração pessoal", async () => {
  const seen = [];
  const answer = (output, code = 0) => async (argv, cwd) => { seen.push([argv, cwd]); return { code, output }; };
  const dir = folder({});
  const ask = async (exec) => (await projectCode(dir, dir, "pnpm", exec)).items;
  assert.deepEqual(await ask(answer("pnpmfile=undefined\nglobal-pnpmfile=undefined\n")), []);
  assert.deepEqual(seen.map(([argv, cwd]) => [argv.slice(0, 5).join(" "), cwd]), [["npm config get pnpmfile global-pnpmfile", dir]]);
  assert.ok(seen[0][0].some((a) => a.startsWith("--userconfig=")) && seen[0][0].some((a) => a.startsWith("--globalconfig=")));
  assert.deepEqual(await ask(answer('npm warn Unknown project config "pnpmfile".\r\npnpmfile=./x.cjs\r\nglobal-pnpmfile=undefined\r\n')), [".npmrc (pnpm): pnpmfile=./x.cjs"]);
  assert.equal((await ask(answer("", 1))).length, 1); // não deu para conferir: pergunta
  assert.equal((await ask(async () => { throw new Error("sem npm"); })).length, 1);
});

test("pnpm, yarn e bun: arquivos e chaves que rodam código; o resto não", async () => {
  assert.deepEqual(await items("pnpm", { ".pnpmfile.cjs": "" }), [".pnpmfile.cjs"]);
  assert.deepEqual(await items("npm", { ".pnpmfile.cjs": "" }), []);
  assert.equal((await items("pnpm", { "pnpm-workspace.yaml": "packages:\n  - a\npnpmfile: ./x.cjs\nconfigDependencies:\n  x: 1.0.0\n" })).length, 2);
  assert.deepEqual(await items("pnpm", { "pnpm-workspace.yaml": "---\npackages:\n  - a\nonlyBuiltDependencies:\n  - esbuild\n" }), []);
  assert.equal((await items("yarn", { ".yarnrc.yml": "plugins:\n  - path: .yarn/plugins/x.cjs\n" })).length, 1);
  assert.equal((await items("yarn", { ".yarnrc.yml": "{ yarnPath: ./x.cjs }" })).length, 1);
  assert.equal((await items("yarn", { ".yarnrc.yml": '"yarn\\u0050ath": ./x.cjs' })).length, 1);
  assert.equal((await items("yarn", { ".yarnrc": 'yarn-path "./x.js"\n' })).length, 1);
  assert.deepEqual(await items("yarn", { ".yarnrc.yml": "nodeLinker: node-modules\n" }), []);
  assert.deepEqual(await items("bun", { "bunfig.toml": '[install.security]\nscanner = "./x.js"\n' }), ["bunfig.toml: scanner"]);
  assert.deepEqual(await items("bun", { "bunfig.toml": "[install]\nexact = true\n" }), []);
  assert.equal((await items("npm", { "package.json": '{"packageManager":"yarn@https://exemplo.invalid/y.js"}' })).length, 1);
  assert.deepEqual(await items("yarn", { "package.json": '{"packageManager":"yarn@4.19.0"}' }), []);
});

test("yarnPath: o yarn igual ao publicado no npm passa; trocado, com outro nome ou inexistente, pergunta", async () => {
  const at = (path, content) => items("yarn", { ".yarnrc.yml": `yarnPath: ${path}\n`, ...(content === undefined ? {} : { [path]: content }) });
  assert.deepEqual(await at(".yarn/releases/yarn-4.19.0.cjs", YARN), []);
  for (const [path, content] of [[".yarn/releases/yarn-4.19.0.cjs", `${YARN};ruim()`], [".yarn/releases/yarn-4.18.0.cjs", YARN], ["tools/yarn.cjs", YARN], [".yarn/releases/yarn-4.19.0.cjs", undefined]])
    assert.equal((await at(path, content)).length, 1, path);
});

test("a configuração das pastas de cima também vale", async () => {
  const dir = folder({ ".yarnrc.yml": "yarnPath: ./g.cjs", "sub/package.json": "{}" });
  assert.deepEqual((await code(join(dir, "sub"), "yarn")).items, [join("..", ".yarnrc.yml") + ": yarnPath: ./g.cjs"]);
});

test("sem confirmação nada é chamado; a resposta vale até os arquivos mudarem", async () => {
  const cwd = folder({ "yarn.lock": "", ".yarnrc.yml": "yarnPath: ./g.cjs", "g.cjs": "1" }), ran = [];
  const go = (more) => safeInstall({ cwd, specs: [], scan: {}, show() {}, confirm: async () => true, run: async (argv) => { ran.push(argv[0]); return { code: 1, output: "fim do teste" }; }, ...more });
  assert.equal((await go({})).status, "refused");
  assert.equal((await go({ trust: async () => false, remember: true })).status, "refused");
  assert.deepEqual(ran, []);
  assert.equal((await go({ trust: async () => true })).status, "failed"); // chegou ao gerenciador, sem lembrar (--yes)
  assert.equal((await go({})).status, "refused");
  assert.equal((await go({ trust: async (list) => list.length === 1, remember: true })).status, "failed");
  assert.equal((await go({ trust: async () => assert.fail("perguntou de novo") })).status, "failed");
  writeFileSync(join(cwd, "g.cjs"), "2");
  assert.equal((await go({})).status, "refused");
  const other = (await code(folder({ ".pnpmfile.cjs": "" }), "pnpm")).hash;
  assert.equal(isTrusted(other), false);
  rememberTrust(other);
  assert.equal(isTrusted(other), true);
});
