// O que um PR muda fora do lockfile e que muda o que a instalação baixa ou roda (passo "Analisar dependências" da Action).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { configChanges, installFields, topLevelBlocks } from "../dist/pr-config.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

/** `base` e `head`: {caminho: conteúdo}. Devolve a lista de mudanças. */
const changes = (base, head, dirs = ["."]) => {
  const files = new Set([...Object.keys(base), ...Object.keys(head)].filter((f) => base[f] !== head[f]));
  return configChanges(files, dirs, (ref, p) => ref === "RC"
    ? [".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml"].map((f) => head[p === "." ? f : `${p}/${f}`] ?? "").join("\n")
    : (ref === "BASE" ? base : head)[p] ?? "");
};

test("PR troca o registry, o yarn do repositório, um plugin ou o código que roda na instalação: avisa", () => {
  for (const f of [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", ".pnpmfile.cjs", ".npm-extension.mjs", ".npm-extension.cjs"])
    assert.deepEqual(changes({}, { [f]: "x" }), [`\`${f}\``]);
  assert.deepEqual(changes({ ".yarn/releases/yarn-4.9.0.cjs": "a" }, { ".yarn/releases/yarn-4.9.0.cjs": "b" }), ["`.yarn/releases/`"]);
  assert.deepEqual(changes({}, { ".yarn/plugins/@yarnpkg/plugin-x.cjs": "b" }), ["`.yarn/plugins/`"]);
  assert.deepEqual(changes({}, { "app/.npmrc": "x" }, [".", "app"]), ["`app/.npmrc`"]);
  // Programa ou pnpmfile guardado em outro lugar, sem mexer no arquivo que aponta para ele.
  const rc = { ".yarnrc.yml": "yarnPath: tools/yarn.cjs\n", "pnpm-workspace.yaml": "pnpmfile: ./tools/hooks.cjs\n" };
  assert.deepEqual(changes({ ...rc, "tools/yarn.cjs": "a" }, { ...rc, "tools/yarn.cjs": "b" }), ["`tools/yarn.cjs`"]);
  assert.deepEqual(changes({ ...rc, "tools/hooks.cjs": "a" }, { ...rc, "tools/hooks.cjs": "b" }), ["`tools/hooks.cjs`"]);
  // Parecidos que não mudam a instalação.
  assert.deepEqual(changes({}, { "src/index.js": "x", ".yarn/versions/a.yml": "x", "docs/.npmrc": "x", ".yarn/releases.md": "x" }), []);
});

test("pnpm-workspace.yaml: só o que não aparece no lockfile", () => {
  const ws = (a, b) => changes({ "pnpm-workspace.yaml": a }, { "pnpm-workspace.yaml": b });
  const base = "packages:\n  - 'a/*'\ncatalog:\n  ms: 2.1.2\n";
  assert.deepEqual(ws(base, "packages:\n- 'a/*'\n- b\n# nota\ncatalog:\n  ms: 2.1.3\noverrides:\n  x: 1.0.0\n"), []);
  assert.deepEqual(ws(base, base + "allowBuilds:\n  evil: true\n"), ["`pnpm-workspace.yaml` (`allowBuilds`)"]);
  assert.deepEqual(ws(base + "onlyBuiltDependencies:\n- a\n", base + "onlyBuiltDependencies:\n- a\n- evil\n"), ["`pnpm-workspace.yaml` (`onlyBuiltDependencies`)"]);
  assert.deepEqual(ws(base, base + '"registries": {default: "https://evil-x.com/"}\n'), ["`pnpm-workspace.yaml` (`registries`)"]);
  // Escritas que o leitor não reconhece avisam em vez de passar.
  for (const odd of ['"allow\\u0042uilds": {evil: true}\n', "? allowBuilds\n: {evil: true}\n", "<<: {allowBuilds: {evil: true}}\n"])
    assert.deepEqual(ws(base, base + odd), ["`pnpm-workspace.yaml`"], odd);
  assert.deepEqual(ws("", "  packages: []\n  allowBuilds: {evil: true}\n"), ["`pnpm-workspace.yaml`"]);
  assert.deepEqual(ws("", "{packages: [], allowBuilds: {evil: true}}\n"), ["`pnpm-workspace.yaml`"]);
  assert.deepEqual(ws("", "packages: []\rallowBuilds: {evil: true}\r"), ["`pnpm-workspace.yaml` (`allowBuilds`)"]);
  assert.equal(topLevelBlocks("\uFEFFpackages:\n  - a\n").has("?"), false);
});

test("package.json: script de instalação liberado avisa; mudar dependências ou scripts próprios não", () => {
  const pkg = (a, b) => changes({ "package.json": JSON.stringify(a) }, { "package.json": JSON.stringify(b) });
  assert.deepEqual(pkg({ dependencies: { ms: "2.1.2" } }, { dependencies: { ms: "2.1.3" }, scripts: { build: "tsc" } }), []);
  assert.deepEqual(pkg({}, { allowScripts: { evil: true } }), ["`package.json` (`allowScripts`)"]);
  assert.deepEqual(pkg({ allowScripts: { "a@1.0.0": true } }, { allowScripts: { a: true } }), ["`package.json` (`allowScripts`)"]);
  assert.deepEqual(pkg({}, { trustedDependencies: ["evil"] }), ["`package.json` (`trustedDependencies`)"]);
  assert.deepEqual(pkg({}, { pnpm: { overrides: { a: "1" }, onlyBuiltDependencies: ["evil"] } }), ["`package.json` (`pnpm.onlyBuiltDependencies`)"]);
  assert.deepEqual(changes({ "package.json": "{}" }, { "package.json": "{quebrado" }), ["`package.json`"]);
  assert.equal(installFields("null").size, 0);
});

test("nomes do PR não injetam Markdown, e um arquivo enorme não trava", () => {
  const [line] = changes({}, { "pnpm-workspace.yaml": "", "package.json": JSON.stringify({ pnpm: { "x`<img src=a>|\n": 1 } }) });
  assert.ok(!/<img|\|\n/.test(line), line);
  const start = Date.now();
  changes({}, { ".yarnrc.yml": "a".repeat(400_000) + "\n" + "a/".repeat(200_000) });
  assert.ok(Date.now() - start < 2_000);
});

test("bun: patch trocado com o mesmo caminho não muda o bun.lock, então o aviso vem daqui", () => {
  const lock = '{"patchedDependencies": {"ms@2.1.3": "patches/ms@2.1.3.patch"}}';
  const p = "patches/ms@2.1.3.patch";
  assert.deepEqual(changes({ "bun.lock": lock, [p]: "a" }, { "bun.lock": lock, [p]: "b" }), [`\`${p}\``]);
  assert.deepEqual(changes({ "app/bun.lock": lock, [`app/${p}`]: "a" }, { "app/bun.lock": lock, [`app/${p}`]: "b" }, [".", "app"]), [`\`app/${p}\``]);
  assert.deepEqual(changes({ "bun.lock": lock }, { "bun.lock": lock, "patches/outro.patch": "b" }), []);
});

// O trecho do action.yml que compara com a base, rodado num repositório git de verdade.
test("Action: compara com a base, nos dois idiomas, e nada fora de um PR", { skip: process.platform === "win32" }, () => {
  const yml = readFileSync(new URL("../action.yml", import.meta.url), "utf8");
  const from = yml.indexOf('        changed="$RUNNER_TEMP'), to = yml.indexOf('        echo "report=$report"');
  assert.ok(from > 0 && to > from);
  const bash = yml.slice(from, to).replace(/^ {8}/gm, "");
  const dir = mkdtempSync(join(tmpdir(), "ng-cfg-")), temp = mkdtempSync(join(tmpdir(), "ng-tmp-"));
  const git = (...a) => { const p = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...a], { cwd: dir, encoding: "utf8" }); assert.equal(p.status, 0, p.stderr); return p.stdout.trim(); };
  const put = (f, s) => { mkdirSync(dirname(join(dir, f)), { recursive: true }); writeFileSync(join(dir, f), s); };
  const run = (sha, lang = "pt", lock = "app/package-lock.json") => {
    writeFileSync(join(temp, "r.md"), "");
    const p = spawnSync("bash", ["-eo", "pipefail", "-c", bash], { cwd: dir, encoding: "utf8",
      env: { ...process.env, NPM_GUARD_LANG: lang, RUNNER_TEMP: temp, GITHUB_ACTION_PATH: ROOT, BASE_SHA: sha, LOCKFILE: lock, report: join(temp, "r.md") } });
    assert.equal(p.status, 0, p.stderr);
    return readFileSync(join(temp, "r.md"), "utf8");
  };
  git("init", "-q");
  put("package.json", '{"allowScripts":{"antigo":true}}'); put("app/package.json", '{"trustedDependencies":["antigo"]}'); put("pnpm-workspace.yaml", "allowBuilds:\n  antigo: true\n");
  put("app/.yarnrc.yml", "yarnPath: ./tools/yarn.cjs\n"); put("app/tools/yarn.cjs", "a");
  git("add", "."); git("commit", "-qm", "base");
  const sha = git("rev-parse", "HEAD");
  assert.equal(run(sha), "");
  put("app/.npm-guard.json", "{}"); put(".yarn/releases/yarn.cjs", "x"); put("app/tools/yarn.cjs", "b");
  put("package.json", '{"version":"2.0.0","allowScripts":{"antigo":true}}'); put("app/package.json", '{"trustedDependencies":["antigo","evil"]}');
  put("pnpm-workspace.yaml", "packages:\n  - app\nallowBuilds:\n  antigo: true\n");
  git("add", "-f", "."); git("commit", "-qm", "pr");
  assert.match(run(sha), /altera o `\.npm-guard\.json`[^]*configuração do gerenciador de pacotes\*\*: `\.yarn\/releases\/`, `app\/tools\/yarn\.cjs`, `app\/package\.json` \(`trustedDependencies`\)\. /);
  assert.match(run(sha, "en"), /changes `\.npm-guard\.json`[^]*package manager configuration\*\*: `\.yarn\/releases\/`/);
  assert.ok(!run(sha, "pt", "package-lock.json").includes(".npm-guard.json"), "o de outra pasta não vale para este lockfile");
  assert.equal(run(""), "");
  assert.equal(run("0".repeat(40)), "", "base que não foi baixada");
});

test("yarnPath com qualquer nome, e endereço no packageManager", () => {
  const go = (rc, base, head) => configChanges(new Set(Object.keys(head)), ["."], (ref, path) => (ref === "RC" ? rc : (ref === "BASE" ? base : head)[path]) ?? "");
  for (const [rc, file] of [["yarnPath: tools/yarn\n", "tools/yarn"], ['yarnPath: "my tools/yarn.cjs"\n', "my tools/yarn.cjs"], ['yarn-path "./bin/y"\n', "bin/y"]]) {
    assert.deepEqual(go(rc, { [file]: "a" }, { [file]: "b" }), [`\`${file}\``], rc);
    assert.deepEqual(go(rc, {}, { "tools/outro": "b" }), []);
  }
  const pm = (v) => JSON.stringify({ packageManager: v });
  assert.deepEqual(go("", { "package.json": pm("yarn@4.1.0") }, { "package.json": pm("yarn@https://evil.invalid/y.js") }), ["`package.json` (`packageManager`)"]);
  assert.deepEqual(go("", { "package.json": pm("yarn@4.1.0") }, { "package.json": pm("yarn@4.2.0+sha512.aa") }), []);
});
