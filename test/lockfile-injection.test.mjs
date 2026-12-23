// "Lockfile injection": um PR que só mexe no lockfile troca o `resolved` de um pacote por uma URL do
// atacante. O npm instala dessa URL; o npm-guard não pode analisá-la, então tem de alertar e reprovar.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanLockfile } from "../dist/scan-lock.js";
import { renderMarkdown } from "../dist/report.js";
import { renderSarif } from "../dist/sarif.js";
import { addAllow } from "../dist/config.js";
import { lockfilesIn, parseLockfile, usedLockfile } from "../dist/lockfile.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-"));
const reg = installFakeRegistry({
  lodash: { "4.17.21": { files: { "index.js": "module.exports=1;" } } },
  "lodash-evil": { "1.0.0": { files: { "index.js": "module.exports=2;" } } },
});
after(() => reg.restore());

const EVIL = "https://evil.invalid/lodash-4.17.21.tgz";
const GIT = "git+ssh://git@github.com/acme/tool.git#abc123";
function lock(extra = {}, dir = mkdtempSync(join(tmpdir(), "ng-inj-"))) {
  const file = join(dir, "package-lock.json");
  writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {},
    ...lockEntry("lodash", "4.17.21", { integrity: reg.integrity("lodash", "4.17.21"), ...extra.lodash }),
    ...(extra.tool ? { "node_modules/tool": { version: "1.0.0", resolved: extra.tool } } : {}),
  } }, null, 2));
  return { dir, file };
}
const opts = (baseLock) => ({ concurrency: 1, useCache: false, prodOnly: false, baseLock });

test("PR troca o resolved por uma URL de fora do registry: alerta como dependência não analisável", async () => {
  const base = lock();
  const head = lock({ lodash: { resolved: EVIL } });
  const r = await scanLockfile(head.file, opts(base.file));
  assert.equal(r.entries.length, 0);
  assert.deepEqual(r.newUnanalyzed.map((s) => [s.name, s.source]), [["lodash", EVIL]]);
  const md = renderMarkdown(r, 1);
  assert.match(md, /passaram a vir de fora do registry npm/);
  assert.ok(!md.includes("Nenhuma dependência pede atenção"));
  const sarif = JSON.parse(renderSarif(r, "0.0.0", head.dir));
  assert.equal(sarif.runs[0].results[0].ruleId, "npm-guard/high-risk-dependency");
});

test("dependência de git que já estava na base não alerta de novo; a aprovação silencia uma nova", async () => {
  const base = lock({ tool: GIT });
  assert.equal((await scanLockfile(lock({ tool: GIT }).file, opts(base.file))).newUnanalyzed.length, 0);
  const head = lock({ tool: GIT.replace("abc123", "def456") });
  assert.equal((await scanLockfile(head.file, opts(base.file))).newUnanalyzed.length, 1, "o commit do git mudou");
  addAllow(head.dir, [{ name: "tool", version: "1.0.0" }]);
  assert.equal((await scanLockfile(head.file, opts(base.file))).newUnanalyzed.length, 0);
});

test("PR troca o resolved por outro tarball do próprio registry: a dependência igual à base é analisada e reprovada", async () => {
  const base = lock();
  const other = "https://registry.npmjs.org/lodash-evil/-/lodash-evil-1.0.0.tgz";
  const head = lock({ lodash: { resolved: other, integrity: reg.integrity("lodash-evil", "1.0.0") } });
  const r = await scanLockfile(head.file, opts(base.file));
  assert.equal(r.entries.length, 1, "mesma versão da base, mas outro tarball: não pode passar como igual");
  const [e] = r.entries;
  assert.equal(e.status, "origem-alterada");
  assert.equal(e.report.level, "ALTO");
  assert.ok(e.report.signals.some((s) => s.id === "lock-mismatch" || s.id === "lock-url-mismatch"), e.report.signals.map((s) => s.id).join());
  assert.match(renderMarkdown(r, 1), /origem alterada no lockfile/);
  // Só a integridade trocada (mesma URL) também é analisada.
  const h2 = lock({ lodash: { integrity: reg.integrity("lodash-evil", "1.0.0") } });
  const r2 = await scanLockfile(h2.file, opts(base.file));
  assert.equal(r2.entries[0]?.status, "origem-alterada");
  assert.equal(r2.entries[0].changedField, "integrity");
  assert.equal(e.changedField, "resolved");
  // O SARIF aponta para a linha que o PR mudou: o Code scanning só mostra no PR os alertas em linhas do diff.
  const line = (res, dir) => JSON.parse(renderSarif(res, "0.0.0", dir)).runs[0].results[0].locations[0].physicalLocation.region.startLine;
  const at = (file, field) => readFileSync(file, "utf8").split("\n").findIndex((l) => l.includes(`"${field}"`)) + 1;
  assert.ok(at(head.file, "resolved") > 1);
  assert.equal(line(r, head.dir), at(head.file, "resolved"));
  assert.equal(line(r2, h2.dir), at(h2.file, "integrity"));
  assert.equal(r2.entries[0].report.level, "ALTO");
});

test("lockfile antigo com integridade sha1 não acusa adulteração; sha512 diferente da publicada, sim", async () => {
  const sha1 = lock({ lodash: { integrity: "sha1-hX/Kv8M5fSYluCKCYuhqp6ARsF0=" } });
  const r = await scanLockfile(sha1.file, opts());
  assert.ok(!r.entries[0].report.signals.some((s) => s.id === "lock-mismatch"), r.entries[0].report.signals.map((s) => s.id).join());
  const bad = lock({ lodash: { integrity: "sha1-hX/Kv8M5fSYluCKCYuhqp6ARsF0= " + reg.integrity("lodash-evil", "1.0.0") } });
  assert.ok((await scanLockfile(bad.file, opts())).entries[0].report.signals.some((s) => s.id === "lock-mismatch"));
});

test("tirar o resolved e a integridade (omit-lockfile-registry-resolved) ou trocar o host do espelho não é origem alterada", async () => {
  const { classify, markChangedSources } = await import("../dist/scan-lock.js");
  const dep = (extra) => ({ name: "a", version: "1.0.0", dev: false, ...extra });
  const base = [dep({ resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", integrity: "sha512-x" })];
  const status = (head) => {
    const all = classify([head], new Map([["a", ["1.0.0"]]]));
    markChangedSources(all, base);
    return all[0].status;
  };
  assert.equal(status(dep({})), "igual", "sem resolved nem integridade: o npm baixa do registry pelo nome");
  assert.equal(status(dep({ resolved: "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#abc", integrity: "sha512-x" })), "igual");
  assert.equal(status(dep({ resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", integrity: "sha512-y" })), "origem-alterada");
  assert.equal(status(dep({ resolved: "https://registry.npmjs.org/b/-/b-1.0.0.tgz" })), "origem-alterada");
  assert.equal(status(dep({ resolved: "https://mirror.example/a/-/a-1.0.0.tgz", integrity: "sha512-x" })), "origem-alterada");
});

const CLI = new URL("../dist/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const cli = (args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, CI: "1" } });

test("CLI: --fail-on reprova a troca de origem mesmo sem nenhum pacote analisado", () => {
  const base = lock();
  const head = lock({ lodash: { resolved: EVIL } });
  const r = cli(["scan", head.file, "--base", base.file, "--fail-on", "alto", "--no-cache"]);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout, /FORA do registry npm/);
});

test("CLI: nível inválido é recusado em vez de virar outro nível", () => {
  const { file } = lock();
  for (const args of [["--fail-on", "hgih"], ["--fail-on", "baixo"], ["--min", "xyz"]]) {
    const r = cli(["scan", file, ...args]);
    assert.equal(r.status, 2, args.join(" "));
    assert.match(r.stderr, /nível inválido/);
  }
  assert.equal(cli(["check", "x", "--fail-on", "hgih"]).status, 2);
});

// ------------------------------------------------------- a mesma versão mais de uma vez, e mais de um lockfile na pasta
const LODASH = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz";
const MIRROR = "https://evil.invalid/lodash/-/lodash-4.17.21.tgz"; // no formato de um mirror
const BAD = `sha512-${Buffer.alloc(64, 7).toString("base64")}`;
const good = () => reg.integrity("lodash", "4.17.21");
const npmLock = (...entries) => JSON.stringify({ lockfileVersion: 3, packages: { "": {},
  ...Object.fromEntries(entries.map((e, i) => [i ? `node_modules/pai${i}/node_modules/lodash` : "node_modules/lodash", { version: "4.17.21", ...e }])) } }, null, 2);
const yarnLock = (...entries) => "# yarn lockfile v1\n\n" + entries.map((e, i) => `lodash@${"^".repeat(i)}4.17.21:\n  version "4.17.21"\n  resolved "${e.resolved}"\n  integrity ${e.integrity}\n`).join("\n");
const pnpmLock = (integrity) => `lockfileVersion: '9.0'\n\npackages:\n\n  lodash@4.17.21:\n    resolution: {integrity: ${integrity}}\n\nsnapshots:\n\n  lodash@4.17.21: {}\n`;
const folder = (files) => {
  const dir = mkdtempSync(join(tmpdir(), "ng-locks-"));
  for (const [f, text] of Object.entries(files)) writeFileSync(join(dir, f), text);
  return dir;
};
const levels = (r) => r.entries.map((e) => `${e.dep.name} ${e.status} ${e.report?.level}`);

test("cópia aninhada da mesma versão com outro tarball é analisada, e não escondida pela cópia verdadeira", async () => {
  const ok = { resolved: LODASH, integrity: good() };
  for (const evil of [{ resolved: MIRROR, integrity: BAD }, { resolved: "https://registry.npmjs.org/lodash-evil/-/lodash-evil-1.0.0.tgz", integrity: reg.integrity("lodash-evil", "1.0.0") }]) {
    for (const make of evil.resolved === MIRROR ? [npmLock, yarnLock] : [npmLock]) {
      for (const list of [[ok, evil], [evil, ok]]) {
        const dir = folder({ head: make(...list), base: make(ok) });
        const r = await scanLockfile(join(dir, "head"), opts(join(dir, "base")));
        assert.deepEqual(levels(r), ["lodash origem-alterada ALTO"], `${make.name} ${evil.resolved}`);
        // O alerta do Code scanning aponta para a cópia trocada, não para a verdadeira.
        const line = JSON.parse(renderSarif(r, "0.0.0", dir)).runs[0].results[0].locations[0].physicalLocation.region.startLine;
        assert.ok(readFileSync(join(dir, "head"), "utf8").split("\n")[line - 1].includes(evil.resolved));
      }
    }
  }
});

test("a mesma versão repetida com o mesmo tarball continua uma entrada só", () => {
  const ok = { resolved: LODASH, integrity: good() };
  const parse = (...e) => parseLockfile(join(folder({ l: npmLock(...e) }), "l")).deps;
  assert.equal(parse(ok, ok, { ...ok, resolved: LODASH.replace("npmjs.org", "yarnpkg.com") }, { ...ok, resolved: MIRROR }).length, 1, "mesma integridade");
  // Uma cópia sem URL nem integridade recebe as da outra (o npm/cli tem lockfile assim).
  const [d, ...rest] = parse({}, ok);
  assert.equal(rest.length, 0);
  assert.deepEqual([d.integrity, d.resolved, d.mirror], [good(), LODASH, undefined]);
});

test("integridade com mais de um sha512: o npm aceita qualquer um, então não basta o primeiro estar certo", async () => {
  const base = join(folder({ l: npmLock({ resolved: LODASH, integrity: good() }) }), "l");
  for (const integrity of [`${good()} ${BAD}`, `${BAD} ${good()}`, `${good()}\t${BAD}?x`]) {
    const r = await scanLockfile(join(folder({ l: npmLock({ resolved: MIRROR, integrity }) }), "l"), opts(base));
    assert.deepEqual(levels(r), ["lodash origem-alterada ALTO"], integrity);
  }
  // Repetido, com opções ou ao lado de um sha1: é o mesmo.
  for (const integrity of [`${good()} ${good()}`, `${good()}?x`, `sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA= ${good()}`])
    assert.equal(parseLockfile(join(folder({ l: npmLock({ resolved: LODASH, integrity }) }), "l")).deps[0].integrity, good(), integrity);
});

test("lockfiles da pasta: o npm-shrinkwrap.json vale no lugar do package-lock.json, e os de outros gerenciadores entram junto", async () => {
  const ok = { resolved: LODASH, integrity: good() };
  const names = (dir) => lockfilesIn(dir).map((f) => f.slice(dir.length + 1));
  const both = folder({ "package-lock.json": npmLock(ok), "npm-shrinkwrap.json": npmLock(ok, { resolved: MIRROR, integrity: BAD }) });
  assert.deepEqual(names(both), ["npm-shrinkwrap.json"]);
  assert.equal(usedLockfile(join(both, "package-lock.json")), join(both, "npm-shrinkwrap.json"));
  assert.deepEqual(names(folder({ "package-lock.json": npmLock(ok), "yarn.lock": "" })), ["package-lock.json"], "yarn.lock vazio só marca a raiz");

  // Isca: o projeto usa yarn; o PR acrescenta um package-lock.json limpo e troca o tarball no yarn.lock.
  const head = folder({ "package-lock.json": npmLock(ok), "yarn.lock": yarnLock({ resolved: MIRROR, integrity: BAD }) });
  const base = folder({ "yarn.lock": yarnLock(ok) });
  const r = await scanLockfile(lockfilesIn(head), opts(lockfilesIn(base)));
  assert.deepEqual(levels(r), ["lodash origem-alterada ALTO"]);
  assert.match(renderMarkdown(r, 1), /Lockfiles: `[^`]*package-lock\.json` \+ `[^`]*yarn\.lock`/);
  const at = JSON.parse(renderSarif(r, "0.0.0", head)).runs[0].results[0].locations[0].physicalLocation;
  assert.equal(at.artifactLocation.uri, "yarn.lock");

  // Dois lockfiles iguais não repetem nada no relatório.
  const same = folder({ "package-lock.json": npmLock(ok), "pnpm-lock.yaml": pnpmLock(good()) });
  assert.equal((await scanLockfile(lockfilesIn(same), opts())).entries.length, 1);
});

// Os passos da Action que escolhem o lockfile e buscam o da base, rodados num repositório git de verdade.
test("Action: quais lockfiles e qual base chegam ao scan", { skip: process.platform === "win32" }, () => {
  const yml = readFileSync(new URL("../action.yml", import.meta.url), "utf8");
  const step = (name) => {
    const block = yml.split(`- name: ${name}\n`)[1].split(/\n    (?:- name:|#)/)[0];
    return block.split("run: |\n")[1].replace(/^ {8}/gm, "");
  };
  const ok = npmLock({ resolved: LODASH, integrity: good() });
  const run = (inBase, inHead, input = "", sub = "") => {
    const origin = mkdtempSync(join(tmpdir(), "ng-act-"));
    const git = (...a) => { const p = spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", ...a], { cwd: origin, encoding: "utf8" }); assert.equal(p.status, 0, p.stderr); return p.stdout.trim(); };
    mkdirSync(join(origin, sub), { recursive: true });
    git("init", "-q"); git("remote", "add", "origin", origin); git("config", "uploadpack.allowAnySHA1InWant", "true");
    writeFileSync(join(origin, "x"), "");
    for (const f of inBase) writeFileSync(join(origin, sub, f), ok);
    git("add", "."); git("commit", "-qm", "base");
    const sha = git("rev-parse", "HEAD");
    for (const f of inHead) writeFileSync(join(origin, sub, f), ok);
    const out = join(origin, "out"), temp = mkdtempSync(join(tmpdir(), "ng-tmp-"));
    const bash = (name, env) => {
      writeFileSync(out, "");
      const p = spawnSync("bash", ["-eo", "pipefail", "-c", step(name)], { cwd: origin, encoding: "utf8", env: { ...process.env, GITHUB_OUTPUT: out, RUNNER_TEMP: temp, NPM_GUARD_LANG: "pt", ...env } });
      assert.equal(p.status, 0, p.stderr + p.stdout);
      return readFileSync(out, "utf8").match(/path=(.*)/)?.[1] ?? "";
    };
    const lockfile = bash("Localizar o lockfile", { LOCKFILE: input });
    const base = bash("Obter o lockfile da branch base", { LOCKFILE: lockfile, INPUT_LOCKFILE: input, BASE_SHA: sha });
    return [lockfile, !base ? [] : base.endsWith("npm-guard-base") ? lockfilesIn(base).map((f) => f.slice(base.length + 1)) : [base.slice(temp.length + 1)]];
  };
  assert.deepEqual(run(["package-lock.json"], []), ["package-lock.json", ["package-lock.json"]]);
  assert.deepEqual(run(["package-lock.json"], ["npm-shrinkwrap.json"]), ["npm-shrinkwrap.json", ["package-lock.json"]]);
  assert.deepEqual(run(["yarn.lock"], ["package-lock.json"]), ["package-lock.json", ["yarn.lock"]]);
  assert.deepEqual(run([], ["bun.lock"]), ["bun.lock", []]);
  assert.deepEqual(run(["package-lock.json", "yarn.lock"], ["npm-shrinkwrap.json"], "app/package-lock.json", "app"), ["app/package-lock.json", ["package-lock.json"]]);
  assert.deepEqual(run(["yarn.lock"], [], "app/yarn.lock", "app"), ["app/yarn.lock", ["npm-guard-base/yarn.lock"]]);
});
