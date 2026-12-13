// "Lockfile injection": um PR que só mexe no lockfile troca o `resolved` de um pacote por uma URL do
// atacante. O npm instala dessa URL; o npm-guard não pode analisá-la, então tem de alertar e reprovar.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanLockfile } from "../dist/scan-lock.js";
import { renderMarkdown } from "../dist/report.js";
import { renderSarif } from "../dist/sarif.js";
import { addAllow } from "../dist/config.js";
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
  const dep = (extra) => ({ name: "a", version: "1.0.0", dev: false, platformSpecific: false, ...extra });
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
