// Idade da versão: `recent-release` (até 72 h, soma com os outros sinais) e a quarentena `--min-age` (ALTO sozinha).
// Offline: registry falso em memória, fixtures inertes.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { baselineLockfile, scanLockfile } from "../dist/scan-lock.js";
import { addAllow } from "../dist/config.js";
import { withReleaseAge, NEVER_BASELINE } from "../dist/score.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-idade-"));

const HOUR = 3_600_000;
const ago = (h) => new Date(Date.now() - h * HOUR).toISOString();
// Ferramenta de build típica: processos, rede e eval por natureza (MÉDIO sem sinal forte).
const TOOL = `const cp=require("child_process");const http=require("http");eval("1");module.exports={cp,http};`;

const reg = installFakeRegistry({
  plain: { "1.0.0": { files: { "index.js": "module.exports=1;" } }, "1.0.1": { files: { "index.js": "module.exports=2;" }, time: ago(5) } },
  old: { "1.0.0": { files: { "index.js": "module.exports=1;" } } },
  // Pouco baixado: não é "estabelecido", então a dependência nova é analisada por inteiro (MÉDIO).
  tool: { _downloads: 5000, "1.0.0": { files: { "index.js": TOOL } }, "1.0.1": { files: { "index.js": TOOL }, time: ago(10) } },
});
after(() => reg.restore());

function project(deps) {
  const dir = mkdtempSync(join(tmpdir(), "ng-idade-"));
  const entries = Object.assign({}, ...deps.map(([n, v]) => lockEntry(n, v, { integrity: reg.integrity(n, v) })));
  const file = join(dir, "package-lock.json");
  writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries } }));
  return { dir, file };
}
const opts = (extra = {}) => ({ concurrency: 2, useCache: false, prodOnly: false, ...extra });
const ids = (r) => r.signals.map((s) => s.id);
const entry = (res, name) => res.entries.find((e) => e.dep.name === name);

const report = (publishedAt, signals = []) => ({ name: "x", version: "1.0.0", score: 0, level: "BAIXO", signals, findings: [], filesScanned: 1, publishedAt });

test("versão de até 72 h ganha recent-release (20 pontos), que só soma com os outros sinais", () => {
  const r = withReleaseAge(report(ago(5)));
  assert.deepEqual(ids(r), ["recent-release"]);
  assert.equal(r.score, 20);
  assert.equal(r.level, "BAIXO");
  assert.match(r.signals[0].reason, /5 (horas|hours)/);
  const withScript = withReleaseAge(report(ago(5), [{ id: "install-script", points: 25, reason: "x" }]));
  assert.equal(withScript.level, "MÉDIO");
});

test("com min-age, versão mais nova que a quarentena é ALTO sozinha; mais velha, não", () => {
  const q = withReleaseAge(report(ago(30)), { minAgeDays: 3 });
  assert.deepEqual(ids(q), ["release-quarantine"]);
  assert.equal(q.level, "ALTO");
  assert.match(q.signals[0].reason, /3/);
  const ok = withReleaseAge(report(ago(4 * 24)), { minAgeDays: 3 });
  assert.deepEqual(ids(ok), [], "4 dias > quarentena de 3 e > 72 h");
});

test("a idade é recalculada a cada vez, sem duplicar o sinal e sem mexer no relatório original (o do cache)", () => {
  const orig = report(ago(5));
  const a = withReleaseAge(orig);
  const b = withReleaseAge(a, { now: Date.now() + 100 * HOUR });
  assert.deepEqual(ids(orig), [], "o original não muda");
  assert.deepEqual(ids(b), [], "envelhecida, a versão perde o sinal");
  assert.equal(b.score, 0);
  assert.deepEqual(ids(withReleaseAge(withReleaseAge(orig))), ["recent-release"]);
  const old = report(ago(1000));
  assert.equal(withReleaseAge(old), old, "sem mudança, devolve o mesmo objeto");
  assert.deepEqual(ids(withReleaseAge(report(undefined))), [], "sem data de publicação, nada");
});

test("scan: --min-age bloqueia a versão recém-publicada, e a allowlist aprova depois de revisada", async () => {
  const p = project([["plain", "1.0.1"], ["old", "1.0.0"]]);
  const free = await scanLockfile(p.file, opts());
  assert.deepEqual(ids(entry(free, "plain").report), ["recent-release"]);
  assert.equal(entry(free, "plain").report.level, "BAIXO");
  assert.deepEqual(ids(entry(free, "old").report), []);

  const q = await scanLockfile(p.file, opts({ minAgeDays: 3 }));
  assert.equal(entry(q, "plain").report.level, "ALTO");
  assert.equal(entry(q, "old").report.level, "BAIXO");

  addAllow(p.dir, [{ name: "plain", version: "1.0.1" }]);
  const approved = await scanLockfile(p.file, opts({ minAgeDays: 3 }));
  assert.equal(entry(approved, "plain").allowed, true);
});

test("scan com cache: o relatório guardado não leva a idade, e cada scan a calcula de novo", async () => {
  const p = project([["plain", "1.0.1"]]);
  await scanLockfile(p.file, opts({ useCache: true }));
  const again = await scanLockfile(p.file, opts({ useCache: true, minAgeDays: 3 }));
  const e = entry(again, "plain");
  assert.equal(e.fromCache, true);
  assert.deepEqual(ids(e.report), ["release-quarantine"]);
  const cache = JSON.parse(readFileSync(join(process.env.NPM_GUARD_CACHE_DIR, "cache.json"), "utf8"));
  const stored = Object.entries(cache.reports).find(([k]) => k.startsWith("plain@1.0.1|"))[1].report;
  assert.deepEqual(ids(stored), [], "no cache, sem sinal de idade");
  assert.ok(stored.publishedAt, "mas com a data de publicação");
});

test("baseline não aceita versão recém-publicada nem versão que perdeu o provenance", async () => {
  for (const id of ["recent-release", "release-quarantine", "provenance-lost"]) assert.ok(NEVER_BASELINE.includes(id), id);
  const p = project([["tool", "1.0.1"]]);
  const r = await baselineLockfile(p.file, opts());
  assert.deepEqual(r.accepted, []);
  assert.deepEqual(r.excluded.map((e) => `${e.dep.name}@${e.dep.version}`), ["tool@1.0.1"]);
});

test("--min-age inválido encerra com código 2", () => {
  const cli = new URL("../dist/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
  const r = spawnSync(process.execPath, [cli, "check", "lodash", "--min-age", "três"], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--min-age/);
});
