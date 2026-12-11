import test from "node:test";
import assert from "node:assert/strict";
import { compareVersions } from "../dist/scan-lock.js";
import { printReport, printScan } from "../dist/report.js";
import { buildReport, signalPoints, NEVER_BASELINE } from "../dist/score.js";
import { LEVEL_RANK, levelOf } from "../dist/types.js";

test("compareVersions segue o semver, inclusive pré-releases numéricas", () => {
  const sorted = ["1.0.1", "1.0.0-beta.10", "1.0.0", "1.0.0-alpha", "1.0.0-beta.9", "0.9.9", "1.0.0-rc.1", "1.0.0-beta", "1.0.0-beta.2"]
    .sort(compareVersions);
  assert.deepEqual(sorted, ["0.9.9", "1.0.0-alpha", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.9", "1.0.0-beta.10", "1.0.0-rc.1", "1.0.0", "1.0.1"]);
  assert.equal(compareVersions("2.0.0+build.1", "2.0.0"), 0, "metadados de build não contam");
});

test("níveis: limites e ordem num lugar só", () => {
  assert.deepEqual([0, 24, 25, 49, 50, 100].map(levelOf), ["BAIXO", "BAIXO", "MÉDIO", "MÉDIO", "ALTO", "ALTO"]);
  assert.ok(LEVEL_RANK.BAIXO < LEVEL_RANK["MÉDIO"] && LEVEL_RANK["MÉDIO"] < LEVEL_RANK.ALTO);
});

test("tabela de sinais: pesos documentados e lista do baseline só com sinais que existem", () => {
  for (const [id, points] of [["integrity-mismatch", 50], ["typosquat", 30], ["new-network", 30], ["child_process", 20], ["too-deep", 10], ["deprecated", 5]])
    assert.equal(signalPoints(id), points, id);
  assert.equal(signalPoints("new-eval"), undefined, "só alguns comportamentos têm sinal new-*");
  for (const id of NEVER_BASELINE) assert.ok(signalPoints(id) !== undefined, id);
});

/** Captura o que uma função escreve com console.log, sem as cores do terminal. */
function output(fn) {
  const lines = [];
  const orig = console.log;
  console.log = (...a) => lines.push(a.join(" "));
  try { fn(); } finally { console.log = orig; }
  return lines.join("\n").replace(/\x1b\[\d+m/g, "");
}

const report = buildReport({
  packument: { name: "widget", "dist-tags": {}, versions: {}, time: { created: "2020-01-01T00:00:00.000Z" } },
  version: "1.0.1", meta: { version: "1.0.1", repository: "x", dist: { tarball: "x" } },
  weeklyDownloads: 1_000_000, filesScanned: 3, integrityOk: true,
  findings: [{ rule: "network", file: "a.js", line: 2 }, { rule: "env-bulk", file: "a.js", line: 1 }, { rule: "sensitive-path", file: "a.js", line: 3 }],
  prevFindings: [],
});

test("terminal: relatório de um pacote, com e sem --verbose", () => {
  const out = output(() => printReport(report, true));
  assert.match(out, /widget@1\.0\.1 {2}→ {2}risco ALTO \(\d+\/100\)/);
  assert.match(out, /Ocorrências:/);
  assert.match(out, /a\.js:3 {2}sensitive-path/);
  assert.doesNotMatch(output(() => printReport(report, false)), /Ocorrências:/);
});

test("terminal: scan com alerta, aprovado, não analisado, erro e dependência injetada", () => {
  const entry = (name, extra) => ({ dep: { name, version: "1.0.1", dev: false }, status: "atualizado", prevVersion: "1.0.0", fromCache: false, allowed: false, ...extra });
  const out = output(() => printScan({
    lockfile: "/p/package-lock.json", totalInLock: 10, baseMode: true, format: "npm",
    entries: [entry("widget", { report }), entry("ok-pkg", { report: { ...report, name: "ok-pkg" }, allowed: true }), entry("broken", { error: "HTTP 500" })],
    skipped: [{ name: "local", version: "1.0.0", reason: "fora do registry npm (file:../local)" }],
    newUnanalyzed: [{ name: "evil", version: "2.0.0", reason: "x", source: "https://evil.invalid/e.tgz" }],
  }, 1));
  assert.match(out, /3 novo\(s\) ou alterado\(s\) de 10 · 0 do cache · 1 aprovados/);
  assert.match(out, /1 dependência\(s\) passaram a vir de FORA do registry npm/);
  assert.match(out, /evil@2\.0\.0 {2}https:\/\/evil\.invalid\/e\.tgz/);
  assert.match(out, /ALTO +\d+ {2}widget@1\.0\.1 {2}\[atualizado de 1\.0\.0\]/);
  assert.doesNotMatch(out, /ok-pkg@/, "aprovado não aparece");
  assert.match(out, /1 dependência\(s\) NÃO analisada\(s\)/);
  assert.match(out, /1 pacote\(s\) com erro/);
});
