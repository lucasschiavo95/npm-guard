import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lockLine, renderSarif, sourceLine } from "../dist/sarif.js";

const LOCK = `{
  "lockfileVersion": 3,
  "packages": {
    "": {},
    "node_modules/debug": {
      "version": "4.3.4"
    },
    "node_modules/express/node_modules/debug": {
      "version": "2.6.9"
    },
    "node_modules/widget": {
      "version": "1.0.1"
    }
  }
}`;

test("linha da dependência no lockfile: package-lock (versão certa), yarn e pnpm", () => {
  const lines = LOCK.split("\n");
  assert.equal(lockLine(lines, "debug", "2.6.9"), 8);
  assert.equal(lockLine(lines, "debug", "4.3.4"), 5);
  assert.equal(lockLine(['# yarn lockfile v1', '', '"@s/a@^1.0.0", "@s/a@^1.1.0":', '  version "1.1.0"'], "@s/a", "1.1.0"), 3);
  assert.equal(lockLine(["packages:", "", "  '@s/a@1.1.0':", "    resolution: {}"], "@s/a", "1.1.0"), 3);
  assert.equal(lockLine(["nada"], "x", "1.0.0"), 1);
});

test("linha da dependência: pnpm prefere a entrada da seção packages; yarn berry acha a versão exata", () => {
  const pnpm = ["importers:", "  .:", "    dependencies:", "      vite:", "        version: 7.0.0(picomatch@4.0.3)",
    "packages:", "", "  picomatch@4.0.3:", "    resolution: {integrity: sha512-x}"];
  assert.equal(lockLine(pnpm, "picomatch", "4.0.3"), 8);
  const berry = ['"@b/c@npm:7.0.0":', '  version: 7.0.0', "", '"@b/c@npm:7.27.1, @b/c@npm:^7.0.0":', "  version: 7.27.1"];
  assert.equal(lockLine(berry, "@b/c", "7.27.1"), 4);
});

test("SARIF da troca de origem: aponta para a linha que o PR muda (resolved ou integridade)", () => {
  const npm = ['    "node_modules/ms": {', '      "version": "2.1.3",', '      "resolved": "https://x/ms.tgz",', '      "integrity": "sha512-a",',
    '      "license": "MIT"', "    },", '    "node_modules/n": {', '      "resolved": "https://x/n.tgz"'];
  assert.equal(sourceLine(npm, 1), 3);
  assert.equal(sourceLine(npm, 1, "integrity"), 4);
  const yarn = ['ms@^2.1.3:', '  version "2.1.3"', '  resolved "https://x/ms.tgz#abc"', '  integrity sha512-a', "", 'n@^1:', '  resolved "https://x/n.tgz"'];
  assert.equal(sourceLine(yarn, 1), 3);
  assert.equal(sourceLine(yarn, 1, "integrity"), 4);
  const berry = ['"ms@npm:2.1.3":', "  version: 2.1.3", '  resolution: "ms@npm:2.1.3"', "  checksum: 10c0/abc"];
  assert.equal(sourceLine(berry, 1), 3);
  assert.equal(sourceLine(berry, 1, "integrity"), 4);
  assert.equal(sourceLine(["  ms@2.1.3:", "    resolution: {integrity: sha512-a}", "", "  n@1.0.0:"], 1, "integrity"), 2);
  assert.equal(sourceLine(['    "node_modules/ms": {', '      "version": "2.1.3",', '      "integrity": "sha512-a"', "    },"], 1), 3,
    "sem resolved: a linha de origem que houver");
  assert.equal(sourceLine(['    "node_modules/ms": {', '      "version": "2.1.3"', "    },", '    "node_modules/n": {', '      "resolved": "x"'], 1), 1,
    "sem resolved nem integridade (omit-lockfile-registry-resolved): a linha da entrada");
});

test("SARIF: só o que pede atenção, sem os aprovados, com regra, severidade, linha e fingerprint", () => {
  const dir = mkdtempSync(join(tmpdir(), "ng-sarif-"));
  const lockfile = join(dir, "package-lock.json");
  writeFileSync(lockfile, LOCK);
  const rep = (name, version, level, score) => ({ name, version, level, score, findings: [], filesScanned: 1, signals: [{ id: "x", points: score, reason: "motivo" }] });
  const entry = (r, extra = {}) => ({ dep: { name: r.name, version: r.version, dev: false }, status: "atualizado", prevVersion: "1.0.0", fromCache: false, allowed: false, report: r, ...extra });
  const out = JSON.parse(renderSarif({
    lockfile, totalInLock: 3, baseMode: true, skipped: [], format: "npm",
    entries: [entry(rep("widget", "1.0.1", "ALTO", 80)), entry(rep("debug", "2.6.9", "MÉDIO", 30)), entry(rep("debug", "4.3.4", "BAIXO", 0)), entry(rep("ok", "1.0.0", "ALTO", 90), { allowed: true })],
  }, "9.9.9", dir));
  assert.equal(out.version, "2.1.0");
  const run = out.runs[0];
  assert.equal(run.tool.driver.version, "9.9.9");
  assert.deepEqual(run.results.map((r) => [r.ruleId, r.level, r.locations[0].physicalLocation.region.startLine]), [
    ["npm-guard/high-risk-dependency", "error", 11],
    ["npm-guard/medium-risk-dependency", "warning", 8],
  ]);
  assert.equal(run.results[0].locations[0].physicalLocation.artifactLocation.uri, "package-lock.json");
  assert.equal(run.results[0].partialFingerprints["npmGuardPackage/v1"], "widget@1.0.1");
  for (const rule of run.tool.driver.rules) assert.match(rule.properties["security-severity"], /^\d+\.\d$/);
});
