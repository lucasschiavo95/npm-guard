// `check --diff`: a versão de comparação é a de onde se atualizaria (a maior menor que ela, publicada antes),
// não a publicada logo antes. Pacotes que mantêm duas linhas (debug 2.x e 3.x em 2017) intercalam as publicações.
// Offline: registry falso em memória; nada é executado.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { previousVersion } from "../dist/registry.js";
import { scanPackage } from "../dist/scan.js";
import { installFakeRegistry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-anterior-"));

const pack = (times) => ({
  name: "x",
  versions: Object.fromEntries(Object.keys(times).map((v) => [v, { version: v }])),
  time: { created: "2016-01-01T00:00:00.000Z", ...times },
});

test("previousVersion: um patch da linha antiga é comparado com a versão anterior da mesma linha", () => {
  // Como o debug: a 3.0.1 saiu antes da 2.6.9.
  const p = pack({ "2.6.8": "2017-05-18T00:00:00Z", "3.0.0": "2017-08-08T00:00:00Z", "3.0.1": "2017-08-24T00:00:00Z", "2.6.9": "2017-09-22T00:00:00Z", "3.1.0": "2017-09-26T00:00:00Z" });
  assert.equal(previousVersion(p, "2.6.9"), "2.6.8");
  assert.equal(previousVersion(p, "3.0.1"), "3.0.0");
  assert.equal(previousVersion(p, "3.1.0"), "3.0.1");
  assert.equal(previousVersion(p, "3.0.0"), "2.6.8");
  assert.equal(previousVersion(p, "2.6.8"), null);
});

test("previousVersion: a versão final é comparada com a última prévia dela", () => {
  const p = pack({ "1.4.0": "2024-01-01T00:00:00Z", "2.0.0-rc.1": "2024-02-01T00:00:00Z", "2.0.0-rc.2": "2024-03-01T00:00:00Z", "1.4.1": "2024-03-05T00:00:00Z", "2.0.0": "2024-04-01T00:00:00Z" });
  assert.equal(previousVersion(p, "2.0.0"), "2.0.0-rc.2");
  assert.equal(previousVersion(p, "2.0.0-rc.2"), "2.0.0-rc.1");
  // A 1.4.1 saiu depois das prévias da 2.0.0, mas não vem delas.
  assert.equal(previousVersion(p, "1.4.1"), "1.4.0");
});

test("previousVersion: versão que não está no pacote, ou sem data, não tem anterior", () => {
  const p = pack({ "1.0.0": "2024-01-01T00:00:00Z" });
  assert.equal(previousVersion(p, "9.9.9"), null);
});

// A linha nova passou a usar rede; a correção da linha antiga, não.
const PLAIN = `module.exports = (s) => s.trim();`;
const NET = `const https = require("https"); module.exports = (u) => https.get(u);`;
const reg = installFakeRegistry({
  linhas: {
    "2.6.8": { files: { "index.js": PLAIN }, time: "2017-05-18T00:00:00.000Z" },
    "3.0.0": { files: { "index.js": NET }, time: "2017-08-08T00:00:00.000Z" },
    "2.6.9": { files: { "index.js": PLAIN + "\n// correção" }, time: "2017-09-22T00:00:00.000Z" },
  },
});
after(() => reg.restore());

test("check --diff: a correção da linha antiga não herda o que a linha nova passou a fazer", async () => {
  const r = await scanPackage("linhas@2.6.9", { diff: true });
  assert.equal(r.level, "BAIXO", JSON.stringify(r.signals));
  assert.ok(!r.signals.some((s) => s.id === "new-network"));
});
