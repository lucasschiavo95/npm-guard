// Base de malware conhecido do OSV (avisos MAL-…): consultada com todas as dependências do lockfile, inclusive as
// que o PR não mudou. Offline: registry e OSV falsos em memória, fixtures inertes.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { baselineLockfile, scanLockfile } from "../dist/scan-lock.js";
import { addAllow } from "../dist/config.js";
import { renderMarkdown } from "../dist/report.js";
import { knownMalicious } from "../dist/osv.js";
import { NEVER_BASELINE, UNALLOWABLE } from "../dist/score.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-osv-"));

const ART = "https://artifactory.example.invalid/api/npm/npm";
const PKGS = {
  limpo: { "1.0.0": { files: { "index.js": "module.exports=1;" } }, "1.0.1": { files: { "index.js": "module.exports=2;" } } },
  // Código inofensivo para a análise estática, mas o OSV já confirmou a versão como maliciosa.
  ruim: { _malicious: { "2.0.0": ["MAL-2026-0002"] }, "1.0.0": { files: { "index.js": "module.exports=1;" }, malicious: ["MAL-2026-0001"] } },
  interno: { "1.0.0": { files: { "index.js": "module.exports=1;" } } },
};
const reg = installFakeRegistry(PKGS);
after(() => reg.restore());

function project(deps, extra = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ng-osv-"));
  const entries = Object.assign({}, ...deps.map(([n, v]) => lockEntry(n, v, { integrity: reg.integrity(n, v) })), extra);
  const file = join(dir, "package-lock.json");
  writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries } }));
  return { dir, file };
}
const opts = (extra = {}) => ({ concurrency: 2, useCache: false, prodOnly: false, ...extra });
const entry = (res, name) => res.entries.find((e) => e.dep.name === name);

test("versão que o OSV lista como maliciosa é ALTO 100, mesmo com código limpo", async () => {
  const r = await scanLockfile(project([["ruim", "1.0.0"], ["limpo", "1.0.0"]]).file, opts());
  assert.equal(r.osv, "ok");
  const e = entry(r, "ruim");
  assert.equal(e.report.level, "ALTO");
  assert.equal(e.report.score, 100);
  assert.ok(e.report.signals.some((s) => s.id === "known-malware" && s.reason.includes("MAL-2026-0001")));
  assert.equal(entry(r, "limpo").report.level, "BAIXO");
});

test("versão já removida do npm, mas listada no OSV: em vez de erro de rede, ALTO com o aviso", async () => {
  const p = project([["limpo", "1.0.0"]], {
    "node_modules/ruim": { version: "2.0.0", resolved: "https://registry.npmjs.org/ruim/-/ruim-2.0.0.tgz", integrity: "sha512-" + "A".repeat(86) + "==" },
  });
  const e = entry(await scanLockfile(p.file, opts()), "ruim");
  assert.equal(e.error, undefined);
  assert.equal(e.report.level, "ALTO");
  assert.ok(e.report.signals.some((s) => s.id === "known-malware" && s.reason.includes("MAL-2026-0002")));
});

test("a allowlist não silencia malware conhecido, e o baseline não o aceita", async () => {
  assert.ok(UNALLOWABLE.has("known-malware"));
  assert.ok(NEVER_BASELINE.includes("known-malware"));
  const p = project([["ruim", "1.0.0"]]);
  addAllow(p.dir, [{ name: "ruim", version: "1.0.0" }]);
  const r = await scanLockfile(p.file, opts());
  assert.equal(entry(r, "ruim").allowed, false);
  const b = await baselineLockfile(project([["ruim", "1.0.0"]]).file, opts());
  assert.deepEqual(b.accepted, []);
  assert.deepEqual(b.excluded.map((e) => e.dep.name), ["ruim"]);
});

test("num PR, o malware que já estava no lockfile aparece, sem contar como mudança do PR", async () => {
  const base = project([["ruim", "1.0.0"], ["limpo", "1.0.0"]]);
  const head = project([["ruim", "1.0.0"], ["limpo", "1.0.1"]]);
  const r = await scanLockfile(head.file, opts({ baseLock: base.file }));
  assert.deepEqual(r.entries.map((e) => `${e.dep.name}:${e.status}`).sort(), ["limpo:atualizado", "ruim:igual"]);
  assert.equal(entry(r, "ruim").report.level, "ALTO");
  const md = renderMarkdown(r, 1);
  assert.match(md, /(Analisei|Analyzed) \*\*1\*\* depend/);
  assert.match(md, /`ruim@1\.0\.0` \| (já estava no lockfile|already in the lockfile) \|/);
});

test("dependências de mirror não são enviadas ao OSV (podem ser pacotes privados)", async () => {
  reg.osvQueries.length = 0;
  const p = project([["limpo", "1.0.0"]], {
    "node_modules/interno": { version: "1.0.0", resolved: `${ART}/interno/-/interno-1.0.0.tgz`, integrity: reg.integrity("interno", "1.0.0") },
  });
  await scanLockfile(p.file, opts());
  const asked = reg.osvQueries.map((q) => q.package.name);
  assert.deepEqual(asked, ["limpo"]);
  assert.equal(reg.osvQueries[0].package.ecosystem, "npm");
});

test("--no-osv não consulta nada", async () => {
  reg.osvQueries.length = 0;
  const r = await scanLockfile(project([["ruim", "1.0.0"]]).file, opts({ osv: false }));
  assert.equal(r.osv, "desligado");
  assert.equal(reg.osvQueries.length, 0);
  assert.equal(entry(r, "ruim").report.level, "BAIXO");
});

test("OSV fora do ar: a análise segue e o relatório avisa", async () => {
  reg.restore();
  const down = installFakeRegistry(PKGS, { osv: "fora" });
  try {
    const r = await scanLockfile(project([["ruim", "1.0.0"]]).file, opts());
    assert.equal(r.osv, "falhou");
    assert.equal(entry(r, "ruim").report.level, "BAIXO");
    assert.equal(entry(r, "ruim").error, undefined);
    assert.match(renderMarkdown(r, 1), /\(OSV\) (falhou|failed)/);
  } finally {
    down.restore();
    Object.assign(reg, installFakeRegistry(PKGS));
  }
});

test("knownMalicious divide em lotes de 1000, pergunta cada versão uma vez e só aceita ids MAL-", async () => {
  const sizes = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const { queries } = JSON.parse(init.body);
    sizes.push(queries.length);
    return Response.json({ results: queries.map((q) => q.package.name === "p5" ? { vulns: [{ id: "GHSA-xxxx" }, { id: "MAL-2026-9" }] } : {}) });
  };
  try {
    const deps = Array.from({ length: 2500 }, (_, i) => ({ name: `p${i}`, version: "1.0.0" }));
    const found = await knownMalicious([...deps, { name: "p5", version: "1.0.0" }]);
    assert.deepEqual(sizes, [1000, 1000, 500]);
    assert.deepEqual([...found], [["p5@1.0.0", ["MAL-2026-9"]]]);
  } finally {
    globalThis.fetch = original;
  }
});

test("resposta do OSV com número errado de resultados é erro, não 'nada encontrado'", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ results: [] });
  try {
    await assert.rejects(knownMalicious([{ name: "a", version: "1.0.0" }]), /inesperada|unexpected/);
  } finally {
    globalThis.fetch = original;
  }
});
