// "Lockfile injection": um PR que só mexe no lockfile troca o `resolved` de um pacote por uma URL do
// atacante. O npm instala dessa URL; o npm-guard não pode analisá-la, então tem de alertar e reprovar.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanLockfile } from "../dist/scan-lock.js";
import { renderMarkdown } from "../dist/report.js";
import { renderSarif } from "../dist/sarif.js";
import { addAllow } from "../dist/config.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-"));
const reg = installFakeRegistry({ lodash: { "4.17.21": { files: { "index.js": "module.exports=1;" } } } });
after(() => reg.restore());

const EVIL = "https://evil.invalid/lodash-4.17.21.tgz";
const GIT = "git+ssh://git@github.com/acme/tool.git#abc123";
function lock(extra = {}, dir = mkdtempSync(join(tmpdir(), "ng-inj-"))) {
  const file = join(dir, "package-lock.json");
  writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {},
    ...lockEntry("lodash", "4.17.21", { integrity: reg.integrity("lodash", "4.17.21"), ...extra.lodash }),
    ...(extra.tool ? { "node_modules/tool": { version: "1.0.0", resolved: extra.tool } } : {}),
  } }));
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
