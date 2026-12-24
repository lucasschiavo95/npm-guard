// Lockfile gerado com um mirror do registry (Artifactory, Nexus, Verdaccio…): os pacotes são analisados a partir
// do npm, a integridade é conferida com a publicada lá, e o pacote privado aparece como não analisado.
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mirrorTarball, parseLockfile } from "../dist/lockfile.js";
import { scanLockfile } from "../dist/scan-lock.js";
import { renderMarkdown } from "../dist/report.js";
import { installFakeRegistry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-mirror-"));

const reg = installFakeRegistry({
  widget: { "1.0.0": { files: { "index.js": "module.exports=1;" } } },
  "@acme/ui": { "2.0.0": { files: { "index.js": "module.exports=2;" } } },
});
after(() => reg.restore());

const ART = "https://artifactory.corp.example/artifactory/api/npm/npm-remote";
const OTHER_SRI = "sha512-" + Buffer.alloc(64, 7).toString("base64");
const write = (text, name = "package-lock.json") => {
  const file = join(mkdtempSync(join(tmpdir(), "ng-mirror-")), name);
  writeFileSync(file, text);
  return file;
};
const npmLock = (packages) => write(JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...packages } }));
const opts = { concurrency: 2, useCache: false, prodOnly: false };

test("mirrorTarball reconhece o formato do npm em qualquer host, com escopo codificado ou não", () => {
  assert.deepEqual(mirrorTarball(`${ART}/widget/-/widget-1.0.0.tgz`), { name: "widget", path: "/widget/-/widget-1.0.0.tgz" });
  assert.deepEqual(mirrorTarball("http://nexus.local:8081/repository/npm/@acme%2fui/-/ui-2.0.0.tgz"), { name: "@acme/ui", path: "/@acme/ui/-/ui-2.0.0.tgz" });
  assert.deepEqual(mirrorTarball("https://registry.npmmirror.com/@acme/ui/-/ui-2.0.0.tgz")?.name, "@acme/ui");
  assert.equal(mirrorTarball("https://example.com/pacote.tgz"), null);
  assert.equal(mirrorTarball("https://example.com/widget/-/outro-1.0.0.tgz"), null, "arquivo de outro pacote");
  assert.equal(mirrorTarball("git+ssh://git@github.com/a/b.git"), null);
});

test("package-lock de mirror: com sha512 vira dependência analisável; sem integridade continua pulado", () => {
  const r = parseLockfile(npmLock({
    "node_modules/widget": { version: "1.0.0", resolved: `${ART}/widget/-/widget-1.0.0.tgz`, integrity: reg.integrity("widget", "1.0.0") },
    "node_modules/semint": { version: "1.0.0", resolved: `${ART}/semint/-/semint-1.0.0.tgz` },
    "node_modules/troca": { version: "1.0.0", resolved: `${ART}/widget/-/widget-1.0.0.tgz`, integrity: reg.integrity("widget", "1.0.0") },
  }));
  assert.deepEqual(r.deps.map((d) => [d.name, d.mirror]), [["widget", true]]);
  assert.deepEqual(r.skipped.map((s) => s.name).sort(), ["semint", "troca"]);
});

test("yarn.lock (v1) de mirror: o nome vem da URL; bun.lock com registry próprio também é analisável", () => {
  const y = parseLockfile(write(`# yarn lockfile v1\n\n\n"ui@npm:@acme/ui@^2":\n  version "2.0.0"\n  resolved "${ART}/@acme/ui/-/ui-2.0.0.tgz#abc"\n  integrity ${reg.integrity("@acme/ui", "2.0.0")}\n`, "yarn.lock"));
  assert.deepEqual(y.deps.map((d) => [d.name, d.version, d.mirror]), [["@acme/ui", "2.0.0", true]]);
  const b = parseLockfile(write(`{ "lockfileVersion": 1, "workspaces": { "": { "dependencies": { "widget": "^1" } } },
    "packages": { "widget": ["widget@1.0.0", "${ART}/", {}, "${reg.integrity("widget", "1.0.0")}"] } }`, "bun.lock"));
  assert.deepEqual(b.deps.map((d) => [d.name, d.mirror]), [["widget", true]]);
  assert.equal(b.skipped.length, 0);
});

test("scan com mirror: analisa pelo npm, sem lock-url-mismatch; integridade diferente da publicada alerta", async () => {
  const r = await scanLockfile(npmLock({
    "node_modules/widget": { version: "1.0.0", resolved: `${ART}/widget/-/widget-1.0.0.tgz`, integrity: reg.integrity("widget", "1.0.0") },
    "node_modules/@acme/ui": { version: "2.0.0", resolved: `${ART}/@acme/ui/-/ui-2.0.0.tgz`, integrity: OTHER_SRI },
  }), opts);
  const by = Object.fromEntries(r.entries.map((e) => [e.dep.name, e]));
  assert.equal(by.widget.error, undefined);
  assert.deepEqual(by.widget.report.signals.map((s) => s.id), []);
  assert.ok(by["@acme/ui"].report.signals.some((s) => s.id === "lock-mismatch"), "o mirror não pode entregar outro pacote");
  assert.ok(!by["@acme/ui"].report.signals.some((s) => s.id === "lock-url-mismatch"));
});

test("pacote privado do mirror (fora do npm) vai para os não analisados, sem erro; nada analisado não mostra ✅", async () => {
  const r = await scanLockfile(npmLock({
    "node_modules/acme-interno": { version: "3.1.0", resolved: `${ART}/acme-interno/-/acme-interno-3.1.0.tgz`, integrity: OTHER_SRI },
  }), opts);
  assert.equal(r.entries.length, 0);
  assert.deepEqual(r.skipped.map((s) => s.name), ["acme-interno"]);
  assert.match(r.skipped[0].reason, /privado|private/);
  const md = renderMarkdown(r, 1);
  assert.doesNotMatch(md, /✅/);
  assert.match(md, /⚠️/);
});

test("package-lock sem `resolved` (npm com omit-lockfile-registry-resolved): analisado pelo npm; privado vai para os não analisados", async () => {
  const r = await scanLockfile(npmLock({
    "node_modules/widget": { version: "1.0.0" },
    "node_modules/acme-interno": { version: "3.1.0" },
  }), opts);
  assert.deepEqual(r.entries.map((e) => [e.dep.name, e.error, e.report.level]), [["widget", undefined, "BAIXO"]]);
  assert.deepEqual(r.skipped.map((s) => s.name), ["acme-interno"]);
});
