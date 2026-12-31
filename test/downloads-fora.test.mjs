// A API de downloads do npm limita pedidos e pode estar bloqueada numa rede de empresa. Sem ela, pacotes famosos eram
// analisados como desconhecidos, sem aviso, e o resultado ficava uma semana no cache.
// Offline: registry falso em memória, fixtures inertes.
import test, { after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanLockfile } from "../dist/scan-lock.js";
import { renderMarkdown } from "../dist/report.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-dl-"));
const TOOL = `const cp=require("child_process");const http=require("http");eval("1");module.exports={cp,http};`;
const tool = () => ({ "1.0.0": { files: { "index.js": TOOL }, time: "2024-01-01T00:00:00.000Z" }, "1.1.0": { files: { "index.js": TOOL }, time: "2024-03-01T00:00:00.000Z" } });
const many = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`@dl/p${i}`, tool()]));
const reg = installFakeRegistry({ vite: tool(), "dl-a": tool(), "dl-b": tool(), "dl-c": tool(), "dl-d": tool(), "dl-e": tool(), "dl-f": tool(), ...many });
after(() => reg.restore());
beforeEach(() => { reg.downloadsApi.mode = "ok"; reg.downloadsApi.calls = 0; });

function lock(names) {
  const file = join(mkdtempSync(join(tmpdir(), "ng-dl-")), "package-lock.json");
  const entries = Object.assign({}, ...names.map((n) => lockEntry(n, "1.1.0", { integrity: reg.integrity(n, "1.1.0") })));
  writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries } }));
  return file;
}
const scan = (file) => scanLockfile(file, { concurrency: 2, useCache: true, prodOnly: false, osv: false });
const level = (r, name) => r.entries.find((e) => e.dep.name === name).report.level;

test("API fora: o famoso é reconhecido pela lista, o outro é marcado e o relatório avisa", async () => {
  reg.downloadsApi.mode = "sem-rede";
  const r = await scan(lock(["vite", "dl-a"]));
  assert.equal(level(r, "vite"), "BAIXO");
  assert.equal(level(r, "dl-a"), "MÉDIO");
  assert.equal(r.downloadsUnknown, 1);
  assert.match(renderMarkdown(r, 0), /consulta de downloads do npm falhou para 1 pacote/);
});

test("o resultado incompleto fica no cache só enquanto a API não responde", async () => {
  const file = lock(["dl-b"]);
  reg.downloadsApi.mode = 403;
  assert.equal(level(await scan(file), "dl-b"), "MÉDIO");
  const again = await scan(file);
  assert.equal(again.entries[0].fromCache, true);
  assert.equal(again.downloadsUnknown, 1);
  reg.downloadsApi.mode = "ok";
  const back = await scan(file);
  assert.equal(level(back, "dl-b"), "BAIXO");
  assert.equal(back.downloadsUnknown, undefined);
  reg.downloadsApi.calls = 0;
  assert.equal((await scan(file)).entries[0].fromCache, true);
  assert.equal(reg.downloadsApi.calls, 0, "com tudo no cache, nada é consultado");
});

test("API inacessível: depois de três falhas, os outros pacotes não esperam por ela", async () => {
  reg.downloadsApi.mode = "sem-rede";
  const r = await scan(lock(Object.keys(many)));
  assert.equal(r.downloadsUnknown, 12);
  assert.ok(reg.downloadsApi.calls <= 16, `${reg.downloadsApi.calls} pedidos`);
});

test("sem número no npm (404) não é falha", async () => {
  reg.downloadsApi.mode = 404;
  const r = await scan(lock(["dl-c"]));
  assert.equal(r.downloadsUnknown, undefined);
  assert.equal(level(r, "dl-c"), "MÉDIO");
});

test("limite de pedidos (429) é passageiro: não desliga a consulta dos outros", async () => {
  reg.downloadsApi.mode = 429;
  const r = await scan(lock(["dl-d", "dl-e", "dl-f"]));
  assert.equal(r.downloadsUnknown, 3);
  assert.equal(reg.downloadsApi.calls, 16, "a consulta em lote e as três individuais, com as repetições");
});
