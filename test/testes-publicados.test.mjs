// Comportamento novo que não é do código que o projeto usa: testes publicados junto com o pacote (o @fastify/error
// 4.2.0) e a troca de uma biblioteca de comandos pelo child_process (default-browser e run-applescript trocaram o
// execa pelo node:child_process). Offline: registry falso, fixtures inertes (nada é executado).
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanLockfile } from "../dist/scan-lock.js";
import { testOnlyFiles } from "../dist/tarball.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-testes-"));

const LIB = `module.exports = { parse: (s) => s.split("=") };`;
const RUN = `const { execFile } = require("node:child_process"); module.exports = (cb) => execFile("xdg-mime", ["query"], cb);`;
const EXECA = `const { execa } = require("execa"); module.exports = () => execa("xdg-mime", ["query"]);`;
const pj = (o) => JSON.stringify({ name: "x", version: "1.0.0", ...o });

const reg = installFakeRegistry({
  // Teste publicado com o pacote, que nada carrega: o caso do @fastify/error 4.2.0.
  comteste: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB, "test/instanceof.test.js": RUN } },
  },
  // O "teste" é carregado pela biblioteca: não é teste, é código.
  testecarregado: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js" }), "index.js": `require("./test/helper");` + LIB, "test/helper.js": RUN } },
  },
  // O "teste" roda na instalação.
  testeinstalacao: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", scripts: { postinstall: "node test/setup.js" } }), "index.js": LIB, "test/setup.js": RUN },
      scripts: { postinstall: "node test/setup.js" } },
  },
  // O "teste" é carregado por um caminho montado em tempo de execução: nenhum teste é rebaixado.
  testedinamico: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js" }), "index.js": `const p = require("path"); require(p.join(__dirname, "te" + "st", "x.js"));` + LIB, "test/x.js": RUN } },
  },
  // Benchmark do jest-runtime: pasta __benchmarks__.
  combench: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB, "__benchmarks__/test.js": RUN } },
  },
  // Trocou o execa pelo child_process: já executava comandos.
  trocouexeca: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": EXECA } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js" }), "index.js": RUN } },
  },
  // O execa estava só no bin; agora a biblioteca executa comandos: é novo no que o projeto importa.
  execanobin: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": LIB, "cli.js": EXECA } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": RUN, "cli.js": EXECA } },
  },
  // O execa estava só num teste; agora a biblioteca executa comandos.
  execanoteste: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB, "test/a.test.js": EXECA } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js" }), "index.js": RUN, "test/a.test.js": EXECA } },
  },
});
after(() => reg.restore());

function lock(deps) {
  const dir = mkdtempSync(join(tmpdir(), "ng-testes-"));
  const entries = Object.assign({}, ...deps.map(([n, v]) => lockEntry(n, v, { integrity: reg.integrity(n, v) })));
  const file = join(dir, "package-lock.json");
  writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries } }));
  return file;
}
async function update(name) {
  const r = await scanLockfile(lock([[name, "1.0.1"]]), { concurrency: 1, useCache: false, prodOnly: false, osv: false, baseLock: lock([[name, "1.0.0"]]) });
  const rep = r.entries[0].report;
  return { level: rep.level, score: rep.score, ids: rep.signals.map((s) => s.id).sort() };
}

test("teste publicado com o pacote que nada carrega: não é comportamento novo da biblioteca (o @fastify/error 4.2.0)", async () => {
  const r = await update("comteste");
  assert.deepEqual(r.ids, ["child_process", "new-test-behavior"]);
  assert.notEqual(r.level, "ALTO");
});

test("benchmark em __benchmarks__ (o jest-runtime 30.5): também é só teste", async () => {
  const r = await update("combench");
  assert.deepEqual(r.ids, ["child_process", "new-test-behavior"]);
});

test("biblioteca que carrega arquivos por caminho montado em tempo de execução: nenhum teste é rebaixado, continua ALTO", async () => {
  const r = await update("testedinamico");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("arquivo em test/ carregado pela biblioteca: continua ALTO", async () => {
  const r = await update("testecarregado");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("arquivo em test/ que roda na instalação: continua ALTO", async () => {
  const r = await update("testeinstalacao");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("trocar o execa pelo child_process não é passar a executar comandos (default-browser, run-applescript)", async () => {
  const r = await update("trocouexeca");
  assert.deepEqual(r.ids, ["child_process"]);
  assert.equal(r.level, "BAIXO");
});

test("execa só no bin ou só num teste, e a biblioteca passa a executar comandos: é comportamento novo", async () => {
  for (const name of ["execanobin", "execanoteste"]) {
    const r = await update(name);
    assert.ok(r.ids.includes("new-child_process"), `${name}: ${r.ids.join()}`);
    assert.equal(r.level, "ALTO", name);
  }
});

test("testOnlyFiles: pastas e nomes de teste, o que é carregado e a instalação", () => {
  const files = (o) => new Map(Object.entries(o).map(([k, v]) => [k, Buffer.from(v)]));
  const all = files({
    "package.json": pj({ main: "lib/index.js", bin: "bin/cli.js" }),
    "lib/index.js": `require("./fixtures/data")`, "lib/fixtures/data.js": "1", "bin/cli.js": `require("../examples/demo")`,
    "examples/demo.js": "1", "examples/other.js": "1", "test/a.js": "1", "__tests__/b.js": "1", "src/x.test.mjs": "1",
    "src/y.spec.ts": "1", "bench/run.js": "1", "benchmarks/c.js": "1", "lib/latest.js": "1", "lib/contest.js": "1",
  });
  assert.deepEqual([...testOnlyFiles(all, new Set(["bench/run.js"]))].sort(),
    ["__tests__/b.js", "benchmarks/c.js", "examples/other.js", "src/x.test.mjs", "src/y.spec.ts", "test/a.js"]);
  const implicit = files({ "package.json": pj({}), "index.js": `require("./test/h")`, "test/h.js": "1", "test/t.js": "1" });
  assert.deepEqual([...testOnlyFiles(implicit, new Set())], ["test/t.js"], "sem main nem exports, a biblioteca é o index.js");
  assert.deepEqual([...testOnlyFiles(files({ "package.json": "{ inválido", "test/a.js": "1" }), new Set())], [], "package.json ilegível: nada é rebaixado");
  for (const code of ["require(name)", "import(`./${x}.js`)", "require('./a' + b)", "new Worker(new URL('./w.js', import.meta.url))", "fork(file)", "Module._load(x)", "const r = createRequire(import.meta.url)"]) {
    const dyn = files({ "package.json": pj({ main: "index.js" }), "index.js": code, "test/a.js": "1" });
    assert.deepEqual([...testOnlyFiles(dyn, new Set())], [], `carregamento dinâmico: ${code}`);
  }
  const literal = files({ "package.json": pj({ main: "index.js" }), "index.js": `require("./lib"); import("./x.js"); require('fs')`, "lib.js": "1", "x.js": "1", "test/a.js": "1" });
  assert.deepEqual([...testOnlyFiles(literal, new Set())], ["test/a.js"], "require e import com texto fixo não são dinâmicos");
});
