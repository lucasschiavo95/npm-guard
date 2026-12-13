// Capacidade nova só no executável de linha de comando (`bin`) de um pacote que também é biblioteca: vale menos
// (MÉDIO, não ALTO), como o `dotenv run` do dotenv 18. Offline: registry falso, fixtures inertes (nada é executado).
import test, { after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanLockfile } from "../dist/scan-lock.js";
import { binOnlyFiles } from "../dist/tarball.js";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";

process.env.NPM_GUARD_CACHE_DIR = mkdtempSync(join(tmpdir(), "ng-cache-bin-"));

const LIB = `module.exports = { parse: (s) => s.split("=") };`;
const CLI = `const { spawn } = require("child_process"); spawn(process.argv[2], process.argv.slice(3), { stdio: "inherit" });`;
const pj = (o) => JSON.stringify({ name: "x", version: "1.0.0", ...o });

const reg = installFakeRegistry({
  // Biblioteca que ganha um bin que executa comandos: o caso do dotenv 17 → 18.
  dotlike: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", bin: { dotlike: "cli.cjs" } }), "index.js": LIB, "cli.cjs": CLI } },
  },
  // Só de linha de comando (sem main, sem index.js): o bin é o pacote, nada é rebaixado.
  clionly: {
    "1.0.0": { files: { "package.json": pj({ bin: "cli.js" }), "cli.js": "console.log(1)" } },
    "1.0.1": { files: { "package.json": pj({ bin: "cli.js" }), "cli.js": CLI } },
  },
  // O bin e a biblioteca usam o mesmo arquivo: o que o projeto importa também passou a executar comandos.
  shared: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": `module.exports=require("./lib/run")`, "cli.js": `require("./lib/run")`, "lib/run.js": "module.exports=1" } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": `module.exports=require("./lib/run")`, "cli.js": `require("./lib/run")`, "lib/run.js": CLI } },
  },
  // A biblioteca carrega o próprio arquivo do bin.
  libbin: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": `require("./cli.js");` + LIB, "cli.js": CLI } },
  },
  // O bin também roda na instalação.
  instbin: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js" }), "index.js": LIB } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", bin: "cli.js", scripts: { postinstall: "node cli.js" } }), "index.js": LIB, "cli.js": CLI }, scripts: { postinstall: "node cli.js" } },
  },
  // Já tinha child_process no bin; agora a biblioteca também tem.
  growing: {
    "1.0.0": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": LIB, "cli.js": CLI } },
    "1.0.1": { files: { "package.json": pj({ main: "index.js", bin: "cli.js" }), "index.js": CLI, "cli.js": CLI } },
  },
});
after(() => reg.restore());

function lock(deps) {
  const dir = mkdtempSync(join(tmpdir(), "ng-bin-"));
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

test("biblioteca que ganha um bin que executa comandos: MÉDIO, não ALTO (o caso do dotenv 18)", async () => {
  const r = await update("dotlike");
  assert.deepEqual(r.ids, ["child_process", "new-bin-behavior"]);
  assert.equal(r.score, 30);
  assert.equal(r.level, "MÉDIO");
});

test("pacote só de linha de comando: o bin é o pacote, continua ALTO", async () => {
  const r = await update("clionly");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("arquivo usado pelo bin e pela biblioteca: continua ALTO", async () => {
  const r = await update("shared");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("biblioteca que carrega o arquivo do bin: continua ALTO", async () => {
  const r = await update("libbin");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("bin que também roda na instalação: continua ALTO", async () => {
  const r = await update("instbin");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.equal(r.level, "ALTO");
});

test("o bin já executava comandos e agora a biblioteca também: é comportamento novo do que o projeto importa", async () => {
  const r = await update("growing");
  assert.ok(r.ids.includes("new-child_process"), r.ids.join());
  assert.ok(!r.ids.includes("new-bin-behavior"));
});

test("binOnlyFiles: extensão completada, exports com tipos, index.js implícito e pacote só de CLI", () => {
  const files = (o) => new Map(Object.entries(o).map(([k, v]) => [k, Buffer.from(v)]));
  const a = files({
    "package.json": pj({ exports: { ".": { types: "./x.d.ts", require: "./lib/index.cjs" } }, bin: { a: "bin/a.js" } }),
    "lib/index.cjs": `require("./util")`, "lib/util.js": "1", "bin/a.js": `require("../lib/util");require("./run")`, "bin/run.js": "1",
  });
  assert.deepEqual([...binOnlyFiles(a, new Set())].sort(), ["bin/a.js", "bin/run.js"]);
  const implicit = files({ "package.json": pj({ bin: "cli.js" }), "index.js": "1", "cli.js": "1" });
  assert.deepEqual([...binOnlyFiles(implicit, new Set())], ["cli.js"], "sem main nem exports, a biblioteca é o index.js");
  const cliOnly = files({ "package.json": pj({ bin: "cli.js" }), "cli.js": "1" });
  assert.deepEqual([...binOnlyFiles(cliOnly, new Set())], [], "sem biblioteca, nada é só do bin");
  assert.deepEqual([...binOnlyFiles(files({ "package.json": "{ inválido" }), new Set())], []);
  assert.deepEqual([...binOnlyFiles(a, new Set(["bin/run.js"]))], ["bin/a.js"], "arquivo da instalação não conta como só do bin");
});
