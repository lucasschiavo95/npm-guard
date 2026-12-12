import test from "node:test";
import assert from "node:assert/strict";
import { gunzipSync, gzipSync } from "node:zlib";
import { extractJsFiles, extractFiles, filesInScripts, verifyIntegrity } from "../dist/tarball.js";
import { makeTgz, integrityOf } from "./_helpers.mjs";

test("extrai só .js/.cjs/.mjs e remove o prefixo package/", () => {
  const tgz = makeTgz({ "index.js": "a", "lib/x.mjs": "b", "min.cjs": "c", "README.md": "d", "data.json": "{}", "types.d.ts": "e" });
  const files = extractJsFiles(tgz).map((f) => f.path).sort();
  assert.deepEqual(files, ["index.js", "lib/x.mjs", "min.cjs"]);
});

test("preserva o conteúdo dos arquivos", () => {
  const [f] = extractJsFiles(makeTgz({ "index.js": "module.exports = 42;\n" }));
  assert.equal(f.content, "module.exports = 42;\n");
});

test("arquivo acima de 5 MB vai só para a análise por texto e é informado em `skipped`", () => {
  const big = "x".repeat(5 * 1024 * 1024 + 10);
  const { files, skipped } = extractFiles(makeTgz({ "big.js": big, "ok.js": "1" }));
  assert.deepEqual(files.map((f) => [f.path, !!f.textOnly]), [["big.js", true], ["ok.js", false]]);
  assert.deepEqual(skipped.map((s) => s.path), ["big.js"]);
  assert.match(skipped[0].hash, /^[0-9a-f]{64}$/);
});

test("arquivo acima de 50 MB não é lido nem como texto", () => {
  const { files, skipped } = extractFiles(makeTgz({ "huge.js": "x".repeat(50 * 1024 * 1024 + 10), "ok.js": "1" }));
  assert.deepEqual(files.map((f) => f.path), ["ok.js"]);
  assert.deepEqual(skipped.map((s) => s.path), ["huge.js"]);
});

test("arquivos citados no script de instalação são lidos mesmo sem extensão .js", () => {
  const tgz = makeTgz({ "setup.dat": "require('child_process')", "other.dat": "x", "index.js": "1" });
  const { files } = extractFiles(tgz, filesInScripts(["node setup.dat"]));
  assert.deepEqual(files.map((f) => f.path).sort(), ["index.js", "setup.dat"]);
});

test("filesInScripts extrai palavras candidatas a arquivo, inclusive sem extensão", () => {
  const got = filesInScripts(["node ./scripts/setup.dat && sh run.sh && node payload --flag"]);
  for (const f of ["scripts/setup.dat", "run.sh", "payload"]) assert.ok(got.has(f), f);
  assert.ok(!got.has("--flag"));
});

test("arquivo sem extensão citado no script é lido; palavra que não existe no tarball é ignorada", () => {
  const { files } = extractFiles(makeTgz({ payload: "x", "index.js": "1" }), filesInScripts(["node payload && echo ok"]));
  assert.deepEqual(files.map((f) => f.path).sort(), ["index.js", "payload"]);
});

test("tarball vazio não quebra", () => {
  assert.deepEqual(extractJsFiles(makeTgz({})), []);
});

test("verifyIntegrity: confere, diverge e ausente", () => {
  const buf = Buffer.from("conteudo");
  assert.equal(verifyIntegrity(buf, integrityOf(buf)), true);
  assert.equal(verifyIntegrity(buf, integrityOf(Buffer.from("outro"))), false);
  assert.equal(verifyIntegrity(buf, undefined), null);
  assert.equal(verifyIntegrity(buf, "sha1-abc"), null);
});

test("pasta raiz do tarball que não é package/ (os @types/* usam o nome do pacote)", () => {
  // makeTgz põe tudo em package/: troca o nome no cabeçalho por "ms/setup.dat" e recalcula o checksum.
  const tar = gunzipSync(makeTgz({ "setup.dat": "1" }));
  const hdr = tar.subarray(0, 512);
  hdr.fill(0, 0, 100);
  hdr.write("ms/setup.dat", 0);
  hdr.write("        ", 148);
  let sum = 0;
  for (const b of hdr) sum += b;
  hdr.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  const { files } = extractFiles(gzipSync(tar), new Set(["setup.dat"]));
  assert.deepEqual(files.map((f) => f.path), ["setup.dat"]);
});
