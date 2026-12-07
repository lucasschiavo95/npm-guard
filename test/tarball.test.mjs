import test from "node:test";
import assert from "node:assert/strict";
import { extractJsFiles, verifyIntegrity } from "../dist/tarball.js";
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

test("ignora arquivos maiores que 2 MB", () => {
  const big = "x".repeat(2 * 1024 * 1024 + 10);
  const files = extractJsFiles(makeTgz({ "big.js": big, "ok.js": "1" }));
  assert.deepEqual(files.map((f) => f.path), ["ok.js"]);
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
