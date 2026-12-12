// Teste diferencial do leitor de tar contra o node-tar, o tar que o npm usa para instalar: o que o npm grava no
// disco tem de ser o que o npm-guard analisa. Rode depois de mexer em src/tarball.ts:
//
//   npm run build && npm install --no-save tar@7 && node scripts/compare-tar.mjs [pacote...]
//
// Compara os .js de cada pacote dado (baixados do registry) e de milhares de variações de um tarball real com
// bytes do cabeçalho corrompidos ao acaso. Não faz parte do `npm test` porque precisa do pacote `tar`.
import { gunzipSync, gzipSync } from "node:zlib";
import { extractFiles } from "../dist/tarball.js";

let tar;
try {
  tar = await import("tar");
} catch {
  console.error("Instale o node-tar só para este teste: npm install --no-save tar@7");
  process.exit(2);
}

/** Arquivos .js como o npm os instala: tipos de arquivo comum, sem a pasta raiz (strip: 1). */
function npmView(raw) {
  const out = [];
  const parser = new tar.Parser({ onwarn: () => {} });
  parser.on("entry", (e) => {
    const parts = e.path.split("/");
    const rel = parts.slice(1).join("/");
    if (!["File", "OldFile", "ContiguousFile"].includes(e.type) || parts.length < 2 || e.path.endsWith("/") || !/\.(c|m)?js$/i.test(rel)) return e.resume();
    const chunks = [];
    e.on("data", (d) => chunks.push(d));
    e.on("end", () => out.push(`${rel}:${Buffer.concat(chunks).toString("utf8")}`));
  });
  try { parser.end(raw); } catch { /* tar inválido: fica o que foi lido */ }
  // Repetidos: no disco fica o último.
  return [...new Map(out.map((x) => [x.split(":")[0], x])).values()].sort();
}
function ourView(tgz) {
  try {
    return extractFiles(tgz).files.filter((f) => /\.(c|m)?js$/i.test(f.path)).map((f) => `${f.path}:${f.content}`).sort();
  } catch (e) {
    return [`ERRO ${e.message}`];
  }
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const tarballOf = async (name) => {
  const meta = await (await fetch(`https://registry.npmjs.org/${name.replace(/\//g, "%2f")}/latest`)).json();
  return Buffer.from(await (await fetch(meta.dist.tarball)).arrayBuffer());
};

let failures = 0;
for (const name of process.argv.slice(2)) {
  const tgz = await tarballOf(name);
  if (!same(ourView(tgz), npmView(gunzipSync(tgz)))) { failures++; console.log(`DIFERENTE: ${name}`); }
}

// Variações: corrompe campos do cabeçalho (tipo, tamanho, checksum, nome, formato, prefixo, linkpath).
const base = gunzipSync(await tarballOf("ms"));
const headers = [];
for (let o = 0; o + 512 <= base.length; o += 512) if (base.toString("latin1", o + 257, o + 262) === "ustar") headers.push(o);
let seed = 12345;
const rnd = (n) => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n);
const N = 20_000;
let diffs = 0;
for (let i = 0; i < N; i++) {
  const b = Buffer.from(base);
  for (let j = 1 + rnd(4); j > 0; j--) {
    const o = headers[rnd(headers.length)];
    b[o + [156, 124, 125, 130, 134, 148, 150, 0, 257, 345, 475, 157][rnd(12)]] = [0, 0x30, 0x37, 0x78, 0x67, 0x4c, 0x80, 0xff, 0x20, rnd(256)][rnd(10)];
    if (rnd(2)) { // checksum recalculado, para o cabeçalho corrompido continuar "válido"
      let sum = 256;
      for (let x = 0; x < 512; x++) if (x < 148 || x >= 156) sum += b[o + x];
      b.write(sum.toString(8).padStart(6, "0") + "\0 ", o + 148, "latin1");
    }
  }
  if (!same(ourView(gzipSync(b)), npmView(b))) { diffs++; if (diffs <= 5) console.log(`DIFERENTE: variação ${i}`); }
}
console.log(`${process.argv.length - 2} pacote(s) e ${N} variações; diferenças: ${failures + diffs}`);
process.exit(failures + diffs ? 1 : 0);
