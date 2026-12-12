// Toda dependência instalada junto com o npm-guard tem de rodar no Node que o package.json promete.
// O commander 15 chegou a entrar exigindo Node 22.12 enquanto o npm-guard dizia Node 18+: no Node 18 e no 20,
// a instalação avisava EBADENGINE e qualquer atualização dele podia quebrar a ferramenta.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (f) => JSON.parse(readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));
const pkg = read("package.json");
const lock = read("package-lock.json");

/** ">=18", ">=22.12.0", ">= 14.17", "^18 || >=20" → menor versão aceita, como [major, minor]. null se não der para ler. */
function minimum(range) {
  // Cada alternativa (separada por ||) começa pela menor versão que aceita.
  const all = range.split("||").map((alt) => alt.match(/(\d+)(?:\.(\d+))?/)).filter(Boolean).map((m) => [Number(m[1]), Number(m[2] ?? 0)]);
  if (!all.length) return null;
  return all.reduce((a, b) => (b[0] < a[0] || (b[0] === a[0] && b[1] < a[1]) ? b : a));
}
const atMost = (a, b) => a[0] < b[0] || (a[0] === b[0] && a[1] <= b[1]);

const promised = minimum(pkg.engines.node);

test(`package.json promete Node ${pkg.engines.node}`, () => assert.ok(promised));

for (const [path, info] of Object.entries(lock.packages)) {
  if (!path.startsWith("node_modules/") || info.dev || !info.engines?.node) continue;
  test(`${path.slice(13)}@${info.version} roda no Node ${pkg.engines.node}`, () => {
    const needs = minimum(info.engines.node);
    assert.ok(!needs || atMost(needs, promised), `${path.slice(13)} exige Node ${info.engines.node}`);
  });
}
