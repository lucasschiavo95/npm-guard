import test from "node:test";
import assert from "node:assert/strict";
import { distance, findLookalike, POPULAR } from "../dist/typosquat.js";

for (const [fake, real] of [["expresss", "express"], ["lodahs", "lodash"], ["reakt", "react"], ["axois", "axios"], ["momnet", "moment"], ["cross-env", null]]) {
  test(`${fake} → ${real ?? "nenhum"}`, () => {
    assert.equal(findLookalike(fake), real);
  });
}
test("nome popular exato não é typosquat", () => assert.equal(findLookalike("lodash"), null));
test("pacote com escopo compara só o nome", () => assert.equal(findLookalike("@meu-time/lodahs"), "lodash"));
test("nome sem relação com nenhum popular", () => assert.equal(findLookalike("meu-projeto-interno"), null));

test("pacote com escopo não dispara a regra de 2 edições (@ioredis/commands vs commander)", () => {
  assert.equal(findLookalike("@ioredis/commands"), null);
});

test("pacotes legítimos conhecidos não são typosquat", () => {
  for (const n of ["color", "colord", "preact", "tslint"]) assert.equal(findLookalike(n), null, n);
});

// Typosquats que existiram de verdade (todos já removidos do npm) e o pacote que imitavam.
for (const [fake, real] of [
  ["crossenv", "cross-env"], // 2017: roubava variáveis de ambiente no postinstall
  ["loadsh", "lodash"], ["electorn", "electron"], ["discordi.js", "discord.js"],
  ["@type/node", "@types/node"], ["@typescript_eslint/parser", "@typescript-eslint/parser"],
]) {
  test(`typosquat real: ${fake} → ${real}`, () => assert.equal(findLookalike(fake), real));
}

test("nome parecido dentro do MESMO escopo não é typosquat (quem publica é a própria organização)", () => {
  assert.equal(findLookalike("@types/nodes"), null);
});

// Medir cobertura deixa tudo mais lento: o tempo só é conferido nas execuções normais (os jobs de compatibilidade).
// Compara com a conta completa na mesma máquina, e não com um tempo fixo: um limite de 2 s reprovava num runner
// macOS mais lento sem nada ter piorado. Com a parada antecipada, a busca é umas 20 vezes mais rápida.
test("lista grande continua rápida: a busca para cedo em vez de comparar tudo", { skip: process.env.NPM_GUARD_COVERAGE ? "medindo cobertura" : false }, () => {
  const names = Array.from({ length: 100 }, (_, i) => `pacote-interno-${i}`);
  const time = (fn) => {
    const t0 = performance.now();
    for (const n of names) fn(n);
    return performance.now() - t0;
  };
  const full = time((n) => { for (const p of POPULAR) distance(n, p); });
  const search = Math.min(...[1, 2, 3].map(() => time(findLookalike)));
  assert.ok(search < full / 4, `busca ${search.toFixed(0)} ms, conta completa ${full.toFixed(0)} ms`);
});

test("fork com número de versão no nome não é typosquat; erro de digitação continua sendo", async () => {
  const { findLookalike } = await import("../dist/typosquat.js");
  for (const n of ["http-proxy-3", "@as-integrations/express5", "react-v18"]) assert.equal(findLookalike(n), null, n);
  assert.equal(findLookalike("lodahs"), "lodash");
  assert.equal(findLookalike("expres"), "express");
});

test("pacote com escopo: letra a mais ou a menos no nome é outra palavra, não erro de digitação", () => {
  // Medido em 1.560 nomes com escopo de 6 projetos reais: estes eram os únicos acusados, todos legítimos.
  for (const n of ["@rspack/resolver", "@argos-ci/browser", "@types/nprogress", "@eslint/json", "@size-limit/file",
    "@prettier/sync", "@secretlint/resolver", "@simple-dom/parser", "@storybook/preact", "@testing-library/preact"])
    assert.equal(findLookalike(n), null, n);
  assert.equal(findLookalike("@meu-time/lodahs"), "lodash", "troca de letras continua pega");
  assert.equal(findLookalike("@x/expresz"), "express", "letra trocada continua pega");
});
