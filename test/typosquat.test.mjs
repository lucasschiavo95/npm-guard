import test from "node:test";
import assert from "node:assert/strict";
import { findLookalike } from "../dist/typosquat.js";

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
