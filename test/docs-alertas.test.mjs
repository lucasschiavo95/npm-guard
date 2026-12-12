// A documentação dos alertas (docs/ALERTAS.md e docs/ALERTS.md) tem de cobrir todos os sinais, com os pontos certos:
// um sinal novo sem documentação, ou um peso mudado sem atualizar a página, faz este teste falhar.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SIGNAL_IDS, NEW_BEHAVIOR_IDS, signalPoints } from "../dist/score.js";

const DOCS = [
  ["docs/ALERTAS.md", "pontos"],
  ["docs/ALERTS.md", "points"],
];

for (const [file, word] of DOCS) {
  // No Windows, o checkout do git pode trazer as quebras de linha como \r\n.
  const text = readFileSync(new URL(`../${file}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  for (const id of SIGNAL_IDS) {
    test(`${file}: documenta ${id} com ${signalPoints(id)} ${word}`, () => {
      const at = text.indexOf("### `" + id + "`\n");
      assert.notEqual(at, -1, `falta a seção "### \`${id}\`"`);
      const points = text.slice(at).split("\n")[1];
      assert.match(points, new RegExp(`^\\*\\*${signalPoints(id)} ${word}`), `pontos de ${id}: "${points}"`);
    });
  }
  test(`${file}: lista todos os sinais de comportamento novo`, () => {
    const heading = text.split("\n").find((l) => l.startsWith("### `new-") && l.includes("`, `")) ?? "";
    for (const id of NEW_BEHAVIOR_IDS) assert.ok(heading.includes("`" + id + "`"), `falta ${id}`);
  });
}
