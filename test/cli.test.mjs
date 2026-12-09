import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

test("--version imprime a versão do package.json", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const r = spawnSync(process.execPath, [new URL("../dist/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"), "--version"], { encoding: "utf8" });
  assert.equal(r.stdout.trim(), pkg.version);
});
