import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

test("--version imprime a versão do package.json", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const r = spawnSync(process.execPath, [new URL("../dist/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"), "--version"], { encoding: "utf8" });
  assert.equal(r.stdout.trim(), pkg.version);
});

test("allow --lockfile grava o .npm-guard.json ao lado do lockfile, que é onde o scan o lê", async () => {
  const { mkdtempSync, mkdirSync, existsSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const root = mkdtempSync(join(tmpdir(), "ng-allow-"));
  mkdirSync(join(root, "app"));
  const cli = new URL("../dist/cli.js", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
  const r = spawnSync(process.execPath, [cli, "allow", "lodash@4.17.21", "--lockfile", "app/package-lock.json"], { cwd: root, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(existsSync(join(root, "app", ".npm-guard.json")));
  assert.ok(!existsSync(join(root, ".npm-guard.json")));
});

test("o comando de aprovação sugerido leva --lockfile quando o lockfile não está na pasta atual", async () => {
  const { allowCommand } = await import("../dist/report.js");
  const { join } = await import("node:path");
  const cwd = process.cwd();
  assert.equal(allowCommand(join(cwd, "package-lock.json"), "a@1.0.0"), "npm-guard allow a@1.0.0");
  assert.equal(allowCommand(join(cwd, "app", "package-lock.json"), "a@1.0.0"), "npm-guard allow a@1.0.0 --lockfile app/package-lock.json");
  const { dirname, resolve } = await import("node:path");
  const outside = resolve(dirname(cwd), "outro", "package-lock.json");
  assert.equal(allowCommand(outside, "a@1.0.0"), `npm-guard allow a@1.0.0 --lockfile ${outside.split("\\").join("/")}`, "fora da pasta atual: caminho absoluto");
});
