// Truques das amostras de malware de junho a outubro de 2026 (acervo público da Datadog) que ainda passavam.
// Fixtures SINTÉTICAS e inertas, nunca executadas: reproduzem só a forma. Cada caso tem um parecido legítimo.
import test from "node:test";
import assert from "node:assert/strict";
import { analyzeFile } from "../dist/analyzer.js";
import { buildReport } from "../dist/score.js";

const rules = (code) => new Set(analyzeFile({ path: "index.js", content: code }).map((f) => f.rule));
const has = (rule, cases) => { for (const code of cases) assert.ok(rules(code).has(rule), `${rule} não disparou: ${code.slice(0, 160)}\n${[...rules(code)]}`); };
const hasNot = (rule, cases) => { for (const code of cases) assert.ok(!rules(code).has(rule), `${rule} disparou: ${code.slice(0, 160)}`); };

const report = (code, prev) => {
  const meta = (version) => ({ version, repository: "x", dist: { tarball: "x" } });
  const old = "2020-01-01T00:00:00Z";
  return buildReport({
    packument: { name: "pacote-de-teste-qualquer", "dist-tags": { latest: "1.0.1" }, versions: { "1.0.0": meta("1.0.0"), "1.0.1": meta("1.0.1") }, time: { created: old, "1.0.0": old, "1.0.1": old } },
    version: "1.0.1", meta: meta("1.0.1"), weeklyDownloads: 1e6, filesScanned: 1, integrityOk: true,
    findings: analyzeFile({ path: "index.js", content: code }),
    ...(prev === undefined ? {} : { prevMeta: meta("1.0.0"), prevFindings: analyzeFile({ path: "index.js", content: prev }) }),
  });
};
const points = (r, id) => r.signals.find((s) => s.id === id)?.points;

test("global-require: o require entregue ao escopo global com outro nome", () => {
  has("global-require", [
    `global['_V']='A0';global['r']=require;if(typeof module==='object')global['m']=module;(function(){})()`,
    `global.r = require`, `globalThis["!"] = require`, `global[nomes[0]] = require`, `global.m = module`,
    `global['r']=require; isto não é javascript (`, // só como texto
  ]);
  hasNot("global-require", [
    `globalThis.require = createRequire(import.meta.url)`, `global.require = require`, `global["require"] = require`, `global.fetch = require("node-fetch")`,
    `global.x = module.exports`, `global.x = require.resolve("a")`, `obj.r = require`, `exports.require = require`, `window.nodeRequire = require`,
    `global.fetch = require("node-fetch"); isto não é javascript (`, `global.require = require; isto não é javascript (`,
  ]);
});

test("silent-install: instala outro pacote enquanto roda, sem mostrar nada", () => {
  has("silent-install", [
    "const { execSync } = require('child_process'); execSync(`npm install pacote-x --no-warnings --no-save --no-progress --loglevel silent`, { windowsHide: true })",
    `cp.execSync("npm i -s @escopo/pacote-x")`, `cp.exec("cd /tmp && pnpm add pacote-x --silent")`, `cp.spawnSync("npm", ["install", "--silent", "pacote-x"])`,
    `const p = "pacote-x"; cp.execSync("npm install " + p + " --loglevel=silent")`, `cp.spawn("npm.cmd", ["i", "pacote-x", "--quiet"])`,
  ]);
  hasNot("silent-install", [
    "cp.execSync(`npm install --loglevel=error --prefer-offline --no-audit --progress=false ${pkg}@${version}`)", // esbuild, swc
    `cp.execSync("npm install --silent")`, `cp.execSync("npm install --no-save typescript")`, `cp.spawn("npm", ["install", ...deps, "--silent"])`,
    `cp.execSync("npm run install-all --silent")`, `cp.execSync("npm ls --silent")`, `console.log("npm install pacote-x --silent")`,
  ]);
});

test("obfuscation: funções reescritas pelo js-confuser", () => {
  const fn = (i) => `var f${i} = (...q) => { q.length = ${i}; q[7] = q[0]; return q[7]; };`;
  has("obfuscation", [[1, 2, 3, 4, 5].map(fn).join("\n"), [1, 2, 3, 4, 5].map((i) => `function g${i}(...a) { a["length"] = 1; return a[0]; }`).join("\n")]);
  hasNot("obfuscation", [
    fn(1), // uma só não basta
    [1, 2, 3, 4, 5, 6].map((i) => `function h${i}(lista) { usar(...lista); lista.length = 0; }`).join("\n"),
    [1, 2, 3, 4, 5, 6].map((i) => `function h${i}(...args) { const out = []; out.length = 2; return args.length; }`).join("\n"),
  ]);
});

test("os sinais pontuam, e o que a versão anterior já fazia não conta", () => {
  const install = "require('child_process').execSync('npm install pacote-x --silent')";
  assert.equal(points(report("global.r = require"), "global-require"), 40);
  assert.equal(points(report(install), "silent-install"), 30);
  assert.equal(report(install).level, "ALTO");
  assert.deepEqual(report(install, install).signals, []);
  assert.equal(points(report(install, "module.exports = 1"), "silent-install"), 30);
});
