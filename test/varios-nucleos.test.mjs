// Pacotes grandes são divididos entre os núcleos: o resultado tem de ser o mesmo, na mesma ordem, mesmo se um worker cair.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { analyzeAll, analyzeFile } from "../dist/analyzer.js";

const url = (f) => JSON.stringify(new URL(`../dist/${f}`, import.meta.url).href);
/** 300 arquivos (~3 MB), cada um com um achado numa linha diferente. */
const make = `const files=Array.from({length:300},(_,i)=>({path:"f"+i+".js",content:"\\n".repeat(i%7)+"eval(x"+i+");"+"soma(1,2);".repeat(i===5?90000:700)}));`;
const run = (extra, { args = [], env = {} } = {}) => {
  const r = spawnSync(process.execPath, [...args, "--input-type=module", "-e",
    `import { Worker } from "node:worker_threads";import os from "node:os";const { analyzeAllFast }=await import(${url("analyzer-pool.js")});${make}${extra}`],
    { encoding: "utf8", timeout: 60_000, env: { ...process.env, NPM_GUARD_LANG: "pt", ...env } });
  assert.equal(r.status, 0, r.stderr.slice(-800));
  return r.stdout.trim();
};
const print = `const out=await analyzeAllFast(files);console.log(JSON.stringify(out.map(f=>[f.rule,f.file,f.line])));`;
const files = new Function(`${make}return files`)();
const expected = JSON.stringify(files.flatMap((f) => analyzeFile(f)).map((f) => [f.rule, f.file, f.line]));

test("dividido entre os núcleos dá os mesmos achados, na mesma ordem, e o programa termina sozinho", () => {
  assert.equal(JSON.parse(expected).length, 300);
  assert.equal(run(print), expected);
  // Dois pacotes ao mesmo tempo, como no scan, e o mesmo pacote de novo (do cache).
  assert.equal(run(`const [a,b]=await Promise.all([analyzeAllFast(files),analyzeAllFast(files.map(f=>({...f,path:"b/"+f.path})))]);const c=await analyzeAllFast(files);console.log(a.length,b.length,c.length,b[299].file,JSON.stringify(a)===JSON.stringify(c))`), "300 300 300 b/f299.js true");
});

test("worker que cai no meio, ou que não pode ser aberto: a análise segue neste processo", () => {
  assert.equal(run(`let n=0;const send=Worker.prototype.postMessage;Worker.prototype.postMessage=function(m){if(n++===2)this.terminate();else send.call(this,m)};${print}`), expected);
  assert.equal(run(`Worker.prototype.postMessage=function(){this.terminate()};${print}`), expected);
  const major = Number(process.versions.node.split(".")[0]);
  if (major >= 24) assert.equal(run(print, { args: ["--permission", "--allow-fs-read=*"] }), expected);
});

test("os achados dos workers saem no idioma escolhido", () => {
  const code = `const files=Array.from({length:40},(_,i)=>({path:i+".js",content:"process.env[a"+i+"];"+"soma(1,2);".repeat(6000)}));`;
  const out = (l) => run(`const { setLang }=await import(${url("i18n.js")});setLang("${l}");const o=await analyzeAllFast(files2());console.log(o[0].detail);function files2(){${code}return files}`);
  assert.match(out("pt"), /dinâmico/);
  assert.match(out("en"), /dynamic/);
});

test("a linha do achado conta \\r\\n, \\r e os separadores do Unicode como o JavaScript conta", () => {
  for (const [sep, line] of [["\n\n", 3], ["\r\n\r\n", 3], ["\r\r", 3], ["\u2028\u2029", 3], ["", 1]])
    assert.equal(analyzeFile({ path: "a.js", content: `a()${sep};eval(x)` }).find((f) => f.rule === "eval").line, line, JSON.stringify(sep));
  assert.deepEqual(analyzeAll([]), []);
});
