// Malware que roda no uso normal do pacote, sem script de instalação (set–out/2026: a família do indexed-btree, os
// carregadores MALFEX). Fixtures SINTÉTICAS e inertas, nunca executadas: reproduzem só a forma, com um parecido legítimo.
import test from "node:test";
import assert from "node:assert/strict";
import { analyzeFile } from "../dist/analyzer.js";
import { analyzePackage } from "../dist/scan.js";
import { buildReport, NEVER_BASELINE } from "../dist/score.js";

const rules = (content, path = "index.js") => new Set(analyzeFile({ path, content }).map((f) => f.rule));
const has = (rule, cases) => { for (const code of cases) assert.ok(rules(code).has(rule), `${rule} não disparou: ${code.slice(0, 160)}\n${[...rules(code)]}`); };
const hasNot = (rule, cases) => { for (const code of cases) assert.ok(!rules(code).has(rule), `${rule} disparou: ${code.slice(0, 160)}`); };
const old = "2015-01-01T00:00:00Z";
const report = (code, prevCode) => {
  const run = (c) => analyzePackage("x", {}, new Map([["package.json", Buffer.from(`{"name":"x","version":"1.0.0","main":"index.js"}`)], ["index.js", Buffer.from(c)]])).findings;
  const meta = (version) => ({ version, repository: "x", scripts: {}, dist: { tarball: "x" } });
  return buildReport({ packument: { name: "x", "dist-tags": {}, versions: { "1.0.0": meta("1.0.0"), "1.0.1": meta("1.0.1") }, time: { created: old, "1.0.0": old, "1.0.1": old } },
    version: "1.0.1", meta: meta("1.0.1"), weeklyDownloads: 1e6, findings: run(code), filesScanned: 1, integrityOk: null, ...(prevCode === undefined ? {} : { prevMeta: meta("1.0.0"), prevFindings: run(prevCode) }) });
};
const ids = (r) => r.signals.map((s) => s.id);

test("hidden-process: processo solto, sem janela e sem saída", () => {
  has("hidden-process", [
    `class T{set(k,v){if(k===100){const c=spawn("node",[f,String(k)],{detached:true,stdio:"ignore",windowsHide:true});c.unref()}}}`, // no uso normal
    `z(p,[a],{'stdio':V[V6(0x1e3)],'windowsHide':!![],'shell':![],'detached':!![]})`, // obfuscator.io
    `h(process[r(424)],[e],{detached:!0,stdio:r(462),windowsHide:!0})[r(441)]()`, `h(a,[e],{'detached':!0x0,'stdio':'ignore','windowsHide':!0x0})`,
    `const on=true,quiet="ignore",o={detached:on,windowsHide:on,stdio:[quiet,quiet,quiet]};spawn(a,b,o)`,
    `exec(\`powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "\${ps}"\`)`, `exec("powershell -w hidden -enc " + x)`,
    `<<<não é JavaScript>>> spawn(a,[b],{detached:true,stdio:"ignore",windowsHide:true})`,
  ]);
  hasNot("hidden-process", [
    `spawn(cmd,args,{stdio:"inherit",windowsHide:true})`, `spawn(cmd,args,{windowsHide:true,detached:false,stdio:"ignore"})`, `spawn(cmd,args,{windowsHide:true,detached:!1,stdio:"ignore"})`,
    `spawn(process.execPath,[check],{detached:true,stdio:"ignore"}).unref()`, // o update-notifier
    `spawn("node",[path,"update"],{detached:true,windowsHide:true,stdio:"inherit"})`, // o pm2
    `spawn(node,[server],{stdio:["ignore",out,err],detached:true,windowsHide:true})`, // o nx guarda a saída num log
    `spawn(cmd,args,{windowsHide:true,detached:process.platform!=="win32",stdio:"ignore"})`, `const doc="use -w to watch hidden files"`,
    `<<<não é JavaScript>>> spawn(a,[b],{detached:true,stdio:"inherit",windowsHide:true})`,
  ]);
});

test("hidden-process: ofuscado é ALTO sozinho; ferramenta que já fazia isso não alerta na atualização", () => {
  const bad = `const _0x1a2b3c=require;_0x1a2b3c;z(p,[a],{'stdio':V(0x1e3),'windowsHide':!![],'detached':!![]})`;
  const r = report(bad);
  assert.equal(r.level, "ALTO", ids(r).join(","));
  const tool = `require("child_process").spawn(a,b,{detached:true,windowsHide:true,stdio:"ignore"}).unref()`;
  assert.deepEqual(ids(report(tool, tool)), []);
  assert.equal(report(tool, "module.exports=1").level, "ALTO"); // passou a fazer
  // Já executava comandos: um processo em segundo plano a mais não alerta (playwright, aws-cdk), a não ser que venha ofuscado.
  const runner = `require("child_process").execSync("git status")`;
  assert.deepEqual(ids(report(tool, runner)), []);
  assert.ok(ids(report(bad, runner)).includes("hidden-process"));
  assert.equal(report(bad, runner).level, "ALTO");
  assert.equal(report(tool).level, "MÉDIO");
});

test("decrypt-drop: decifra com chave escrita no código e grava em disco", () => {
  has("decrypt-drop", [
    `const KEY=crypto.createHash("sha256").update("nome-2027").digest();const b=fs.readFileSync(src);const d=crypto.createDecipheriv("aes-256-cbc",KEY,b.slice(0,16));fs.writeFileSync(dst,Buffer.concat([d.update(b.slice(16)),d.final()]))`,
    `const d=createDecipheriv("aes-128-cbc",Buffer.from("00112233445566778899aabbccddeeff","hex"),iv);createReadStream(a).pipe(d).pipe(createWriteStream(b))`,
    `const k=crypto.scryptSync("senha","sal",32);fs.writeFile(o,crypto.createDecipheriv("aes-256-gcm",k,iv).update(x),f)`,
  ]);
  hasNot("decrypt-drop", [
    `function open(key,b){const d=crypto.createDecipheriv("aes-256-cbc",key,b.slice(0,16));fs.writeFileSync(out,d.update(b))}`, // a chave vem de fora
    `const k=crypto.scryptSync(password,salt,32);fs.writeFileSync(o,crypto.createDecipheriv("aes-256-gcm",k,iv).update(x))`,
    `const k=crypto.createHash("sha256").update(process.env.APP_KEY).digest();fs.writeFileSync(o,crypto.createDecipheriv("aes-256-cbc",k,iv).update(x))`,
    `const d=crypto.createDecipheriv("aes-128-ecb",Buffer.from("00112233445566778899aabbccddeeff","hex"),null);return d.update(x)`, // um protocolo com chave pública
  ]);
});

test("decrypt-drop não é aceito pelo baseline; hidden-process, que ferramentas usam, é", () => {
  assert.ok(NEVER_BASELINE.includes("decrypt-drop"));
  assert.ok(!NEVER_BASELINE.includes("hidden-process"));
});

test("hidden-process: referências circulares e objetos enormes terminam", () => {
  const t = Date.now();
  rules(`const a=!b,b=!a;f({detached:a,windowsHide:b})`);
  rules(`const a0=!a0;f({detached:a0,windowsHide:a0})`);
  rules(`f({${Array.from({ length: 20000 }, (_, i) => `k${i}:${i}`).join(",")},detached:true,windowsHide:true,stdio:"ignore"})`);
  rules("<<<não é JavaScript>>> " + "{detached:true,".repeat(100000));
  rules(`const k0=k1.digest();${Array.from({ length: 300 }, (_, i) => `const k${i + 1}=x.update(k${i + 2}).digest();`).join("")}createDecipheriv(a,k0,b)`);
  // Um nome por variável: a checagem de nomes repetidos do acorn custaria mais de um minuto aqui.
  assert.ok(rules(Array.from({ length: 200000 }, (_, i) => `const a${i}=${i};`).join("") + `eval(x)`).has("eval"));
  assert.ok(rules(Array.from({ length: 100000 }, (_, i) => `function a${i}(){}`).join("") + `eval(x)`).has("eval"));
  assert.ok(Date.now() - t < 15000, `${Date.now() - t}ms`);
});
