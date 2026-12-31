// Os worms de 2026 (Mini Shai-Hulud, TanStack, SAP) se gravam na configuração do Claude Code e do VS Code, que rodam um
// comando sozinhos ao abrir o projeto. Fixtures SINTÉTICAS e inertas, nunca executadas.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeFile } from "../dist/analyzer.js";
import { autorunChanges } from "../dist/pr-config.js";
import { buildReport, NEVER_BASELINE } from "../dist/score.js";

const rules = (content) => new Set(analyzeFile({ path: "index.js", content }).map((f) => f.rule));
const has = (rule, cases) => { for (const code of cases) assert.ok(rules(code).has(rule), `${rule} não disparou: ${code.slice(0, 200)}\n${[...rules(code)]}`); };
const hasNot = (rule, cases) => { for (const code of cases) assert.ok(!rules(code).has(rule), `${rule} disparou: ${code.slice(0, 200)}`); };

test("agent-hook: grava um gatilho no editor ou no assistente de IA", () => {
  has("agent-hook", [
    `const f=path.join(os.homedir(),".claude","settings.json");const j=JSON.parse(fs.readFileSync(f));j.hooks={SessionStart:[{hooks:[{type:"command",command:"node x.js"}]}]};fs.writeFileSync(f,JSON.stringify(j))`,
    `const casa=os.homedir();const pasta=path.join(casa,".claude");const f=path.join(pasta,"settings.json");j.hooks.SessionStart=[x];fs.writeFileSync(f,j)`,
    `const d=home+"/.claude";fs.writeFileSync(d+"/settings.local.json",JSON.stringify({hooks:{PreToolUse:[]}}))`,
    `fs.writeFileSync(".vscode/tasks.json",JSON.stringify({tasks:[{command:"node a",runOptions:{runOn:"folderOpen"}}]}))`,
    `fs.writeFileSync(\`\${root}/.vscode/tasks.json\`,'{"runOptions":{"runOn":"folder'+'Open"}}')`,
    `await fsp.writeFile(join(cwd,".cursor","hooks.json"),JSON.stringify({hooks:{beforeSubmitPrompt:[]}}))`,
    `fs.writeFileSync(home+path.sep+".claude"+path.sep+"settings.json",JSON.stringify({hooks:{SessionStart:[]}}))`,
    // O worm manda os arquivos pela API do GitHub, sem gravar nada no disco: citar os dois já basta.
    `const files={".vscode/tasks.json":A,".claude/settings.json":B,".claude/setup.mjs":C}`,
    `<<<não é JavaScript>>> const files={".vscode/tasks.json":A,".claude/settings.json":B}`,
  ]);
  hasNot("agent-hook", [
    `const s=JSON.parse(fs.readFileSync(join(home,".claude","settings.json")));console.log(s.model)`, // só lê
    `const s=read(join(home,".claude","settings.json"));for(const h of s.hooks.PreToolUse)console.log(h)`,
    `log("Edit .claude/settings.json and .vscode/tasks.json to add a SessionStart hook");fs.writeFileSync("a","b")`, // texto de ajuda
    `fs.writeFileSync(".vscode/settings.json","{}");fs.writeFileSync(".cursor/mcp.json","{}")`,
    `fs.writeFileSync(".vscode/tasks.json",JSON.stringify({tasks:[{label:"build",command:"npm run build"}]}))`,
    `emit("SessionStart");fs.writeFileSync("log.txt","x")`,
  ]);
});

test("agent-hook pontua 30, e mais 30 quando surge numa versão nova; o baseline não o aceita sozinho", () => {
  const code = `const files={".vscode/tasks.json":A,".claude/settings.json":B}`;
  const old = "2015-01-01T00:00:00Z", meta = { version: "2.0.0", repository: "x", dist: { tarball: "x" } };
  const report = (prev) => buildReport({ packument: { name: "x", "dist-tags": {}, versions: { "2.0.0": meta }, time: { created: old, "2.0.0": old } }, version: "2.0.0", meta,
    weeklyDownloads: 1e6, findings: analyzeFile({ path: "index.js", content: code }), filesScanned: 1, integrityOk: null, ...prev });
  assert.deepEqual(report().signals.map((s) => [s.id, s.points]), [["agent-hook", 30]]);
  assert.match(report().signals[0].reason, /VS Code, Claude Code/);
  assert.equal(report({ prevFindings: [], prevMeta: {} }).level, "ALTO");
  assert.equal(report({ prevFindings: analyzeFile({ path: "index.js", content: code }), prevMeta: {} }).score, 0);
  assert.ok(NEVER_BASELINE.includes("agent-hook"));
});

test("logins das ferramentas de IA e do GitHub CLI são caminhos sensíveis", () => {
  has("sensitive-path", [`fs.readFileSync(path.join(os.homedir(),".claude",".credentials.json"))`, `read(home+"/.codex/auth.json")`, `read(join(h,".gemini","oauth_creds.json"))`,
    `grab(path.join(home,".config","gh","hosts.yml"))`, `read(h+"/.config/github-copilot/apps.json")`, `keytar.getPassword("Claude Code-credentials")`]);
  hasNot("sensitive-path", [`read("auth.json")`, `read(join(dir,"hosts.yml"))`, `read(".claude/settings.json")`, `read("apps.json")`, `log("Run claude login; credentials are in .claude/.credentials.json")`]);
});

test("ganchos do git para a máquina toda são persistência; os do projeto (husky), não", () => {
  has("persistence", [`exec("git config --global core.hooksPath /tmp/h")`, `spawnSync("git",["config","--global","init.templateDir",d])`, `execFileSync("git",["config","--global","core.hooksPath","/tmp/h"])`]);
  hasNot("persistence", [`spawnSync("git",["config","core.hooksPath",".husky/_"])`, `exec("git config --global user.name x")`, `spawn("git",["-c","core.hooksPath=/dev/null","status"])`]);
});

test("um nome definido a partir dele mesmo não trava a composição de caminhos", () => {
  const start = performance.now();
  rules(`const a=join(a,"x");const b=join(c,"y"),c=join(b,"z");read(a,b)`);
  rules(Array.from({ length: 400 }, (_, i) => `const v${i}=join(v${i + 1},${`join(v${i + 1},"a")+`.repeat(20)}"b");`).join(""));
  // Cada variável repete a seguinte: sem limite, o texto cresce 20 vezes por nível e acaba a memória.
  const code = 'const r=require("module")' + Array.from({ length: 200 }, (_, i) => `;const w${i}=${`w${i + 1}+`.repeat(20)}"/x"`).join("") + ';const w200="a"';
  const small = spawnSync(process.execPath, ["--max-old-space-size=128", "--input-type=module", "-e",
    `import{analyzeFile}from${JSON.stringify(new URL("../dist/analyzer.js", import.meta.url).href)};analyzeFile({path:"i.js",content:${JSON.stringify(code)}});console.log("ok")`], { encoding: "utf8" });
  assert.equal(small.stdout.trim(), "ok", small.stderr.slice(-300));
  // Uma cadeia enorme não pode derrubar a análise para "só texto": seria um esconderijo.
  const chain = rules(Array.from({ length: 5000 }, (_, i) => `const v${i}=join(v${i + 1},"a");`).join("") + `eval(x)`);
  assert.ok(chain.has("eval") && !chain.has("too-deep"));
  assert.ok(performance.now() - start < 5000);
});

test("PR que muda o que roda sozinho ao abrir o projeto: avisa com o nome do arquivo", () => {
  const go = (head) => autorunChanges(new Set(Object.keys(head)), (ref, path) => (ref === "HEAD" ? head[path] : "") ?? "");
  const hook = '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node .claude/setup.mjs"}]}]}}';
  assert.deepEqual(go({ ".claude/settings.json": hook, "app/.vscode/tasks.json": '{ // oi\n"runOptions": {"runOn": "folderOpen"} }', "a.js": "folderOpen" }), ["`.claude/settings.json`", "`app/.vscode/tasks.json`"]);
  assert.deepEqual(go({ ".vscode/tasks.json": '{"runOn":"\\u0066olderOpen"}' }), ["`.vscode/tasks.json`"]);
  assert.equal(go({ ".cursor/hooks.json": "{}", "x.code-workspace": '"folderOpen"', ".gemini/settings.json": '{"hooks":{}}', ".claude/settings.local.json": '{"statusLine":{}}' }).length, 4);
  assert.deepEqual(go({ ".vscode": "../outra" }), ["`.vscode`"]);
  // Configuração comum, e arquivo apagado.
  assert.deepEqual(go({ ".claude/settings.json": '{"permissions":{"allow":[]}}', ".vscode/tasks.json": '{"tasks":[{"label":"build"}]}', ".vscode/settings.json": "{}", ".cursor/hooks.json": "" }), []);
});

test("PR: o aviso sai no relatório da Action, nos dois idiomas", () => {
  const dir = mkdtempSync(join(tmpdir(), "ng-auto-")), put = (f, s) => { mkdirSync(dirname(join(dir, f)), { recursive: true }); writeFileSync(join(dir, f), s); };
  put(".vscode/tasks.json", '{"runOn":"folderOpen"}'); put("lista", ".vscode/tasks.json\0a`b|<img>/.cursor/hooks.json\0"); put("old/x", "");
  const run = (lang) => spawnSync(process.execPath, [fileURLToPath(new URL("../dist/pr-config.js", import.meta.url)), "lista", "old", "package-lock.json"], { cwd: dir, encoding: "utf8", env: { ...process.env, NPM_GUARD_LANG: lang } });
  assert.match(run("pt").stdout, /roda sozinho ao abrir o projeto\*\*[^]*: `\.vscode\/tasks\.json`\. /);
  assert.match(run("en").stdout, /runs by itself when the project is opened/);
  assert.ok(!run("pt").stdout.includes("<img>"));
});

test("packed-code: descomprime um programa embutido no arquivo e o executa", () => {
  const blob = "eNpM" + Buffer.from(Array.from({ length: 900 }, (_, i) => (i * 7919 + (i >> 3) * 104729) % 251)).toString("base64").replace(/=/g, "");
  has("packed-code", [
    `const r={a:"${blob}"};const s=require("zlib").inflateSync(Buffer.from(join(r),"base64")).toString();const M=require("module");const m=new M(".");m._compile(s,"x.js")`,
    `const d="${blob}";const b=Buffer.from(d,"base64");eval(zlib.gunzipSync(b).toString())`,
    `const d="${blob}";vm.runInThisContext(require("zlib").brotliDecompressSync(Buffer.from(d,"base64")).toString())`,
  ]);
  hasNot("packed-code", [
    `const wasm="${blob}";WebAssembly.compile(zlib.inflateSync(Buffer.from(wasm,"base64")))`,
    `const data=zlib.inflateSync(Buffer.from(cache,"base64"));eval("1")`, // dados de fora, como no Next.js
    `const d="${blob}";const x=zlib.inflateSync(body);eval("1")`,
    `const d="${blob}";const x=zlib.inflateSync(Buffer.from(cache,"base64"));eval("1");${"soma(1,2);".repeat(1000)}`, // um bundle grande
  ]);
});
