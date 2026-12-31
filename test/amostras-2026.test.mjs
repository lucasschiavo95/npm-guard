// Truques vistos nas amostras de malware do npm de agosto a outubro de 2026 (acervo público da Datadog) que passavam.
// Fixtures SINTÉTICAS e inertas, nunca executadas: reproduzem só a forma. Cada caso tem um parecido legítimo.
import test from "node:test";
import assert from "node:assert/strict";
import { analyzeFile } from "../dist/analyzer.js";

const rules = (code) => new Set(analyzeFile({ path: "index.js", content: code }).map((f) => f.rule));
const has = (rule, cases) => { for (const code of cases) assert.ok(rules(code).has(rule), `${rule} não disparou: ${code.slice(0, 160)}\n${[...rules(code)]}`); };
const hasNot = (rule, cases) => { for (const code of cases) assert.ok(!rules(code).has(rule), `${rule} disparou: ${code.slice(0, 160)}`); };

test("Function.constructor é o Function: contam como eval", () => {
  has("eval", [
    `new (Function.constructor)('require', JSON.parse(b).record.cookie)(require)`, `new Function.constructor("require", s)`,
    `Function.constructor("return 1")()`, `globalThis.Function.constructor(s)`, `const F = Function.constructor; new F(s)`, `const G = Function; new (G.constructor)(s)`,
  ]);
  hasNot("eval", [`if (x.constructor === Function.constructor) y()`, `x.constructor(1)`, `const { constructor } = Function.prototype;`]);
});

test("eval-require: texto executado com o require na mão", () => {
  has("eval-require", [
    `new (Function.constructor)('require', code)(require)`, `const f = new Function("require", "module", code);`, `Function("a, require", code)`,
    `(async () => {}).constructor("require", code)`,
  ]);
  hasNot("eval-require", [`new Function("a", "b", "return a + b")`, `new Function("require('x')")`, `new Function("return require")`, `new Function("requireAll", code)`, `foo("require", code)`]);
});

const STRINGS = `["yxrLt2jQ","zxHPDa","Cd1cw29D","y2rLzMDO","mhLXjYWN","td1HmhKS"]`;
test("obfuscator.io sem os nomes _0x…, inclusive minificado", () => {
  has("obfuscation", [
    `function a0V(){const VF=${STRINGS};a0V=function(){return VF;};return a0V();}`,
    `function d(){const t=${STRINGS};return(d=function(){return t})()}`,
    `function d(){var t=${STRINGS};return(d=()=>t)()}`,
    `const j='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';`,
    `<<<não é JavaScript>>> const j='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';`,
  ]);
  hasNot("obfuscation", [
    `function names(){const t=${STRINGS};return t}`,
    `function f(){const t=${STRINGS};g=function(){return t};return g()}`,
    `function f(){const t=${STRINGS};f=function(){return other};return f()}`,
    `function f(){const t=[a,b,c,d,e,g];f=function(){return t};return f()}`, // cache de valor calculado
    `function _typeof(o){return _typeof="function"==typeof Symbol?function(o){return typeof o}:function(o){return o},_typeof(o)}`, // babel
    `const b64="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";`,
  ]);
});

test("disguised-url: endereço ao contrário, em rot13 ou os dois, inteiro ou em pedaços", () => {
  has("disguised-url", [
    `const u = "nosj/x/dilavni.live//:sptth".split("").reverse().join("")`, `rot("uggcf://rivy.vainyvq/k")`, `f("k/qvyniav.yvir//:fcggu")`,
    `const s = ["/vcn","/ccn",".lsv","ygra",".vcn","-r//",":fcg","gu"].join("")`, `const s = "x.live//:s" + "ptth"`,
    `<<<não é JavaScript>>> "nosj/x//:sptth"`,
  ]);
  hasNot("disguised-url", [`"https://exemplo.com//:s"`, `"huggcf://x"`, `"//:sptthx"`, `"a//:b"`]);
});

test("drop-and-run: o arquivo tem nome sorteado, e o que se segue é a variável (crypto-reader-info, 2026)", () => {
  const f = `const _f=path.join(os.tmpdir(),"."+Math.random().toString(36).slice(2)+".js");`, src = `const s=zlib.inflateSync(Buffer.from(raw,"base64"));`;
  has("drop-and-run", [
    `${src}${f}fs.writeFileSync(_f,s);try{require(_f)}finally{fs.unlinkSync(_f)}`,
    `${src}${f}fs.writeFile(_f,s,()=>import(_f))`,
    `${src}${f}fs.writeFileSync(_f,s);cp.spawn("node",[_f])`,
    `${src}${f}fs.writeFileSync(_f,s);cp.exec("node "+_f+" &")`,
    `${src}${f}fs.writeFileSync(_f,s);cp.exec(\`node \${_f}\`)`,
    `${src}const d=fs.mkdtempSync(x);const g=path.join(d,nome);fs.writeFileSync(g,s);cp.execFile(g)`,
  ]);
  has("cover-tracks", [`${src}${f}fs.writeFileSync(_f,s);try{require(_f)}finally{fs.unlinkSync(_f)}`]);
  hasNot("drop-and-run", [
    `${f}fs.writeFileSync(_f,codigo);require(_f)`, // sem decodificar nada: é o que o vite faz com a própria configuração
    `${src}${f}fs.writeFileSync(_f,s);require(outro)`,
    `${src}const p=path.join(raiz,"dados.json");fs.writeFileSync(p,s);require(p)`,
    `${src}function a(e){fs.writeFileSync(e,s)}function b(e){return require(e)}`, // código minificado: dois \`e\` diferentes
  ]);
  hasNot("cover-tracks", [`${src}${f}fs.writeFileSync(_f,s);require(_f);fs.unlinkSync(outro)`]);
});

test("drop-and-run: decodifica, grava e carrega o mesmo arquivo", () => {
  const drop = (write, run) => `const fs=require("fs"),path=require("path"),cp=require("child_process");const b=Buffer.from(fs.readFileSync(path.join(__dirname,"parse.ts.map"),"utf8"),"base64");${write};${run};`;
  has("drop-and-run", [
    drop(`fs.writeFileSync(path.join(root,"tmp.js"),b)`, `require(path.join(root,"tmp.js"))`),
    drop(`fs.writeFileSync(__dirname+"/tmp.js",b)`, `require("./tmp.js")`),
    drop("fs.writeFileSync(`${os.tmpdir()}/a.exe`,b)", "cp.spawn(`${os.tmpdir()}/a.exe`,[])"),
    drop(`const w=fs.createWriteStream("/tmp/x.sh")`, `cp.execFile("/tmp/x.sh")`),
  ]);
  hasNot("drop-and-run", [
    drop(`fs.writeFileSync(path.join(root,"tmp.js"),b)`, `require("./outro.js")`),
    drop(`fs.writeFileSync(path.join(root,"dados.json"),b)`, `require(path.join(root,"dados.json"))`),
    drop(`fs.writeFileSync(out,b)`, `require(mod)`),
    `const fs=require("fs");fs.writeFileSync("./gerado.js","module.exports=1");require("./gerado.js")`, // sem decodificar nada
  ]);
});
