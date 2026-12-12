import * as acorn from "acorn";
import * as walk from "acorn-walk";
import type { Finding } from "./types.js";
import type { SourceFile } from "./tarball.js";
import { t } from "./i18n.js";

const NETWORK_BASE = ["net", "http", "https", "http2", "dns", "dgram", "tls", "undici", "ws"];
/** Bibliotecas de HTTP mais usadas: um `require("axios")` faz o mesmo que um `require("https")`. */
const NETWORK_LIBS = ["axios", "node-fetch", "got", "request", "superagent", "needle", "cross-fetch", "isomorphic-fetch", "phin", "ky", "socket.io-client"];
const NETWORK_MODULES = new Set([...NETWORK_BASE, ...NETWORK_BASE.map((m) => `node:${m}`), "dns/promises", "node:dns/promises", ...NETWORK_LIBS]);
const EXEC_MODULES = new Set(["child_process", "node:child_process"]);
// Só conta como "arquivo sensível" quando a string é um CAMINHO (ou um nome de arquivo inteiro), não prosa ou URL
// que apenas contém o texto (ex.: "docs.aws.amazon.com", "Loads variables from .env file").
// ".env" ficou de fora de propósito: dotenv, vite, next e afins o referenciam legitimamente.
const SENSITIVE_PATHS: RegExp[] = [
  /(^|[\/\\~])\.(ssh|aws|kube|gnupg)([\/\\]|$)/,
  /(^|[\/\\~])\.(npmrc|git-credentials|bash_history)$/,
  /(^|[\/\\])id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/,
  /(^|[\/\\])(wallet\.dat|Login Data)$/,
];
const isSensitivePath = (s: string) => s.length < 300 && SENSITIVE_PATHS.some((r) => r.test(s));
const LONG_ENCODED = /^[A-Za-z0-9+/=]{200,}$|^[0-9a-fA-F]{200,}$/;
const OBFUSCATED_IDENT = /^_0x[0-9a-f]{3,}$/i;
const SAFE_ENV = new Set(["NODE_ENV", "DEBUG", "CI", "TERM", "NO_COLOR", "FORCE_COLOR", "PATH", "HOME", "PWD", "LANG", "TZ", "NODE_DEBUG"]);
const SECRET_ENV = /(TOKEN|SECRET|KEY|PASS|AUTH|CRED|NPM_|AWS_|GITHUB|SSH)/i;

function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** Resultado do parse: a árvore, ou por que não deu ("syntax": sintaxe que o acorn não lê, como Flow/JSX;
 *  "depth": aninhamento fundo demais para a pilha, o que também serve para esconder código do analisador). */
type Parsed = { ast: acorn.Node } | { error: "syntax" | "depth" };

const tooDeep = (e: unknown) => e instanceof RangeError || /stack/i.test((e as Error)?.message ?? "");

function parse(code: string): Parsed {
  const base = { ecmaVersion: "latest" as const, locations: true, allowReturnOutsideFunction: true, allowHashBang: true };
  let depth = false;
  for (const sourceType of ["module", "script"] as const) {
    try {
      return { ast: acorn.parse(code, { ...base, sourceType }) };
    } catch (e) {
      depth ||= tooDeep(e);
    }
  }
  return { error: depth ? "depth" : "syntax" };
}

/**
 * Quando a árvore não sai (sintaxe desconhecida ou aninhamento fundo demais), procura no TEXTO os mesmos
 * comportamentos que a análise por AST procura. Menos preciso, mas um arquivo ilegível não pode virar ponto cego:
 * sem isso, bastava pôr o código malicioso depois de mil parênteses aninhados para ele passar sem alerta.
 */
const TEXT_RULES: [rule: string, re: RegExp][] = [
  ["child_process", /\bchild_process\b/],
  ["network", /(\brequire\s*\(|\bimport\s*\(|\bgetBuiltinModule\s*\(|\bfrom)\s*['"`](node:)?(net|http|https|http2|dns|dgram|tls|undici|ws|axios|node-fetch|got|request|superagent|needle|cross-fetch|isomorphic-fetch|phin|ky|socket\.io-client)['"`]|\bfetch\s*\(|\bnew\s+(WebSocket|XMLHttpRequest|EventSource)\b/],
  ["eval", /\beval\s*\(|\bnew\s+Function\s*\(|\bnew\s+module\.constructor\b|\.constructor\.constructor\s*\(|\}\s*\)\.constructor\s*\(/],
  ["code-load", /\.(_compile|runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\b/],
  ["base64-decode", /\batob\s*\(|['"`]base64['"`]|\bcreateDecipher(iv)?\s*\(/],
];

/** Linha (1-based) de uma posição do texto. */
function lineAt(s: string, index: number): number {
  let line = 1;
  for (let i = s.indexOf("\n"); i !== -1 && i < index; i = s.indexOf("\n", i + 1)) line++;
  return line;
}

function textFindings(file: SourceFile): Finding[] {
  const out: Finding[] = [];
  const s = file.content;
  const add = (rule: string, index: number, detail: string) =>
    out.push({ rule, file: file.path, line: lineAt(s, index), detail });
  const asText = t("texto (arquivo não parseável)", "text (unparseable file)");
  const obf = s.search(/_0x[0-9a-f]{4,}/i);
  if (obf !== -1) add("obfuscation", obf, t("identificadores _0x… (arquivo não parseável)", "_0x… identifiers (unparseable file)"));
  for (const [rule, re] of TEXT_RULES) {
    const at = s.search(re);
    if (at !== -1) add(rule, at, asText);
  }
  // process.env inteiro ou com nome de segredo; process.env.NODE_ENV e afins não contam.
  for (const m of s.matchAll(/\bprocess\.env\b(?:\s*\.\s*([A-Za-z_$][\w$]*))?/g)) {
    const key = m[1];
    if (!key || SECRET_ENV.test(key)) { add("env-bulk", m.index, `process.env${key ? "." + key : ""} (${asText})`); break; }
  }
  for (const m of s.matchAll(/(["'`])((?:\\.|(?!\1)[^\\\n]){1,299})\1/g)) {
    if (isSensitivePath(m[2])) { add("sensitive-path", m.index, m[2].slice(0, 80)); break; }
  }
  return out;
}

/** Valor de uma string conhecida em tempo de análise: "x", `x` sem ${} e concatenações de ambos ("child_"+"process"). */
function staticString(node: acorn.AnyNode | null | undefined): string | null {
  if (!node) return null;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral") {
    // `child_${"process"}`: as partes fixas e as expressões de texto conhecido.
    let out = node.quasis[0].value.cooked ?? null;
    for (let i = 0; out !== null && i < node.expressions.length; i++) {
      const e = staticString(node.expressions[i]);
      const q = node.quasis[i + 1].value.cooked;
      out = e === null || q == null ? null : out + e + q;
    }
    return out;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const l = staticString(node.left);
    const r = l === null ? null : staticString(node.right);
    return l !== null && r !== null ? l + r : null;
  }
  return null;
}

/** Nome da propriedade em `a.b` ou `a["b"]`; null se for dinâmica. */
function propName(node: acorn.AnyNode): string | null {
  if (node.type !== "MemberExpression") return null;
  if (!node.computed) return node.property.type === "Identifier" ? node.property.name : null;
  return staticString(node.property);
}

/** Nome de uma chave de objeto: `{ env }`, `{ "env": x }`. */
function staticKey(key: acorn.AnyNode): string | null {
  return key.type === "Identifier" ? key.name : staticString(key);
}

const GLOBALS = new Set(["globalThis", "global", "window", "self"]);
/** `eval`, `globalThis.eval`, `(0, eval)`; e o mesmo para `Function`. */
function isGlobalRef(callee: acorn.AnyNode, name: string): boolean {
  if (callee.type === "SequenceExpression") return isGlobalRef(callee.expressions[callee.expressions.length - 1], name);
  if (callee.type === "Identifier") return callee.name === name;
  return callee.type === "MemberExpression" && callee.object.type === "Identifier" && GLOBALS.has(callee.object.name) && propName(callee) === name;
}

/** `require`, `module.require`, `process.mainModule.require`, `(0, require)`. */
function isRequireRef(callee: acorn.AnyNode): boolean {
  if (callee.type === "SequenceExpression") return isRequireRef(callee.expressions[callee.expressions.length - 1]);
  if (callee.type === "Identifier") return callee.name === "require";
  return callee.type === "MemberExpression" && propName(callee) === "require" &&
    (callee.object.type === "Identifier" || callee.object.type === "MemberExpression");
}

/** Nome de quem é chamado: `f()` → "f", `a.b.f()` → "f". */
function calleeName(callee: acorn.AnyNode): string | null {
  return callee.type === "Identifier" ? callee.name : callee.type === "MemberExpression" ? propName(callee) : null;
}

/** `process.getBuiltinModule` (Node 22.3+): carrega um módulo do Node sem passar por `require`. */
const isGetBuiltin = (n: acorn.AnyNode) => n.type === "MemberExpression" && propName(n) === "getBuiltinModule";
/** `createRequire(import.meta.url)`: devolve um `require` comum, inclusive em módulos ES. */
const isCreateRequire = (n: acorn.AnyNode) =>
  n.type === "CallExpression" && /^createRequire(FromPath)?$/.test(calleeName(n.callee) ?? "");

/** Uma referência a algo que carrega módulos: `require` e afins, ou um nome que recebeu um deles. */
function isLoader(n: acorn.AnyNode, aliases: Set<string>): boolean {
  if (n.type === "SequenceExpression") return isLoader(n.expressions[n.expressions.length - 1], aliases);
  return isRequireRef(n) || isGetBuiltin(n) || isCreateRequire(n) || (n.type === "Identifier" && aliases.has(n.name));
}

/**
 * O construtor de funções alcançado sem escrever `Function`: `(function(){}).constructor`, `[].constructor.constructor`,
 * `Object.getPrototypeOf(async function(){}).constructor` (AsyncFunction). Chamado com um texto, é um `eval`.
 */
function isFunctionCtor(n: acorn.AnyNode, aliases: Set<string>): boolean {
  if (n.type === "Identifier") return aliases.has(n.name);
  if (n.type !== "MemberExpression" || propName(n) !== "constructor") return false;
  const o = n.object;
  const fnLiteral = (x: acorn.AnyNode | undefined) => x?.type === "FunctionExpression" || x?.type === "ArrowFunctionExpression";
  return fnLiteral(o) || (o.type === "MemberExpression" && propName(o) === "constructor") ||
    (o.type === "CallExpression" && calleeName(o.callee) === "getPrototypeOf" && fnLiteral(o.arguments[0] as acorn.AnyNode));
}

/** Nomes que guardam uma referência: `const r = require`, `const load = createRequire(import.meta.url)`,
 *  `const AF = (async () => {}).constructor`… */
function aliasesOf(ast: acorn.Node, isRef: (n: acorn.AnyNode, aliases: Set<string>) => boolean): Set<string> {
  const aliases = new Set<string>();
  // Repete até estabilizar: `const a = require; const b = a;` em qualquer ordem no arquivo.
  for (let size = -1; size !== aliases.size; ) {
    size = aliases.size;
    walk.simple(ast, {
      VariableDeclarator(n) {
        const d = n as acorn.VariableDeclarator;
        if (d.id.type === "Identifier" && d.init && isRef(d.init as acorn.AnyNode, aliases)) aliases.add(d.id.name);
      },
      AssignmentExpression(n) {
        const a = n as acorn.AssignmentExpression;
        if (a.left.type === "Identifier" && isRef(a.right as acorn.AnyNode, aliases)) aliases.add(a.left.name);
      },
    });
  }
  return aliases;
}

/** O módulo pedido numa chamada a um carregador: `require(x)`, `r(x)`, `require.call(null, x)`, `require.apply(null, [x])`. */
function loadedModule(node: acorn.CallExpression, aliases: Set<string>): string | null | undefined {
  const callee = node.callee as acorn.AnyNode;
  if (isLoader(callee, aliases)) return staticString(node.arguments[0] as acorn.AnyNode);
  if (callee.type === "MemberExpression" && isLoader(callee.object, aliases)) {
    if (propName(callee) === "call") return staticString(node.arguments[1] as acorn.AnyNode);
    const list = node.arguments[1];
    if (propName(callee) === "apply" && list?.type === "ArrayExpression") return staticString(list.elements[0] as acorn.AnyNode);
  }
  return undefined;
}

/** Ligações internas do Node (`process.binding("spawn_sync")`) que fazem o mesmo que child_process e net. */
const BINDING_EXEC = new Set(["spawn_sync", "process_wrap"]);
const BINDING_NET = new Set(["tcp_wrap", "udp_wrap", "cares_wrap", "tls_wrap", "pipe_wrap"]);

export function analyzeFile(file: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const add = (rule: string, node: acorn.Node, detail?: string) =>
    findings.push({ rule, file: file.path, line: node.loc?.start.line, detail });

  const parsed = parse(file.content);
  if ("error" in parsed) {
    // Arquivo lido só porque o Node poderia carregá-lo (ex.: um .ts num `exports`): se nem é JavaScript, não roda.
    if (parsed.error === "syntax" && file.loose) return [];
    // "unparseable" sozinho não pontua (Flow e JSX em .js são legítimos); o que o texto mostra, sim.
    findings.push({ rule: parsed.error === "depth" ? "too-deep" : "unparseable", file: file.path });
    return findings.concat(textFindings(file));
  }
  const ast = parsed.ast;
  let aliases: Set<string>;
  let ctors: Set<string>;
  try {
    aliases = aliasesOf(ast, isLoader);
    ctors = aliasesOf(ast, isFunctionCtor);
  } catch (e) {
    if (!tooDeep(e)) throw e;
    return [{ rule: "too-deep", file: file.path }, ...textFindings(file)];
  }

  const checkModule = (m: string | null, node: acorn.Node) => {
    if (!m) return;
    if (EXEC_MODULES.has(m)) add("child_process", node, m);
    if (NETWORK_MODULES.has(m)) add("network", node, m);
  };

  try {
    walk.fullAncestor(ast, (n, _state, ancestorNodes) => {
      const node = n as acorn.AnyNode;
      const ancestors = ancestorNodes as acorn.AnyNode[];
      switch (node.type) {
        case "CallExpression": {
          const callee = node.callee;
          const loaded = loadedModule(node, aliases);
          if (loaded) checkModule(loaded, node);
          if (callee.type === "MemberExpression" && /^(binding|_linkedBinding)$/.test(propName(callee) ?? "")) {
            const b = staticString(node.arguments[0]);
            if (b && BINDING_EXEC.has(b)) add("child_process", node, `process.binding("${b}")`);
            if (b && BINDING_NET.has(b)) add("network", node, `process.binding("${b}")`);
          }
          if (isGlobalRef(callee, "eval")) add("eval", node);
          if (isGlobalRef(callee, "Function")) add("eval", node, "Function()");
          if (isFunctionCtor(callee, ctors)) add("eval", node, "Function() via .constructor");
          if (isGlobalRef(callee, "fetch")) add("network", node, "fetch");
          // Reflect.get(process, "env"): o objeto inteiro, sem escrever process.env
          if (callee.type === "MemberExpression" && callee.object.type === "Identifier" && callee.object.name === "Reflect" &&
              propName(callee) === "get" && node.arguments[0]?.type === "Identifier" && node.arguments[0].name === "process" &&
              staticString(node.arguments[1]) === "env") add("env-bulk", node, 'Reflect.get(process, "env")');
          // Compilar código em tempo de execução por outras portas: m._compile(src), vm.runInThisContext…
          // Carregadores legítimos (jiti, pirates, babel/register) fazem isso; vale menos que eval.
          const method = callee.type === "MemberExpression" ? propName(callee) : null;
          if (method === "_compile") add("code-load", node, "module._compile()");
          if (method && /^(runInThisContext|runInNewContext|runInContext|compileFunction)$/.test(method)) add("code-load", node, `vm.${method}()`);
          // Decifrar um payload embutido conta como decodificação (decifrar + executar = dropper).
          if (method === "createDecipher" || method === "createDecipheriv") add("base64-decode", node, method);
          const isDecode =
            isGlobalRef(callee, "atob") ||
            (callee.type === "MemberExpression" && callee.object.type === "Identifier" && callee.object.name === "Buffer" &&
              propName(callee) === "from" && staticString(node.arguments[1]) === "base64");
          if (isDecode) {
            add("base64-decode", node);
            // a decodificação está DENTRO dos argumentos de uma chamada exec/spawn: exec(Buffer.from(x,"base64")…)
            const runs = ancestors.some((a) => a.type === "CallExpression" && a !== node &&
              /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/.test(
                a.callee.type === "Identifier" ? a.callee.name : (propName(a.callee) ?? "")));
            if (runs) add("decode-exec-direct", node);
          }
          break;
        }
        case "ImportExpression": // import("child_process")
          checkModule(staticString(node.source), node);
          break;
        case "ImportDeclaration":
        case "ExportAllDeclaration":
        case "ExportNamedDeclaration": // export { exec } from "child_process"
          if (node.source) checkModule(staticString(node.source), node);
          if (node.type === "ImportDeclaration" && (node.source.value === "process" || node.source.value === "node:process") &&
              node.specifiers.some((sp) => sp.type === "ImportSpecifier" && sp.imported.type === "Identifier" && sp.imported.name === "env")) add("env-bulk", node, "import { env } from process");
          break;
        case "NewExpression":
          if (isGlobalRef(node.callee, "Function")) add("eval", node, "new Function()");
          if (isFunctionCtor(node.callee, ctors)) add("eval", node, "new Function() via .constructor");
          if (node.callee.type === "MemberExpression" && propName(node.callee) === "Script") add("code-load", node, "new vm.Script()");
          // new module.constructor(): módulo criado em memória para compilar código vindo de uma string (event-stream).
          if (node.callee.type === "MemberExpression" && node.callee.object.type === "Identifier" && node.callee.object.name === "module" &&
              propName(node.callee) === "constructor") add("eval", node, "new module.constructor()");
          if (node.callee.type === "Identifier" && ["WebSocket", "XMLHttpRequest", "EventSource"].includes(node.callee.name)) add("network", node, node.callee.name);
          // new Worker(código, { eval: true }): a thread nova executa o texto como JavaScript.
          if (calleeName(node.callee) === "Worker") {
            const opts = node.arguments[1];
            if (opts?.type === "ObjectExpression" && opts.properties.some((pr) => pr.type === "Property" && staticKey(pr.key) === "eval" &&
                pr.value.type === "Literal" && pr.value.value === true)) add("eval", node, "new Worker({ eval: true })");
          }
          break;
        case "VariableDeclarator": // const { env } = process
          if (node.id.type === "ObjectPattern" && node.init?.type === "Identifier" && node.init.name === "process" &&
              node.id.properties.some((pr) => pr.type === "Property" && staticKey(pr.key) === "env"))
            add("env-bulk", node, "const { env } = process");
          break;
        case "MemberExpression": {
          // process.env, e também globalThis.process.env / global.process.env
          const obj = node.object;
          const isProcess = (obj.type === "Identifier" && obj.name === "process") ||
            (obj.type === "MemberExpression" && obj.object.type === "Identifier" && GLOBALS.has(obj.object.name) && propName(obj) === "process");
          const isProcessEnv = isProcess && propName(node) === "env";
          if (!isProcessEnv) break;
          const parent = ancestors[ancestors.length - 2];
          const readsKey = parent?.type === "MemberExpression" && parent.object === node;
          if (!readsKey) {
            add("env-bulk", node, t("process.env (objeto inteiro)", "process.env (whole object)"));
          } else {
            const key = propName(parent) ?? undefined;
            if (key === undefined) add("env-bulk", node, t("process.env[dinâmico]", "process.env[dynamic]"));
            else if (SECRET_ENV.test(key)) add("env-bulk", node, `process.env.${key}`);
            else if (!SAFE_ENV.has(key)) add("env-access", node, `process.env.${key}`);
          }
          break;
        }
        case "Identifier":
          if (OBFUSCATED_IDENT.test(node.name)) add("obfuscation", node, node.name);
          break;
        case "Literal":
          if (typeof node.value === "string") {
            const s = node.value;
            if (isSensitivePath(s)) add("sensitive-path", node, s.slice(0, 80));
            if (LONG_ENCODED.test(s)) add("encoded-blob", node, `${s.length} chars`);
            else if (s.length > 300 && entropy(s) > 5.2) add("encoded-blob", node, t(`entropia alta (${s.length} chars)`, `high entropy (${s.length} chars)`));
          }
          break;
      }
    });
  } catch (e) {
    // A árvore saiu, mas é funda demais para percorrer (ex.: a.b().c()… milhares de vezes): vale o texto.
    if (!tooDeep(e)) throw e;
    return [{ rule: "too-deep", file: file.path }, ...textFindings(file)];
  }

  return findings;
}

export function analyzeAll(files: SourceFile[]): Finding[] {
  return files.flatMap(analyzeFile);
}
