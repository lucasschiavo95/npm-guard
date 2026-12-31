import type * as acorn from "acorn";
import * as walk from "acorn-walk";

type Node = acorn.AnyNode;
type Maybe = Node | null | undefined;

/** Limites da avaliação: ela serve para nomes de módulo e caminhos, não para executar o programa. */
const MAX_DEPTH = 24;
const MAX_COMBINED = 64;
/** Quantos valores de um mesmo nome se guardam: com poucos, bastava reatribuir o nome antes para esconder o que importa. */
const MAX_VALUES = 1000;
const MAX_LENGTH = 4000;

const GLOBALS = new Set(["globalThis", "global", "window", "self"]);
const PROCESS_MODULES = new Set(["process", "node:process"]);
/** Expressão regular sem repetição nem grupos (`/_/g`, `/[-.]/`): a única que se aplica, porque nunca fica lenta. */
const SIMPLE_REGEX = /^(?:[^\\*+?{}()|$^]|\\.)+$/;

const isRequireName = (n: string) => n === "require";
const last = (n: acorn.SequenceExpression) => n.expressions[n.expressions.length - 1] as Node;

/** Funções que todo programa tem: o `.constructor` de qualquer uma é o `Function`. */
const BUILT_IN_FNS = new Set(["Object", "String", "Number", "Boolean", "Array", "Date", "RegExp", "Error", "Promise", "Symbol", "Map", "Set", "Proxy", "Buffer",
  "require", "eval", "fetch", "setTimeout", "setInterval", "setImmediate", "parseInt", "isNaN", "atob"]);
/** O maior texto que Names.compose monta. */
const MAX_COMPOSED = 1000;
/** O caractere que ocupa o lugar de um pedaço que só se conhece em execução, em Names.compose. */
const UNKNOWN = "\u0001";

/**
 * Os nomes de um arquivo: o texto que cada expressão vale, quando dá para saber sem executar, e que nomes guardam uma
 * referência a `require`, `Function`, `fetch` ou `process`. Existe para que `require("child_process")` seja a mesma
 * coisa escrita por inteiro, em pedaços (`["child", "process"].join("_")`), numa constante ou codificada.
 */
export class Names {
  /** Nome → o que ele recebe em cada declaração ou atribuição do arquivo. */
  private readonly inits = new Map<string, Node[]>();
  /** Nome → quantas vezes é declarado ou reatribuído, contando parâmetros de função. */
  private readonly bindings = new Map<string, number>();
  /** `import { createRequire as c }`, `const { getBuiltinModule: g } = process`: nome local → nome de origem. */
  private readonly renamed = new Map<string, string>();
  private readonly loaders: Set<string>;
  private readonly ctors: Set<string>;
  private readonly processes: Set<string>;
  private depth = 0;
  /**
   * O que cada expressão vale, já calculado, por modo (um valor só, qualquer valor). Sem isto, nomes que se citam em
   * cadeia (`x1 = x0 + x0; x2 = x1 + x1…`, comum em código minificado) fariam o trabalho dobrar a cada passo. O vazio
   * gravado antes de calcular encerra as definições circulares.
   */
  private readonly texts = [new WeakMap<Node, string[]>(), new WeakMap<Node, string[]>()];
  /** Os valores de cada nome (e de cada `objeto.chave`): um nome com milhares de atribuições é percorrido uma vez só. */
  private readonly named = new Map<string, string[]>();
  private readonly lists = [new WeakMap<Node, string[] | null>(), new WeakMap<Node, string[] | null>()];

  constructor(ast: acorn.Node) {
    const processes = new Set<string>();
    const init = (id: Node, value: Maybe) => {
      if (id.type === "Identifier" && value) {
        const list = this.inits.get(id.name);
        if (list) list.push(value);
        else this.inits.set(id.name, [value]);
      } else if (id.type === "ObjectPattern") {
        for (const p of id.properties) {
          if (p.type !== "Property") continue;
          const target = p.value.type === "AssignmentPattern" ? p.value.left : p.value;
          const key = p.key.type === "Identifier" && !p.computed ? p.key.name : p.key.type === "Literal" ? String(p.key.value) : null;
          if (key && target.type === "Identifier") this.renamed.set(target.name, key);
        }
      }
    };
    walk.full(ast, (n, _state, type) => {
      const node = n as Node;
      // O acorn-walk chama de "VariablePattern" o identificador que está sendo declarado ou recebendo um valor.
      if (type === "VariablePattern") { const { name } = node as acorn.Identifier; this.bindings.set(name, (this.bindings.get(name) ?? 0) + 1); }
      else if (node.type === "VariableDeclarator") init(node.id, node.init);
      else if (node.type === "AssignmentExpression" && node.operator === "=") init(node.left as Node, node.right);
      else if (node.type === "ImportDeclaration") {
        for (const s of node.specifiers) {
          if (s.type === "ImportSpecifier") { if (s.imported.type === "Identifier") this.renamed.set(s.local.name, s.imported.name); }
          else if (PROCESS_MODULES.has(String(node.source.value))) processes.add(s.local.name);
        }
      }
    });
    this.loaders = this.closure((v, known) => this.isLoader(v, known));
    this.ctors = this.closure((v, known) => this.isFunctionCtor(v, known));
    for (const [name] of this.inits) if (this.only(name) && this.isProcess(this.inits.get(name)![0], processes)) processes.add(name);
    this.processes = processes;
  }

  /** Nomes que recebem uma referência, direto ou por outro nome (`const a = require; const b = a`), em qualquer ordem. */
  private closure(isRef: (value: Node, known: Set<string>) => boolean): Set<string> {
    const known = new Set<string>();
    const none = new Set<string>();
    /** Nome → os nomes que o recebem: quando um vira referência, só esses são vistos de novo. */
    const copies = new Map<string, string[]>();
    for (const [name, values] of this.inits) {
      for (let v of values) {
        while (v.type === "SequenceExpression") v = last(v);
        if (isRef(v, none)) known.add(name);
        else if (v.type === "Identifier") { const list = copies.get(v.name); if (list) list.push(name); else copies.set(v.name, [name]); }
      }
    }
    for (const name of known) for (const copy of copies.get(name) ?? []) known.add(copy); // o Set cresce durante a volta
    return known;
  }

  /** Só um valor no arquivo inteiro: em código minificado, `r` numa função e `r` noutra são variáveis diferentes. */
  private only(name: string): boolean {
    return this.bindings.get(name) === 1 && this.inits.get(name)?.length === 1;
  }

  // --- Textos ---

  /** O texto de uma expressão, se for um só e conhecido. */
  string(node: Maybe): string | null {
    return this.eval(node, false)[0] ?? null;
  }

  /**
   * Todos os textos que uma expressão pode valer, olhando qualquer valor que o nome recebe no arquivo. Só para o que
   * se carrega (`require(m)`): declarar outro `m` numa função que ninguém chama não pode esconder o módulo.
   */
  strings(node: Maybe): string[] {
    return this.eval(node, true);
  }

  private eval(node: Maybe, any: boolean): string[] {
    if (!node || this.depth >= MAX_DEPTH) return [];
    const memo = this.texts[+any];
    const known = memo.get(node);
    if (known) return known;
    memo.set(node, []);
    this.depth++;
    try {
      const found = this.evalNode(node, any);
      // O que vem de um nome já está pronto (once), e a mesma lista serve para todos os usos dele.
      const out = node.type === "Identifier" || node.type === "MemberExpression" ? found
        : [...new Set(found)].filter((s) => s.length <= MAX_LENGTH).slice(0, MAX_VALUES);
      memo.set(node, out);
      return out;
    } finally {
      this.depth--;
    }
  }

  private evalNode(node: Node, any: boolean): string[] {
    switch (node.type) {
      case "Literal": return typeof node.value === "string" ? [node.value] : [];
      case "TemplateLiteral": {
        let out = [node.quasis[0].value.cooked ?? null].filter((x) => x !== null);
        for (let i = 0; out.length && i < node.expressions.length; i++) {
          const next = this.eval(node.expressions[i], any), q = node.quasis[i + 1].value.cooked;
          out = q == null ? [] : cross(cross(out, next), [q]);
        }
        return out;
      }
      case "BinaryExpression": {
        if (node.operator !== "+") return [];
        const left = this.eval(node.left as Node, any);
        return left.length ? cross(left, this.eval(node.right, any)) : [];
      }
      case "SequenceExpression": return this.eval(last(node), any);
      case "ConditionalExpression": return any ? [...this.eval(node.consequent, any), ...this.eval(node.alternate, any)] : [];
      case "LogicalExpression": return any ? [...this.eval(node.left, any), ...this.eval(node.right, any)] : [];
      case "Identifier": return this.once(`${any}:${node.name}`, () => this.valuesOf(node, any), any);
      case "MemberExpression": {
        const key = node.object.type === "Identifier" ? memberKey(node) ?? this.propName(node) : null;
        return key === null ? [] : this.once(`${any}:${(node.object as acorn.Identifier).name}.${key}`, () => this.members(node, any), any);
      }
      case "CallExpression": return this.call(node, any);
      default: return [];
    }
  }

  private once(key: string, nodes: () => Node[], any: boolean): string[] {
    const known = this.named.get(key);
    if (known) return known;
    this.named.set(key, []);
    const found = new Set<string>();
    for (const n of nodes()) {
      for (const s of this.eval(n, any)) found.add(s);
      if (found.size >= MAX_VALUES) break;
    }
    const out = [...found];
    this.named.set(key, out);
    return out;
  }

  /** O que um nome recebe: qualquer valor (`any`), ou só se for um e único. */
  private valuesOf(node: Node, any: boolean): Node[] {
    if (node.type !== "Identifier") return [node];
    return any || this.only(node.name) ? this.inits.get(node.name) ?? [] : [];
  }

  /** `k.a` e `k[0]`, quando `k` é um objeto ou uma lista escritos no arquivo. */
  private members(node: acorn.MemberExpression, any: boolean): Node[] {
    if (node.object.type === "Super") return [];
    const index = memberKey(node);
    const key = index === null ? this.propName(node) : null;
    const out: Node[] = [];
    for (const v of this.valuesOf(node.object as Node, any)) {
      if (index !== null && v.type === "ArrayExpression") { const el = v.elements[index]; if (el && el.type !== "SpreadElement") out.push(el); }
      if (key !== null && v.type === "ObjectExpression")
        for (const p of v.properties) if (p.type === "Property" && !p.computed && this.keyName(p.key) === key) out.push(p.value);
    }
    return out;
  }

  /** Chamadas que só transformam texto: `join`, `concat`, `replace`, `reverse`, `fromCharCode`, `atob`, `Buffer.from(…).toString()`… */
  private call(node: acorn.CallExpression, any: boolean): string[] {
    const callee = node.callee as Node;
    const args = node.arguments as Node[];
    const name = this.calleeName(callee);
    if (this.isGlobalRef(callee, "atob")) return this.eval(args[0], any).map((s) => Buffer.from(s, "base64").toString("latin1"));
    if (this.isGlobalRef(callee, "decodeURIComponent") || this.isGlobalRef(callee, "unescape"))
      return this.eval(args[0], any).flatMap((s) => { try { return [decodeURIComponent(s)]; } catch { return []; } });
    if (callee.type !== "MemberExpression" || callee.object.type === "Super") return [];
    const obj = callee.object as Node;
    if ((name === "fromCharCode" || name === "fromCodePoint") && obj.type === "Identifier" && obj.name === "String") {
      const codes = this.numbers(args, any);
      return codes ? [String.fromCharCode(...codes)] : [];
    }
    if (name === "toString") {
      const buf = this.buffer(obj, any);
      return buf ? [buf.toString(encodingOf(this.string(args[0])) ?? "utf8")] : this.eval(obj, any);
    }
    if (name === "join") {
      const parts = this.list(obj, any);
      return parts ? (args.length ? this.eval(args[0], any) : [","]).map((sep) => parts.join(sep)) : [];
    }
    const texts = this.eval(obj, any);
    if (!texts.length) return [];
    switch (name) {
      case "concat": return args.reduce((acc, a) => cross(acc, this.eval(a, any)), texts);
      case "toLowerCase": return texts.map((s) => s.toLowerCase());
      case "toUpperCase": return texts.map((s) => s.toUpperCase());
      case "trim": return texts.map((s) => s.trim());
      case "slice": case "substring": case "substr": {
        const n = args.map(numberOf);
        return n.some((x) => x === null) ? [] : texts.map((s) => (s[name] as (...a: (number | null)[]) => string)(...n));
      }
      case "replace": case "replaceAll": {
        const to = this.string(args[1]);
        const pattern = args[0]?.type === "Literal" && args[0].regex ? args[0].regex : null;
        if (to === null) return [];
        if (pattern) {
          if (!SIMPLE_REGEX.test(pattern.pattern)) return [];
          try { const re = new RegExp(pattern.pattern, pattern.flags); return texts.map((s) => s.replace(re, () => to)); } catch { return []; }
        }
        const from = this.string(args[0]);
        return from === null ? [] : texts.map((s) => (name === "replace" ? s.replace(from, () => to) : s.replaceAll(from, () => to)));
      }
      default: return [];
    }
  }

  /** Uma lista de textos conhecida: `["a", "b"]`, `"a_b".split("_")`, `[..."abc"]`, e o `.reverse()` delas. */
  private list(node: Node, any: boolean): string[] | null {
    if (this.depth >= MAX_DEPTH) return null;
    const memo = this.lists[+any];
    const known = memo.get(node);
    if (known !== undefined) return known;
    memo.set(node, null);
    this.depth++;
    try {
      const out = this.listNode(node, any);
      memo.set(node, out);
      return out;
    } finally {
      this.depth--;
    }
  }

  private listNode(node: Node, any: boolean): string[] | null {
    if (node.type === "Identifier") {
      for (const v of this.valuesOf(node, any)) { const l = this.list(v, any); if (l) return l; }
      return null;
    }
    if (node.type === "ArrayExpression") {
      const out: string[] = [];
      for (const el of node.elements) {
        const s = el && this.eval(el.type === "SpreadElement" ? el.argument : el, any)[0];
        if (s === null || s === undefined || out.length > MAX_LENGTH) return null;
        if (el?.type === "SpreadElement") out.push(...s);
        else out.push(s);
      }
      return out;
    }
    if (node.type !== "CallExpression" || node.callee.type !== "MemberExpression") return null;
    const obj = node.callee.object as Node;
    const name = this.propName(node.callee);
    if (name === "reverse") { const l = this.list(obj, any); return l && [...l].reverse(); }
    if (name !== "split") return null;
    const s = this.eval(obj, any)[0], sep = this.string(node.arguments[0] as Node);
    return s === undefined || sep === null ? null : s.split(sep);
  }

  /** `Buffer.from("…", "hex")`, `Buffer.from([99, 104])` e `new Buffer(…)`. */
  private buffer(node: Node, any: boolean): Buffer | null {
    const isNew = node.type === "NewExpression" && node.callee.type === "Identifier" && node.callee.name === "Buffer";
    if (!isNew && !(node.type === "CallExpression" && this.isBufferFrom(node.callee as Node))) return null;
    const args = node.arguments as Node[];
    if (args[0]?.type === "ArrayExpression") { const n = this.numbers(args[0].elements as Node[], any); return n && Buffer.from(n); }
    const s = this.eval(args[0], any)[0];
    if (s === undefined) return null;
    return Buffer.from(s, encodingOf(this.string(args[1])) ?? "utf8");
  }

  private numbers(nodes: Node[], any: boolean): number[] | null {
    const out: number[] = [];
    for (const n of nodes) {
      if (!n || out.length > MAX_LENGTH) return null;
      if (n.type === "SpreadElement") {
        const arr = this.valuesOf(n.argument, any).find((v) => v.type === "ArrayExpression") as acorn.ArrayExpression | undefined;
        const inner = arr && !arr.elements.some((e) => e?.type === "SpreadElement") ? this.numbers(arr.elements as Node[], any) : null;
        if (!inner) return null;
        out.push(...inner);
      } else {
        const v = numberOf(n);
        if (v === null) return null;
        out.push(v);
      }
    }
    return out;
  }

  /**
   * O texto de uma concatenação ou de um `path.join(…)`, com UNKNOWN no lugar do que só se sabe em execução:
   * `home + "/." + "npm" + "rc"` → "?/.npmrc". null se nada for conhecido ou se não for nenhum dos dois.
   */
  compose(node: Node): string | null {
    const known = this.composed.get(node);
    if (known !== undefined) return known;
    if (this.composeDepth > 60) return null; // uma cadeia de milhares de variáveis estouraria a pilha
    this.composed.set(node, null); // uma variável definida a partir dela mesma para aqui
    this.composeDepth++;
    // Sem o limite, `a = b + b, b = c + c, …` dobraria o texto a cada variável até acabar a memória. Nenhuma regra olha além disso.
    const all = this.composeNew(node);
    const text = all && all.length > MAX_COMPOSED ? null : all;
    this.composeDepth--;
    this.composed.set(node, text);
    return text;
  }
  private readonly composed = new WeakMap<Node, string | null>();
  private composeDepth = 0;

  /** O primeiro pedaço costuma ter nome: `const pasta = join(casa, ".claude"); join(pasta, "settings.json")`. */
  private composeNew(node: Node): string | null {
    let parts: Maybe[] = [];
    let sep = "";
    if (node.type === "BinaryExpression" && node.operator === "+") {
      let n: Node = node;
      for (; n.type === "BinaryExpression" && n.operator === "+" && parts.length < 64; n = n.left as Node) parts.push(n.right);
      parts.push(this.origin(n));
      parts.reverse();
    } else if (node.type === "CallExpression" && /^(join|resolve)$/.test(this.calleeName(node.callee as Node) ?? "") && node.arguments.length > 1) {
      parts = [this.origin(node.arguments[0] as Node), ...node.arguments.slice(1) as Node[]];
      sep = "/";
    } else if (node.type === "TemplateLiteral" && node.expressions.length) {
      parts = node.quasis.flatMap((q, i) => [q as Node, i === 0 ? this.origin(node.expressions[0] as Node) : node.expressions[i]]);
    } else return null;
    let known = false;
    const texts = parts.filter((p) => p !== undefined).map((p) => {
      // `path.sep` vale a barra: `casa + path.sep + ".claude"`.
      if (p?.type === "MemberExpression" && this.propName(p) === "sep") return "/";
      const s = p?.type === "TemplateElement" ? p.value.cooked ?? null : this.string(p) ?? (p && this.compose(p));
      if (s) known = true;
      return s ?? UNKNOWN;
    });
    return known ? texts.join(sep) : null;
  }

  /** O valor que um nome guarda, se ele só recebe um (`const x = [...].join("")`); qualquer outra coisa volta como está. */
  origin(node: Node): Node {
    for (let hops = 0; hops < 5 && node.type === "Identifier" && this.only(node.name); hops++) node = this.inits.get(node.name)![0];
    return node;
  }

  /** `true`, `!0`, `!![]`: se o valor conta como verdadeiro; null se só se sabe em execução. */
  truthy(node: Node, hops = 0): boolean | null {
    if (hops > 6) return null;
    node = this.origin(node);
    if (node.type === "Literal") return !!node.value;
    if (node.type === "ArrayExpression" || node.type === "ObjectExpression") return true;
    if (node.type !== "UnaryExpression" || node.operator !== "!") return null;
    const inner = this.truthy(node.argument as Node, hops + 1);
    return inner === null ? null : !inner;
  }

  // --- Nomes de propriedades e de quem é chamado ---

  /** Nome da propriedade em `a.b` ou `a["b"]`; null se for dinâmica. */
  propName(node: Node): string | null {
    if (node.type !== "MemberExpression") return null;
    if (!node.computed) return node.property.type === "Identifier" ? node.property.name : null;
    return this.string(node.property as Node);
  }

  /** Nome de uma chave de objeto: `{ env }`, `{ "env": x }`. */
  keyName(key: Node): string | null {
    return key.type === "Identifier" ? key.name : this.string(key);
  }

  /** Nome de quem é chamado: `f()` → "f", `a.b.f()` → "f". */
  calleeName(callee: Node): string | null {
    return callee.type === "Identifier" ? callee.name : callee.type === "MemberExpression" ? this.propName(callee) : null;
  }

  // --- Referências ---

  /** `eval`, `globalThis.eval`, `(0, eval)` e um nome que só guarda isso (`const f = fetch`); o mesmo para `Function`, `fetch`, `atob`. */
  isGlobalRef(n: Node, name: string, hops = 0): boolean {
    if (n.type === "SequenceExpression") return this.isGlobalRef(last(n), name, hops);
    if (n.type === "Identifier")
      return n.name === name || (hops < 5 && this.only(n.name) && this.isGlobalRef(this.inits.get(n.name)![0], name, hops + 1));
    return n.type === "MemberExpression" && n.object.type === "Identifier" && GLOBALS.has(n.object.name) && this.propName(n) === name;
  }

  isBufferFrom(callee: Node): boolean {
    return callee.type === "MemberExpression" && callee.object.type === "Identifier" && callee.object.name === "Buffer" && this.propName(callee) === "from";
  }

  /** `process`, `globalThis.process`, `import proc from "node:process"`, `const p = process`, `require("process")`. */
  isProcess(n: Maybe, known: Set<string> = this.processes): boolean {
    if (!n) return false;
    if (n.type === "Identifier") return n.name === "process" || known.has(n.name);
    if (n.type === "MemberExpression") return n.object.type === "Identifier" && GLOBALS.has(n.object.name) && this.propName(n) === "process";
    return n.type === "CallExpression" && n.callee.type === "Identifier" && isRequireName(n.callee.name) && PROCESS_MODULES.has(this.string(n.arguments[0] as Node) ?? "");
  }

  /** `require`, `module.require`, `process.mainModule.require`, `Module._load`, `process.getBuiltinModule`. */
  private isRequireRef(n: Node): boolean {
    if (n.type === "Identifier") return isRequireName(n.name) || /^(getBuiltinModule|_load)$/.test(this.renamed.get(n.name) ?? "") || isRequireName(this.renamed.get(n.name) ?? "");
    if (n.type !== "MemberExpression") return false;
    const p = this.propName(n);
    return p === "getBuiltinModule" || p === "_load" || (p === "require" && (n.object.type === "Identifier" || n.object.type === "MemberExpression"));
  }

  /** `createRequire(import.meta.url)`: devolve um `require` comum, inclusive em módulos ES e com outro nome. */
  private isCreateRequire(n: Node): boolean {
    if (n.type !== "CallExpression") return false;
    const callee = n.callee as Node;
    const name = this.calleeName(callee) ?? "";
    return /^createRequire(FromPath)?$/.test(name) || (callee.type === "Identifier" && /^createRequire(FromPath)?$/.test(this.renamed.get(name) ?? ""));
  }

  /** Uma referência a algo que carrega módulos: `require` e afins, ou um nome que recebeu um deles. */
  isLoader(n: Node, known: Set<string> = this.loaders): boolean {
    if (n.type === "SequenceExpression") return this.isLoader(last(n), known);
    return this.isRequireRef(n) || this.isCreateRequire(n) || (n.type === "Identifier" && known.has(n.name));
  }

  /**
   * O construtor de funções alcançado sem escrever `Function`: `(function(){}).constructor`, `[].constructor.constructor`, `Function.constructor`,
   * `Object.getPrototypeOf(async function(){}).constructor` (AsyncFunction). Chamado com um texto, é um `eval`.
   */
  isFunctionCtor(n: Node, known: Set<string> = this.ctors): boolean {
    if (n.type === "Identifier") return known.has(n.name);
    if (n.type !== "MemberExpression" || this.propName(n) !== "constructor") return false;
    const o = n.object as Node;
    const fnLiteral = (x: Maybe) => x?.type === "FunctionExpression" || x?.type === "ArrowFunctionExpression";
    // `new (Function.constructor)("require", código)`: escrito assim numa campanha de 2026 para não aparecer `Function(`.
    // Vale para qualquer função que já existe: `Object.constructor`, `require.constructor`, `Function.prototype.constructor`.
    if (o.type === "Identifier" && (BUILT_IN_FNS.has(o.name) || (this.only(o.name) && fnLiteral(this.inits.get(o.name)![0])))) return true;
    if (o.type === "MemberExpression" && this.propName(o) === "prototype" && this.isGlobalRef(o.object as Node, "Function")) return true;
    return fnLiteral(o) || this.isGlobalRef(o, "Function") || (o.type === "MemberExpression" && this.propName(o) === "constructor") ||
      (o.type === "CallExpression" && this.calleeName(o.callee as Node) === "getPrototypeOf" && fnLiteral(o.arguments[0] as Node));
  }

  /** O que uma chamada executa como código, com os argumentos: `Function(…)`, `Function.apply(null, […])`, `Reflect.construct(Function, […])`. */
  codeRun(node: acorn.CallExpression | acorn.NewExpression): Node[] | null {
    const callee = node.callee as Node;
    const runs = (n: Maybe) => !!n && (this.isGlobalRef(n, "Function") || this.isGlobalRef(n, "eval") || this.isFunctionCtor(n));
    /** `...["a", b]` e a lista do `apply` viram argumentos comuns. */
    const flat = (list: readonly acorn.Node[]) => (list as Node[]).flatMap((a) => a.type === "SpreadElement" && a.argument.type === "ArrayExpression" ? a.argument.elements as Node[] : [a]);
    const listOf = (n: Maybe) => (n?.type === "ArrayExpression" ? flat(n.elements.filter((e) => e !== null)) : []);
    if (runs(callee)) return flat(node.arguments);
    if (callee.type !== "MemberExpression" || callee.object.type === "Super") return null;
    const method = this.propName(callee);
    const [first, second, third] = node.arguments as Node[];
    if (callee.object.type === "Identifier" && callee.object.name === "Reflect")
      return method === "construct" && runs(first) ? listOf(second) : method === "apply" && runs(first) ? listOf(third) : null;
    if (!/^(call|apply|bind)$/.test(method ?? "") || !runs(callee.object as Node)) return null;
    return method === "apply" ? listOf(second) : flat(node.arguments.slice(1));
  }

  /** O caminho de um arquivo, com o que se souber dele: `path.join(tmp, "a.js")`, direto ou guardado numa constante. */
  path(node: Maybe, hops = 0): string | null {
    if (!node) return null;
    const known = this.string(node) ?? this.compose(node);
    if (known !== null || node.type !== "Identifier" || hops > 4 || !this.only(node.name)) return known;
    return this.path(this.inits.get(node.name)![0], hops + 1);
  }

  /** Os módulos pedidos numa chamada a um carregador: `require(x)`, `r(x)`, `require.call(null, x)`, `require.apply(null, [x])`. */
  loadedModules(node: acorn.CallExpression): string[] {
    const callee = node.callee as Node;
    if (this.isLoader(callee)) return this.strings(node.arguments[0] as Node);
    if (callee.type !== "MemberExpression" || callee.object.type === "Super" || !this.isLoader(callee.object as Node)) return [];
    const list = node.arguments[1];
    if (this.propName(callee) === "call") return this.strings(list as Node);
    return this.propName(callee) === "apply" && list?.type === "ArrayExpression" ? this.strings(list.elements[0] as Node) : [];
  }
}

/** Todas as combinações de dois textos possíveis, até um limite. */
function cross(a: string[], b: string[]): string[] {
  const out: string[] = [];
  for (const x of a) for (const y of b) { if (out.length >= MAX_COMBINED) return out; out.push(x + y); }
  return out;
}

/** O índice de `k[0]`. */
const memberKey = (n: acorn.MemberExpression): number | null =>
  n.computed && n.property.type === "Literal" && typeof n.property.value === "number" ? n.property.value : null;

function numberOf(n: Maybe): number | null {
  if (n?.type === "UnaryExpression" && n.operator === "-") { const v = numberOf(n.argument); return v === null ? null : -v; }
  return n?.type === "Literal" && typeof n.value === "number" ? n.value : null;
}

const encodingOf = (s: string | null): BufferEncoding | null => (s && Buffer.isEncoding(s) ? s : null);
