import { t } from "./i18n.js";

/**
 * Leitor do pnpm-lock.yaml e do yarn.lock. Entende a parte do YAML que o pnpm e o yarn gravam (e a que o prettier
 * reformata), e dá erro no resto: o gerenciador aceita muito mais (âncoras, comentário no meio da linha, `\x72`…), e
 * tudo o que ele entende e o npm-guard ignorasse seria um lugar para esconder um pacote. Nenhuma linha é pulada.
 */
export type Yaml = string | Yaml[] | YamlMap;
export type YamlMap = Map<string, Yaml>;
type Tool = "pnpm" | "yarn";

function reject(tool: Tool, line: string, i: number): never {
  if (/^(<{7}|={7}|>{7}|\|{7})( |$)/.test(line))
    throw new Error(t(`O lockfile tem um conflito de merge não resolvido (linha ${i + 1}).`, `The lockfile has an unresolved merge conflict (line ${i + 1}).`));
  const shown = JSON.stringify(line.length > 80 ? `${line.slice(0, 80)}…` : line);
  throw new Error(t(
    `A linha ${i + 1} do lockfile não está no formato que o ${tool} grava: ${shown}. O ${tool} pode ler essa linha de outro jeito, então nada foi analisado. Gere o lockfile de novo com o ${tool}.`,
    `Line ${i + 1} of the lockfile is not in the format ${tool} writes: ${shown}. ${tool} may read that line differently, so nothing was analyzed. Regenerate the lockfile with ${tool}.`,
  ));
}

/** `\r` solto, as outras quebras de linha do Unicode e caracteres de controle: um leitor vê uma linha, o outro vê duas. */
// eslint-disable-next-line no-control-regex
const ODD_CHAR = /[\0-\x08\x0a-\x1f\x7f\x85\u2028\u2029\ufeff]/;

/** Texto sem aspas: não começa com um sinal do YAML e não tem `: `, ` #` nem tab. */
const PLAIN_START = String.raw`(?![\s'"#&*!|>%@\`{}\[\],]|[-?:](?: |$)|<<(?::|$))`;
const PLAIN = new RegExp(String.raw`^${PLAIN_START}(?:(?!: | #|:$)[^\t])+$`);
const FIELD = new RegExp(String.raw`^('(?:[^']|'')+'|"(?:[^"\\]|\\.)+"|${PLAIN_START}(?:(?!: | #|:$)[^\t])+):(?: +(\S.*))?$`);
const FLOW_PLAIN = new RegExp(String.raw`(?![\s'"#&*!|>%@\`{}\[\],]|[-?:](?:[ ,{}\[\]]|$))(?:(?!:(?:[ ,{}\[\]]|$)| #)[^,{}\[\]\t])+`, "y");
const QUOTED = /'((?:[^']|'')*)'|"((?:[^"\\]|\\.)*)"/y;

class Reader {
  private i = 0;
  constructor(private readonly lines: string[], private readonly tool: Tool, private readonly first: number) {}

  private fail(): never {
    const i = Math.min(this.i, this.lines.length - 1);
    return reject(this.tool, this.lines[i], this.first + i);
  }
  /** Vai até a próxima linha com conteúdo e devolve a indentação dela (-1 no fim). */
  private next(): number {
    for (; this.i < this.lines.length; this.i++) {
      const line = this.lines[this.i];
      const ind = line.search(/[^ ]/);
      if (ind === -1 || line[ind] === "#") continue;
      if (line[ind] === "\t" || /\s$/.test(line)) this.fail(); // espaço no fim: há leitor que o guarda no valor
      return ind;
    }
    return -1;
  }
  private unquote(m: RegExpMatchArray | RegExpExecArray): string {
    if (m[0].includes("\t")) this.fail();
    if (m[1] !== undefined) return m[1].replace(/''/g, "'");
    // Só os escapes que o JSON também tem; `\x72` e outros do YAML, o gerenciador nunca grava.
    try { return JSON.parse(`"${m[2]}"`) as string; } catch { return this.fail(); }
  }
  private key(raw: string): string {
    if (!/^["']/.test(raw)) return raw.endsWith(" ") ? this.fail() : raw; // `packages :`: há leitor que guarda o espaço
    QUOTED.lastIndex = 0;
    return this.unquote(QUOTED.exec(raw)!);
  }

  document(): YamlMap {
    const ind = this.next();
    if (ind === -1) return new Map();
    const v = this.node(ind, -1);
    if (this.next() !== -1 || !(v instanceof Map)) this.fail();
    return v as YamlMap;
  }

  private node(ind: number, parent: number): Yaml {
    if (ind > 200) this.fail(); // cada nível é mais para dentro: sem limite, a recursão estouraria a pilha
    const body = this.lines[this.i].slice(ind);
    if (/^-( |$)/.test(body)) return this.list(ind);
    if (/^\? /.test(body) || FIELD.test(body)) return this.map(ind);
    return this.inline(body, parent);
  }

  private list(ind: number): Yaml[] {
    const out: Yaml[] = [];
    while (this.next() === ind && /^- /.test(this.lines[this.i].slice(ind))) {
      out.push(this.after(ind));
    }
    return out;
  }
  /** O que vem depois de `- ` ou `: ` no começo da linha: um bloco dois espaços mais para dentro. */
  private after(ind: number): Yaml {
    const line = this.lines[this.i];
    this.lines[this.i] = `${" ".repeat(ind + 1)}${line.slice(ind + 1)}`;
    const inner = this.next();
    if (inner <= ind) this.fail();
    return this.node(inner, ind);
  }

  private map(ind: number): YamlMap {
    const out: YamlMap = new Map();
    const set = (k: string, at: number, read: () => Yaml) => {
      if (out.has(k)) { this.i = at; this.fail(); } // repetida: cada leitor ficaria com uma
      out.set(k, read());
    };
    while (this.next() === ind) {
      const at = this.i;
      const body = this.lines[at].slice(ind);
      if (/^-( |$)/.test(body)) this.fail();
      if (body.startsWith("? ")) { // chave longa: `? chave` e, na linha de baixo, `: valor`
        const m = `${body.slice(2)}:`.match(FIELD);
        if (!m || m[2] !== undefined) this.fail();
        this.i++;
        if (this.next() !== ind || !/^:( |$)/.test(this.lines[this.i].slice(ind))) this.fail();
        const alone = this.lines[this.i].slice(ind) === ":";
        set(this.key(m[1]), at, () => (alone ? this.below(ind) : this.after(ind)));
        continue;
      }
      const m = body.match(FIELD);
      if (!m) this.fail();
      set(this.key(m[1]), at, () => (m[2] === undefined ? this.below(ind) : this.inline(m[2], ind, m[1])));
    }
    if (this.i < this.lines.length && this.next() > ind) this.fail();
    return out;
  }
  /** O valor de um `chave:` sozinho na linha: o bloco mais para dentro, uma lista na mesma indentação ou nada. */
  private below(ind: number): Yaml {
    this.i++;
    const inner = this.next();
    if (inner > ind) return this.node(inner, ind);
    if (inner === ind && /^- /.test(this.lines[this.i].slice(ind))) return this.list(ind);
    return "";
  }

  /** Valor que começa em `text`, no fim da linha atual. Só `{…}`, `[…]` e o `|` seguem nas linhas de baixo, mais para dentro que `parent`. */
  private inline(text: string, parent: number, key?: string): Yaml {
    if (/^[|>][+-]?$/.test(text)) {
      if (key !== "deprecated") this.fail(); // só o aviso de quem publicou, que não é lido, vem em várias linhas
      for (this.i++; this.i < this.lines.length; this.i++) {
        const ind = this.lines[this.i].search(/[^ ]/);
        if (ind !== -1 && ind <= parent) break;
      }
      return "";
    }
    if (/^["']/.test(text)) {
      QUOTED.lastIndex = 0;
      const m = QUOTED.exec(text);
      if (m?.[0].length !== text.length) return this.fail();
      const value = this.unquote(m);
      this.i++;
      return value;
    }
    if (/^[{[]/.test(text)) return this.flow(text, parent);
    if (!PLAIN.test(text)) this.fail();
    this.i++; // se a linha de baixo está mais para dentro, continuaria o texto: quem chamou dá o erro
    return text;
  }

  /** `{chave: valor, …}` e `[a, b]`, numa linha ou em várias. */
  private flow(text: string, parent: number): Yaml {
    let p = 0;
    const ws = () => {
      for (;;) {
        while (text[p] === " " || text[p] === "\t") p++;
        if (p < text.length) return;
        do this.i++; while (this.lines[this.i] === "");
        if (this.i >= this.lines.length || this.lines[this.i].search(/\S/) <= parent || /\s$/.test(this.lines[this.i])) this.fail();
        text = this.lines[this.i];
        p = 0;
      }
    };
    const scalar = (): [string, boolean] => {
      const quoted = text[p] === '"' || text[p] === "'";
      const re = quoted ? QUOTED : FLOW_PLAIN;
      re.lastIndex = p;
      const m = re.exec(text);
      if (!m) this.fail();
      if (!quoted && m[0].endsWith(" ")) this.fail(); // `{a: b }`: há leitor que guarda o espaço
      p += m[0].length;
      return [quoted ? this.unquote(m) : m[0], quoted];
    };
    const value = (depth: number): Yaml => {
      if (depth > 50) this.fail();
      const open = text[p];
      if (open !== "{" && open !== "[") return scalar()[0];
      p++;
      const map: YamlMap = new Map();
      const list: Yaml[] = [];
      for (ws(); text[p] !== (open === "{" ? "}" : "]"); ws()) {
        if (open === "[") list.push(value(depth + 1));
        else {
          const [k, quoted] = scalar();
          if (text[p] !== ":" || (!quoted && !/[\s]|^$/.test(text[p + 1] ?? "")) || map.has(k)) this.fail();
          p++;
          ws();
          map.set(k, value(depth + 1));
        }
        ws();
        if (text[p] === ",") p++;
        else if (text[p] !== (open === "{" ? "}" : "]")) this.fail();
      }
      p++;
      return open === "{" ? map : list;
    };
    const out = value(0);
    if (text.slice(p).trim()) this.fail();
    this.i++;
    return out;
  }
}

/** Os documentos do arquivo, separados por `---`. O yarn grava um só. */
export function readYaml(text: string, tool: Tool): YamlMap[] {
  const lines = text.split(/\r?\n/);
  const odd = lines.findIndex((l) => ODD_CHAR.test(l));
  if (odd !== -1) reject(tool, lines[odd], odd);
  const docs: YamlMap[] = [];
  let start = 0;
  for (let i = 0; i <= lines.length; i++) {
    if (i < lines.length && !(tool === "pnpm" && /^---$/.test(lines[i]))) continue;
    const doc = new Reader(lines.slice(start, i), tool, start).document();
    if (doc.size) docs.push(doc);
    start = i + 1;
  }
  return docs;
}

export const asMap = (v: Yaml | undefined): YamlMap => (v instanceof Map ? v : new Map());
export const asText = (v: Yaml | undefined): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);

// yarn 1: não é YAML. `chave valor`, sem dois-pontos nos campos.
// Sem aspas, só o que o próprio yarn grava sem aspas.
const Y1_WORD = String.raw`(?:"[^"\\]*"|(?!true|false)[A-Za-z/.-][^\s"\\,:\[\]]*)`;
const Y1_HEADER = new RegExp(`^${Y1_WORD}(?:, ${Y1_WORD})*:$`);
const Y1_FIELD = new RegExp(`^  ([A-Za-z]+) (${Y1_WORD})$`);
const Y1_DEP = new RegExp(`^    ${Y1_WORD} ${Y1_WORD}$`);
const bare = (s: string) => s.replace(/^"(.*)"$/, "$1");

/** yarn.lock do yarn 1: o primeiro "nome@faixa" de cada bloco e os campos dele. */
export function readYarn1(text: string): { spec: string; fields: Map<string, string> }[] {
  const lines = text.split(/\r?\n/);
  const out: { spec: string; fields: Map<string, string> }[] = [];
  const seen = new Set<string>();
  let group = false;
  let open = false; // dentro de um bloco: linha em branco ou comentário o encerra
  lines.forEach((line, i) => {
    if (line === "") { open = false; return; }
    if (ODD_CHAR.test(line)) reject("yarn", line, i);
    if (line.startsWith("#") && !open) return;
    // Para o yarn 1 a indentação conta até numa linha só de espaços, e um tab dentro das aspas não vale.
    if (!line.trim() || line.includes("\t")) reject("yarn", line, i);
    if (Y1_HEADER.test(line)) {
      const specs = line.slice(0, -1).match(new RegExp(Y1_WORD, "g"))!.map(bare);
      if (specs.some((s) => seen.has(s))) reject("yarn", line, i);
      for (const s of specs) seen.add(s);
      out.push({ spec: specs[0], fields: new Map() });
      group = false;
      open = true;
      return;
    }
    const fields = open ? out[out.length - 1].fields : undefined;
    const field = line.match(Y1_FIELD);
    const name = field?.[1] ?? line.match(/^ {2}([A-Za-z]+):$/)?.[1];
    if (fields && name && !fields.has(name)) {
      fields.set(name, field ? bare(field[2]) : "");
      group = !field;
    } else if (!open || !group || !Y1_DEP.test(line)) reject("yarn", line, i);
  });
  return out;
}
