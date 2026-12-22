import { createHash } from "node:crypto";
import { posix } from "node:path";
import { fetchBody, FinalError } from "./http.js";
import * as zlib from "node:zlib";
import { gunzipSync } from "node:zlib";
import { t } from "./i18n.js";

export interface SourceFile {
  path: string;
  content: string;
  /**
   * Lido só porque o Node PODE carregá-lo (ponto de entrada ou `require` de um arquivo sem extensão .js).
   * Se não for JavaScript válido, o Node não consegue executá-lo, e ele é descartado sem análise por texto
   * (são arquivos .ts, .d.ts, scripts de shell em `bin`…).
   */
  loose?: boolean;
  /** Grande demais para a análise por AST (mais de 5 MB): verificado só como texto. */
  textOnly?: boolean;
}

/** Arquivos JavaScript: os únicos lidos por padrão (além dos que os scripts de instalação executam). */
export const JS_FILE = /\.(c|m)?js$/i;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
/** Acima de 5 MB, o arquivo é verificado só como texto, até este limite; acima dele, nem isso. */
const MAX_TEXT_BYTES = 50 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 400 * 1024 * 1024;

export function downloadTarball(url: string): Promise<Buffer> {
  return fetchBody(url, async (res) => {
    if (!res.ok) throw new FinalError(t(`Falha ao baixar tarball (${res.status})`, `Failed to download tarball (${res.status})`));
    return Buffer.from(await res.arrayBuffer());
  });
}

/** Confere o hash sha512 contra o `dist.integrity` publicado no registry. */
export function verifyIntegrity(buf: Buffer, integrity?: string): boolean | null {
  if (!integrity?.startsWith("sha512-")) return null;
  const actual = createHash("sha512").update(buf).digest("base64");
  return `sha512-${actual}` === integrity;
}

export interface Extracted {
  files: SourceFile[];
  /** Arquivos de código acima do limite da análise por AST (os de até 50 MB também vêm em `files`, só como texto). */
  skipped: { path: string; size: number; hash: string }[];
}

export function extractJsFiles(tgz: Buffer): SourceFile[] {
  return extractFiles(tgz).files;
}

/**
 * Palavras dos scripts de instalação que podem ser nomes de arquivo (ex.: "node setup.dat" → "setup.dat";
 * "node payload" → "payload"). Só viram arquivo lido se existirem de verdade no tarball.
 */
export function filesInScripts(scripts: string[]): Set<string> {
  const out = new Set<string>();
  for (const body of scripts) {
    for (const raw of body.split(/[\s"'=;&|()<>]+/)) {
      const tok = raw.replace(/^\.\//, "");
      if (tok && !tok.startsWith("-") && !tok.startsWith("$") && /^[\w@.\/-]+$/.test(tok)) out.add(tok);
    }
  }
  return out;
}

/** Texto de um campo do cabeçalho, até o primeiro NUL. */
const field = (b: Buffer, start: number, len: number) => b.toString("utf8", start, start + len).replace(/\0.*$/s, "");

/** Número de um campo do cabeçalho: octal em texto ou base-256 (bit alto ligado), como no tar do npm. */
function num(b: Buffer, start: number, len: number): number | undefined {
  const f = b.subarray(start, start + len);
  if (f[0] & 0x80) {
    if (f[0] !== 0x80) throw new Error("base-256 negativo"); // o tar do npm também recusa: cabeçalho inválido
    let n = 0;
    for (const byte of f.subarray(1)) n = n * 256 + byte;
    if (!Number.isSafeInteger(n)) throw new Error("número grande demais");
    return n;
  }
  const n = parseInt(f.toString("utf8").replace(/\0.*$/s, "").trim(), 8);
  return Number.isNaN(n) ? undefined : n;
}

/** Atributos de um cabeçalho PAX que mudam o que é lido: o caminho e o tamanho do próximo arquivo. */
interface Pax { path?: string; size?: number }

function parsePax(text: string, into: Pax | undefined): Pax {
  const out: Pax = { ...into };
  for (const line of text.replace(/\n$/, "").split("\n")) {
    const n = parseInt(line, 10);
    if (n !== Buffer.byteLength(line) + 1) continue; // registro com tamanho errado: o tar do npm ignora
    const kv = line.slice(String(n).length + 1);
    const eq = kv.indexOf("=");
    if (eq <= 0) continue;
    const key = kv.slice(0, eq);
    const value = kv.slice(eq + 1).replace(/\0.*$/s, "");
    if (key === "path") out.path = value;
    if (key === "size" && /^(?:0|[1-9]\d*)$/.test(value.trim()) && Number.isSafeInteger(+value)) out.size = +value;
  }
  return out;
}

/** Tipos de entrada "de verdade" (não metadados): só a eles se aplicam os atributos PAX e os nomes longos. */
const NORMAL_TYPES = new Set(["0", "", "1", "2", "3", "4", "5", "6", "7", "D"]);
/** Tipos que o npm grava como arquivo comum na instalação. */
const FILE_TYPES = new Set(["0", "", "7"]);
const LINK_TYPES = new Set(["1", "2"]);
/** Metadados maiores que isto são ignorados pelo tar do npm. */
const MAX_META_BYTES = 1024 * 1024;

function decompress(tgz: Buffer): Buffer {
  const opts = { maxOutputLength: MAX_UNPACKED_BYTES }; // limite contra zip bombs
  if (tgz[0] === 0x1f && tgz[1] === 0x8b) return gunzipSync(tgz, opts);
  if (tgz.readUInt32BE(0) === 0x28b52ffd) {
    // zstd: o tar do npm reconhece sozinho; o zlib do Node só descompacta a partir do 22.15.
    const zstd = (zlib as { zstdDecompressSync?: (b: Buffer, o: object) => Buffer }).zstdDecompressSync;
    if (!zstd) throw new Error(t("Tarball comprimido com zstd: use o Node 22.15 ou mais novo para analisá-lo.", "Tarball compressed with zstd: use Node 22.15 or newer to analyze it."));
    return zstd(tgz, opts);
  }
  return tgz; // tar sem compressão: o npm também instala
}

/**
 * Leitor de tar feito à mão de propósito: uma ferramenta de segurança deve ter poucas dependências, e nada
 * é extraído para o disco (evita path traversal).
 *
 * Lê o tarball com as MESMAS regras do tar que o npm usa para instalar (node-tar): o que ele grava no disco
 * tem de ser o que é analisado aqui, senão um tarball montado à mão esconde arquivos da análise.
 * Por isso: arquivos de tipo "7" contam como arquivos comuns; um bloco de zeros sozinho não encerra o
 * arquivo (são precisos dois); um cabeçalho com checksum errado ou campos incoerentes é pulado sozinho,
 * sem os dados (que então são lidos como o próximo cabeçalho); tamanhos em base-256 e o tamanho e o
 * caminho dos cabeçalhos PAX (locais e globais) valem.
 *
 * Além dos .js/.cjs/.mjs, lê também qualquer arquivo listado em `extra` (os que os scripts de
 * instalação executam): um "postinstall": "node setup.dat" roda mesmo sem extensão .js.
 */
export function extractFiles(tgz: Buffer, extra: Set<string> = new Set()): Extracted {
  return selectCode(readTarball(tgz), extra);
}

/** Todo arquivo comum do pacote, pelo caminho instalado (sem a pasta raiz). Repetido no tar: vale o último. */
export function readTarball(tgz: Buffer): Map<string, Buffer> {
  const tar = decompress(tgz);
  /** Todo arquivo comum do pacote, pelo caminho instalado. Repetido no tar: vale o último, como no disco. */
  const all = new Map<string, Buffer>();
  let offset = 0;
  let ex: Pax | undefined; // vale para a próxima entrada
  let gex: Pax | undefined; // vale para todas as seguintes (menos o caminho)
  let sawNull = false;

  for (; offset + 512 <= tar.length; ) {
    const h = tar.subarray(offset, offset + 512);
    const type = field(h, 156, 1);
    const normal = NORMAL_TYPES.has(type);
    let size: number | undefined;
    let cksum: number | undefined;
    try {
      size = (normal ? ex?.size ?? gex?.size : undefined) ?? num(h, 124, 12);
      cksum = num(h, 148, 12);
    } catch {
      offset += 512; // cabeçalho inválido: o npm pula só este bloco
      continue;
    }
    let sum = 8 * 0x20;
    for (let i = 0; i < 512; i++) if (i < 148 || i >= 156) sum += h[i];

    if (cksum === undefined && sum === 8 * 0x20) { // bloco de zeros: dois seguidos encerram o arquivo
      if (sawNull) break;
      sawNull = true;
      offset += 512;
      continue;
    }
    sawNull = false;

    let path = (normal ? ex?.path : undefined) ?? field(h, 0, 100);
    if (h.toString("latin1", 257, 265) === "ustar\u000000") {
      const prefix = h[475] !== 0 ? field(h, 345, 155) : field(h, 345, 130);
      if (prefix) path = `${prefix}/${path}`;
    }
    const linkpath = field(h, 157, 100);
    const isLink = LINK_TYPES.has(type);
    const isPax = type === "x" || type === "g";
    if (sum !== cksum || !path || (isLink && !linkpath) || (!isLink && !isPax && linkpath)) {
      offset += 512; // o npm descarta só o cabeçalho, e o que vem depois é lido como cabeçalho
      continue;
    }
    if ((type === "0" || type === "") && path.endsWith("/")) size = 0; // diretório no formato antigo
    if (type === "5") size = 0;
    const len = size === undefined || size < 0 ? 0 : size;

    const data = tar.subarray(offset + 512, offset + 512 + len);
    offset += 512 + Math.ceil(len / 512) * 512;

    if (["x", "X", "g", "L", "N", "K"].includes(type)) {
      if (len > MAX_META_BYTES) continue;
      const text = data.toString("utf8");
      if (type === "x" || type === "X") ex = parsePax(text, ex);
      else if (type === "g") gex = parsePax(text, gex);
      else if (type === "L" || type === "N") ex = { ...ex, path: text.replace(/\0.*$/s, "") };
      continue;
    }
    ex = undefined;

    if (!FILE_TYPES.has(type) || path.endsWith("/")) continue;
    // O npm empacota tudo numa pasta raiz, quase sempre "package/", e a instalação tira o primeiro pedaço do
    // caminho (strip: 1). Nem sempre se chama "package": os @types/* usam o nome do pacote ("node/").
    const parts = path.split("/");
    if (parts.length < 2) continue;
    all.set(parts.slice(1).join("/"), data);
  }
  return all;
}

/**
 * Quais arquivos o Node pode executar. Não só os .js: o `require` do CommonJS executa como JavaScript um
 * arquivo de QUALQUER extensão, então um pacote podia esconder o código em `payload.dat` e carregá-lo por
 * `"main": "payload.dat"`, por um `bin` sem extensão (o caso comum: "bin/cli") ou por
 * `require("./payload.dat")` num index.js inocente. Entram também os arquivos que a instalação executa.
 */
export function selectCode(all: Map<string, Buffer>, extra: Set<string>): Extracted {
  const wanted = new Set([...all.keys()].filter((p) => JS_FILE.test(p) || extra.has(p)));
  const strict = new Set(wanted);
  for (const dir of packageDirs(all))
    for (const p of entryPoints(all.get(`${dir}package.json`), dir)) if (all.has(p) && !NOT_CODE.test(p)) wanted.add(p);

  const files: SourceFile[] = [];
  const skipped: Extracted["skipped"] = [];
  const queue = [...all.keys()].filter((p) => wanted.has(p)); // na ordem do tarball
  while (queue.length) {
    const path = queue.shift()!;
    const data = all.get(path)!;
    const loose = !strict.has(path);
    if (loose && looksBinary(data)) continue; // .wasm, imagens…: não é código que o Node execute como JavaScript
    const textOnly = data.length > MAX_FILE_BYTES;
    if (textOnly) {
      skipped.push({ path, size: data.length, hash: createHash("sha256").update(data).digest("hex") });
      // Um bundle grande não pode virar esconderijo: até 50 MB, os mesmos comportamentos são procurados no texto.
      if (data.length > MAX_TEXT_BYTES) continue;
    }
    const content = data.toString("utf8");
    files.push({ path, content, ...(loose ? { loose } : {}), ...(textOnly ? { textOnly } : {}) });
    // Segue os require/import relativos que apontam para um arquivo que não seria lido (extensão não .js).
    for (const target of relativeRequires(path, content)) {
      if (!wanted.has(target) && all.has(target) && !NOT_CODE.test(target)) {
        wanted.add(target);
        queue.push(target);
      }
    }
  }
  return { files, skipped };
}

/** Carregados pelo Node como dado (JSON) ou binário nativo, ou só declarações de tipo: não são JavaScript. */
const NOT_CODE = /\.(json|node|d\.[cm]?ts)$/i;

/** Bytes de controle no começo do arquivo: binário, não texto. */
const looksBinary = (b: Buffer) => /[\x00-\x08\x0e-\x1a\x1c-\x1f]/.test(b.toString("latin1", 0, 4096));

/** Caminho relativo à raiz do pacote ("./bin/cli" → "bin/cli"); null se sair da pasta do pacote. */
export function packagePath(from: string, spec: string): string | null {
  const out: string[] = [];
  for (const part of posix.join(posix.dirname(from), spec).split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") { if (!out.pop()) return null; continue; }
    out.push(part);
  }
  return out.length ? out.join("/") : null;
}

/** `main`, `bin` e `exports` do package.json do próprio tarball (o que o Node lê ao carregar o pacote). */
/**
 * Pastas de pacote dentro do tarball: a raiz ("") e cada dependência embutida (bundleDependencies), em
 * node_modules/…/. O npm instala as embutidas junto com o pai e executa os scripts de instalação delas.
 */
export function packageDirs(all: Map<string, Buffer>): string[] {
  const dirs = [""];
  for (const p of all.keys()) {
    const m = /^(.*(?:^|\/)node_modules\/(?:@[^/]+\/)?[^/@][^/]*\/)package\.json$/.exec(p);
    if (m) dirs.push(m[1]);
  }
  return dirs;
}

function entryPoints(pkgJson: Buffer | undefined, dir = ""): string[] {
  if (!pkgJson) return [];
  let pkg: { main?: unknown; bin?: unknown; exports?: unknown };
  try {
    pkg = JSON.parse(pkgJson.toString("utf8"));
  } catch {
    return [];
  }
  const out: string[] = [];
  const add = (v: unknown) => {
    if (typeof v === "string" && !v.includes("*")) {
      const p = packagePath(`${dir}package.json`, v);
      if (p) out.push(p);
    }
  };
  const walk = (v: unknown, depth: number): void => {
    if (depth > 20) return;
    if (typeof v === "string") add(v);
    // "types"/"typings": declarações para o TypeScript, que o Node nunca carrega.
    else if (v && typeof v === "object")
      for (const [k, x] of Object.entries(v)) if (k !== "types" && k !== "typings") walk(x, depth + 1);
  };
  add(pkg?.main);
  walk(pkg?.bin, 1);
  walk(pkg?.exports, 0);
  return out;
}

/** Destinos dos `require("./x")`, `import("./x")` e `from "./x"` relativos com texto fixo. */
function relativeRequires(from: string, content: string): string[] {
  const out: string[] = [];
  for (const m of content.matchAll(/\b(?:require|import)\s*\(\s*(["'`])(\.{1,2}\/[^"'`\n]*)\1\s*\)|\bfrom\s*(["'])(\.{1,2}\/[^"'\n]*)\3/g)) {
    const p = packagePath(from, m[2] ?? m[4]);
    if (p) out.push(p);
  }
  return out;
}

/** Como o Node completa um caminho relativo sem extensão (`require("./lib/x")`). */
const RESOLVE_SUFFIXES = ["", ".js", ".cjs", ".mjs", "/index.js", "/index.cjs", "/index.mjs"];

/** Arquivos alcançáveis a partir de `starts`, seguindo os `require`/`import` relativos com texto fixo. */
export function reachableFrom(all: Map<string, Buffer>, starts: string[]): Set<string> {
  const seen = new Set<string>();
  const queue = [...starts];
  while (queue.length) {
    const p = queue.pop()!;
    const file = RESOLVE_SUFFIXES.map((s) => p + s).find((c) => all.has(c));
    if (!file || seen.has(file)) continue;
    seen.add(file);
    const data = all.get(file)!;
    if (data.length <= MAX_FILE_BYTES) queue.push(...relativeRequires(file, data.toString("utf8")));
  }
  return seen;
}

/** Caminhos (texto fixo, sem `*`) de um campo do package.json, como `bin` ou `exports`, sem as declarações de tipos. */
function pathsIn(v: unknown, depth = 0): string[] {
  if (depth > 20) return [];
  if (typeof v === "string") {
    const p = v.includes("*") ? null : packagePath("package.json", v);
    return p ? [p] : [];
  }
  if (v && typeof v === "object")
    return Object.entries(v).flatMap(([k, x]) => (k === "types" || k === "typings" ? [] : pathsIn(x, depth + 1)));
  return [];
}

/**
 * Arquivos que só o executável de linha de comando (`bin`) carrega: nem o `main`/`exports`/`module`/`browser`
 * (o que o projeto importa) nem a instalação. Ex.: o `dist/cli.cjs` do dotenv 18, que executa o comando
 * passado em `dotenv run`, enquanto o `dotenv/config` importado pelo projeto não executa nada.
 * Pacote sem código de biblioteca (só de linha de comando) devolve vazio: ali o `bin` é o próprio pacote.
 * Só a raiz do pacote; `require` com nome montado em tempo de execução não é seguido.
 */
/** Arquivos de teste, exemplo ou benchmark: `test/`, `__tests__/`, `bench/`, `examples/`, `fixtures/`, `*.test.js`, `*.spec.js`. */
const TEST_PATH = /(^|\/)(__(tests|mocks|fixtures|benchmarks)__|tests?|specs?|benchmarks?|bench|examples?|fixtures?)\/|\.(test|spec)\.[cm]?[jt]sx?$/i;
/**
 * Carregamento que o caminho estático não mostra: `require(x)`, `import(\`./${x}\`)`, `new Worker(…)`, `fork(…)`,
 * `createRequire`, `module._load`/`_compile`. Com isso no código do pacote, um arquivo em `test/` pode ser carregado
 * por um caminho montado em tempo de execução, e nenhum teste é tratado como "só teste".
 */
const DYNAMIC_LOAD = /\b(?:require|import)\s*\(\s*(?!(["'])[^"'`\n]*\1\s*\))|\bnew\s+Worker\s*\(|\bfork\s*\(|\bcreateRequire\b|\.(?:_load|_compile)\s*\(/;

/**
 * Testes, exemplos e benchmarks publicados junto com o pacote (o `@fastify/error` 4.2.0 publicou um teste que usa
 * `child_process`) que nada carrega: nem o `main`/`exports`/`module`/`browser`, nem o `bin`, nem a instalação, direto
 * ou por `require`/`import` relativo. Um teste que o código do pacote carrega deixa de ser teste e conta normalmente.
 */
export function testOnlyFiles(all: Map<string, Buffer>, install: Set<string>): Set<string> {
  const candidates = [...all.keys()].filter((p) => TEST_PATH.test(p));
  if (!candidates.length) return new Set();
  let pkg: { main?: unknown; module?: unknown; browser?: unknown; exports?: unknown; bin?: unknown };
  try {
    pkg = JSON.parse(all.get("package.json")?.toString("utf8") ?? "");
  } catch {
    return new Set();
  }
  if (!pkg || typeof pkg !== "object") return new Set();
  const starts = [...pathsIn(pkg.main), ...pathsIn(pkg.module), ...pathsIn(pkg.exports), ...pathsIn(pkg.bin), ...install,
    ...(typeof pkg.browser === "string" ? pathsIn(pkg.browser) : [])];
  if (pkg.main === undefined && pkg.exports === undefined) starts.push("index.js");
  const used = reachableFrom(all, starts);
  for (const f of used) {
    const data = all.get(f)!;
    if (data.length > MAX_FILE_BYTES || DYNAMIC_LOAD.test(data.toString("utf8"))) return new Set();
  }
  return new Set(candidates.filter((p) => !used.has(p)));
}

export function binOnlyFiles(all: Map<string, Buffer>, install: Set<string>): Set<string> {
  let pkg: { main?: unknown; module?: unknown; browser?: unknown; exports?: unknown; bin?: unknown };
  try {
    pkg = JSON.parse(all.get("package.json")?.toString("utf8") ?? "");
  } catch {
    return new Set();
  }
  if (!pkg || typeof pkg !== "object") return new Set();
  const lib = [...pathsIn(pkg.main), ...pathsIn(pkg.module), ...pathsIn(pkg.exports), ...(typeof pkg.browser === "string" ? pathsIn(pkg.browser) : [])];
  // Sem main nem exports, `require("pacote")` carrega o index.js.
  if (pkg.main === undefined && pkg.exports === undefined) lib.push("index.js");
  const libFiles = reachableFrom(all, lib);
  if (!libFiles.size) return new Set();
  const out = new Set<string>();
  for (const f of reachableFrom(all, pathsIn(pkg.bin))) if (!libFiles.has(f) && !install.has(f)) out.add(f);
  return out;
}
