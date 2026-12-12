import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { t } from "./i18n.js";

export interface LockDep {
  name: string;
  version: string;
  integrity?: string;
  /** URL de onde o gerenciador baixa o pacote (npm e yarn 1), conferida com a do registry. */
  resolved?: string;
  dev: boolean;
  /** Pacote de binário por plataforma (os/cpu): só os metadados são analisados. */
  platformSpecific: boolean;
}
export interface SkippedDep {
  name: string;
  version?: string;
  reason: string;
  /** De onde viria o pacote (URL, git…; vazio se o lockfile não diz). Ausente nos embutidos no pacote pai. */
  source?: string;
}
export type LockFormat = "npm" | "yarn" | "pnpm";
export interface ParsedLock {
  deps: LockDep[];
  skipped: SkippedDep[];
  lockfileVersion: number;
  format: LockFormat;
  /** false quando o formato não diz o que é devDependency (yarn): `--prod` não filtra nada. */
  knowsDev: boolean;
}

const outside = (src: string) => t(`fora do registry npm (${src.slice(0, 70)})`, `outside the npm registry (${src.slice(0, 70)})`);
const REGISTRY_PREFIX = "https://registry.npmjs.org/";
/** registry.yarnpkg.com é um espelho do registry do npm: mesmos tarballs, mesmos hashes. */
const REGISTRY_HOSTS = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//;

/** Coleta as dependências sem repetir nome@versão (o mesmo pacote aparece em vários pontos da árvore). */
class Collector {
  deps = new Map<string, LockDep>();
  skipped = new Map<string, SkippedDep>();
  add(d: LockDep) {
    const key = `${d.name}@${d.version}`;
    const prev = this.deps.get(key);
    if (prev) { prev.dev = prev.dev && d.dev; prev.platformSpecific = prev.platformSpecific && d.platformSpecific; return; }
    this.deps.set(key, d);
  }
  skip(name: string, version: string | undefined, reason: string, source?: string) {
    this.skipped.set(`${name}@${version}|${source}`, { name, version, reason, source });
  }
}

/** Só integridade sha512 é comparada com o registry: sha1 antigo de lockfile daria divergência falsa. */
const sha512 = (s?: string) => s?.split(/\s+/).find((x) => x.startsWith("sha512-"));

export function parseLockfile(file: string): ParsedLock {
  // bun.lock é JSON com vírgulas sobrando (e bun.lockb é binário): sem esta checagem, o erro seria um
  // "Expected double-quoted property name" sem explicação.
  if (/^bun\.lockb?$/.test(basename(file)))
    throw new Error(t("O bun.lock ainda não é suportado. Gere um package-lock.json com: npm install --package-lock-only",
      "bun.lock is not supported yet. Generate a package-lock.json with: npm install --package-lock-only"));
  const text = readFileSync(file, "utf8");
  // O formato vem do conteúdo, não do nome: a Action salva o lockfile da branch base com outro nome.
  if (/^\s*\{/.test(text)) return parseNpmLock(text);
  if (/^lockfileVersion:/m.test(text)) return parsePnpmLock(text);
  if (/^# yarn lockfile v1/m.test(text) || /^__metadata:/m.test(text)) return parseYarnLock(text);
  throw new Error(t("Formato de lockfile não reconhecido (aceita package-lock.json, yarn.lock e pnpm-lock.yaml).", "Unrecognized lockfile format (supported: package-lock.json, yarn.lock and pnpm-lock.yaml)."));
}

/** O que o package-lock.json traz de cada pacote (só os campos usados aqui; os outros são ignorados). */
interface NpmLockEntry {
  name?: string; version?: string; resolved?: string; integrity?: string; link?: boolean;
  dev?: boolean; inBundle?: boolean; bundled?: boolean; os?: unknown; cpu?: unknown;
  dependencies?: Record<string, NpmLockEntry>; // v1: árvore aninhada
}
interface NpmLock { lockfileVersion?: number; packages?: Record<string, NpmLockEntry>; dependencies?: Record<string, NpmLockEntry> }

function parseNpmLock(text: string): ParsedLock {
  let lock: NpmLock;
  try {
    lock = JSON.parse(text);
  } catch (e) {
    throw new Error(t(`O lockfile não é um JSON válido (${(e as Error).message}).`, `The lockfile is not valid JSON (${(e as Error).message}).`));
  }
  const lockfileVersion = lock?.lockfileVersion ?? 1;
  const c = new Collector();

  const consider = (name: string, v: NpmLockEntry | null | undefined): void => {
    if (!v || !v.version || v.link) return;
    // Embutido: o código vem dentro do tarball do pacote pai, que é analisado.
    if (v.inBundle || v.bundled) return c.skip(name, v.version, t("embutido no pacote pai", "bundled inside its parent package"));
    const resolved = v.resolved;
    if (!resolved) return c.skip(name, v.version, t("sem URL de origem no lockfile", "no source URL in the lockfile"), "");
    if (!resolved.startsWith(REGISTRY_PREFIX)) return c.skip(name, v.version, outside(resolved), resolved);
    c.add({ name, version: v.version, integrity: v.integrity, resolved, dev: v.dev === true, platformSpecific: Array.isArray(v.os) || Array.isArray(v.cpu) });
  };

  if (lock?.packages) {
    // lockfileVersion 2 e 3
    for (const [path, v] of Object.entries(lock.packages)) {
      const idx = path.lastIndexOf("node_modules/");
      if (idx === -1) continue; // raiz e workspaces
      consider(v.name ?? path.slice(idx + "node_modules/".length), v);
    }
  } else if (lock?.dependencies) {
    // lockfileVersion 1 (npm 6): árvore aninhada
    const walk = (tree: Record<string, NpmLockEntry>) => {
      for (const [name, v] of Object.entries(tree)) {
        consider(name, v);
        if (v?.dependencies) walk(v.dependencies);
      }
    };
    walk(lock.dependencies);
  } else {
    throw new Error(t("Arquivo não parece um package-lock.json (sem 'packages' nem 'dependencies').", "File does not look like a package-lock.json (no 'packages' or 'dependencies')."));
  }

  return { deps: [...c.deps.values()], skipped: [...c.skipped.values()], lockfileVersion, format: "npm", knowsDev: true };
}

// ---------------------------------------------------------------------------------------------
// yarn.lock e pnpm-lock.yaml: blocos "chave:" seguidos de campos indentados. Um leitor de linhas
// basta para o que interessa (nome, versão, origem, integridade, os/cpu), sem dependência de YAML.

interface Block { key: string; fields: Map<string, string>; children: Map<string, Map<string, string>> }

const unquote = (s: string) => s.trim().replace(/^(["'])(.*)\1$/, "$2");

/** Blocos cujo cabeçalho está na indentação `indent`, dentro do trecho dado. */
function blocks(lines: string[], indent: number): Block[] {
  const out: Block[] = [];
  let cur: Block | null = null;
  let child: Map<string, string> | null = null;
  for (const line of lines) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const ind = line.length - line.trimStart().length;
    if (ind < indent) break;
    if (ind === indent) {
      cur = { key: line.trim().replace(/:$/, ""), fields: new Map(), children: new Map() };
      child = null;
      out.push(cur);
      continue;
    }
    if (!cur) continue;
    const m = line.trim().match(/^("[^"]*"|'[^']*'|[^\s:]+):?\s*(.*)$/);
    if (!m) continue;
    const [k, v] = [unquote(m[1]), m[2].trim()];
    if (ind === indent + 2) {
      cur.fields.set(k, unquote(v));
      child = v === "" ? new Map() : null;
      if (child) cur.children.set(k, child);
    } else if (child && ind === indent + 4) child.set(k, unquote(v));
  }
  return out;
}

/** Linhas depois de "secao:" no nível 0 (até a próxima seção do nível 0). */
function section(lines: string[], name: string): string[] {
  const i = lines.findIndex((l) => l === `${name}:`);
  if (i === -1) return [];
  const rest = lines.slice(i + 1);
  const end = rest.findIndex((l) => /^\S/.test(l));
  return end === -1 ? rest : rest.slice(0, end);
}

/** "name@spec" → nome (com escopo) e o resto. */
function splitSpec(spec: string): [string, string] {
  const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
  return at === -1 ? [spec, ""] : [spec.slice(0, at), spec.slice(at + 1)];
}

function parseYarnLock(text: string): ParsedLock {
  const lines = text.split(/\r?\n/);
  const berry = /^__metadata:/m.test(text);
  const c = new Collector();
  for (const b of blocks(lines, 0)) {
    if (b.key === "__metadata") continue;
    const firstSpec = unquote(b.key.split(/,\s*/)[0]);
    const version = b.fields.get("version");
    if (!version) continue;
    if (berry) {
      // resolution: "nome@npm:1.2.3" é do registry; workspace:, patch:, link:, git, URL… não.
      const res = b.fields.get("resolution") ?? "";
      const [name, rest] = splitSpec(res);
      if (/^workspace:/.test(rest)) continue;
      // Patch de compatibilidade embutido no próprio yarn (typescript, resolve, fsevents): o pacote original
      // do npm aparece em outra entrada e é analisado lá.
      if (/^patch:.*#optional!builtin</.test(rest)) continue;
      if (!/^npm:\d/.test(rest)) { c.skip(name || splitSpec(firstSpec)[0], version, outside(rest), rest); continue; }
      c.add({ name, version: rest.slice(4), dev: false, platformSpecific: /\b(os|cpu)=/.test(b.fields.get("conditions") ?? "") });
    } else {
      const resolved = b.fields.get("resolved") ?? "";
      const declared = splitSpec(firstSpec)[0];
      if (!resolved) { c.skip(declared, version, t("sem URL de origem no lockfile", "no source URL in the lockfile"), ""); continue; }
      if (!REGISTRY_HOSTS.test(resolved)) { c.skip(declared, version, outside(resolved), resolved); continue; }
      // O nome real vem da URL do tarball (no alias "x@npm:outro@1", o pacote baixado é "outro").
      const path = resolved.replace(REGISTRY_HOSTS, "").split("/-/")[0];
      c.add({ name: decodeURIComponent(path), version, integrity: sha512(b.fields.get("integrity")), resolved, dev: false, platformSpecific: false });
    }
  }
  return { deps: [...c.deps.values()], skipped: [...c.skipped.values()], lockfileVersion: berry ? 2 : 1, format: "yarn", knowsDev: false };
}

/** Chave de pacote do pnpm → nome e versão. v5: "/nome/1.0.0_peer"; v6: "/nome@1.0.0(peer)"; v9: "nome@1.0.0". */
function pnpmKey(key: string, v5: boolean): [string, string] | null {
  let k = unquote(key).replace(/^\//, "");
  if (v5) {
    const i = k.lastIndexOf("/");
    if (i <= 0) return null;
    return [k.slice(0, i), k.slice(i + 1).replace(/_.*$/, "")];
  }
  k = k.replace(/\(.*$/, "");
  const [name, version] = splitSpec(k);
  return name && version ? [name, version] : null;
}

/**
 * O pnpm 10+ pode gravar mais de um documento YAML no mesmo arquivo, separados por `---`: o primeiro com as
 * `configDependencies` e o próprio pnpm (`packageManagerDependencies`), o segundo com as dependências do projeto.
 * Cada documento é lido por inteiro; ler só o primeiro deixava de fora quase todo o lockfile.
 */
function parsePnpmLock(text: string): ParsedLock {
  const c = new Collector();
  let lockfileVersion = 0;
  let doc: string[] = [];
  const flush = () => {
    if (doc.some((l) => /^lockfileVersion:/.test(l))) lockfileVersion = Math.max(lockfileVersion, parsePnpmDoc(doc, c));
    doc = [];
  };
  for (const line of text.split(/\r?\n/)) {
    if (/^---\s*$/.test(line)) flush();
    else doc.push(line);
  }
  flush();
  return { deps: [...c.deps.values()], skipped: [...c.skipped.values()], lockfileVersion, format: "pnpm", knowsDev: true };
}

/** Um documento do pnpm-lock.yaml: guarda os pacotes em `c` e devolve o lockfileVersion dele. */
function parsePnpmDoc(lines: string[], c: Collector): number {
  const line = lines.find((l) => /^lockfileVersion:/.test(l)) ?? "";
  const lockfileVersion = Number(unquote(line.slice("lockfileVersion:".length))) || 0;
  const v5 = lockfileVersion < 6;

  // v9 não marca dev por pacote: dev é o que só é alcançável a partir das devDependencies dos importers.
  const prodReachable = lockfileVersion >= 9 ? pnpmProdSet(lines) : null;

  for (const b of blocks(section(lines, "packages"), 2)) {
    const nv = pnpmKey(b.key, v5);
    if (!nv) continue;
    const [name, version] = nv;
    const resolution = b.fields.get("resolution") ?? "";
    // Pasta local do próprio repositório (`file:./pacote`): é código que está no PR, como o `link` do npm.
    if (/^\{\s*directory:/.test(resolution)) continue;
    // resolution: {integrity: …} é do registry; {tarball: …}, {commit: …, repo: …}, {directory: …} não.
    if (/\b(tarball|commit|repo|directory|type):/.test(resolution) || !/integrity:/.test(resolution)) {
      c.skip(name, version, outside(resolution), resolution);
      continue;
    }
    const integrity = resolution.match(/integrity:\s*([^,}\s]+)/)?.[1];
    const dev = prodReachable ? !prodReachable.has(`${name}@${version}`) : b.fields.get("dev") === "true";
    c.add({ name, version, integrity: sha512(integrity), dev, platformSpecific: b.fields.has("os") || b.fields.has("cpu") });
  }
  return lockfileVersion;
}

/** Seções dos importers que a instalação de produção também instala (e executa): o pnpm e as dependências de configuração. */
const PROD_KINDS = new Set(["dependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"]);

/** pnpm v9: nome@versão de tudo que as dependências de produção dos importers alcançam (pela seção snapshots). */
function pnpmProdSet(lines: string[]): Set<string> {
  const graph = new Map<string, string[]>();
  const ref = (dep: string, v: string) => (/^[^\d(]/.test(v) && v.includes("@") ? v : `${dep}@${v}`); // alias: "outro@1.0.0"
  for (const b of blocks(section(lines, "snapshots"), 2)) {
    const edges: string[] = [];
    for (const kind of ["dependencies", "optionalDependencies"]) for (const [d, v] of b.children.get(kind) ?? []) edges.push(ref(d, v));
    graph.set(unquote(b.key), edges);
  }
  const roots: string[] = [];
  const imp = section(lines, "importers");
  // importers → (projeto) → dependencies/optionalDependencies → nome → version
  let kind = "";
  let dep = "";
  for (const line of imp) {
    const ind = line.length - line.trimStart().length;
    const t = line.trim();
    if (ind === 4) kind = t.replace(/:$/, "");
    else if (ind === 6) dep = unquote(t.replace(/:$/, ""));
    else if (ind === 8 && t.startsWith("version:") && PROD_KINDS.has(kind)) {
      const v = unquote(t.slice("version:".length));
      if (!v.startsWith("link:")) roots.push(ref(dep, v));
    }
  }
  const seen = new Set<string>();
  const out = new Set<string>();
  const stack = [...roots];
  while (stack.length) {
    const k = stack.pop()!;
    if (seen.has(k)) continue;
    seen.add(k);
    out.add(k.replace(/\(.*$/, ""));
    for (const e of graph.get(k) ?? []) stack.push(e);
  }
  return out;
}
