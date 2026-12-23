import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { t } from "./i18n.js";

export interface LockDep {
  name: string;
  version: string;
  integrity?: string;
  /** URL de onde o gerenciador baixa o pacote (npm e yarn 1), conferida com a do registry. */
  resolved?: string;
  dev: boolean;
  /**
   * Pode não vir do registry npm: baixado de um mirror (Artifactory, Nexus, Verdaccio…) ou sem URL no lockfile
   * (vem do registry configurado). É analisado a partir do npm, e a integridade do lockfile, se houver, tem de
   * ser a publicada lá. Ausente no npm: pacote privado.
   */
  mirror?: boolean;
  /** Só com mais de um lockfile na pasta: em qual deles a dependência está, quando não é no principal. */
  file?: string;
}
export interface SkippedDep {
  name: string;
  version?: string;
  reason: string;
  /** De onde viria o pacote (URL, git…; vazio se o lockfile não diz). Ausente nos embutidos no pacote pai. */
  source?: string;
  /** Como em LockDep. */
  file?: string;
}
export type LockFormat = "npm" | "yarn" | "pnpm" | "bun";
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

/**
 * Tarball de um mirror do registry: qualquer URL http(s) no formato do npm, `…/<nome>/-/<arquivo>-<versão>.tgz`
 * (Artifactory, Nexus, Verdaccio, npmmirror…). Devolve o nome e o caminho `/<nome>/-/<arquivo>`, como no npm.
 */
export function mirrorTarball(url: string): { name: string; path: string } | null {
  let u: URL;
  try { u = new URL(url); } catch { return null; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  let path: string;
  try { path = decodeURIComponent(u.pathname); } catch { return null; }
  const m = path.match(/\/((?:@[^/@]+\/)?[^/@]+)\/-\/([^/]+\.tgz)$/);
  if (!m || !m[2].startsWith(m[1].split("/").pop()! + "-")) return null;
  return { name: m[1], path: `/${m[1]}/-/${m[2]}` };
}
/** Nome e versão do pacote de uma URL de tarball no formato do npm: `…/zod/-/zod-4.4.3.tgz` → zod@4.4.3. */
function tarballPackage(url: string): { name: string; version: string } | null {
  const m = mirrorTarball(url);
  if (!m) return null;
  const file = m.path.slice(m.path.lastIndexOf("/") + 1);
  const version = file.slice(m.name.split("/").pop()!.length + 1, -".tgz".length);
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$/.test(version) ? { name: m.name, version } : null;
}
/**
 * Um mirror só é aceito com integridade sha512 no lockfile: o gerenciador confere o que baixa com ela, e o
 * npm-guard confere ela com a publicada no npm. Sem isso, nada garante que o mirror entrega o mesmo pacote.
 */
const viaMirror = (url: string, name: string, version: string, integrity?: string) => {
  const m = mirrorTarball(url);
  return !!m && m.name === name && m.path.endsWith(`-${version}.tgz`) && !!sha512(integrity);
};

/** URL de download para comparar: o registry npm e o espelho do yarn são o mesmo; o `#sha1` do yarn 1 não conta. */
export function sourceOf(url: string | undefined): string {
  if (!url) return "";
  try {
    const u = new URL(url);
    if (/^registry\.(npmjs\.org|yarnpkg\.com)$/.test(u.hostname) && u.protocol === "https:" && !u.port) return decodeURIComponent(u.pathname);
    u.hash = "";
    return u.href;
  } catch {
    return url;
  }
}

/** Se duas entradas do mesmo nome@versão instalam o mesmo tarball: mesma integridade ou, sem as duas, mesma URL. */
function sameTarball(a: LockDep, b: LockDep): boolean {
  if (a.integrity && b.integrity) return a.integrity === b.integrity;
  return !a.resolved || !b.resolved || sourceOf(a.resolved) === sourceOf(b.resolved);
}

/**
 * Coleta as dependências sem repetir nome@versão (o mesmo pacote aparece em vários pontos da árvore). Uma cópia com
 * outra integridade ou outra URL é outra dependência: o gerenciador baixa cada entrada da URL dela, e juntar as duas
 * esconderia um `ms` aninhado que não é o `ms` do npm.
 */
class Collector {
  private readonly byId = new Map<string, LockDep[]>();
  skipped = new Map<string, SkippedDep>();
  add(d: LockDep) {
    const id = `${d.name}@${d.version}`;
    const list = this.byId.get(id);
    if (!list) { this.byId.set(id, [d]); return; }
    const prev = list.find((p) => sameTarball(p, d));
    if (!prev) { list.push(d); return; }
    prev.dev = prev.dev && d.dev;
    prev.integrity ??= d.integrity;
    prev.resolved ??= d.resolved;
    if (!d.mirror) delete prev.mirror;
  }
  get deps(): LockDep[] {
    return [...this.byId.values()].flat();
  }
  skip(name: string, version: string | undefined, reason: string, source?: string, file?: string) {
    const key = `${name}@${version}|${source}`;
    if (!this.skipped.has(key)) this.skipped.set(key, { name, version, reason, source, ...(file ? { file } : {}) });
  }
}

/**
 * Só integridade sha512 é comparada com o registry: sha1 antigo de lockfile daria divergência falsa. Havendo mais de
 * um sha512, voltam todos: o npm aceita o tarball que bater com qualquer um, e o registry publica um só. Olhar só o
 * primeiro deixava passar `"sha512-<o do npm> sha512-<o de outro tarball>"`.
 */
function sha512(s?: string): string | undefined {
  const all = new Set(s?.split(/\s+/).filter((x) => x.startsWith("sha512-")).map((x) => x.split("?")[0]));
  return all.size ? [...all].join(" ") : undefined;
}

export const LOCKFILES = ["npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"];
const hasText = (f: string) => existsSync(f) && readFileSync(f, "utf8").trim() !== "";

/** O lockfile que o npm usa de fato: com um `npm-shrinkwrap.json` ao lado, ele ignora o `package-lock.json`. */
export function usedLockfile(file: string): string {
  const shrinkwrap = join(dirname(file), "npm-shrinkwrap.json");
  return basename(file) === "package-lock.json" && hasText(shrinkwrap) ? shrinkwrap : file;
}

/**
 * Todos os lockfiles que valem numa pasta. Com os de dois gerenciadores (package-lock.json e yarn.lock), não há como
 * saber qual o projeto usa: escolher um só deixaria um PR acrescentar um lockfile limpo, de isca, e alterar o outro.
 * Um arquivo vazio não conta (um `yarn.lock` vazio só marca a raiz do projeto no yarn berry).
 */
export function lockfilesIn(dir: string): string[] {
  const found = LOCKFILES.map((f) => join(dir, f)).filter(hasText);
  return found.filter((f) => usedLockfile(f) === f);
}

/** Lê um ou mais lockfiles como um só. O primeiro é o principal: dá o formato e o nome nos relatórios. */
export function parseLockfiles(files: readonly string[]): ParsedLock {
  const [main, ...others] = files.map(parseLockfile);
  if (!others.length) return main;
  const c = new Collector();
  [main, ...others].forEach((p, i) => {
    const file = i ? { file: files[i] } : {};
    for (const d of p.deps) c.add({ ...d, ...file });
    for (const s of p.skipped) c.skip(s.name, s.version, s.reason, s.source, i ? files[i] : undefined);
  });
  return { ...main, deps: c.deps, skipped: [...c.skipped.values()], knowsDev: [main, ...others].every((p) => p.knowsDev) };
}

export function parseLockfile(file: string): ParsedLock {
  // O package.json também tem `dependencies`: lido como lockfile, daria "0 pacotes, nenhum pede atenção".
  if (basename(file) === "package.json")
    throw new Error(t("O package.json não diz quais versões são instaladas: passe o lockfile. Para gerar um sem instalar nada: npm install --package-lock-only",
      "package.json does not say which versions get installed: pass the lockfile. To generate one without installing anything: npm install --package-lock-only"));
  // bun.lockb é binário (Bun antes da 1.2): sem esta checagem, o erro seria um JSON inválido sem explicação.
  if (/bun\.lockb$/.test(basename(file)))
    throw new Error(t("O bun.lockb (binário) não é suportado. Gere o bun.lock em texto com: bun install --save-text-lockfile",
      "bun.lockb (binary) is not supported. Generate the text bun.lock with: bun install --save-text-lockfile"));
  const text = readFileSync(file, "utf8");
  // O formato vem do conteúdo, não do nome: a Action salva o lockfile da branch base com outro nome.
  if (/^\s*\{/.test(text)) {
    const bun = parseBunLock(text);
    return bun ?? parseNpmLock(text);
  }
  if (/^lockfileVersion:/m.test(text)) return parsePnpmLock(text);
  if (/^# yarn lockfile v1/m.test(text) || /^__metadata:/m.test(text)) return parseYarnLock(text);
  throw new Error(t("Formato de lockfile não reconhecido (aceita package-lock.json, yarn.lock, pnpm-lock.yaml e bun.lock).", "Unrecognized lockfile format (supported: package-lock.json, yarn.lock, pnpm-lock.yaml and bun.lock)."));
}

/** O que o package-lock.json traz de cada pacote (só os campos usados aqui; os outros são ignorados). */
interface NpmLockEntry {
  name?: string; version?: string; resolved?: string; integrity?: string; link?: boolean;
  dev?: boolean; inBundle?: boolean; bundled?: boolean;
  bundleDependencies?: unknown; bundledDependencies?: unknown;
  dependencies?: Record<string, NpmLockEntry>; // v1: árvore aninhada
}
interface NpmLock { lockfileVersion?: number; packages?: Record<string, NpmLockEntry>; dependencies?: Record<string, NpmLockEntry> }

/**
 * Se a dependência em `path` vem mesmo dentro do tarball de outra. O `inBundle` sozinho não basta: marcado à mão num
 * pacote comum, o npm o baixa do registry e instala do mesmo jeito. Só quando o pacote de fora (o primeiro acima que
 * não é embutido) declara `bundleDependencies` no lockfile o npm deixa de baixá-lo. As dependências embutidas do
 * próprio projeto (raiz ou workspace com `bundleDependencies`, como o npm/cli) também são baixadas do registry.
 */
function bundledInParent(path: string, packages: Record<string, NpmLockEntry>): boolean {
  for (let p = path; ; ) {
    const i = p.lastIndexOf("/node_modules/");
    if (i === -1) return false;
    p = p.slice(0, i);
    if (!/(^|\/)node_modules\//.test(p)) return false; // workspace
    const parent = packages[p];
    if (!parent) return false;
    if (parent.inBundle) continue;
    const list = parent.bundleDependencies ?? parent.bundledDependencies;
    return list === true || (Array.isArray(list) && list.length > 0);
  }
}

function parseNpmLock(text: string): ParsedLock {
  let lock: NpmLock;
  try {
    lock = JSON.parse(text);
  } catch (e) {
    throw new Error(t(`O lockfile não é um JSON válido (${(e as Error).message}).`, `The lockfile is not valid JSON (${(e as Error).message}).`));
  }
  const lockfileVersion = lock?.lockfileVersion ?? 1;
  const c = new Collector();

  const consider = (name: string, v: NpmLockEntry | null | undefined, bundled: boolean): void => {
    if (!v || !v.version || v.link) return;
    // Embutido: o código vem dentro do tarball do pacote pai, que é analisado.
    if (bundled) return c.skip(name, v.version, t("embutido no pacote pai", "bundled inside its parent package"));
    const resolved = v.resolved;
    if (!resolved) {
      // Sem `resolved` (npm com `omit-lockfile-registry-resolved`, como no próprio npm/cli): o npm instala
      // nome@versão do registry configurado, que é o que se analisa. Fora do npm, é pacote privado.
      // No lockfile v1, git e pasta local vêm sem `resolved` e com a origem no `version`: esses continuam de fora.
      if (!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$/.test(v.version))
        return c.skip(name, v.version, outside(v.version), v.version);
      return c.add({ name, version: v.version, integrity: sha512(v.integrity), dev: v.dev === true, mirror: true });
    }
    const mirror = !resolved.startsWith(REGISTRY_PREFIX);
    if (mirror && !viaMirror(resolved, name, v.version, v.integrity)) return c.skip(name, v.version, outside(resolved), resolved);
    // Como no yarn e no pnpm, só o sha512: lockfiles antigos guardam sha1 (o `shasum`), e o registry publica
    // sha512 até para as versões antigas, então comparar os dois daria "lockfile adulterado" falso.
    c.add({ name, version: v.version, integrity: sha512(v.integrity), resolved, dev: v.dev === true, ...(mirror ? { mirror } : {}) });
  };

  if (lock?.packages) {
    // lockfileVersion 2 e 3
    for (const [path, v] of Object.entries(lock.packages)) {
      const idx = path.lastIndexOf("node_modules/");
      if (idx === -1) continue; // raiz e workspaces
      consider(v.name ?? path.slice(idx + "node_modules/".length), v, v.inBundle === true && bundledInParent(path, lock.packages));
    }
  } else if (lock?.dependencies) {
    // lockfileVersion 1 (npm 6): árvore aninhada
    const walk = (tree: Record<string, NpmLockEntry>, nested = false) => {
      for (const [name, v] of Object.entries(tree)) {
        // O v1 não diz quem embute: vale o `bundled` de uma dependência aninhada e sem URL própria, como o npm 6 grava.
        consider(name, v, nested && v?.bundled === true && !v.resolved);
        if (v?.dependencies) walk(v.dependencies, true);
      }
    };
    walk(lock.dependencies);
  } else {
    throw new Error(t("Arquivo não parece um package-lock.json (sem 'packages' nem 'dependencies').", "File does not look like a package-lock.json (no 'packages' or 'dependencies')."));
  }

  return { deps: c.deps, skipped: [...c.skipped.values()], lockfileVersion, format: "npm", knowsDev: true };
}

// ---------------------------------------------------------------------------------------------
// bun.lock (Bun 1.2+): JSON com vírgulas sobrando. Cada pacote é uma lista:
//   do registry:  "chave": ["nome@1.2.3", "<registry ou vazio>", { dependencies… }, "sha512-…"]
//   de fora:      "chave": ["nome@https://…tgz" | "nome@github:…" | "nome@workspace:…", { … }, "…"]
// A chave é o caminho na árvore: "debug/ms" é o `ms` que só o `debug` usa.

/** Tira as vírgulas antes de `}` e `]` que o bun.lock tem e o JSON não aceita, sem mexer no que está entre aspas. */
function stripTrailingCommas(text: string): string {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === "\\") out += text[++i] ?? "";
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === ",") {
      let j = i + 1;
      while (/\s/.test(text[j] ?? "")) j++;
      if (text[j] === "}" || text[j] === "]") continue;
    }
    out += ch;
  }
  return out;
}

type BunMeta = { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> };
interface BunLock {
  lockfileVersion?: number;
  workspaces?: Record<string, { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; peerDependencies?: Record<string, string> }>;
  packages?: Record<string, unknown[]>;
}

/** O bun.lock, ou null se o texto não for um (é então um package-lock.json). */
function parseBunLock(text: string): ParsedLock | null {
  let lock: BunLock;
  try {
    lock = JSON.parse(stripTrailingCommas(text));
  } catch {
    return null;
  }
  const pkgs = lock?.packages;
  if (!lock?.workspaces || !pkgs || typeof pkgs !== "object" || !Object.values(pkgs).every(Array.isArray)) return null;

  // Produção: tudo o que as dependências (não dev) dos workspaces alcançam. O Bun procura cada dependência
  // a partir da chave de quem a pede, subindo: "a/b" pede "c" → "a/b/c", "a/c", "c".
  const metaOf = (entry: unknown[]): BunMeta => (entry.find((x) => x && typeof x === "object" && !Array.isArray(x)) ?? {}) as BunMeta;
  /** "a/@s/b/c" → ["a", "@s/b", "c"]: nomes com escopo ocupam dois pedaços da chave. */
  const segments = (key: string): string[] => {
    const out: string[] = [];
    for (const part of key.split("/")) {
      if (out.length && out[out.length - 1].startsWith("@") && !out[out.length - 1].includes("/")) out[out.length - 1] += `/${part}`;
      else out.push(part);
    }
    return out;
  };
  const resolveKey = (from: string, dep: string): string | null => {
    const path = segments(from);
    for (let i = path.length; i >= 0; i--) {
      const key = [...path.slice(0, i), dep].join("/");
      if (pkgs[key]) return key;
    }
    return null;
  };
  const prod = new Set<string>();
  const stack: string[] = [];
  for (const ws of Object.values(lock.workspaces)) {
    for (const deps of [ws?.dependencies, ws?.optionalDependencies, ws?.peerDependencies]) for (const d of Object.keys(deps ?? {})) stack.push(d);
  }
  while (stack.length) {
    const key = stack.pop()!;
    if (prod.has(key) || !pkgs[key]) continue;
    prod.add(key);
    const meta = metaOf(pkgs[key]);
    for (const deps of [meta.dependencies, meta.optionalDependencies])
      for (const d of Object.keys(deps ?? {})) {
        const k = resolveKey(key, d);
        if (k) stack.push(k);
      }
  }

  const c = new Collector();
  for (const [key, entry] of Object.entries(pkgs)) {
    const ident = typeof entry[0] === "string" ? entry[0] : "";
    const [name, spec] = splitSpec(ident);
    if (!name || !spec) continue;
    // Pasta do próprio repositório (workspace, link, file): código que está no PR.
    if (/^(workspace|link|file|root):/.test(spec)) continue;
    const registry = entry[1];
    const integrity = entry.find((x): x is string => typeof x === "string" && x.startsWith("sha512-"));
    const fromRegistry = /^\d/.test(spec) && typeof registry === "string" && (registry === "" || /^https:\/\/registry\.npmjs\.org\/?$/.test(registry));
    // Registry próprio (mirror): o bun grava só o endereço do registry, e confere o tarball com a integridade.
    const mirror = !fromRegistry && /^\d/.test(spec) && typeof registry === "string" && /^https?:\/\/[^\s]+$/.test(registry) && !!integrity;
    // Declarada pela URL do tarball do registry ("ms203": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz"): é o pacote do npm.
    const fromUrl = !fromRegistry && !mirror && REGISTRY_HOSTS.test(spec) && integrity ? tarballPackage(spec) : null;
    if (fromUrl) {
      c.add({ name: fromUrl.name, version: fromUrl.version, integrity, resolved: spec, dev: !prod.has(key) });
      continue;
    }
    if (!fromRegistry && !mirror) {
      const source = /^\d/.test(spec) ? String(registry) : spec;
      c.skip(name, /^\d/.test(spec) ? spec : undefined, outside(source), source);
      continue;
    }
    c.add({ name, version: spec, integrity, dev: !prod.has(key), ...(mirror ? { mirror } : {}) });
  }
  return { deps: c.deps, skipped: [...c.skipped.values()], lockfileVersion: lock.lockfileVersion ?? 0, format: "bun", knowsDev: true };
}

// ---------------------------------------------------------------------------------------------
// yarn.lock e pnpm-lock.yaml: blocos "chave:" seguidos de campos indentados. Um leitor de linhas
// basta para o que interessa (nome, versão, origem, integridade), sem dependência de YAML.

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
      c.add({ name, version: rest.slice(4), dev: false });
    } else {
      const resolved = b.fields.get("resolved") ?? "";
      const declared = splitSpec(firstSpec)[0];
      if (!resolved) { c.skip(declared, version, t("sem URL de origem no lockfile", "no source URL in the lockfile"), ""); continue; }
      const integrity = sha512(b.fields.get("integrity"));
      if (!REGISTRY_HOSTS.test(resolved)) {
        // O nome real vem da URL do tarball (no alias "x@npm:outro@1", o pacote baixado é "outro").
        const m = mirrorTarball(resolved);
        if (!m || !viaMirror(resolved, m.name, version, integrity)) { c.skip(declared, version, outside(resolved), resolved); continue; }
        c.add({ name: m.name, version, integrity, resolved, dev: false, mirror: true });
        continue;
      }
      const path = resolved.replace(REGISTRY_HOSTS, "").split("/-/")[0];
      c.add({ name: decodeURIComponent(path), version, integrity, resolved, dev: false });
    }
  }
  return { deps: c.deps, skipped: [...c.skipped.values()], lockfileVersion: berry ? 2 : 1, format: "yarn", knowsDev: false };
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
  return { deps: c.deps, skipped: [...c.skipped.values()], lockfileVersion, format: "pnpm", knowsDev: true };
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
    const integrity = resolution.match(/integrity:\s*([^,}\s]+)/)?.[1];
    const tarball = resolution.match(/tarball:\s*([^,}\s]+)/)?.[1];
    const dev = prodReachable ? !prodReachable.has(`${name}@${version}`) : b.fields.get("dev") === "true";
    // Dependência declarada pela URL do tarball ("zod443": "https://registry.npmjs.org/zod/-/zod-4.4.3.tgz", como no
    // zod): se a URL é a do registry, ou de um mirror com sha512, é o pacote do npm. Nome e versão vêm da URL.
    const fromUrl = tarball && !/\b(commit|repo|directory|type):/.test(resolution) ? tarballPackage(tarball) : null;
    if (fromUrl && sha512(integrity) && (REGISTRY_HOSTS.test(tarball!) || viaMirror(tarball!, fromUrl.name, fromUrl.version, integrity))) {
      c.add({ name: fromUrl.name, version: fromUrl.version, integrity: sha512(integrity), resolved: tarball, dev, ...(REGISTRY_HOSTS.test(tarball!) ? {} : { mirror: true }) });
      continue;
    }
    // resolution: {integrity: …} é do registry; {tarball: …}, {commit: …, repo: …}, {directory: …} não.
    if (/\b(tarball|commit|repo|directory|type):/.test(resolution) || !/integrity:/.test(resolution)) {
      const repo = resolution.match(/repo:\s*([^,}\s]+)/)?.[1];
      const commit = resolution.match(/commit:\s*([^,}\s]+)/)?.[1];
      const source = tarball ?? (repo ? `${repo}${commit ? `#${commit}` : ""}` : resolution);
      c.skip(name, version, outside(source), source);
      continue;
    }
    c.add({ name, version, integrity: sha512(integrity), dev });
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
