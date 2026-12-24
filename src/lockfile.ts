import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { t } from "./i18n.js";
import { asMap, asText, readYaml, readYarn1, type Yaml, type YamlMap } from "./lock-format.js";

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
  /** Hashes do que é baixado, quando o lockfile os traz (os programas que o pnpm 12 instala do GitHub). */
  hash?: string;
  /** Como em LockDep. */
  file?: string;
}
/** A origem como aparece nos relatórios: a de um pacote com um arquivo por sistema junta várias URLs. */
export const shortSource = (d: { source?: string }): string => (d.source && d.source.length > 200 ? `${d.source.slice(0, 200)}…` : d.source ?? "");
export type LockFormat = "npm" | "yarn" | "pnpm" | "bun";
/** Dependência que recebe um patch do repositório na instalação (`npm patch`, `patchedDependencies` do pnpm e do bun). */
export interface Patch { id: string; hash: string }
export interface ParsedLock {
  deps: LockDep[];
  skipped: SkippedDep[];
  patches: Patch[];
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

/**
 * O nome vira pasta dentro de `node_modules`: com `..`, o pnpm até a 10.34.4 e a 11.10 gravava o pacote fora dela
 * (CVE-2026-82392 e GHSA-qrv3-253h-g69c), mesmo com `--ignore-scripts`. Nenhum gerenciador escreve um nome assim.
 */
function checkName(name: string): void {
  if (/(^|[\\/])\.\.?([\\/]|$)|^[\\/]|\\/.test(name))
    throw new Error(t(`O lockfile tem um nome de pacote que sai da pasta de instalação: ${JSON.stringify(name.slice(0, 80))}. Nenhum gerenciador grava isso: pode ser uma tentativa de escrever fora de node_modules.`,
      `The lockfile has a package name that escapes the install folder: ${JSON.stringify(name.slice(0, 80))}. No package manager writes that: it may be an attempt to write outside node_modules.`));
}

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
  patches: Patch[] = [];
  add(d: LockDep) {
    checkName(d.name);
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
  skip(name: string, version: string | undefined, reason: string, source?: string, file?: string, hash?: string) {
    const key = `${name}@${version}|${source}`;
    if (!this.skipped.has(key)) this.skipped.set(key, { name, version, reason, source, ...(file ? { file } : {}), ...(hash ? { hash } : {}) });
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
  c.patches = [main, ...others].flatMap((p) => p.patches);
  [main, ...others].forEach((p, i) => {
    const file = i ? { file: files[i] } : {};
    for (const d of p.deps) c.add({ ...d, ...file });
    for (const s of p.skipped) c.skip(s.name, s.version, s.reason, s.source, i ? files[i] : undefined, s.hash);
  });
  return { ...main, deps: c.deps, skipped: [...c.skipped.values()], patches: c.patches, knowsDev: [main, ...others].every((p) => p.knowsDev) };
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
  const parsed = parseText(readFileSync(file, "utf8").replace(/^\ufeff/, ""));
  // O formato vem do conteúdo, não do nome: a Action salva o lockfile da branch base com outro nome. Mas o gerenciador
  // vai pelo nome: um yarn.lock que parece do pnpm seria lido aqui de um jeito e instalado de outro.
  const expected = FORMAT_OF[basename(file)];
  if (expected && expected !== parsed.format)
    throw new Error(t(`O ${basename(file)} tem o conteúdo de um lockfile do ${parsed.format}, não do ${expected}.`, `${basename(file)} has the contents of a ${parsed.format} lockfile, not a ${expected} one.`));
  return parsed;
}

const FORMAT_OF: Record<string, LockFormat | undefined> = {
  "npm-shrinkwrap.json": "npm", "package-lock.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn", "bun.lock": "bun",
};

function parseText(text: string): ParsedLock {
  // O v13 do pnpm começa com `{`, como o do npm e o do bun, mas só ele escreve a versão entre aspas.
  if (/^\s*\{\s*"lockfileVersion":\s*"/.test(text)) return parsePnpmLock(text);
  if (/^\s*\{/.test(text)) return parseBunLock(text) ?? parseNpmLock(text);
  if (/^lockfileVersion:/m.test(text)) return parsePnpmLock(text);
  if (/^# yarn lockfile v1/m.test(text) || /^__metadata:/m.test(text)) return parseYarnLock(text);
  throw new Error(t("Formato de lockfile não reconhecido (aceita package-lock.json, yarn.lock, pnpm-lock.yaml e bun.lock).", "Unrecognized lockfile format (supported: package-lock.json, yarn.lock, pnpm-lock.yaml and bun.lock)."));
}

/** O que o package-lock.json traz de cada pacote (só os campos usados aqui; os outros são ignorados). */
interface NpmLockEntry {
  name?: string; version?: string; resolved?: string; integrity?: string; link?: boolean;
  dev?: boolean; inBundle?: boolean; bundled?: boolean;
  bundleDependencies?: unknown; bundledDependencies?: unknown;
  patched?: { path?: string; integrity?: string }; // npm 12, lockfileVersion 4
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
  // O npm 12 grava a versão 4 (patches), com os pacotes no mesmo lugar, e recusa as que não conhece.
  if (typeof lockfileVersion !== "number" || lockfileVersion > 4)
    throw new Error(t(`O lockfileVersion ${JSON.stringify(lockfileVersion)} do package-lock.json não é suportado (aceita do 1 ao 4).`,
      `package-lock.json lockfileVersion ${JSON.stringify(lockfileVersion)} is not supported (1 to 4 are).`));
  const c = new Collector();

  const consider = (name: string, v: NpmLockEntry | null | undefined, bundled: boolean): void => {
    if (!v || v.link === true) return;
    for (const k of ["name", "version", "resolved", "integrity"] as const)
      if (v[k] != null && typeof v[k] !== "string")
        throw new Error(t(`O lockfile tem um "${k}" que não é texto, em ${name}.`, `The lockfile has a "${k}" that is not a string, in ${name}.`));
    if (!v.version) {
      // O npm instala do `resolved` mesmo sem a versão. Sem os dois não há o que baixar (opcional não instalada).
      if (v.resolved) c.skip(name, undefined, t("sem versão no lockfile", "no version in the lockfile"), v.resolved);
      return;
    }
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
      checkName(path.slice(path.search(/(^|\/)node_modules\//)).replace(/^\//, ""));
      if (v?.patched) c.patches.push({ id: `${v.name ?? path.slice(idx + "node_modules/".length)}@${v.version ?? "?"}`, hash: String(v.patched.integrity) });
      consider(v.name ?? path.slice(idx + "node_modules/".length), v, v.inBundle === true && bundledInParent(path, lock.packages));
    }
  } else if (lock?.dependencies) {
    // lockfileVersion 1 (npm 6): árvore aninhada
    const walk = (tree: Record<string, NpmLockEntry>, nested = false) => {
      for (const [name, v] of Object.entries(tree)) {
        checkName(name);
        // O v1 não diz quem embute: vale o `bundled` de uma dependência aninhada e sem URL própria, como o npm 6 grava.
        consider(name, v, nested && v?.bundled === true && !v.resolved);
        if (v?.dependencies) walk(v.dependencies, true);
      }
    };
    walk(lock.dependencies);
  } else {
    throw new Error(t("Arquivo não parece um package-lock.json (sem 'packages' nem 'dependencies').", "File does not look like a package-lock.json (no 'packages' or 'dependencies')."));
  }

  return { deps: c.deps, skipped: [...c.skipped.values()], patches: c.patches, lockfileVersion, format: "npm", knowsDev: true };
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
  patchedDependencies?: Record<string, string>;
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
  for (const [id, path] of Object.entries(lock.patchedDependencies ?? {})) c.patches.push({ id, hash: String(path) });
  for (const [key, entry] of Object.entries(pkgs)) {
    checkName(key);
    const ident = typeof entry[0] === "string" ? entry[0] : "";
    const [name, spec] = splitSpec(ident);
    if (!name || !spec) continue;
    // Pasta do próprio repositório (workspace, link, file): código que está no PR.
    if (/^(workspace|link|file|root):/.test(spec)) continue;
    const registry = entry[1];
    // O bun só lê a integridade no lugar dela: depois do objeto com as dependências. Em outra posição ele não confere nada.
    const hash = entry[typeof registry === "string" ? 3 : 2];
    const integrity = typeof hash === "string" && hash.startsWith("sha512-") ? hash : undefined;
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
  return { deps: c.deps, skipped: [...c.skipped.values()], patches: c.patches, lockfileVersion: lock.lockfileVersion ?? 0, format: "bun", knowsDev: true };
}

// ---------------------------------------------------------------------------------------------
// yarn.lock e pnpm-lock.yaml: lidos por lock-format.ts, que dá erro no que não entende.

/** "name@spec" → nome (com escopo) e o resto. */
function splitSpec(spec: string): [string, string] {
  const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
  return at === -1 ? [spec, ""] : [spec.slice(0, at), spec.slice(at + 1)];
}

function parseYarnLock(text: string): ParsedLock {
  const berry = /^__metadata:/m.test(text);
  const c = new Collector();
  if (berry) {
    for (const [key, entry] of readYaml(text, "yarn")[0] ?? []) {
      if (key === "__metadata") continue;
      const b = asMap(entry);
      const version = asText(b.get("version"));
      // resolution: "nome@npm:1.2.3" é do registry; workspace:, patch:, link:, git, URL… não. O yarn instala por ele,
      // mesmo sem o `version`.
      const [name, rest] = splitSpec(asText(b.get("resolution")) ?? "");
      for (const spec of key.split(/,\s*/)) checkName(splitSpec(spec)[0]);
      for (const dep of asMap(b.get("dependencies")).keys()) checkName(dep);
      if (/^workspace:/.test(rest)) continue;
      // Patch de compatibilidade embutido no próprio yarn (typescript, resolve, fsevents): o pacote original
      // do npm aparece em outra entrada e é analisado lá.
      if (/^patch:.*#optional!builtin</.test(rest)) continue;
      // "npm:1.2.3::__archiveUrl=…": baixado dessa URL, e não do registry.
      // Declarada pela URL do tarball no registry: é o pacote do npm. Nome e versão vêm da URL.
      const fromUrl = REGISTRY_HOSTS.test(rest) ? tarballPackage(rest) : null;
      if (fromUrl) { c.add({ ...fromUrl, resolved: rest, dev: false }); continue; }
      if (!/^npm:\d[^:]*$/.test(rest)) { c.skip(name || splitSpec(key.split(/,\s*/)[0])[0], version, outside(rest), rest); continue; }
      c.add({ name, version: rest.slice(4), dev: false });
    }
  } else {
    for (const { spec, fields } of readYarn1(text)) {
      const version = fields.get("version");
      const resolved = fields.get("resolved") ?? "";
      const declared = splitSpec(spec)[0];
      checkName(declared);
      if (!version) { c.skip(declared, undefined, t("sem versão no lockfile", "no version in the lockfile"), resolved); continue; }
      if (!resolved) { c.skip(declared, version, t("sem URL de origem no lockfile", "no source URL in the lockfile"), ""); continue; }
      const integrity = sha512(fields.get("integrity"));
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
  return { deps: c.deps, skipped: [...c.skipped.values()], patches: c.patches, lockfileVersion: berry ? 2 : 1, format: "yarn", knowsDev: false };
}

/** Chave de pacote do pnpm → nome e versão. v5: "/nome/1.0.0_peer"; v6: "/nome@1.0.0(peer)"; v9: "nome@1.0.0". */
function pnpmKey(key: string, v5: boolean): [string, string] | null {
  let k = key.replace(/^\//, "");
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
  for (const doc of readYaml(text, "pnpm")) lockfileVersion = Math.max(lockfileVersion, parsePnpmDoc(doc, c));
  return { deps: c.deps, skipped: [...c.skipped.values()], patches: c.patches, lockfileVersion, format: "pnpm", knowsDev: true };
}

/** Um documento do pnpm-lock.yaml: guarda os pacotes em `c` e devolve o lockfileVersion dele. */
function parsePnpmDoc(doc: YamlMap, c: Collector): number {
  const declared = asText(doc.get("lockfileVersion")) ?? "";
  const lockfileVersion = Number(declared);
  // Um formato novo tem os pacotes em outro lugar: lido como um dos conhecidos, daria zero.
  if (!(lockfileVersion >= 5 && lockfileVersion < 10) && declared !== "13.0")
    throw new Error(t(`O lockfileVersion "${declared.slice(0, 20)}" do pnpm-lock.yaml não é suportado (aceita do 5 ao 9 e o 13.0).`,
      `pnpm-lock.yaml lockfileVersion "${declared.slice(0, 20)}" is not supported (5 to 9 and 13.0 are).`));
  const v5 = lockfileVersion < 6;
  const v13 = lockfileVersion === 13;
  if (v13) doc = fromV13(doc);
  const packages = asMap(doc.get("packages"));
  checkPnpmNames(doc);
  // O valor é o hash do patch ou `{hash, path}`.
  for (const [id, p] of asMap(doc.get("patchedDependencies"))) c.patches.push({ id, hash: asText(p) ?? asText(asMap(p).get("hash")) ?? "" });
  // O pnpm junta as duas seções: um `resolution` em `snapshots` seria a origem de um pacote que falta em `packages`.
  for (const [key, snap] of asMap(doc.get("snapshots")))
    if (asMap(snap).has("resolution")) c.skip(key, undefined, t("origem declarada em `snapshots`", "source declared in `snapshots`"), "snapshots");

  // v9 não marca dev por pacote: dev é o que só é alcançável a partir das devDependencies dos importers.
  const prodReachable = v13 ? v13ProdSet(doc) : lockfileVersion >= 9 ? pnpmProdSet(doc) : null;

  for (const [key, entry] of packages) {
    const nv = pnpmKey(key, v5);
    const b = asMap(entry);
    const res = asMap(b.get("resolution"));
    const field = (k: string) => asText(res.get(k));
    const [tarball, repo, commit] = [field("tarball"), field("repo"), field("commit")];
    // Pasta local do próprio repositório (`file:./pacote`): é código que está no PR, como o `link` do npm.
    if (res.has("directory") && !tarball && !repo) continue;
    if (v13 && !res.size && /^file:/.test(nv?.[1] ?? "")) continue;
    // Chave sem nome@versão ("github.com/dono/repo/commit", até o pnpm 8): o nome vem dos campos do bloco.
    const [name, version] = nv ?? [asText(b.get("name")) ?? key, asText(b.get("version"))];
    const integrity = sha512(field("integrity"));
    const dev = prodReachable ? !prodReachable.has(`${name}@${version}`) : b.get("dev") === "true";
    const plain = [...res.keys()].every((k) => k === "integrity" || k === "tarball");
    // Dependência declarada pela URL do tarball ("zod443": "https://registry.npmjs.org/zod/-/zod-4.4.3.tgz", como no
    // zod): se a URL é a do registry, ou de um mirror com sha512, é o pacote do npm. Nome e versão vêm da URL.
    const fromUrl = tarball && plain ? tarballPackage(tarball) : null;
    if (fromUrl && integrity && (REGISTRY_HOSTS.test(tarball!) || viaMirror(tarball!, fromUrl.name, fromUrl.version, integrity))) {
      c.add({ name: fromUrl.name, version: fromUrl.version, integrity, resolved: tarball, dev, ...(REGISTRY_HOSTS.test(tarball!) ? {} : { mirror: true }) });
      continue;
    }
    // resolution: {integrity: …} é do registry; {tarball: …}, {commit: …, repo: …}, {type: …} não.
    // `rg@crate:14.1.0`, `z3@gh-release:dono/repo@5.3`, `node@runtime:22.0.0`: programas que o pnpm 12 instala de fora do npm.
    if (!nv || !version || !plain || tarball || !field("integrity") || !/^\d/.test(version)) {
      const source = tarball ?? (repo ? `${repo}${commit ? `#${commit}` : ""}` : urlsIn(res).join(" ") || (version ?? ""));
      c.skip(name, version, outside(source), source, undefined, hashesIn(res).join(" "));
      continue;
    }
    c.add({ name, version, integrity, dev });
  }
  return lockfileVersion;
}

/**
 * O formato v13 (`lockfile.format: v13` no pnpm 12, e o do pnpm 13) nas mesmas seções do v9. O hash sai de dentro do
 * `resolution`, que falta nos pacotes do registry, e os patches ficam em `settings`.
 */
function fromV13(doc: YamlMap): YamlMap {
  const packages: YamlMap = new Map();
  for (const [key, entry] of asMap(doc.get("packages"))) {
    const b = asMap(entry);
    const res: YamlMap = new Map(asMap(b.get("resolution")));
    const hash = b.get("integrity");
    if (hash !== undefined) {
      if (res.has("integrity") && res.get("integrity") !== hash)
        throw new Error(t(`O lockfile tem dois hashes diferentes para ${key.slice(0, 80)}.`, `The lockfile has two different hashes for ${key.slice(0, 80)}.`));
      res.set("integrity", hash);
    }
    packages.set(key, new Map([...b, ["resolution", res]]));
  }
  return new Map([...doc, ["packages", packages], ["importers", doc.get("projects") ?? new Map()],
    ["patchedDependencies", new Map([...asMap(doc.get("patchedDependencies")), ...asMap(asMap(doc.get("settings")).get("patchedDependencies"))])]]);
}

/**
 * v13: nome@versão de tudo que as dependências de produção alcançam. O valor é a versão, `npm:outro@1.0.0`, `catalog:`
 * ou `{version, with}`. Se algum não levar a um pacote do arquivo, devolve null, e tudo conta como produção.
 */
function v13ProdSet(doc: YamlMap): Set<string> | null {
  const packages = asMap(doc.get("packages"));
  const catalogs = asMap(asMap(doc.get("settings")).get("catalogs"));
  const out = new Set<string>();
  const stack: string[] = [];
  let lost = false;
  const visit = (alias: string, dep: Yaml, optional: boolean) => {
    let v = asText(dep) ?? asText(asMap(dep).get("version"));
    for (const [peer, bound] of asMap(asMap(dep).get("with"))) visit(peer, bound, true);
    if (v?.startsWith("catalog:")) {
      const entry = asMap(catalogs.get(v.slice(8).trim() || "default")).get(alias);
      v = asText(entry) ?? asText(asMap(entry).get("version"));
    }
    if (v && /^(link|workspace):/.test(v)) return;
    const key = v && [v.replace(/^npm:/, ""), `${alias}@${v}`].find((k) => packages.has(k));
    if (key) stack.push(key);
    else if (!optional) lost = true;
  };
  const groups = (m: YamlMap, kinds: readonly string[]) => {
    for (const kind of kinds) for (const [name, dep] of asMap(m.get(kind)))
      visit(name, dep, kind !== "dependencies" || asMap(dep).get("optional") === "true");
  };
  for (const project of asMap(doc.get("importers")).values()) groups(asMap(project), PROD_KINDS);
  while (stack.length) {
    const key = stack.pop()!;
    if (out.has(key)) continue;
    out.add(key);
    const entry = asMap(packages.get(key));
    const snapshots = entry.get("snapshots");
    for (const m of [entry, ...(Array.isArray(snapshots) ? snapshots.map(asMap) : [])]) groups(m, ["dependencies", "optionalDependencies", "peerDependencies"]);
  }
  return lost ? null : out;
}

/** As URLs de um `resolution` com várias opções (o Node que o próprio pnpm baixa, um arquivo por sistema). */
function urlsIn(v: Yaml): string[] {
  if (typeof v === "string") return /^https?:/.test(v) ? [v] : [];
  return [...new Set([...v.values()].flatMap(urlsIn))];
}

/** Os hashes de um `resolution`, dele ou de cada opção. */
const hashesIn = (v: Yaml): string[] => (typeof v === "string" ? [] : v instanceof Map
  ? [...v].flatMap(([k, x]) => (k === "integrity" && typeof x === "string" ? [x] : hashesIn(x))) : v.flatMap(hashesIn));

/** Confere os nomes de todas as dependências declaradas: com um apelido (`apelido: npm:outro@1`), só aparecem aqui. */
function checkPnpmNames(doc: YamlMap): void {
  const groups = (m: Yaml | undefined) => {
    for (const [kind, deps] of asMap(m)) if (/[dD]ependencies$/.test(kind)) for (const name of asMap(deps).keys()) checkName(name);
  };
  groups(doc); // um projeto só, até o pnpm 8
  for (const project of asMap(doc.get("importers")).values()) groups(project);
  for (const section of ["packages", "snapshots"]) for (const [key, entry] of asMap(doc.get(section))) {
    groups(entry);
    if (!/^(file|link):/.test(key)) checkName(key.replace(/^\//, "").split("@", key.startsWith("@") || key.startsWith("/@") ? 2 : 1).join("@"));
  }
}

/** Seções dos importers que a instalação de produção também instala (e executa): o pnpm e as dependências de configuração. */
const PROD_KINDS = ["dependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"];

/** pnpm v9: nome@versão de tudo que as dependências de produção dos importers alcançam (pela seção snapshots). */
function pnpmProdSet(doc: YamlMap): Set<string> {
  const snapshots = asMap(doc.get("snapshots"));
  const ref = (dep: string, v: string) => (/^[^\d(]/.test(v) && v.includes("@") ? v : `${dep}@${v}`); // alias: "outro@1.0.0"
  const stack: string[] = [];
  for (const project of asMap(doc.get("importers")).values())
    for (const kind of PROD_KINDS) for (const [dep, d] of asMap(asMap(project).get(kind))) {
      const v = asText(asMap(d).get("version"));
      if (v && !v.startsWith("link:")) stack.push(ref(dep, v));
    }
  const seen = new Set<string>();
  const out = new Set<string>();
  while (stack.length) {
    const k = stack.pop()!;
    if (seen.has(k)) continue;
    seen.add(k);
    out.add(k.replace(/\(.*$/, ""));
    const snap = asMap(snapshots.get(k));
    for (const kind of ["dependencies", "optionalDependencies"])
      for (const [d, v] of asMap(snap.get(kind))) if (typeof v === "string") stack.push(ref(d, v));
  }
  return out;
}
