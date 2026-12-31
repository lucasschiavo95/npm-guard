// `npm-guard install [pacote]`: o gerenciador do projeto só atualiza o lockfile, o npm-guard analisa o que ele trouxe
// (o pacote e as dependências dele) e só então a instalação acontece. Recusado, os arquivos voltam ao que eram.
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { lockfilesIn, LOCKFILES, parseLockfiles } from "./lockfile.js";
import { isTrusted, projectCode, rememberTrust } from "./project-code.js";
import { scanLockfile, type LockScanOptions, type ScanResult } from "./scan-lock.js";
import { parseSpec } from "./registry.js";
import { INSTALL_SCRIPTS, LEVEL_RANK, type Report } from "./types.js";
import { t } from "./i18n.js";

export type Manager = "npm" | "pnpm" | "yarn" | "bun";
export interface InstallFlags { dev?: boolean; exact?: boolean; ignoreScripts?: boolean }

/** Pasta do lockfile e o gerenciador que o usa. */
export interface Project { root: string; manager: Manager }

const MANAGER_OF: Record<string, Manager> = { "npm-shrinkwrap.json": "npm", "package-lock.json": "npm", "pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn", "bun.lock": "bun" };
const readJson = (file: string): Record<string, unknown> | null => { try { return JSON.parse(readFileSync(file, "utf8").replace(/^\ufeff/, "")); } catch { return null; } };

/**
 * O pacote a instalar, só do registry npm e só com os caracteres de um nome e de uma faixa de versões. No Windows o
 * gerenciador é um `.cmd` e passa pelo cmd.exe: `%` e aspas poderiam virar outro comando.
 */
const SPEC = /^(@[\w.~-]+\/)?[\w.~][\w.~-]*(@(npm:(@[\w.~-]+\/)?[\w.~][\w.~-]*@?)?[\w.^~<>=|* +-]*)?$/;
export const validSpec = (spec: string): boolean => SPEC.test(spec);

const YARN1 = () => new Error(t("O yarn 1 não sabe atualizar o yarn.lock sem instalar, então não dá para analisar antes. Use: npm-guard check <pacote>",
  "Yarn 1 cannot update yarn.lock without installing, so there is no way to analyze first. Use: npm-guard check <package>"));

/**
 * A pasta que o gerenciador vai usar: numa subpasta sem package.json (`src/`), npm, pnpm, yarn e bun sobem até a mais
 * próxima que tenha um (o npm para também num node_modules). Tudo tem de olhar para ela: a cópia que desfaz as mudanças,
 * a configuração que roda código e o lockfile.
 */
function projectDir(cwd: string): string {
  const start = resolve(cwd);
  for (let up = start; ; up = dirname(up)) {
    if (existsSync(join(up, "package.json")) || existsSync(join(up, "node_modules"))) return up;
    if (dirname(up) === up) return start;
  }
}

/** Os padrões de pastas do workspace declarado numa pasta (`packages/*`), ou null se ela não declara nenhum. */
function workspacesOf(dir: string): string[] | null {
  const declared = readJson(join(dir, "package.json"))?.workspaces as string[] | { packages?: string[] } | undefined;
  const list = Array.isArray(declared) ? declared : declared?.packages;
  const file = join(dir, "pnpm-workspace.yaml");
  const block = existsSync(file) ? /^packages:(.*(?:\r?\n(?:[ \t]*-.*|[ \t]*#.*|[ \t]*))*)/m.exec(readFileSync(file, "utf8"))?.[1] ?? "" : null;
  if (!Array.isArray(list) && block === null) return null;
  const pnpm = (block ?? "").split(/[\r\n,[\]]+/).map((l) => l.replace(/\s#.*$|^\s*#.*$/, "").replace(/^\s*-/, "").trim().replace(/^(["'])(.*)\1$/, "$2"));
  return [...(Array.isArray(list) ? list : []), ...pnpm].filter((p) => typeof p === "string" && p);
}

/** Se a pasta `rel` (relativa à raiz) faz parte do workspace. Como nos gerenciadores, `!padrão` exclui. */
function inWorkspace(patterns: readonly string[], rel: string): boolean {
  let inside = false;
  for (const pattern of patterns) {
    const out = pattern.startsWith("!");
    if (pattern.length > 200 || pattern.split("*").length > 9) continue; // nenhum projeto de verdade; travaria a busca
    const glob = pattern.replace(/^!/, "").replace(/^\.?\//, "").replace(/\/+$/, "");
    const source = glob.replace(/\*\*\/?|\*|\?|\{[^{}]*\}|[^*?{]+|\{/g, (g) => g === "**/" ? "(?:[^/]+/)*" : g === "**" ? ".*" : g === "*" ? "[^/]*" : g === "?" ? "[^/]"
      : /^\{.*\}$/.test(g) ? `(?:${g.slice(1, -1).split(",").map(escaped).join("|")})` : escaped(g));
    if (new RegExp(`^${source}$`).test(rel)) inside = !out;
  }
  return inside;
}
const escaped = (s: string): string => s.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");

/** As pastas acima (e a própria) que declaram um workspace, da mais próxima para a mais distante. */
function workspaceDirs(cwd: string): string[] {
  const dirs: string[] = [];
  for (let up = resolve(cwd); ; up = dirname(up)) {
    if (workspacesOf(up)) dirs.push(up);
    if (dirname(up) === up) return dirs;
  }
}

/**
 * A raiz do workspace de que a pasta faz parte: é o lockfile de lá que vale, mesmo que a pasta tenha um próprio, esquecido
 * ali. Uma pasta acima que não inclui esta é outro projeto. O yarn é diferente: vale o yarn.lock mais próximo.
 */
export function workspaceRoot(folder: string): string | undefined {
  const cwd = resolve(folder);
  if (existsSync(join(cwd, "yarn.lock"))) return;
  return workspaceDirs(cwd).find((d) => d !== cwd && inWorkspace(workspacesOf(d)!, relative(d, cwd).split("\\").join("/")));
}

export function findProject(cwd: string): Project {
  const root = workspaceRoot(cwd) ?? resolve(cwd);
  const declared = /^(npm|pnpm|yarn|bun)@/.exec(String(readJson(join(root, "package.json"))?.packageManager ?? ""))?.[1] as Manager | undefined;
  const found = [...new Set(lockfilesIn(root).map((f) => MANAGER_OF[f.slice(dirname(f).length).replace(/^[\\/]/, "")]))];
  if (!found.length && existsSync(join(root, "bun.lockb")))
    throw new Error(t("Há um bun.lockb (binário), que não é suportado. Gere o bun.lock em texto com: bun install --save-text-lockfile",
      "There is a bun.lockb (binary), which is not supported. Generate the text bun.lock with: bun install --save-text-lockfile"));
  if (found.length > 1 && !(declared && found.includes(declared)))
    throw new Error(t(`Há lockfiles de mais de um gerenciador (${found.join(", ")}). Diga qual usar no "packageManager" do package.json.`,
      `There are lockfiles from more than one package manager (${found.join(", ")}). Say which one to use in package.json's "packageManager".`));
  const yarnLock = existsSync(join(root, "yarn.lock")) ? readFileSync(join(root, "yarn.lock"), "utf8") : null;
  // Um yarn.lock vazio marca a raiz de um projeto novo do yarn 2+.
  const manager = found.length > 1 ? declared! : found[0] ?? declared ?? (yarnLock !== null ? "yarn" : "npm");
  if (manager === "yarn" && yarnLock?.trim() && !/^__metadata:/m.test(yarnLock)) throw YARN1();
  return { root, manager };
}

/** O pacote pedido que não aparece nos lockfiles: sinal de que o gerenciador gravou em outro lugar. */
function absent(files: readonly string[], specs: readonly string[]): string | undefined {
  if (!specs.length) return;
  const lock = parseLockfiles(files);
  const names = new Set([...lock.deps, ...lock.skipped].map((d) => d.name));
  return specs.map(typedName).find((n) => !names.has(n));
}

/** O nome no npm do que foi digitado: em `apelido@npm:pacote@1`, é o `pacote`. */
const typedName = (spec: string): string => parseSpec(spec.replace(/^.+@npm:/, "")).name;

/** O comando que só atualiza o package.json e o lockfile, sem instalar nem executar nada. Sem pacote, o do projeto inteiro. */
/**
 * O `git=` do .npmrc de um projeto troca o git por qualquer programa dele, e o npm o chama ao resolver uma dependência
 * git, mesmo com --ignore-scripts (o npm considera isso esperado). A linha de comando vale mais que o arquivo.
 */
const NO_PROJECT_GIT = "--git=git";
export function lockCommand(m: Manager, specs: readonly string[], f: InstallFlags): string[] {
  const flags = [...(f.dev ? [m === "bun" ? "--dev" : "-D"] : []), ...(f.exact ? [m === "bun" ? "--exact" : "-E"] : [])];
  if (m === "npm") return ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", NO_PROJECT_GIT, ...(specs.length ? ["--save"] : []), ...flags, ...specs];
  if (m === "yarn") return ["yarn", specs.length ? "add" : "install", "--mode=update-lockfile", ...flags, ...specs];
  return [m, specs.length ? "add" : "install", "--lockfile-only", "--ignore-scripts", ...flags, ...specs];
}
/** O comando que instala o que está no lockfile, que é o que foi analisado. */
export function installCommand(m: Manager, f: InstallFlags): string[] {
  const skip = f.ignoreScripts ? [m === "yarn" ? "--mode=skip-build" : "--ignore-scripts"] : [];
  // --package-lock: com `package-lock=false` no .npmrc, o npm ignoraria o lockfile analisado e escolheria as versões de novo.
  if (m === "npm") return ["npm", "install", "--no-audit", "--no-fund", NO_PROJECT_GIT, "--package-lock", ...skip]; // o `npm ci` apagaria o node_modules inteiro
  return [m, "install", m === "yarn" ? "--immutable" : "--frozen-lockfile", ...skip];
}

export interface Ran { code: number; output: string }
export type Run = (argv: string[], cwd: string, show: boolean) => Promise<Ran>;

/** O gerenciador em execução, para o Ctrl+C esperar que ele pare antes de devolver os arquivos. */
let running: ChildProcess | undefined;
/** Roda o gerenciador. No Windows ele é um `.cmd`, que só o cmd.exe executa: cada argumento vai entre aspas. */
export const run: Run = (argv, cwd, show) => new Promise((done, fail) => {
  const win = process.platform === "win32";
  const stdio = show ? "inherit" as const : ["ignore", "pipe", "pipe"] as ["ignore", "pipe", "pipe"];
  const child = win ? spawn([argv[0], ...argv.slice(1).map((a) => `"${a}"`)].join(" "), { cwd, stdio, shell: true }) : spawn(argv[0], argv.slice(1), { cwd, stdio });
  running = child;
  let output = "";
  child.stdout?.on("data", (d) => { output += d; });
  child.stderr?.on("data", (d) => { output += d; });
  child.on("error", (e: NodeJS.ErrnoException) => fail(e.code === "ENOENT" ? new Error(t(`O ${argv[0]} não está instalado (ou não está no PATH).`, `${argv[0]} is not installed (or not on the PATH).`)) : e));
  child.on("close", (code) => { running = undefined; done({ code: code ?? 1, output }); });
});

/** Os scripts que o próprio projeto roda na instalação: são código dele, que o npm-guard não analisa. */
export function ownScripts(root: string): string[] {
  const scripts = (readJson(join(root, "package.json"))?.scripts ?? {}) as Record<string, unknown>;
  return [...INSTALL_SCRIPTS, "prepare"].filter((s) => typeof scripts[s] === "string").map((s) => `${s}: ${scripts[s]}`);
}

/** Guarda o conteúdo dos arquivos que o gerenciador pode mudar e devolve a função que os põe como estavam. */
function snapshot(files: readonly string[]): () => void {
  const before = files.map((f) => [f, existsSync(f) ? readFileSync(f) : null] as const);
  return () => {
    for (const [f, data] of before) {
      if (data) { if (!existsSync(f) || !readFileSync(f).equals(data)) writeFileSync(f, data); }
      else rmSync(f, { force: true });
    }
  };
}

export type Verdict = "ok" | "attention" | "blocked" | "error";
/** Entre os pacotes que a pessoa digitou, os que têm o nome quase igual ao de um bem mais baixado. */
export function mistyped(r: ScanResult, specs: readonly string[]): Report[] {
  const typed = new Set(specs.map(typedName));
  return r.entries.filter((e) => e.report?.resembles && !e.allowed && typed.has(e.dep.name)).map((e) => e.report!);
}
/** ALTO e pacote de fora do npm bloqueiam; MÉDIO pede uma decisão; o que não pôde ser analisado não passa em silêncio. */
export function verdict(r: ScanResult, specs: readonly string[] = []): Verdict {
  const worst = Math.max(0, ...r.entries.filter((e) => e.report && !e.allowed).map((e) => LEVEL_RANK[e.report!.level]));
  if (worst >= LEVEL_RANK.ALTO || r.newUnanalyzed?.length) return "blocked";
  if (r.entries.some((e) => e.error)) return "error";
  // Pacote de um registry privado: não há como comparar com o do npm, e quem conhece é quem está instalando.
  return worst >= LEVEL_RANK["MÉDIO"] || r.skipped.some((s) => s.source !== undefined) || mistyped(r, specs).length ? "attention" : "ok";
}

export interface SafeInstall extends InstallFlags {
  cwd: string;
  specs: readonly string[];
  scan: Omit<LockScanOptions, "baseLock">;
  /** Só analisa: devolve o projeto ao que era e não instala. */
  dryRun?: boolean;
  /** Mostra o resultado da análise. */
  show: (r: ScanResult, root: string) => void;
  /** Só com risco médio ou pacote privado: instala mesmo assim? */
  confirm: () => Promise<boolean>;
  /** O próprio projeto tem configuração que roda código antes da análise (ver project-code.ts): continua? Sem resposta, não. */
  trust?: (items: readonly string[]) => Promise<boolean>;
  /** Lembra que a pessoa respondeu sim (com --yes ninguém respondeu, então não). */
  remember?: boolean;
  run?: Run;
}
export type Outcome = { status: "installed" | "analyzed" | "refused" | "blocked" | "error" | "failed"; manager: Manager; output?: string; code?: number };

export async function safeInstall(o: SafeInstall): Promise<Outcome> {
  const exec = o.run ?? run;
  const cwd = projectDir(o.cwd);
  const { root, manager } = findProject(cwd);
  if (!o.specs.length && !existsSync(join(cwd, "package.json")))
    throw new Error(t("Não há package.json nesta pasta. Entre na pasta de um projeto, ou diga o pacote: npm-guard install <pacote>",
      "There is no package.json in this folder. Go to a project's folder, or name the package: npm-guard install <package>"));
  // Antes de chamar o gerenciador para qualquer coisa: até um `yarn --version` roda o yarnPath do projeto.
  const own = await projectCode(cwd, root, manager, exec);
  if (own.items.length && !isTrusted(own.hash)) {
    if (!(await o.trust?.(own.items))) return { status: "refused", manager };
    if (o.remember) rememberTrust(own.hash);
  }
  // Os lockfiles de todas as pastas em que o gerenciador poderia gravar: se ele usar outra, é essa que se analisa.
  const dirs = [...new Set([root, cwd, ...workspaceDirs(cwd)])];
  const before = new Map(dirs.flatMap(lockfilesIn).map((f) => [f, readFileSync(f)] as const));
  const files = [...new Set(dirs.flatMap((d) => ["package.json", "pnpm-workspace.yaml", ...LOCKFILES].map((f) => resolve(d, f))))];
  const restore = snapshot(files);
  const tmp = mkdtempSync(join(tmpdir(), "npm-guard-"));
  // Ctrl+C no meio da análise também devolve o projeto ao que era.
  const stop = () => {
    const end = () => { restore(); rmSync(tmp, { recursive: true, force: true }); process.exit(130); };
    if (!running) return end();
    running.once("close", end); // parado depois de restaurar, ele gravaria por cima
    running.kill();
    setTimeout(end, 3000);
  };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  let keep = false;
  try {
    // O yarn que está na máquina pode ser o 1 mesmo num projeto do yarn 2+. Ele ignora o --mode=update-lockfile:
    // instalaria e rodaria os scripts antes da análise.
    if (manager === "yarn") {
      const v = await exec(["yarn", "--version"], cwd, false);
      if (v.code) return { status: "failed", manager, output: v.output, code: v.code };
      if (!/^([2-9]|\d\d+)\.\d/m.test(v.output))
        throw new Error(t("Este projeto usa o yarn 2+, mas o yarn desta máquina é o yarn 1, que instalaria antes da análise. Nada foi instalado. Ative o yarn do projeto com: corepack enable",
          "This project uses yarn 2+, but the yarn on this machine is yarn 1, which would install before the analysis. Nothing was installed. Enable the project's yarn with: corepack enable"));
    }
    const lock = await exec(lockCommand(manager, o.specs, o), cwd, false);
    if (lock.code) return { status: "failed", manager, output: lock.output, code: lock.code };
    const changed = dirs.filter((d) => d !== root).flatMap(lockfilesIn).filter((f) => !before.get(f)?.equals(readFileSync(f)));
    const now = [...lockfilesIn(root), ...changed];
    if (!now.length) throw new Error(t(`O ${manager} não gravou um lockfile, então não há o que analisar.`, `${manager} wrote no lockfile, so there is nothing to analyze.`));
    const missing = absent(now, o.specs);
    if (missing) throw new Error(t(`"${missing}" não está no lockfile que o ${manager} gravou, então não dá para analisar antes de instalar. Nada foi instalado. Rode na pasta raiz do projeto.`,
      `"${missing}" is not in the lockfile ${manager} wrote, so it cannot be analyzed before installing. Nothing was installed. Run it in the project's root folder.`));
    // O lockfile de antes, para analisar só o que muda. Sem nenhum, ou instalando o projeto inteiro, tudo é novo.
    const base = (o.specs.length ? now : []).flatMap((f, i) => {
      const old = before.get(f);
      if (!old) return [];
      const copy = join(tmp, String(i), basename(f));
      mkdirSync(dirname(copy));
      writeFileSync(copy, old);
      return [copy];
    });
    if (!base.length) { base.push(join(tmp, "package-lock.json")); writeFileSync(base[0], JSON.stringify({ lockfileVersion: 3, packages: {} })); }
    const result = await scanLockfile(now, { ...o.scan, baseLock: base });
    o.show(result, root);
    const v = verdict(result, o.specs);
    if (v === "error" || v === "blocked") return { status: v, manager };
    if (o.dryRun) return { status: v === "ok" ? "analyzed" : "refused", manager };
    if (v === "attention" && !(await o.confirm())) return { status: "refused", manager };
    keep = true;
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    if (!keep) restore();
    rmSync(tmp, { recursive: true, force: true });
  }
  const done = await exec(installCommand(manager, o), cwd, true);
  return done.code ? { status: "failed", manager, code: done.code } : { status: "installed", manager };
}
