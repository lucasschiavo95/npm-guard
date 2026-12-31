/**
 * O que, na configuração do PRÓPRIO projeto, faz o gerenciador rodar código já ao atualizar o lockfile, ou seja, antes
 * de qualquer análise: .pnpmfile.cjs, `yarnPath` e plugins do yarn, o `scanner` do bun. Num projeto recém-clonado isso
 * é código de outra pessoa; as falhas "PackageGate" (2026) usam essas mesmas portas. O `git=` do .npmrc não está aqui:
 * o install o anula na linha de comando (ver `NO_PROJECT_GIT` em safe-install.ts).
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { cacheDir } from "./cache.js";
import { topLevelBlocks } from "./pr-config.js";
import { t } from "./i18n.js";
import { fetchPackument } from "./registry.js";
import type { Manager, Run } from "./safe-install.js";
import { downloadTarball, readTarball, verifyIntegrity } from "./tarball.js";

export interface ProjectCode {
  /** O que mostrar: "arquivo: chave=valor" ou só o arquivo. */
  items: string[];
  /** Muda se a pasta, a configuração ou os arquivos citados mudarem. */
  hash: string;
}

const read = (file: string): string | null => { try { return readFileSync(file, "utf8").replace(/^\uFEFF/, ""); } catch { return null; } };
const isFile = (file: string): boolean => { try { return statSync(file).isFile(); } catch { return false; } };
/** Tira as aspas; entre aspas duplas valem os escapes do JSON (`"\u0067it"` é `git`), como o npm lê. */
const unquote = (s: string): string => {
  const v = s.trim();
  if (/^".*"$/.test(v)) try { return String(JSON.parse(v)); } catch { /* aspas soltas */ }
  return v.replace(/^(["'])(.*)\1$/, "$2");
};

const YAML_CODE = { pnpm: ["pnpmfile", "globalPnpmfile", "configDependencies"], yarn: ["yarnPath", "plugins"] };

/**
 * O pnpm até o 10 também aceita o `pnpmfile` pelo .npmrc, e até um `pnpm config get` já roda esse arquivo. Quem responde
 * é o npm: `npm config get` não roda nada e lê o arquivo como o pnpm (com aspas, escapes e `${VAR}`). A configuração
 * pessoal fica de fora: ela é de quem instala, não do projeto. O comando não funciona dentro de um pacote de workspace
 * sem `--workspaces=false`; o .npmrc da raiz é lido à parte.
 */
async function npmrcPnpmfiles(cwd: string, exec: Run): Promise<[line: string, target?: string][]> {
  const none = join(cacheDir(), "no-config");
  try {
    const { code, output } = await exec(["npm", "config", "get", "pnpmfile", "global-pnpmfile", `--userconfig=${none}`, `--globalconfig=${none}-global`, "--workspaces=false"], cwd, false);
    if (code === 0)
      return [...output.matchAll(/^((?:global-)?pnpmfile)=(.*?)\r?$/gm)].filter(([, , v]) => v && v !== "undefined" && v !== "null").map(([line, , v]) => [line.trim(), v]);
  } catch { /* sem o npm na máquina */ }
  return [[t("não consegui conferir (npm config get pnpmfile falhou)", "could not be checked (npm config get pnpmfile failed)")]];
}

/** O yarn guardado no repositório é, byte a byte, o que o time do yarn publicou no npm? (É o que o `yarn set version` grava.) */
async function officialYarn(file: string): Promise<boolean> {
  const version = /(?:^|[\\/])yarn-(\d+\.\d+\.\d+(?:-[\w.]+)?)\.cjs$/.exec(file)?.[1];
  if (!version || !isFile(file)) return false;
  try {
    const dist = (await fetchPackument("@yarnpkg/cli-dist")).versions[version]?.dist;
    if (!dist) return false;
    const tgz = await downloadTarball(dist.tarball);
    return verifyIntegrity(tgz, dist.integrity) === true && !!readTarball(tgz).get("bin/yarn.js")?.equals(readFileSync(file));
  } catch {
    return false; // sem como conferir: pergunta
  }
}

/** A pasta e as de cima, que os gerenciadores também leem. A pasta pessoal não: a configuração de lá é de quem instala. */
function configDirs(cwd: string): string[] {
  const out = [resolve(cwd)];
  for (let d = dirname(out[0]); d !== resolve(homedir()) && d !== dirname(d); d = dirname(d)) out.push(d);
  return out;
}

export async function projectCode(cwd: string, root: string, manager: Manager, exec: Run): Promise<ProjectCode> {
  const items: string[] = [];
  const h = createHash("sha256");
  const add = (dir: string, file: string, detail = "", target?: string) => {
    items.push(`${relative(resolve(cwd), join(dir, file)) || file}${detail ? `: ${detail}` : ""}`);
    for (const f of [join(dir, file), ...(target ? [resolve(dir, target)] : [])]) h.update(`${f}\0`).update(isFile(f) ? readFileSync(f) : "").update("\0");
  };
  if (manager === "pnpm")
    for (const dir of new Set([resolve(cwd), resolve(root)])) for (const [line, target] of await npmrcPnpmfiles(dir, exec)) add(dir, ".npmrc (pnpm)", line, target);
  for (const dir of configDirs(cwd)) {
    if (manager === "npm" || manager === "pnpm")
      for (const ext of ["cjs", "mjs", "js"]) {
        const f = manager === "npm" ? `.npm-extension.${ext}` : `.pnpmfile.${ext}`;
        if (existsSync(join(dir, f))) add(dir, f);
      }
    if (manager === "pnpm" || manager === "yarn") {
      const file = manager === "pnpm" ? "pnpm-workspace.yaml" : ".yarnrc.yml";
      const blocks = topLevelBlocks(read(join(dir, file)) ?? "");
      for (const key of YAML_CODE[manager]) {
        const block = blocks.get(key);
        if (block === undefined) continue;
        const value = unquote(block.slice(block.indexOf(":") + 1).replace(/\s#.*$/m, ""));
        if (key === "yarnPath" && await officialYarn(resolve(dir, value))) continue;
        add(dir, file, value.includes("\n") ? key : `${key}: ${value}`, value.includes("\n") ? undefined : value);
      }
      // Uma chave escrita de um jeito que não sabemos ler (`{ yarnPath: x }`, `"yarn\\u0050ath": x`) não passa em silêncio.
      if ((blocks.get("?") ?? "").split("\n").some((l) => l && !/^(---|\.\.\.|%)/.test(l))) add(dir, file);
    }
    if (manager === "yarn") {
      const old = /^\s*"?yarn-path"?[\s:]+(.+)$/m.exec(read(join(dir, ".yarnrc")) ?? "")?.[1];
      if (old && !(await officialYarn(resolve(dir, unquote(old))))) add(dir, ".yarnrc", `yarn-path ${unquote(old)}`, unquote(old));
    }
    if (manager === "bun" && /^[^#\n]*\bscanner\b/m.test(read(join(dir, "bunfig.toml")) ?? "")) add(dir, "bunfig.toml", "scanner");
    // O Corepack aceita um endereço no lugar da versão: `"yarn@https://…/yarn.js"`.
    const pm = /"packageManager"\s*:\s*"([^"]*:\/\/[^"]*)"/.exec(read(join(dir, "package.json")) ?? "")?.[1];
    if (pm) add(dir, "package.json", `packageManager: ${pm}`);
  }
  return { items, hash: h.digest("hex") };
}

// Fica fora do projeto: um repositório não tem como se declarar confiável.
const trustFile = () => join(cacheDir(), "trusted.json");
const trusted = (): string[] => { try { const v = JSON.parse(readFileSync(trustFile(), "utf8")); return Array.isArray(v) ? v : []; } catch { return []; } };
export const isTrusted = (hash: string): boolean => trusted().includes(hash);
/** Lembra a resposta, para perguntar de novo só quando esses arquivos mudarem. */
export function rememberTrust(hash: string): void {
  try {
    mkdirSync(cacheDir(), { recursive: true });
    writeFileSync(trustFile(), JSON.stringify([...trusted().filter((x) => x !== hash), hash].slice(-500)));
  } catch { /* sem onde guardar: pergunta de novo na próxima */ }
}
