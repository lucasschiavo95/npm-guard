import { filesInScripts, packageDirs, packagePath } from "./tarball.js";
import { INSTALL_SCRIPTS } from "./types.js";

/**
 * Comandos que o node-gyp executa ao compilar: expansões `<!(…)`/`<!@(…)` (rodam ao ler o arquivo) e as
 * listas `"action": […]` (rodam no build). É o que um binding.gyp malicioso usa para baixar e executar algo.
 */
export function gypCommands(text: string): string[] {
  const out: string[] = [];
  for (let i = text.indexOf("<!"); i !== -1; i = text.indexOf("<!", i + 2)) {
    const open = text.indexOf("(", i);
    if (open === -1 || !/^@?(pymod_do_main)?$/.test(text.slice(i + 2, open))) continue;
    let depth = 0;
    for (let j = open; j < text.length; j++) {
      if (text[j] === "(") depth++;
      else if (text[j] === ")" && --depth === 0) { out.push(text.slice(open + 1, j)); break; }
    }
  }
  for (const m of text.matchAll(/["']action["']\s*:\s*\[([^\]]*)\]/g))
    out.push([...m[1].matchAll(/["']((?:\\.|[^"'\\])*)["']/g)].map((x) => x[1]).join(" "));
  return out;
}

export interface InstallPlan {
  /** Corpo de cada script de instalação, juntando tudo o que roda naquela fase. */
  scripts: Record<string, string>;
  /** Arquivos do tarball (caminho instalado) que esses scripts podem executar. */
  files: Set<string>;
}

function readJson(b: Buffer | undefined): { scripts?: Record<string, unknown>; gypfile?: unknown } {
  try {
    const v: unknown = JSON.parse(b?.toString("utf8") ?? "{}");
    return v && typeof v === "object" ? v : {};
  } catch {
    return {}; // package.json ilegível: fica só o que o registry diz
  }
}

/**
 * O que a instalação do pacote executa. Três fontes que o registry sozinho não mostra:
 * - os scripts do package.json de dentro do tarball (o que o yarn e o pnpm leem), além dos do registry (o que o
 *   npm usa): publicados diferentes, um escondia o outro;
 * - o `node-gyp rebuild` implícito: com um binding.gyp e sem script de instalação, o npm o roda sozinho, e o
 *   binding.gyp pode executar comandos (entram no corpo do script, onde são avaliados);
 * - as dependências embutidas (bundleDependencies): o npm executa os scripts de instalação delas também.
 */
export function installPlan(registry: Record<string, string> | undefined, all: Map<string, Buffer>): InstallPlan {
  const scripts: Record<string, string> = {};
  const files = new Set<string>();
  for (const dir of packageDirs(all)) {
    const own = readJson(all.get(`${dir}package.json`));
    const mine: Record<string, string> = {};
    for (const k of INSTALL_SCRIPTS) {
      const bodies = [dir === "" ? registry?.[k] : undefined, own.scripts?.[k]].filter((x): x is string => typeof x === "string" && x.trim() !== "");
      if (bodies.length) mine[k] = [...new Set(bodies)].join(" ; ");
    }
    const gyp = all.get(`${dir}binding.gyp`);
    if (gyp && own.gypfile !== false) {
      if (!mine.install && !mine.preinstall) mine.install = "node-gyp rebuild";
      const cmds = gypCommands(gyp.toString("utf8"));
      if (cmds.length && INSTALL_SCRIPTS.some((k) => /\bnode-gyp\b/.test(mine[k] ?? ""))) mine.install = `${mine.install} ; binding.gyp: ${cmds.join(" ; ")}`;
    }
    for (const [k, body] of Object.entries(mine)) {
      // Os arquivos citados no script são relativos à pasta do pacote que o executa.
      for (const tok of filesInScripts([body])) {
        const p = packagePath(`${dir}package.json`, tok);
        if (p) files.add(p);
      }
      const labeled = dir ? `[${dir.replace(/\/$/, "")}] ${body}` : body;
      scripts[k] = scripts[k] ? `${scripts[k]} ; ${labeled}` : labeled;
    }
  }
  return { scripts, files };
}
