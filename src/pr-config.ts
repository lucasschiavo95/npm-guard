/**
 * Passo da Action: `node dist/pr-config.js <lista de arquivos> <pasta com os da base> <lockfile>` escreve, em Markdown,
 * o que o PR mudou FORA do lockfile (a lista vem do `git diff -z`, rodado pela Action) e que muda o que a instalação baixa ou executa. O scan analisa os pacotes do registry público, e um PR
 * pode apontar para outro registry, trocar o próprio yarn guardado no repositório ou liberar o script de
 * instalação de um pacote. É aviso, não reprova: tudo isso tem uso legítimo.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { t } from "./i18n.js";
import { code } from "./report.js";

/** Escolhem o registry, trocam dependências ou rodam código na instalação: qualquer mudança conta. */
const CONFIG = /^(\.npmrc|\.yarnrc(\.yml)?|bunfig\.toml|\.pnpmfile\.[cm]js|\.npm-extension\.[cm]js|(\.yarn\/(releases|plugins)\/).+)$/i;
/** Do pnpm: o efeito aparece no lockfile, que o scan já compara. As outras chaves são configuração. */
const IN_LOCKFILE = new Set(["packages", "catalog", "catalogs", "overrides", "patchedDependencies", "peerDependencyRules", "packageExtensions"]);

/**
 * Lê um arquivo da base ou do PR ("" se não existe). "RC" é o texto dos arquivos de configuração da pasta, que podem
 * apontar para um programa em outro lugar do repositório (`yarnPath: tools/yarn.cjs`, `pnpmfile`).
 */
type Show = (ref: "BASE" | "HEAD" | "RC", path: string) => string;

/** Chaves da raiz de um `pnpm-workspace.yaml`, com o texto de cada uma. O que não é `chave:` simples fica em "?". */
export function topLevelBlocks(text: string): Map<string, string> {
  const out = new Map<string, string>();
  let key = "?";
  for (const line of text.replace(/^\uFEFF/, "").split(/\r\n|\r|\n/)) {
    if (!line.trim() || /^\s*#/.test(line)) continue;
    if (/^\S/.test(line) && !/^-(\s|$)/.test(line)) key = /^(["']?)([\w-]+)\1\s*:(\s|$)/.exec(line)?.[2] ?? "?";
    out.set(key, `${out.get(key) ?? ""}${line.trimEnd()}\n`);
  }
  return out;
}

/** Campos do `package.json` que liberam scripts de instalação ou configuram o pnpm. `null`: JSON inválido. */
export function installFields(text: string): Map<string, string> | null {
  let pkg: Record<string, unknown>;
  try { pkg = JSON.parse(text.replace(/^\uFEFF/, "") || "{}"); } catch { return null; }
  const out = new Map<string, string>();
  for (const field of ["allowScripts", "trustedDependencies", "dependenciesMeta"])
    if (pkg?.[field] !== undefined) out.set(field, JSON.stringify(pkg[field]));
  // O Corepack aceita um endereço no lugar da versão: `"yarn@https://…/yarn.js"`.
  if (typeof pkg?.packageManager === "string" && pkg.packageManager.includes("://")) out.set("packageManager", pkg.packageManager);
  if (pkg?.pnpm && typeof pkg.pnpm === "object")
    for (const [k, v] of Object.entries(pkg.pnpm)) if (!IN_LOCKFILE.has(k)) out.set(`pnpm.${k}`, JSON.stringify(v));
  return out;
}

/** Os caminhos citados numa configuração: o valor inteiro de cada linha (`yarnPath: "minhas tools/yarn"`) e os `.js` soltos. */
function* mentioned(text: string): Generator<string> {
  for (const line of text.split(/\r\n|\r|\n/)) {
    const at = line.search(/[:=]/), space = line.trim().indexOf(" "); // o .yarnrc do yarn 1 separa com espaço
    for (const v of [at < 0 ? "" : line.slice(at + 1), space < 0 ? "" : line.trim().slice(space + 1)]) {
      const value = v.trim().replace(/^["']|["']$/g, "");
      if (value && value.length < 1000) yield value;
    }
  }
  for (const [ref] of text.matchAll(/(?<![\w@.+/-])[\w@.+/-]+\.[cm]?js\b/g)) yield ref;
}

/**
 * O que roda sozinho quando alguém abre o projeto no editor ou no assistente de IA. Os worms de 2026 se espalham assim: um
 * commit com `.claude/settings.json` ou `.vscode/tasks.json`, sem tocar em nenhuma dependência.
 */
const AUTORUN: readonly [file: RegExp, trigger: RegExp][] = [
  [/(^|\/)\.claude\/settings(\.local)?\.json$/i, /"(hooks|apiKeyHelper|statusLine|awsAuthRefresh|awsCredentialExport|otelHeadersHelper)"\s*:/],
  [/(^|\/)\.vscode\/tasks\.json$|\.code-workspace$/i, /\bfolderOpen\b/],
  [/(^|\/)\.(cursor|codex)\/hooks\.json$/i, /\S/],
  [/(^|\/)\.gemini\/settings\.json$/i, /"hooks"\s*:/],
  // A pasta inteira trocada por um link para outra: o arquivo de verdade está em outro lugar do PR.
  [/(^|\/)\.(claude|vscode|cursor|codex|gemini)$/i, /^/],
];
/** Os arquivos do PR, em qualquer pasta, que passam a ter (ou mudam) um gatilho desses. */
export function autorunChanges(files: ReadonlySet<string>, show: Show): string[] {
  const found = [...files].filter((f) => AUTORUN.some(([file, trigger]) =>
    // O JSON aceita `"\u0066olderOpen"`, que o editor lê como folderOpen.
    file.test(f) && trigger.test(show("HEAD", f).replace(/\\u([0-9a-f]{4})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))))));
  return found.sort().map(code);
}

const changedKeys = (a: Map<string, string>, b: Map<string, string>) =>
  [...new Set([...a.keys(), ...b.keys()])].filter((k) => a.get(k) !== b.get(k));

/** O que mudou, já em Markdown, para as pastas da raiz e do lockfile. */
export function configChanges(files: ReadonlySet<string>, dirs: readonly string[], show: Show): string[] {
  const out = new Set<string>();
  const at = (dir: string, f: string) => posix.normalize(posix.join(dir, f));
  for (const dir of dirs) {
    // Caminhos relativos a esta pasta (`""` para os de fora dela).
    const changed = [...files].map((f) => (dir === "." ? f : f.startsWith(`${dir}/`) ? f.slice(dir.length + 1) : ""));
    for (const f of changed) {
      const m = CONFIG.exec(f);
      if (m) out.add(code(at(dir, m[3] ?? f)));
    }
    for (const ref of mentioned(show("RC", dir))) {
      const f = posix.normalize(ref);
      if (files.has(at(dir, f)) && !CONFIG.test(f)) out.add(code(at(dir, f)));
    }
    const ws = at(dir, "pnpm-workspace.yaml");
    if (files.has(ws)) {
      const keys = changedKeys(topLevelBlocks(show("BASE", ws)), topLevelBlocks(show("HEAD", ws))).filter((k) => !IN_LOCKFILE.has(k));
      if (keys.length) out.add(`${code(ws)}${keys.includes("?") ? "" : ` (${keys.map(code).join(", ")})`}`);
    }
    const manifest = at(dir, "package.json");
    if (files.has(manifest)) {
      const [a, b] = [installFields(show("BASE", manifest)) ?? new Map<string, string>(), installFields(show("HEAD", manifest))];
      const keys = b ? changedKeys(a, b) : [];
      if (keys.length || !b) out.add(`${code(manifest)}${keys.length ? ` (${keys.map(code).join(", ")})` : ""}`);
    }
    // O npm e o pnpm gravam o hash do patch no lockfile (o scan avisa); o bun, só o caminho.
    const bun = show("HEAD", at(dir, "bun.lock"));
    if (bun) for (const f of changed) if (f.endsWith(".patch") && bun.includes(JSON.stringify(f))) out.add(code(at(dir, f)));
  }
  return [...out];
}

function main(listFile: string, baseDir: string, lockfile: string): void {
  const files = new Set(readFileSync(listFile, "utf8").split("\0").filter(Boolean));
  const show: Show = (ref, path) => { try { return readFileSync(ref === "HEAD" ? path : ref === "RC" ? join(baseDir, path, "rc") : join(baseDir, path), "utf8"); } catch { return ""; } };
  const dir = posix.dirname(posix.normalize(lockfile));

  const allowlist = posix.join(dir, ".npm-guard.json");
  if (files.has(allowlist))
    console.log(t(`\n> ⚠️ **Este PR altera o \`.npm-guard.json\`** (lista de dependências aprovadas). Revise essa mudança com atenção: dependências aprovadas ali não aparecem neste relatório.`,
      `\n> ⚠️ **This PR changes \`.npm-guard.json\`** (the list of approved dependencies). Review that change carefully: dependencies approved there do not show up in this report.`));
  const autorun = autorunChanges(files, show);
  if (autorun.length) {
    const list = autorun.slice(0, 20).join(", ") + (autorun.length > 20 ? "…" : "");
    console.log(t(`\n> ⚠️ **Este PR altera o que roda sozinho ao abrir o projeto** no editor ou no assistente de IA: ${list}. Worms do npm se espalham por esses arquivos: leia os comandos deles antes de abrir este branch na sua máquina.`,
      `\n> ⚠️ **This PR changes what runs by itself when the project is opened** in the editor or the AI assistant: ${list}. npm worms spread through these files: read their commands before opening this branch on your machine.`));
  }
  const changes = configChanges(files, [...new Set([".", dir])], show);
  if (!changes.length) return;
  const list = changes.slice(0, 20).join(", ") + (changes.length > 20 ? "…" : "");
  console.log(t(`\n> ⚠️ **Este PR altera a configuração do gerenciador de pacotes**: ${list}. Ela pode trocar o registry de onde os pacotes são baixados, liberar scripts de instalação ou rodar código na instalação, e o npm-guard só analisa os pacotes do registry público: revise essa mudança com atenção.`,
    `\n> ⚠️ **This PR changes the package manager configuration**: ${list}. It can change the registry packages are downloaded from, allow install scripts or run code during the install, and npm-guard only analyzes the packages in the public registry: review that change carefully.`));
}

const [, self, listFile, baseDir, lockfile] = process.argv;
if (self && listFile && baseDir && lockfile && realpathSync(self) === fileURLToPath(import.meta.url)) main(listFile, baseDir, lockfile);
