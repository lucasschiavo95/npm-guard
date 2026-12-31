#!/usr/bin/env node
import { existsSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { createRequire } from "node:module";
import { Command } from "commander";
import { scanPackage } from "./scan.js";
import { baselineLockfile, scanLockfile } from "./scan-lock.js";
import { addAllow } from "./config.js";
import { LOCKFILES, lockfilesIn, usedLockfile } from "./lockfile.js";
import { NotOnNpm, parseSpec } from "./registry.js";
import { distance, findLookalike } from "./typosquat.js";
import { c, DOWNLOADS_FAILED, log, one, parseLevel, printReport, printScan, renderMarkdown, resemblesNote } from "./report.js";
import { setLang, t } from "./i18n.js";
import { mistyped, ownScripts, safeInstall, validSpec, workspaceRoot } from "./safe-install.js";
import { createInterface } from "node:readline/promises";
import { renderSarif } from "./sarif.js";
import { LEVEL_RANK } from "./types.js";
import { withKnownMalware, withReleaseAge } from "./score.js";
import { knownMalicious } from "./osv.js";

// --lang é lido antes de montar os comandos: os textos da ajuda (--help) já saem no idioma escolhido.
const langArg = process.argv.findIndex((a) => a === "--lang" || a.startsWith("--lang="));
if (langArg !== -1) {
  const v = process.argv[langArg].includes("=") ? process.argv[langArg].split("=")[1] : process.argv[langArg + 1];
  if (!setLang(v ?? "")) { console.error(`--lang: use pt ou en / use pt or en (${v ?? ""})`); process.exit(2); }
}

/** O lockfile indicado ou, com uma pasta ou sem nada, todos os da pasta. Sem nenhum, explica o que fazer e sai com código 2. */
function lockfilesFor(arg: string | undefined): string[] {
  const dir = arg === undefined ? "." : existsSync(arg) && statSync(arg).isDirectory() ? arg : null;
  // usedLockfile antes de conferir: um package-lock.json trocado por npm-shrinkwrap.json não existe mais, e o outro vale.
  if (dir === null && existsSync(usedLockfile(arg!))) return [usedLockfile(arg!)];
  const found = dir === null ? [] : lockfilesIn(dir);
  if (found.length) {
    const root = arg === undefined ? workspaceRoot(dir!) : undefined;
    if (root && lockfilesIn(root).length)
      console.error(c.yellow(t(`Atenção: esta pasta faz parte do workspace de ${relative(process.cwd(), root)}, e o lockfile usado na instalação é o de lá: npm-guard scan ${relative(process.cwd(), root)}`,
        `Note: this folder is part of the workspace in ${relative(process.cwd(), root)}, and the lockfile used to install is the one there: npm-guard scan ${relative(process.cwd(), root)}`)));
    return found;
  }
  console.error(dir === null || dir === "."
    ? t(`Arquivo não encontrado: ${arg && dir === null ? arg : "package-lock.json"}`, `File not found: ${arg && dir === null ? arg : "package-lock.json"}`)
    : t(`Nenhum lockfile em ${dir}`, `No lockfile in ${dir}`));
  console.error(dir === null ? whereToRun() : noLockfileHint(dir));
  process.exit(2);
}
const whereToRun = () => t(`Rode dentro da pasta de um projeto que tenha ${LOCKFILES.join(", ")} (ou gere com: npm install --package-lock-only).`,
  `Run inside a project folder that has ${LOCKFILES.join(", ")} (or generate one with: npm install --package-lock-only).`);
/** O motivo mais provável de não haver lockfile na pasta: um bun.lockb binário, ou estar numa subpasta do projeto. */
function noLockfileHint(dir: string): string {
  if (existsSync(join(dir, "bun.lockb")))
    return t("Há um bun.lockb (binário), que não é suportado. Gere o bun.lock em texto com: bun install --save-text-lockfile",
      "There is a bun.lockb (binary), which is not supported. Generate the text bun.lock with: bun install --save-text-lockfile");
  const up = withLockfile(dir);
  if (!up) return whereToRun();
  const path = relative(process.cwd(), up) || ".";
  return t(`Há um lockfile em ${path}: rode lá, ou use npm-guard scan ${path}`, `There is a lockfile in ${path}: run there, or use npm-guard scan ${path}`);
}
/** A pasta mais próxima, a própria ou acima, que tem um lockfile. */
function withLockfile(dir: string): string | undefined {
  for (let up = resolve(dir); ; up = dirname(up)) {
    if (lockfilesIn(up).length) return up;
    if (dirname(up) === up) return;
  }
}
/** `github:a/b`, uma URL ou `./pasta`: não são nomes do registry npm, e o erro do registry (405) não explicaria. */
const REGISTRY_NAME = /^(@[^/\s@:]+\/)?[^/\s@:]+$/;
/** Faixa (`^4`, `1.x`), tag (`latest`) ou `v1.2.3` no lugar da versão: a aprovação é exata, e gravar isso não aprovaria nada. */
const NOT_EXACT = /^[\^~<>=*]|^[a-z]+$|^v\d|(^|\.)[xX*](\.|$)|\s|\|\||^\d+(\.\d+)?$/;
/** Nível digitado errado: recusa em vez de adivinhar (um "--fail-on hgih" não pode virar "médio"). */
function badLevel(option: string, value: string, allowLow: boolean): never {
  const pt = allowLow ? "baixo, medio ou alto" : "medio ou alto";
  const en = allowLow ? "low, medium or high" : "medium or high";
  console.error(t(`${option}: nível inválido "${value}" (use ${pt}).`, `${option}: invalid level "${value}" (use ${en}).`));
  process.exit(2);
}
const { version } = createRequire(import.meta.url)("../package.json") as { version: string };

/** `--min-age`: dias de quarentena (número >= 0). Valor inválido encerra com código 2, como os níveis. */
function parseMinAge(v: string | undefined): number | undefined {
  if (v === undefined || v === "") return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) {
    console.error(t(`--min-age deve ser um número de dias (ex.: 3), não "${v}".`, `--min-age must be a number of days (e.g. 3), not "${v}".`));
    process.exit(2);
  }
  return n || undefined;
}
const OSV_HELP = () => t("não consulta a base de malware conhecido do OSV (envia nome e versão das dependências públicas)",
  "does not query OSV's known-malware database (sends the name and version of public dependencies)");
const MIN_AGE_HELP = () => t("quarentena: versão publicada há menos dias que isso é risco ALTO", "quarantine: a version published fewer days ago than this is HIGH risk");

/** Opções comuns aos comandos que leem um lockfile inteiro (scan e baseline). */
interface LockCliOptions { concurrency: string; cache: boolean; prod?: boolean; minAge?: string; osv: boolean }
const withLockOptions = (cmd: Command) =>
  cmd
    .option("-c, --concurrency <n>", t("downloads em paralelo", "parallel downloads"), "6")
    .option("--no-cache", t("ignora o cache local", "ignores the local cache"))
    .option("--prod", t("ignora devDependencies", "ignores devDependencies"))
    .option(t("--min-age <dias>", "--min-age <days>"), MIN_AGE_HELP())
    .option("--no-osv", OSV_HELP());
const lockScanOptions = (o: LockCliOptions) => ({ concurrency: Math.max(1, Number(o.concurrency) || 6), useCache: o.cache, prodOnly: !!o.prod,
  minAgeDays: parseMinAge(o.minAge), osv: o.osv });

/** Progresso só num terminal: num pipe ou arquivo (npm-guard scan | tee log), o "\r" não apaga a linha e ele vira uma linha enorme. */
function progress(wanted = true) {
  if (!wanted || process.env.CI || !process.stderr.isTTY) return { onProgress: undefined, clear: () => {} };
  return { onProgress: (d: number, n: number) => void process.stderr.write(`\r${c.dim(`${t("analisando", "analyzing")} ${d}/${n}`)}   `),
    clear: () => void process.stderr.write("\r" + " ".repeat(30) + "\r") };
}

/** As mensagens de erro do commander são só em inglês. */
const ERRORS_PT: ReadonlyArray<[RegExp, string]> = [
  [/^error: missing required argument '(.+)'/, "Falta informar: $1"],
  [/^error: unknown option '(.+)'/, "Opção desconhecida: $1"],
  [/^error: option '(.+)' argument missing/, "Falta o valor da opção: $1"],
  [/^error: too many arguments(?: for '(.+)')?.*/, "Argumentos demais para $1 (veja npm-guard $1 --help)"],
  [/\(Did you mean (one of )?(.+)\?\)/, "(Você quis dizer $2?)"],
];
const HEADINGS: Readonly<Record<string, string>> = { "Usage:": "Uso:", "Arguments:": "Argumentos:", "Options:": "Opções:", "Commands:": "Comandos:" };

const program = new Command();
// Antes de criar os comandos, que herdam isto. Código 1 é "há risco": um erro de uso sai com 2, como os outros.
program
  .configureOutput({ outputError: (text, write) => write(t(ERRORS_PT.reduce((m, [re, pt]) => m.replace(re, pt), text), text)) })
  .configureHelp({ styleTitle: (title) => t(HEADINGS[title] ?? title, title) })
  .exitOverride((e) => process.exit(e.exitCode ? 2 : 0))
  .helpOption("-h, --help", t("mostra esta ajuda", "shows this help"))
  .helpCommand(t("help [comando]", "help [command]"), t("mostra a ajuda de um comando", "shows the help of a command"));
const COMMANDS = ["check", "install", "scan", "baseline", "allow"];
// Num programa sem subcomando, `-v` é a versão, como no npm e no node (no `check`, é o --verbose).
if (/^(--lang[= ]\S+ )?-v( --lang[= ]\S+)?$/.test(process.argv.slice(2).join(" "))) { console.log(version); process.exit(0); }
program.on("command:*", ([cmd]: string[]) => {
  const like = COMMANDS.find((k) => distance(cmd, k, 2) <= (k.length > 5 ? 2 : 1));
  console.error(t(`Comando desconhecido: ${cmd}. Os comandos são check, install, scan, baseline e allow (veja npm-guard --help).`,
    `Unknown command: ${cmd}. The commands are check, install, scan, baseline and allow (see npm-guard --help).`));
  console.error(like ? t(`Você quis dizer npm-guard ${like}?`, `Did you mean npm-guard ${like}?`)
    : t(`Para analisar um pacote: npm-guard check ${cmd}`, `To analyze a package: npm-guard check ${cmd}`));
  process.exit(2);
});
program.name("npm-guard").description(t("Analisa pacotes npm em busca de sinais de malware", "Analyzes npm packages for signs of malware")).version(version, "-V, --version", t("mostra a versão", "shows the version"))
  .option("--lang <pt|en>", t("idioma da saída (padrão: o do sistema)", "output language (default: the system's)"));

program
  .command(t("check <pacote...>", "check <package...>"))
  .description(t("Analisa um ou mais pacotes (ex: lodash, express@4.18.2, @scope/pkg)", "Analyzes one or more packages (e.g. lodash, express@4.18.2, @scope/pkg)"))
  .option("--json", t("saída em JSON", "JSON output"))
  .option("-v, --verbose", t("mostra cada ocorrência com arquivo e linha", "shows each occurrence with file and line"))
  .option("--diff", t("compara também com a versão anterior (mais lento, mais preciso)", "also compares with the previous version (slower, more precise)"))
  .option(t("--fail-on <nivel>", "--fail-on <level>"), t("sai com código 1 se o risco for >= nivel (medio|alto)", "exits with code 1 if the risk is >= level (medium|high)"))
  .option(t("--min-age <dias>", "--min-age <days>"), MIN_AGE_HELP())
  .option("--no-osv", OSV_HELP())
  .action(async (pkgs: string[], o: { json?: boolean; verbose?: boolean; diff?: boolean; failOn?: string; minAge?: string; osv: boolean }) => {
    if (o.failOn && parseLevel(o.failOn) < 1) badLevel("--fail-on", o.failOn, false);
    const minAgeDays = parseMinAge(o.minAge);
    let worst = 0;
    const reports = [];
    for (const spec of pkgs) {
      try {
        if (!REGISTRY_NAME.test(parseSpec(spec).name))
          throw new Error(t("só pacotes do registry npm podem ser analisados (ex.: express ou express@4.18.2).", "only packages from the npm registry can be analyzed (e.g. express or express@4.18.2)."));
        let r = withReleaseAge(await scanPackage(spec, { allowTag: true, diff: o.diff, establishedDiff: !o.diff }), { minAgeDays });
        if (o.osv) {
          try {
            const ids = (await knownMalicious([{ name: r.name, version: r.version }])).get(`${r.name}@${r.version}`);
            if (ids) r = withKnownMalware(r, ids);
          } catch {
            console.error(c.yellow(t("Aviso: a consulta ao OSV (malware conhecido) falhou.", "Warning: the OSV lookup (known malware) failed.")));
          }
        }
        if (r.downloadsUnknown) console.error(c.yellow(`${t("Aviso", "Warning")}: ${DOWNLOADS_FAILED(1)}`));
        reports.push(r);
        if (!o.json) printReport(r, !!o.verbose);
        worst = Math.max(worst, LEVEL_RANK[r.level]);
      } catch (e) {
        console.error(`${t("Erro em", "Error in")} ${spec}: ${(e as Error).message}`);
        // Nome que não existe: digitação errada, ou inventado por um assistente de IA. Alguém pode registrá-lo amanhã.
        const like = e instanceof NotOnNpm && findLookalike(parseSpec(spec).name);
        if (like) console.error(t(`Você quis dizer ${like}?`, `Did you mean ${like}?`));
        process.exitCode = 2;
      }
    }
    if (o.json) console.log(JSON.stringify(reports, null, 2));
    if (o.failOn && worst >= parseLevel(o.failOn)) process.exitCode = 1;
  });

program
  .command(t("install [pacote...]", "install [package...]")).aliases(["i", "add"])
  .description(t("Analisa o pacote e tudo o que ele traz e só então instala, com o npm, pnpm, yarn 2+ ou bun do projeto. Sem pacote, analisa e instala o projeto inteiro",
    "Analyzes the package and everything it brings in, and only then installs it, with the project's npm, pnpm, yarn 2+ or bun. With no package, analyzes and installs the whole project"))
  .option("-D, --save-dev", t("instala como devDependency", "installs as a devDependency"))
  .option("-E, --save-exact", t("grava a versão exata no package.json", "writes the exact version to package.json"))
  .option("--ignore-scripts", t("não roda os scripts de instalação dos pacotes", "does not run the packages' install scripts"))
  .option("--dry-run", t("só analisa: não instala nem muda o projeto", "only analyzes: installs nothing and leaves the project unchanged"))
  .option("-y, --yes", t("aceita risco médio e a configuração do projeto sem perguntar (risco alto nunca é aceito)", "accepts medium risk and the project's configuration without asking (high risk is never accepted)"))
  .option(t("--min-age <dias>", "--min-age <days>"), MIN_AGE_HELP())
  .option("--no-osv", OSV_HELP())
  .action(async (specs: string[], o: { saveDev?: boolean; saveExact?: boolean; ignoreScripts?: boolean; dryRun?: boolean; yes?: boolean; minAge?: string; osv: boolean }) => {
    const bad = specs.find((s) => !validSpec(s));
    if (bad !== undefined) {
      console.error(t(`"${one(bad)}": só pacotes do registry npm podem ser analisados (ex.: express ou express@4.18.2).`,
        `"${one(bad)}": only packages from the npm registry can be analyzed (e.g. express or express@4.18.2).`));
      process.exit(2);
    }
    const tty = !!process.stdin.isTTY && !!process.stdout.isTTY;
    const { onProgress, clear } = progress();
    const ask = async (question: string) => {
      if (o.yes) return true;
      if (!tty) return false;
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      // Ctrl+C ou Ctrl+D na pergunta é um não.
      const answer = await new Promise<string>((done) => {
        rl.on("SIGINT", () => done(""));
        rl.on("close", () => done(""));
        void rl.question(question).then(done, () => done(""));
      });
      rl.close();
      return /^(s|sim|y|yes)$/i.test(answer.trim());
    };
    try {
      const r = await safeInstall({
        cwd: process.cwd(), specs, dev: o.saveDev, exact: o.saveExact, ignoreScripts: o.ignoreScripts, dryRun: o.dryRun,
        scan: { concurrency: 6, useCache: true, prodOnly: false, minAgeDays: parseMinAge(o.minAge), osv: o.osv, onProgress },
        show: (result, root) => {
          clear();
          printScan(result, 1, "install");
          for (const m of mistyped(result, specs)) log(`${c.yellow(one(resemblesNote(m)))}\n`);
          const own = specs.length || o.ignoreScripts ? [] : ownScripts(root);
          if (own.length) log(`${c.yellow(t("Este projeto roda na instalação os próprios scripts, que não são analisados (--ignore-scripts não os roda):",
            "This project runs its own scripts on install, which are not analyzed (--ignore-scripts skips them):"))}\n${own.map((x) => `  ${one(x)}`).join("\n")}\n`);
        },
        confirm: () => ask(t("Instalar mesmo assim? [s/N] ", "Install anyway? [y/N] ")),
        remember: !o.yes,
        trust: (items) => {
          log(`${c.yellow(t("A configuração deste projeto roda código próprio já antes da análise, e o npm-guard não analisa esse código:",
            "This project's configuration runs its own code before the analysis, and npm-guard does not analyze that code:"))}\n${items.map((x) => `  ${one(x)}`).join("\n")}`);
          log(`${t("Se o projeto não é seu, leia esses arquivos antes de continuar.", "If this is not your project, read these files before going on.")}\n`);
          return ask(t("Você confia neste projeto? [s/N] ", "Do you trust this project? [y/N] "));
        },
      });
      const undone = t("Nada foi instalado, e o projeto continua como estava.", "Nothing was installed, and the project is unchanged.");
      if (r.status === "installed") console.log(c.green(t("Analisado e instalado.", "Analyzed and installed.")));
      else if (r.status === "analyzed") console.log(undone);
      else if (r.status === "blocked") {
        console.error(`${c.red(c.bold(t("Risco alto.", "High risk.")))} ${undone} ${t("Se você revisou e confia, aprove a versão com o comando acima e rode de novo.", "If you reviewed it and trust it, approve the version with the command above and run again.")}`);
        process.exitCode = 1;
      } else if (r.status === "refused") {
        console.error(`${undone}${!tty && !o.yes && !o.dryRun ? ` ${t("Para instalar mesmo assim, use --yes.", "To install anyway, use --yes.")}` : ""}`);
        process.exitCode = 1;
      } else if (r.status === "error") {
        console.error(`${t("Alguns pacotes não puderam ser analisados: rode de novo.", "Some packages could not be analyzed: run again.")} ${undone}`);
        process.exitCode = 2;
      } else {
        if (r.output) console.error(r.output.trimEnd());
        console.error(r.output !== undefined
          ? `${t(`O ${r.manager} não conseguiu resolver a instalação.`, `${r.manager} could not resolve the installation.`)} ${undone}`
          : t(`A análise passou, mas a instalação com o ${r.manager} falhou (veja acima).`, `The analysis passed, but installing with ${r.manager} failed (see above).`));
        // Defeito do npm 8 a 10 com algumas dependências (o vitest 4, por exemplo): o `npm install` puro quebra igual.
        if (r.output?.includes("reading 'edgesOut'")) console.error(t("Isto é um defeito do npm 10 e anteriores com este pacote, e acontece também sem o npm-guard. Atualize o npm: npm install -g npm@11",
          "This is a bug in npm 10 and older with this package, and it also happens without npm-guard. Update npm: npm install -g npm@11"));
        const like = r.output !== undefined && /\b404\b|not found/i.test(r.output) && specs.map((s) => findLookalike(parseSpec(s).name)).find(Boolean);
        if (like) console.error(t(`Você quis dizer ${like}?`, `Did you mean ${like}?`));
        process.exitCode = 2;
      }
    } catch (e) {
      console.error(`${t("Erro", "Error")}: ${(e as Error).message}`);
      process.exitCode = 2;
    }
  });

withLockOptions(program.command("scan [lockfile]"))
  .description(t("Analisa todas as dependências de um lockfile: package-lock.json, pnpm-lock.yaml, yarn.lock ou bun.lock (padrão: todos os que existirem na pasta)",
    "Analyzes every dependency in a lockfile: package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock (default: every one in the folder)"))
  .option("--all", t("mostra todos os pacotes, inclusive de risco baixo", "shows every package, including low risk"))
  .option(t("--min <nivel>", "--min <level>"), t("nível mínimo exibido: baixo | medio | alto", "minimum level shown: low | medium | high"), t("medio", "medium"))
  .option("--base <lockfile>", t("analisa só o que é novo ou mudou em relação a este lockfile, ou aos desta pasta (ex.: o da branch base do PR)",
    "analyzes only what is new or changed compared with this lockfile, or with the ones in this folder (e.g. the PR base branch's)"))
  .option("--json", t("saída em JSON", "JSON output"))
  .option("--markdown", t("saída em Markdown (comentário de PR)", "Markdown output (PR comment)"))
  .option(t("--sarif <arquivo>", "--sarif <file>"), t("também grava os alertas em SARIF (aba Security do GitHub)", "also writes the alerts as SARIF (GitHub Security tab)"))
  .option(t("--fail-on <nivel>", "--fail-on <level>"), t("sai com código 1 se algum pacote não aprovado tiver risco >= nivel (medio|alto)",
    "exits with code 1 if any unapproved package has risk >= level (medium|high)"))
  .action(async (lockfile: string | undefined, o: LockCliOptions & { all?: boolean; min: string; base?: string; json?: boolean; markdown?: boolean; sarif?: string; failOn?: string }) => {
    const files = lockfilesFor(lockfile);
    // Uma pasta em --base: os lockfiles que ela tiver, com as mesmas regras (é o que a Action usa).
    const base = o.base && existsSync(o.base) ? (statSync(o.base).isDirectory() ? lockfilesIn(o.base) : [usedLockfile(o.base)]) : [];
    if (o.base && !base.length) {
      console.error(t(`Lockfile base não encontrado: ${o.base}`, `Base lockfile not found: ${o.base}`));
      process.exit(2);
    }
    const minLevel = o.all ? 0 : parseLevel(o.min);
    const failLevel = o.failOn ? parseLevel(o.failOn) : null;
    if (minLevel < 0) badLevel("--min", o.min, true);
    if (failLevel !== null && failLevel < 1) badLevel("--fail-on", o.failOn!, false);
    const { onProgress, clear } = progress(!o.json && !o.markdown);
    try {
      const result = await scanLockfile(files, {
        ...lockScanOptions(o),
        baseLock: base,
        onProgress,
      });
      clear();
      if (result.prodIgnored) console.error(c.dim(t("Aviso: o yarn.lock não diz o que é devDependency; --prod foi ignorado e tudo foi analisado.",
        "Note: yarn.lock does not record devDependencies; --prod was ignored and everything was analyzed.")));

      if (o.json) console.log(JSON.stringify(result, null, 2));
      else if (o.markdown) process.stdout.write(renderMarkdown(result, minLevel));
      else printScan(result, minLevel);
      if (o.sarif) writeFileSync(o.sarif, renderSarif(result, version));

      if (failLevel) {
        const risky = result.entries.some((e) => e.report && !e.allowed && LEVEL_RANK[e.report.level] >= failLevel);
        // Dependência que passou a vir de fora do registry não pôde ser analisada: conta como risco alto.
        if (risky || result.newUnanalyzed?.length) process.exitCode = 1;
        // Com um limite definido, o que não pôde ser verificado (erro de rede, versão inexistente) não passa em silêncio.
        else if (result.entries.some((e) => e.error)) {
          console.error(t("Alguns pacotes não puderam ser analisados: rode de novo.", "Some packages could not be analyzed: run again."));
          process.exitCode = 2;
        }
      }
    } catch (e) {
      console.error(`${t("Erro", "Error")}: ${(e as Error).message}`);
      process.exitCode = 2;
    }
  });

withLockOptions(program.command("baseline [lockfile]"))
  .description(t("Aceita o estado atual do lockfile (menos pacotes com sinal forte): depois só o que mudar alerta",
    "Accepts the lockfile's current state (except packages with strong signals): from then on only what changes alerts"))
  .action(async (lockfile: string | undefined, o: LockCliOptions) => {
    const files = lockfilesFor(lockfile);
    try {
      const { onProgress, clear } = progress();
      const r = await baselineLockfile(files, { ...lockScanOptions(o), onProgress });
      clear();
      log(`\n${c.bold("npm-guard baseline")}  ${c.dim(r.lockfile)}`);
      console.log(r.accepted.length
        ? t(`${c.green(`${r.accepted.length} versão(ões) aceita(s)`)} em .npm-guard.json (faça commit desse arquivo).`,
            `${c.green(`${r.accepted.length} version(s) accepted`)} in .npm-guard.json (commit this file).`)
        : t("Nada novo para aceitar.", "Nothing new to accept."));
      if (r.excluded.length) {
        console.log(`\n${c.yellow(t(`${r.excluded.length} pacote(s) NÃO aceito(s): têm sinal forte e pedem revisão:`, `${r.excluded.length} package(s) NOT accepted: they have strong signals and need review:`))}`);
        for (const e of r.excluded) {
          const why = e.report!.signals.slice(0, 2).map((s) => s.reason);
          if (e.report!.installSteals) why.unshift(t("O que a instalação executa lê credenciais e usa rede", "What the install runs reads credentials and uses the network"));
          log(`  ${one(`${e.dep.name}@${e.dep.version}`)}  ${c.dim(one(why.join("; ")))}`);
        }
      }
      console.log(c.dim("\n" + t("Atenção: o baseline aceita o que já está no lockfile. Um pacote já comprometido hoje, sem sinal forte, seria aceito.",
        "Note: baseline accepts what is already in the lockfile. A package already compromised today, with no strong signal, would be accepted.") + "\n"));
    } catch (e) {
      console.error(`${t("Erro", "Error")}: ${(e as Error).message}`);
      process.exitCode = 2;
    }
  });

program
  .command(t("allow <pacote@versao...>", "allow <package@version...>"))
  .description(t("Marca versões exatas como revisadas em .npm-guard.json (uma versão nova é comparada com a aprovada)",
    "Marks exact versions as reviewed in .npm-guard.json (a new version is compared with the approved one)"))
  .option(t("--lockfile <arquivo>", "--lockfile <file>"), t("grava no .npm-guard.json ao lado deste lockfile (padrão: na pasta do projeto)",
    "writes to the .npm-guard.json next to this lockfile (default: in the project's folder)"))
  .action((specs: string[], o: { lockfile?: string }) => {
    const parsed = specs.map((s) => {
      const { name, version } = parseSpec(s);
      if (!version || NOT_EXACT.test(version)) { console.error(t(`Informe a versão exata: ${name}@1.2.3`, `Give the exact version: ${name}@1.2.3`)); process.exit(2); }
      return { name, version };
    });
    const f = addAllow(o.lockfile ? dirname(resolve(o.lockfile)) : withLockfile(process.cwd()) ?? process.cwd(), parsed);
    console.log(`${t("Aprovado em", "Approved in")} ${f}: ${parsed.map((p) => `${p.name}@${p.version}`).join(", ")}`);
  });

program.parseAsync();
