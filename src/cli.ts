#!/usr/bin/env node
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { Command } from "commander";
import { scanPackage } from "./scan.js";
import { baselineLockfile, scanLockfile } from "./scan-lock.js";
import { addAllow } from "./config.js";
import { parseSpec } from "./registry.js";
import { c, parseLevel, printReport, printScan, renderMarkdown } from "./report.js";

const LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];
/** O primeiro lockfile que existir na pasta atual (ou package-lock.json, para a mensagem de erro). */
const findLockfile = () => LOCKFILES.find((f) => existsSync(f)) ?? LOCKFILES[0];
const { version } = createRequire(import.meta.url)("../package.json") as { version: string };

const program = new Command();
program.name("npm-guard").description("Analisa pacotes npm em busca de sinais de malware").version(version);

program
  .command("check <pacote...>")
  .description("Analisa um ou mais pacotes (ex: lodash, express@4.18.2, @scope/pkg)")
  .option("--json", "saída em JSON")
  .option("-v, --verbose", "mostra cada ocorrência com arquivo e linha")
  .option("--diff", "compara também com a versão anterior (mais lento, mais preciso)")
  .option("--fail-on <nivel>", "sai com código 1 se o risco for >= nivel (medio|alto)")
  .action(async (pkgs: string[], o: { json?: boolean; verbose?: boolean; diff?: boolean; failOn?: string }) => {
    let worst = 0;
    const reports = [];
    for (const spec of pkgs) {
      try {
        const r = await scanPackage(spec, { diff: o.diff });
        reports.push(r);
        if (!o.json) printReport(r, !!o.verbose);
        worst = Math.max(worst, r.level === "ALTO" ? 2 : r.level === "MÉDIO" ? 1 : 0);
      } catch (e) {
        console.error(`Erro em ${spec}: ${(e as Error).message}`);
        process.exitCode = 2;
      }
    }
    if (o.json) console.log(JSON.stringify(reports, null, 2));
    if (o.failOn && worst >= Math.max(1, parseLevel(o.failOn))) process.exitCode = 1;
  });

program
  .command("scan [lockfile]")
  .description("Analisa todas as dependências de um lockfile: package-lock.json, pnpm-lock.yaml ou yarn.lock (padrão: o que existir na pasta)")
  .option("-c, --concurrency <n>", "downloads em paralelo", "6")
  .option("--no-cache", "ignora o cache local")
  .option("--prod", "ignora devDependencies")
  .option("--all", "mostra todos os pacotes, inclusive de risco baixo")
  .option("--min <nivel>", "nível mínimo exibido: baixo | medio | alto", "medio")
  .option("--base <lockfile>", "analisa só o que é novo ou mudou em relação a este lockfile (ex.: o da branch base do PR)")
  .option("--json", "saída em JSON")
  .option("--markdown", "saída em Markdown (comentário de PR)")
  .option("--fail-on <nivel>", "sai com código 1 se algum pacote não aprovado tiver risco >= nivel (medio|alto)")
  .action(async (lockfile: string | undefined, o: { concurrency: string; cache: boolean; prod?: boolean; all?: boolean; min: string; base?: string; json?: boolean; markdown?: boolean; failOn?: string }) => {
    const file = lockfile ?? findLockfile();
    if (!existsSync(file)) {
      console.error(`Arquivo não encontrado: ${file}\nRode dentro da pasta de um projeto que tenha ${LOCKFILES.join(", ")} (ou gere com: npm install --package-lock-only).`);
      process.exit(2);
    }
    if (o.base && !existsSync(o.base)) {
      console.error(`Lockfile base não encontrado: ${o.base}`);
      process.exit(2);
    }
    const showProgress = !o.json && !o.markdown && !process.env.CI;
    try {
      const result = await scanLockfile(file, {
        concurrency: Math.max(1, Number(o.concurrency) || 6),
        useCache: o.cache,
        prodOnly: !!o.prod,
        baseLock: o.base,
        onProgress: showProgress ? (d, t) => process.stderr.write(`\r${c.dim(`analisando ${d}/${t}`)}   `) : undefined,
      });
      if (showProgress) process.stderr.write("\r" + " ".repeat(30) + "\r");
      if (result.prodIgnored) console.error(c.dim("Aviso: o yarn.lock não diz o que é devDependency; --prod foi ignorado e tudo foi analisado."));

      if (o.json) console.log(JSON.stringify(result, null, 2));
      else if (o.markdown) process.stdout.write(renderMarkdown(result, o.all ? 0 : parseLevel(o.min)));
      else printScan(result, o.all ? 0 : parseLevel(o.min));

      if (o.failOn) {
        const t = Math.max(1, parseLevel(o.failOn));
        const rank = { BAIXO: 0, "MÉDIO": 1, ALTO: 2 } as const;
        if (result.entries.some((e) => e.report && !e.allowed && rank[e.report.level] >= t)) process.exitCode = 1;
      }
    } catch (e) {
      console.error(`Erro: ${(e as Error).message}`);
      process.exitCode = 2;
    }
  });

program
  .command("baseline [lockfile]")
  .description("Aceita o estado atual do lockfile (menos pacotes com sinal forte): depois só o que mudar alerta")
  .option("-c, --concurrency <n>", "downloads em paralelo", "6")
  .option("--no-cache", "ignora o cache local")
  .option("--prod", "ignora devDependencies")
  .action(async (lockfile: string | undefined, o: { concurrency: string; cache: boolean; prod?: boolean }) => {
    const file = lockfile ?? findLockfile();
    if (!existsSync(file)) {
      console.error(`Arquivo não encontrado: ${file}`);
      process.exit(2);
    }
    try {
      const r = await baselineLockfile(file, { concurrency: Math.max(1, Number(o.concurrency) || 6), useCache: o.cache, prodOnly: !!o.prod });
      console.log(`\n${c.bold("npm-guard baseline")}  ${c.dim(r.lockfile)}`);
      console.log(r.accepted.length ? `${c.green(`${r.accepted.length} versão(ões) aceita(s)`)} em .npm-guard.json (faça commit desse arquivo).` : "Nada novo para aceitar.");
      if (r.excluded.length) {
        console.log(`\n${c.yellow(`${r.excluded.length} pacote(s) NÃO aceito(s): têm sinal forte e pedem revisão:`)}`);
        for (const e of r.excluded) console.log(`  ${e.dep.name}@${e.dep.version}  ${c.dim(e.report!.signals.slice(0, 2).map((s) => s.reason).join("; "))}`);
      }
      console.log(c.dim("\nAtenção: o baseline aceita o que já está no lockfile. Um pacote já comprometido hoje, sem sinal forte, seria aceito.\n"));
    } catch (e) {
      console.error(`Erro: ${(e as Error).message}`);
      process.exitCode = 2;
    }
  });

program
  .command("allow <pacote@versao...>")
  .description("Marca versões exatas como revisadas em .npm-guard.json (o alerta volta se a versão mudar)")
  .action((specs: string[]) => {
    const parsed = specs.map((s) => {
      const { name, version } = parseSpec(s);
      if (!version) { console.error(`Informe a versão exata: ${s}@1.2.3`); process.exit(2); }
      return { name, version };
    });
    const f = addAllow(process.cwd(), parsed);
    console.log(`Aprovado em ${f}: ${parsed.map((p) => `${p.name}@${p.version}`).join(", ")}`);
  });

program.parseAsync();
