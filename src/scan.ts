import { establishedReference, fetchPackument, NotOnNpm, fetchWeeklyDownloads, parseSpec, previousVersion, type Packument } from "./registry.js";
import { binOnlyFiles, testOnlyFiles, downloadTarball, JS_FILE, reachableFrom, readTarball, selectCode, verifyIntegrity } from "./tarball.js";
import { installPlan } from "./install.js";
import { analyzeAll } from "./analyzer.js";
import { buildReport } from "./score.js";
import type { Finding, Report } from "./types.js";
import { t } from "./i18n.js";

/** Script de shell executado na instalação: baixar e executar, decodificar base64, shell reverso. */
const SHELL_DANGEROUS = /(\bcurl\b|\bwget\b|\/dev\/tcp|base64\s+(-d|--decode)|\bnc\s+-|powershell|\|\s*(sh|bash)\b|\beval\b|\b(npx|bunx)\s|\b(pnpm|yarn)\s+dlx\b|\bnpm\s+(exec|x|i|install|add)\b)/i;

/** `.sh`/`.bash`, ou shebang de shell (`#!/bin/sh`, `#!/usr/bin/env bash`…), em texto sem bytes de controle. */
function isShellScript(path: string, content: string): boolean {
  if (/[\x00-\x08\x0e-\x1f]/.test(content)) return false; // binário ou dado cifrado
  return /\.(sh|bash)$/i.test(path) || /^#!\s*\S*\b(env\s+)?(sh|bash|dash|zsh)\b/.test(content);
}

/** Regras de leitura de credenciais ou carteiras, e de rede: juntas no que a instalação carrega, são o padrão de roubo. */
const SECRET_RULES: readonly string[] = ["sensitive-path", "browser-credentials", "wallet-path"];
const NETWORK_RULES: readonly string[] = ["network", "exfil-endpoint"];

async function scanVersion(p: Packument, version: string) {
  const meta = p.versions[version];
  if (!meta) throw new NotOnNpm(t(`Versão ${version} não encontrada em ${p.name}`, `Version ${version} not found in ${p.name}`));
  const buf = await downloadTarball(meta.dist.tarball);
  const all = readTarball(buf);
  const { scripts, files: installFiles } = installPlan(meta.scripts, all);
  const { files, skipped } = selectCode(all, installFiles);
  const byPath = new Map(files.map((f) => [f.path, f.content]));
  const findings: Finding[] = [];
  for (const f of analyzeAll(files)) {
    // arquivo executado na instalação que não é JavaScript legível (script de shell, binário, dado cifrado…)
    if (f.rule === "unparseable" && f.file && installFiles.has(f.file) && !JS_FILE.test(f.file)) {
      const content = byPath.get(f.file) ?? "";
      // Script de shell é legível: é analisado como shell e só pontua se tiver comando perigoso.
      if (!isShellScript(f.file, content)) findings.push({ ...f, rule: "opaque-install-file" });
      if (SHELL_DANGEROUS.test(content)) findings.push({ ...f, rule: "install-file-dangerous", detail: t("baixa/decodifica/executa comandos", "downloads/decodes/runs commands") });
    } else {
      findings.push(f);
      // O arquivo que a instalação executa não pôde ser percorrido pelo parser: não dá para dizer o que ele faz.
      if (f.rule === "too-deep" && f.file && installFiles.has(f.file)) findings.push({ ...f, rule: "opaque-install-file", detail: t("aninhado demais para analisar", "nested too deeply to analyze") });
    }
  }
  for (const k of skipped) {
    const mb = (k.size / 1048576).toFixed(1);
    const how = files.some((f) => f.path === k.path) ? t("verificado só como texto", "checked as text only") : t("não verificado", "not checked");
    findings.push({ rule: "skipped-file", file: k.path, hash: k.hash, detail: t(`${mb} MB, acima do limite da análise completa: ${how}`, `${mb} MB, above the full-analysis limit: ${how}`) });
    // O próprio arquivo que a instalação executa é grande demais para ler (o bundle.js do Shai-Hulud).
    if (installFiles.has(k.path)) findings.push({ rule: "opaque-install-file", file: k.path, hash: k.hash, detail: t("grande demais para analisar", "too large to analyze") });
  }
  const binOnly = binOnlyFiles(all, installFiles);
  for (const f of findings) if (f.file && binOnly.has(f.file)) f.binOnly = true;
  const testOnly = testOnlyFiles(all, installFiles);
  for (const f of findings) if (f.file && testOnly.has(f.file)) f.testOnly = true;
  // O conjunto, e não cada arquivo: um setup.js que lê o ~/.npmrc e envia por um ./lib/send.js é o mesmo ataque.
  const atInstall = reachableFrom(all, [...installFiles]);
  const does = (rules: readonly string[]) => findings.some((f) => f.file !== undefined && atInstall.has(f.file) && rules.includes(f.rule));
  const installSteals = does(SECRET_RULES) && does(NETWORK_RULES);
  return { meta: { ...meta, scripts: { ...meta.scripts, ...scripts } }, files, findings, installSteals, integrityOk: verifyIntegrity(buf, meta.dist.integrity) };
}

export interface ScanOptions {
  /** Compara com a versão publicada imediatamente antes. */
  diff?: boolean;
  /** Compara com uma versão específica (usado pelo `scan` para o que mudou no lockfile). */
  diffAgainst?: string;
  /** Não baixa o tarball: só metadados (binários por plataforma). */
  metadataOnly?: boolean;
  /** Integridade registrada no lockfile. */
  lockIntegrity?: string;
  /** URL do tarball registrada no lockfile. */
  lockResolved?: string;
  /** Dependência nova: se o pacote for estabelecido, compara com uma versão dele de pelo menos 14 dias antes. */
  establishedDiff?: boolean;
}

export async function scanPackage(spec: string, opts: ScanOptions = {}): Promise<Report> {
  const { name, version: requested } = parseSpec(spec);
  const packument = await fetchPackument(name);
  const version = requested ?? packument["dist-tags"].latest;
  const meta = packument.versions[version];
  if (!meta) throw new NotOnNpm(t(`Versão ${version} não encontrada em ${name}`, `Version ${version} not found in ${name}`));

  if (opts.metadataOnly) {
    const weeklyDownloads = await fetchWeeklyDownloads(name);
    return buildReport({
      packument, version, meta, weeklyDownloads, findings: [], filesScanned: 0,
      integrityOk: null, lockIntegrity: opts.lockIntegrity, lockResolved: opts.lockResolved, metadataOnly: true,
    });
  }

  const [current, weeklyDownloads] = await Promise.all([scanVersion(packument, version), fetchWeeklyDownloads(name)]);

  let prevFindings: Finding[] | undefined;
  let prevMeta: { scripts?: Record<string, string> } | undefined;
  let comparedWith: string | undefined;
  let stoleBefore = false;
  let prev = opts.diffAgainst ?? (opts.diff ? previousVersion(packument, version) : null);
  const established = !prev && !!opts.establishedDiff && (prev = establishedReference(packument, version, weeklyDownloads)) !== null;
  if (prev && packument.versions[prev]) {
    const before = await scanVersion(packument, prev);
    prevFindings = before.findings;
    prevMeta = { scripts: before.meta.scripts };
    comparedWith = prev;
    stoleBefore = before.installSteals;
  }

  const report = buildReport({
    packument, version, meta: current.meta, weeklyDownloads,
    findings: current.findings, filesScanned: current.files.length,
    integrityOk: current.integrityOk, prevFindings, prevMeta, lockIntegrity: opts.lockIntegrity, lockResolved: opts.lockResolved,
  });
  if (comparedWith) report.comparedWith = comparedWith;
  if (current.installSteals && !stoleBefore) report.installSteals = true;
  if (comparedWith && established) report.establishedRef = true;
  return report;
}
