import { downloadsUnknown, establishedReference, fetchPackument, presumedDownloads, NotOnNpm, fetchWeeklyDownloads, parseSpec, previousVersion, type Packument } from "./registry.js";
import { createHash } from "node:crypto";
import { binOnlyFiles, testOnlyFiles, downloadTarball, JS_FILE, packageDirs, reachableFrom, readPackageJson, readTarball, selectCode, verifyIntegrity } from "./tarball.js";
import { installPlan } from "./install.js";
import { disguisedBinaries } from "./native-file.js";
import { remoteDeps, type RemoteDep } from "./remote-deps.js";
import { analyzeAll } from "./analyzer.js";
import { analyzeAllFast } from "./analyzer-pool.js";
import { buildReport } from "./score.js";
import type { Finding, Report } from "./types.js";
import { t } from "./i18n.js";

/** Script de shell executado na instalação: baixar e executar, decodificar base64, shell reverso. */
const SHELL_DANGEROUS = /(\bcurl\b|\bwget\b|\/dev\/tcp|base64\s+(-d|--decode)|\bnc\s+-|powershell|\|\s*(sh|bash)\b|\beval\b|\b(npx|bunx)\s|\b(pnpm|yarn)\s+dlx\b|\bnpm\s+(exec|x|i|install|add)\b)/i;

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** `.sh`/`.bash`, ou shebang de shell (`#!/bin/sh`, `#!/usr/bin/env bash`…), em texto sem bytes de controle. */
function isShellScript(path: string, content: string): boolean {
  if (/[\x00-\x08\x0e-\x1f]/.test(content)) return false; // binário ou dado cifrado
  return /\.(sh|bash)$/i.test(path) || /^#!\s*\S*\b(env\s+)?(sh|bash|dash|zsh)\b/.test(content);
}

/**
 * Comandos que os scripts de um projeto chamam. O npm põe os `bin` das dependências na frente do PATH dos scripts: um
 * pacote com `"bin": { "node": "x.js" }` roda no lugar do Node em todo `npm run`. Dos 5 mil pacotes mais baixados,
 * só os próprios gerenciadores publicam nomes assim.
 */
const SYSTEM_COMMANDS = new Set(["node", "npm", "npx", "yarn", "pnpm", "pnpx", "corepack", "bun", "bunx", "deno", "git", "gh", "ssh", "scp", "curl", "wget",
  "sh", "bash", "zsh", "python", "python3", "pip", "make", "gcc", "docker", "sudo", "ls", "cat", "cp", "mv", "rm", "mkdir", "echo", "env", "tar", "openssl", "aws", "kubectl"]);
/** Pacotes com outro nome cujo produto é um desses comandos. */
const COMMAND_PACKAGES = new Set(["@pnpm/exe", "@yarnpkg/cli-dist"]);

function shadowedCommands(name: string, bin: unknown): string[] {
  // O pacote que se chama como um comando (`node`, `bun`, que traz também o `bunx`) é o próprio comando.
  if (SYSTEM_COMMANDS.has(name) || COMMAND_PACKAGES.has(name)) return [];
  const names = bin && typeof bin === "object" ? Object.keys(bin) : typeof bin === "string" ? [name.slice(name.lastIndexOf("/") + 1)] : [];
  return names.filter((n) => SYSTEM_COMMANDS.has(n));
}

/**
 * Um programa inteiro em base64 num campo de texto do package.json (a descrição, por exemplo). Ele fica no registry, e
 * outro programa o busca com `npm view <pacote> description | base64 -d | sh`: o arquivo malicioso nem precisa existir.
 */
function manifestPayload(pkg: object | null | undefined): string | null {
  for (const [field, v] of Object.entries(pkg ?? {})) {
    if (typeof v !== "string" || v.length < 200 || !/^[\w+/=\s-]+$/.test(v)) continue;
    const text = Buffer.from(v, "base64").toString("latin1");
    if (/^#!|\b(curl|wget|base64|child_process|eval|exec)\b/.test(text) && !/[\x00-\x08\x0e-\x1f]/.test(text.slice(0, 200))) return field;
  }
  return null;
}

/** Regras de leitura de credenciais ou carteiras, e de rede: juntas no que a instalação carrega, são o padrão de roubo. */
const SECRET_RULES: readonly string[] = ["sensitive-path", "browser-credentials", "wallet-path"];
const NETWORK_RULES: readonly string[] = ["network", "exfil-endpoint"];

async function scanVersion(p: Packument, version: string) {
  const meta = p.versions[version];
  if (!meta) throw new NotOnNpm(t(`Versão ${version} não encontrada em ${p.name}`, `Version ${version} not found in ${p.name}`));
  const buf = await downloadTarball(meta.dist.tarball);
  const { scripts, remoteDeps: own, ...rest } = await analyzePackageFast(p.name, meta.scripts, readTarball(buf));
  // O npm lê as dependências do registry; outros gerenciadores e as embutidas, do tarball: valem as duas listas.
  const remote = [...meta.remoteDeps ?? [], ...own];
  return { ...rest, meta: { ...meta, scripts: { ...meta.scripts, ...scripts }, remoteDeps: remote }, integrityOk: verifyIntegrity(buf, meta.dist.integrity) };
}

/** O que os arquivos de um pacote fazem, sem rede: `all` é o conteúdo do tarball, `registryScripts` os scripts que o registry publica. */
export function analyzePackage(name: string, registryScripts: Record<string, string> | undefined, all: Map<string, Buffer>) {
  const code = packageCode(registryScripts, all);
  return conclude(name, all, code, analyzeAll(code.files));
}

/** O mesmo resultado, com os arquivos divididos entre os núcleos da máquina quando são muitos. */
async function analyzePackageFast(name: string, registryScripts: Record<string, string> | undefined, all: Map<string, Buffer>) {
  const code = packageCode(registryScripts, all);
  return conclude(name, all, code, await analyzeAllFast(code.files));
}

function packageCode(registryScripts: Record<string, string> | undefined, all: Map<string, Buffer>) {
  const { scripts, files: installFiles } = installPlan(registryScripts, all);
  return { scripts, installFiles, ...selectCode(all, installFiles) };
}

/** Junta o que cada arquivo faz com o que o pacote é: scripts de instalação, binários, o que só roda em teste… */
function conclude(name: string, all: Map<string, Buffer>, { scripts, installFiles, files, skipped }: ReturnType<typeof packageCode>, found: Finding[]) {
  const byPath = new Map(files.map((f) => [f.path, f.content]));
  const findings: Finding[] = [];
  for (const f of found) {
    // arquivo executado na instalação que não é JavaScript legível (script de shell, binário, dado cifrado…)
    if (f.rule === "unparseable" && f.file && installFiles.has(f.file) && !JS_FILE.test(f.file)) {
      const content = byPath.get(f.file) ?? "";
      // Script de shell é legível: é analisado como shell e só pontua se tiver comando perigoso.
      const hash = sha256(content);
      if (!isShellScript(f.file, content)) findings.push({ ...f, hash, rule: "opaque-install-file" });
      if (SHELL_DANGEROUS.test(content)) findings.push({ ...f, hash, rule: "install-file-dangerous", detail: t("baixa/decodifica/executa comandos", "downloads/decodes/runs commands") });
    } else {
      findings.push(f);
      // O arquivo que a instalação executa não pôde ser percorrido pelo parser: não dá para dizer o que ele faz.
      if (f.rule === "too-deep" && f.file && installFiles.has(f.file)) findings.push({ ...f, hash: sha256(byPath.get(f.file) ?? ""), rule: "opaque-install-file", detail: t("aninhado demais para analisar", "nested too deeply to analyze") });
    }
  }
  for (const k of skipped) {
    const mb = (k.size / 1048576).toFixed(1);
    const how = files.some((f) => f.path === k.path) ? t("verificado só como texto", "checked as text only") : t("não verificado", "not checked");
    findings.push({ rule: "skipped-file", file: k.path, hash: k.hash, detail: t(`${mb} MB, acima do limite da análise completa: ${how}`, `${mb} MB, above the full-analysis limit: ${how}`) });
    // O próprio arquivo que a instalação executa é grande demais para ler (o bundle.js do Shai-Hulud).
    if (installFiles.has(k.path)) findings.push({ rule: "opaque-install-file", file: k.path, hash: k.hash, detail: t("grande demais para analisar", "too large to analyze") });
  }
  for (const path of disguisedBinaries(all)) findings.push({ rule: "disguised-binary", file: path, hash: sha256(all.get(path)!) });
  const binOnly = binOnlyFiles(all, installFiles);
  for (const f of findings) if (f.file && binOnly.has(f.file)) f.binOnly = true;
  const testOnly = testOnlyFiles(all, installFiles);
  for (const f of findings) if (f.file && testOnly.has(f.file)) f.testOnly = true;
  // O conjunto, e não cada arquivo: um setup.js que lê o ~/.npmrc e envia por um ./lib/send.js é o mesmo ataque.
  const atInstall = reachableFrom(all, [...installFiles]);
  // `exec("curl … | sh")` num .js da instalação é o mesmo que ter isso no script. Em outro arquivo, é texto de ajuda.
  for (const f of findings.filter((x) => x.rule === "pipe-to-shell" && x.file && atInstall.has(x.file)))
    findings.push({ ...f, hash: sha256(f.detail ?? ""), rule: "install-file-dangerous" });
  const hidden = manifestPayload(readPackageJson(all));
  if (hidden) findings.push({ rule: "manifest-payload", file: "package.json", detail: hidden });
  for (const cmd of shadowedCommands(name, readPackageJson(all)?.bin)) findings.push({ rule: "bin-shadow", file: "package.json", detail: cmd });
  const does = (rules: readonly string[]) => findings.some((f) => f.file !== undefined && atInstall.has(f.file) && rules.includes(f.rule));
  const installSteals = does(SECRET_RULES) && does(NETWORK_RULES);
  const remote = packageDirs(all).flatMap((dir) => remoteDeps(readPackageJson(all, dir)));
  return { scripts, files, findings, installSteals, remoteDeps: remote };
}

export interface ScanOptions {
  /** Aceita uma dist-tag (`latest`, `next`) no lugar da versão. Só no `check`: num lockfile, a versão tem de ser exata. */
  allowTag?: boolean;
  /** Compara com a versão publicada imediatamente antes. */
  diff?: boolean;
  /** Compara com uma versão específica (usado pelo `scan` para o que mudou no lockfile). */
  diffAgainst?: string;
  /** Só metadados, sem baixar o tarball, se o pacote só traz um binário para uma plataforma (ver isPrebuilt). */
  skipPrebuilt?: boolean;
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
  const tags = packument["dist-tags"];
  const version = requested === undefined ? tags.latest : (opts.allowTag && Object.hasOwn(tags, requested) ? tags[requested] : requested);
  const meta = Object.hasOwn(packument.versions, version) ? packument.versions[version] : undefined;
  if (!meta) throw new NotOnNpm(t(`Versão ${version} não encontrada em ${name}`, `Version ${version} not found in ${name}`)
    + (opts.allowTag && tags.latest ? t(`. Informe a versão exata; a mais recente é ${name}@${tags.latest}`, `. Give an exact version; the latest is ${name}@${tags.latest}`) : ""));

  if (opts.skipPrebuilt && meta.prebuilt) {
    const weeklyDownloads = await fetchWeeklyDownloads(name);
    return buildReport({
      packument, version, meta, weeklyDownloads, findings: [], filesScanned: 0,
      integrityOk: null, lockIntegrity: opts.lockIntegrity, lockResolved: opts.lockResolved, metadataOnly: true,
    });
  }

  const [current, weeklyDownloads] = await Promise.all([scanVersion(packument, version), fetchWeeklyDownloads(name)]);

  let prevFindings: Finding[] | undefined;
  let prevMeta: { scripts?: Record<string, string>; remoteDeps?: RemoteDep[] } | undefined;
  let comparedWith: string | undefined;
  let stoleBefore = false;
  let prev = opts.diffAgainst ?? (opts.diff ? previousVersion(packument, version) : null);
  const established = !prev && !!opts.establishedDiff && (prev = establishedReference(packument, version, presumedDownloads(name, weeklyDownloads))) !== null;
  if (prev && packument.versions[prev]) {
    const before = await scanVersion(packument, prev);
    prevFindings = before.findings;
    prevMeta = { scripts: before.meta.scripts, remoteDeps: before.meta.remoteDeps };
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
  if (downloadsUnknown(name)) report.downloadsUnknown = true;
  return report;
}
