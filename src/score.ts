import type { Finding, Report, Signal } from "./types.js";
import type { Packument, VersionMeta } from "./registry.js";
import { findLookalike } from "./typosquat.js";
import { t } from "./i18n.js";

const DAY = 86_400_000;

/** Sinais que o `baseline` nunca aceita automaticamente: pedem revisão humana. */
export const NEVER_BASELINE = ["integrity-mismatch", "lock-mismatch", "typosquat", "install-script-dangerous"];

export interface ScoreInput {
  packument: Packument;
  version: string;
  meta: VersionMeta;
  weeklyDownloads: number | null;
  findings: Finding[];
  filesScanned: number;
  integrityOk: boolean | null;
  prevFindings?: Finding[]; // para o diff entre versões
  prevMeta?: { scripts?: Record<string, string> };
  lockIntegrity?: string; // integridade registrada no lockfile
  metadataOnly?: boolean;
}

const has = (f: Finding[], rule: string) => f.some((x) => x.rule === rule);
/** Duas regras no MESMO arquivo: muito mais específico do que "em algum lugar do pacote". */
const together = (f: Finding[], a: string, b: string[]) => {
  const files = new Set(f.filter((x) => x.rule === a).map((x) => x.file));
  return f.some((x) => b.includes(x.rule) && files.has(x.file));
};
const count = (f: Finding[], rule: string) => f.filter((x) => x.rule === rule).length;
const INSTALL_KEYS = ["preinstall", "install", "postinstall"];

const SHELL_FETCH_EXEC = /(curl|wget|powershell|nc\s|bash\s+-c|\|\s*(sh|bash))/i;
/** Código inline (`node -e`) só é perigoso se baixar, decodificar ou executar algo: um
 *  `node -e "try{require('./postinstall')}catch(e){}"` (core-js) é só um jeito de rodar um arquivo. */
const NODE_INLINE = /\bnode\s+(?:-e|--eval|-p|--print)\b/i;
const INLINE_RISK = /(child_process|\b(exec|execSync|spawn|spawnSync|eval|Function|fetch|atob)\s*\(|require\(\s*['"](https?|net|dns|tls|dgram|child_process)['"]|https?:\/\/|base64)/i;
export function dangerousInstallScript(body: string): boolean {
  return SHELL_FETCH_EXEC.test(body) || (NODE_INLINE.test(body) && INLINE_RISK.test(body));
}

const major = (v: string) => v.split(".")[0];
const hasProvenance = (m?: VersionMeta) => !!m?.dist?.attestations;

/**
 * Quem publica e como: um ataque com conta roubada costuma sair do computador do atacante, sem o selo
 * de provenance que as versões anteriores (publicadas pelo CI) tinham, ou por uma conta que nunca
 * tinha publicado o pacote. Compara só com versões da mesma linha principal (1.x com 1.x): uma
 * linha antiga mantida à mão, sem provenance, não é alarme.
 */
export function publishSignals(p: Packument, version: string, meta: VersionMeta) {
  const out: { id: string; points: number; reason: string }[] = [];
  const at = Date.parse(p.time?.[version] ?? "");
  if (!Number.isFinite(at)) return out;
  const earlier = Object.keys(p.versions ?? {})
    .filter((v) => v !== version && Date.parse(p.time[v] ?? "") < at)
    .sort((a, b) => Date.parse(p.time[a]) - Date.parse(p.time[b]));
  const sameLine = earlier.filter((v) => major(v) === major(version));
  const prev = sameLine.length ? p.versions[sameLine[sameLine.length - 1]] : undefined;
  const signed = hasProvenance(meta);

  if (!signed && hasProvenance(prev))
    out.push({ id: "provenance-lost", points: 30, reason: t(`Versão ${version} saiu sem o selo de provenance que a ${prev!.version} tinha (publicada fora do CI?)`,
      `Version ${version} was published without the provenance badge ${prev!.version} had (published outside CI?)`) });

  const who = meta._npmUser?.name;
  const publishers = new Set(earlier.map((v) => p.versions[v]._npmUser?.name).filter(Boolean));
  if (!signed && who && earlier.length >= 2 && publishers.size && !publishers.has(who))
    out.push({ id: "new-publisher", points: 15, reason: t(`Publicada por "${who}", que nunca tinha publicado este pacote`, `Published by "${who}", who had never published this package`) });
  return out;
}

export function buildReport(i: ScoreInput): Report {
  const s: Signal[] = [];
  const add = (id: string, points: number, reason: string) => s.push({ id, points, reason });
  const now = Date.now();
  const cur = i.findings;
  const prev = i.prevFindings;

  // Com uma versão anterior para comparar, só conta o comportamento NOVO: um `vite` que continua
  // fazendo o que o `vite` sempre fez não é alarme; um pacote que passa a fazer algo diferente é.
  const fresh = (test: (f: Finding[]) => boolean) => test(cur) && !(prev && test(prev));
  const rule = (r: string) => (f: Finding[]) => has(f, r);

  // --- Metadados ---
  const created = Date.parse(i.packument.time.created);
  const ageDays = (now - created) / DAY;
  if (ageDays < 30) add("new-package", 15, t(`Pacote criado há ${Math.floor(ageDays)} dias`, `Package created ${Math.floor(ageDays)} days ago`));

  // Typosquat é um nome NOVO imitando um famoso: pacote antigo ou muito baixado é só um nome parecido (color, preact…).
  const established = ageDays > 730 || (i.weeklyDownloads ?? 0) >= 50_000;
  const lookalike = established ? null : findLookalike(i.packument.name);
  if (lookalike) add("typosquat", 30, t(`Nome parecido com "${lookalike}" (possível typosquatting)`, `Name close to "${lookalike}" (possible typosquatting)`));

  if (i.weeklyDownloads !== null && i.weeklyDownloads < 500) add("low-downloads", 10, t(`Poucos downloads semanais (${i.weeklyDownloads})`, `Few weekly downloads (${i.weeklyDownloads})`));

  if (!i.meta.repository) add("no-repo", 10, t("Sem repositório declarado", "No repository declared"));

  const installScripts = INSTALL_KEYS.filter((k) => i.meta.scripts?.[k]);
  if (installScripts.length) {
    const body = installScripts.map((k) => i.meta.scripts![k]).join(" ");
    const prevBody = i.prevMeta ? INSTALL_KEYS.map((k) => i.prevMeta!.scripts?.[k] ?? "").filter(Boolean).join(" ") : null;
    if (prevBody !== body) add("install-script", 25, t(`Script de instalação: ${installScripts.join(", ")}`, `Install script: ${installScripts.join(", ")}`));
    if (dangerousInstallScript(body))
      add("install-script-dangerous", 20, t(`Script de instalação baixa/executa comandos: "${body.slice(0, 80)}"`, `Install script downloads/runs commands: "${body.slice(0, 80)}"`));
  }

  for (const x of publishSignals(i.packument, i.version, i.meta)) add(x.id, x.points, x.reason);

  if (i.meta.deprecated) add("deprecated", 5, t("Versão marcada como deprecated", "Version marked as deprecated"));
  if (i.integrityOk === false) add("integrity-mismatch", 50, t("Hash do tarball NÃO confere com o registry", "Tarball hash does NOT match the registry"));
  if (i.lockIntegrity && i.meta.dist.integrity && i.lockIntegrity !== i.meta.dist.integrity)
    add("lock-mismatch", 50, t("Integridade no lockfile difere da publicada no registry (lockfile adulterado?)", "Lockfile integrity differs from the one published in the registry (tampered lockfile?)"));

  // --- Análise estática ---
  if (fresh(rule("child_process"))) add("child_process", 20, t("Usa child_process (executa comandos no sistema)", "Uses child_process (runs system commands)"));
  if (fresh(rule("network"))) add("network", 10, t("Usa módulos de rede (http/net/dns…)", "Uses network modules (http/net/dns…)"));
  if (fresh(rule("eval"))) add("eval", 15, t(`Executa código dinâmico (eval/new Function) em ${count(cur, "eval")} ponto(s)`, `Runs dynamic code (eval/new Function) in ${count(cur, "eval")} place(s)`));
  if (!has(cur, "eval") && fresh(rule("code-load")))
    add("code-load", 10, t("Compila e executa código em tempo de execução (vm / module._compile)", "Compiles and runs code at runtime (vm / module._compile)"));
  if (fresh(rule("sensitive-path"))) add("sensitive-path", 25, t("Referencia arquivos sensíveis (.ssh, .npmrc, .aws…)", "References sensitive files (.ssh, .npmrc, .aws…)"));
  if (fresh(rule("obfuscation"))) add("obfuscation", 25, t("Código ofuscado (identificadores no estilo _0x…)", "Obfuscated code (_0x… style identifiers)"));
  else if (!has(cur, "obfuscation") && fresh(rule("encoded-blob")))
    add("encoded-blob", 10, t("Contém blobs codificados longos (comum em tabelas de dados embutidas)", "Contains long encoded blobs (common in embedded data tables)"));
  // Aninhamento fundo demais para o parser: o arquivo foi lido só como texto (o que o texto mostra pontua à parte).
  // Vale pouco: código gerado (concatenações e cadeias enormes) também chega lá.
  if (fresh(rule("too-deep")))
    add("too-deep", 10, t("Arquivo aninhado demais para a análise por AST: verificado só como texto", "File nested too deeply for AST analysis: checked as text only"));
  if (fresh(rule("opaque-install-file")))
    add("opaque-install-file", 25, t("O script de instalação executa um arquivo que não é JavaScript legível", "The install script runs a file that is not readable JavaScript"));
  if (fresh(rule("install-file-dangerous")))
    add("install-file-dangerous", 30, t("O script de instalação executa um arquivo que baixa, decodifica ou executa comandos", "The install script runs a file that downloads, decodes or runs commands"));
  // Arquivo grande demais para analisar: no diff, pontua se for novo OU se o conteúdo mudou (hash diferente);
  // senão um ataque escondido num arquivo grande que o pacote já publicava passaria sem alerta.
  const skippedCur = cur.filter((x) => x.rule === "skipped-file");
  const unchanged = (x: Finding) => !!prev?.some((p) => p.rule === "skipped-file" && p.file === x.file && p.hash === x.hash);
  const skippedNew = skippedCur.filter((x) => !unchanged(x));
  if (skippedNew.length) {
    const changed = prev ? skippedNew.filter((x) => prev.some((p) => p.rule === "skipped-file" && p.file === x.file)).length : 0;
    add("skipped-file", 20, t(`${skippedNew.length} arquivo(s) JS grande(s) demais para analisar (conteúdo não verificado)`,
      `${skippedNew.length} JS file(s) too large to analyze (content not checked)`) +
      (changed ? t(`; ${changed} mudou desde a versão anterior`, `; ${changed} changed since the previous version`) : ""));
  }
  if (fresh((f) => together(f, "env-bulk", ["network"])))
    add("env-exfil", 25, t("Lê process.env inteiro ou variáveis de segredo e usa rede no mesmo arquivo (possível exfiltração)", "Reads all of process.env or secret variables and uses the network in the same file (possible exfiltration)"));
  // base64 + eval, ou base64 passado direto a exec/spawn: o padrão clássico de dropper.
  // base64 e child_process só convivendo no mesmo arquivo é comum em ferramentas legítimas (typescript, esbuild…): vale menos.
  if (fresh((f) => together(f, "base64-decode", ["eval", "decode-exec-direct"])))
    add("decode-exec", 20, t("Decodifica base64 e executa código no mesmo arquivo", "Decodes base64 and runs code in the same file"));
  else if (fresh((f) => together(f, "base64-decode", ["child_process"])))
    add("decode-spawn", 10, t("Decodifica base64 e usa child_process no mesmo arquivo", "Decodes base64 and uses child_process in the same file"));

  // --- Diff entre versões ---
  if (prev) {
    for (const r of ["child_process", "network", "sensitive-path", "obfuscation"] as const) {
      if (has(cur, r) && !has(prev, r)) add(`new-${r}`, 30, t(`Versão ${i.version} passou a usar "${r}", o que a anterior não fazia`, `Version ${i.version} started using "${r}", which the previous one did not`));
    }
  }

  const score = Math.min(100, s.reduce((a, x) => a + x.points, 0));
  const level = score >= 50 ? "ALTO" : score >= 25 ? "MÉDIO" : "BAIXO";

  return {
    name: i.packument.name,
    version: i.version,
    score,
    level,
    signals: s.sort((a, b) => b.points - a.points),
    findings: i.findings,
    filesScanned: i.filesScanned,
    metadataOnly: i.metadataOnly || undefined,
  };
}
