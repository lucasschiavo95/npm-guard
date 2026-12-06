import type { Finding, Report, Signal } from "./types.js";
import type { Packument, VersionMeta } from "./registry.js";
import { findLookalike } from "./typosquat.js";

const DAY = 86_400_000;

export interface ScoreInput {
  packument: Packument;
  version: string;
  meta: VersionMeta;
  weeklyDownloads: number | null;
  findings: Finding[];
  filesScanned: number;
  integrityOk: boolean | null;
  prevFindings?: Finding[]; // para o diff entre versões
  lockIntegrity?: string;   // integridade registrada no package-lock.json
  metadataOnly?: boolean;
}

const has = (f: Finding[], rule: string) => f.some((x) => x.rule === rule);
const count = (f: Finding[], rule: string) => f.filter((x) => x.rule === rule).length;

export function buildReport(i: ScoreInput): Report {
  const s: Signal[] = [];
  const add = (id: string, points: number, reason: string) => s.push({ id, points, reason });
  const now = Date.now();

  // --- Metadados ---
  const created = Date.parse(i.packument.time.created);
  const ageDays = (now - created) / DAY;
  if (ageDays < 30) add("new-package", 15, `Pacote criado há ${Math.floor(ageDays)} dias`);

  const lookalike = findLookalike(i.packument.name);
  if (lookalike) add("typosquat", 30, `Nome parecido com "${lookalike}" (possível typosquatting)`);

  if (i.weeklyDownloads !== null && i.weeklyDownloads < 500) add("low-downloads", 10, `Poucos downloads semanais (${i.weeklyDownloads})`);

  if (!i.meta.repository) add("no-repo", 10, "Sem repositório declarado");

  const installScripts = ["preinstall", "install", "postinstall"].filter((k) => i.meta.scripts?.[k]);
  if (installScripts.length) {
    add("install-script", 25, `Script de instalação: ${installScripts.join(", ")}`);
    const body = installScripts.map((k) => i.meta.scripts![k]).join(" ");
    if (/(curl|wget|powershell|nc\s|bash\s+-c|node\s+-e|\|\s*(sh|bash))/i.test(body))
      add("install-script-dangerous", 20, `Script de instalação baixa/executa comandos: "${body.slice(0, 80)}"`);
  }

  if (i.meta.deprecated) add("deprecated", 5, `Versão marcada como deprecated`);
  if (i.integrityOk === false) add("integrity-mismatch", 50, "Hash do tarball NÃO confere com o registry");
  if (i.lockIntegrity && i.meta.dist.integrity && i.lockIntegrity !== i.meta.dist.integrity)
    add("lock-mismatch", 50, "Integridade no package-lock.json difere da publicada no registry (lockfile adulterado?)");

  // --- Análise estática ---
  if (has(i.findings, "child_process")) add("child_process", 20, "Usa child_process (executa comandos no sistema)");
  if (has(i.findings, "network")) add("network", 10, "Usa módulos de rede (http/net/dns…)");
  if (has(i.findings, "eval")) add("eval", 15, `Executa código dinâmico (eval/new Function) em ${count(i.findings, "eval")} ponto(s)`);
  if (has(i.findings, "sensitive-path")) add("sensitive-path", 25, "Referencia arquivos sensíveis (.ssh, .npmrc, .aws…)");
  if (has(i.findings, "obfuscation") || has(i.findings, "encoded-blob")) add("obfuscation", 25, "Código ofuscado ou com blobs codificados");
  if (has(i.findings, "env-bulk") && has(i.findings, "network")) add("env-exfil", 25, "Lê process.env inteiro ou variáveis de segredo e usa rede (possível exfiltração)");
  if (has(i.findings, "base64-decode") && (has(i.findings, "eval") || has(i.findings, "child_process")))
    add("decode-exec", 20, "Decodifica base64 e executa código");

  // --- Diff entre versões ---
  if (i.prevFindings) {
    for (const rule of ["child_process", "network", "sensitive-path"] as const) {
      if (has(i.findings, rule) && !has(i.prevFindings, rule))
        add(`new-${rule}`, 30, `Versão ${i.version} passou a usar "${rule}", o que a anterior não fazia`);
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
