import { readFileSync } from "node:fs";
import { shortSource, type LockDep, type SkippedDep } from "./lockfile.js";
import { relative } from "node:path";
import type { ScanResult } from "./scan-lock.js";
import type { Level } from "./types.js";
import { summarize } from "./summary.js";
import { t } from "./i18n.js";
import { allowCommand } from "./report.js";

/**
 * SARIF 2.1.0 para o code scanning do GitHub (aba Security): um alerta por dependência que pede
 * atenção, apontando para a linha dela no lockfile. Duas regras (risco alto e médio) carregam a
 * severidade; o fingerprint nome@versão evita alerta duplicado entre execuções.
 */
const RULES = {
  ALTO: { id: "npm-guard/high-risk-dependency", severity: "8.0", level: "error" },
  "MÉDIO": { id: "npm-guard/medium-risk-dependency", severity: "5.0", level: "warning" },
} as const satisfies Partial<Record<Level, unknown>>;

/** Linha (1-based) onde a dependência aparece: package-lock, yarn.lock ou pnpm-lock. */
export function lockLine(lines: string[], name: string, version: string): number {
  const tries: ((l: string, i: number) => boolean)[] = [
    // package-lock v2/v3: a entrada certa é a que tem essa versão (o mesmo pacote pode aparecer em várias)
    (l, i) => l.includes(`node_modules/${name}"`) && lines.slice(i + 1, i + 4).some((n) => n.includes(`"version": "${version}"`)),
    // pnpm: a entrada `nome@versão:` da seção packages (antes de uma menção qualquer, como na seção importers)
    (l: string) => l.trimStart().replace(/^['"]/, "").startsWith(`${name}@${version}`) && /['"]?:\s*$/.test(l) && /^\s/.test(l),
    (l: string) => l.includes(`${name}@${version}`) || l.includes(`${name}@npm:${version}`) || l.includes(`/${name}/${version}`), // pnpm, yarn com versão exata
    (l: string) => l.includes(`node_modules/${name}"`), // package-lock v2/v3
    (l: string) => new RegExp(`^\\s*"?${name.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}@`).test(l), // yarn.lock
    (l: string) => l.includes(`"${name}"`), // package-lock v1
  ];
  for (const ok of tries) {
    const i = lines.findIndex((l, n) => ok(l, n));
    if (i !== -1) return i + 1;
  }
  return 1;
}

/**
 * Linha do campo de origem da dependência (`resolved` ou a integridade; no yarn berry, `resolution` e `checksum`;
 * no pnpm, a linha `resolution`), a partir da linha da entrada: quando um PR troca só a origem, é a linha mudada, e
 * o Code scanning só mostra no PR os alertas que começam numa linha do diff. Sem ela (lockfile sem `resolved`), a
 * primeira linha de origem que houver, senão a própria linha da entrada.
 */
export function sourceLine(lines: string[], entryLine: number, field: "resolved" | "integrity" = "resolved"): number {
  const want = field === "resolved" ? /^\s*"?(resolved|resolution)"?\s*[:"\s]/ : /^\s*"?(integrity|checksum)"?\s*[:"\s]|^\s*resolution:\s*\{.*integrity/;
  let any: number | undefined;
  for (let i = entryLine; i < Math.min(lines.length, entryLine + 40); i++) {
    const l = lines[i];
    if (/^\S/.test(l) || /^\s*"node_modules\//.test(l) || /^\s*$/.test(l)) break; // próxima entrada
    if (want.test(l)) return i + 1;
    if (any === undefined && /^\s*"?(resolved|integrity|resolution|checksum)"?\s*[:"\s]/.test(l)) any = i + 1;
  }
  return any ?? entryLine;
}

export function renderSarif(r: ScanResult, version: string, cwd = process.cwd()): string {
  const read = new Map<string, string[]>();
  const linesOf = (file: string): string[] => {
    let lines = read.get(file);
    if (!lines) {
      try { lines = readFileSync(file, "utf8").split(/\r?\n/); } catch { lines = []; /* aponta para a linha 1 */ }
      read.set(file, lines);
    }
    return lines;
  };
  /** Arquivo e linha da dependência; com `field`, a linha do campo de origem (a que o PR mudou). */
  const location = (d: LockDep | SkippedDep, field?: "resolved" | "integrity") => {
    const file = d.file ?? r.lockfile;
    const lines = linesOf(file);
    // O mesmo nome@versão pode estar em mais de uma entrada: o próprio valor mostra qual é a alterada.
    const value = field && "dev" in d ? d[field] : undefined;
    const exact = value ? lines.findIndex((l) => l.includes(value)) : -1;
    const entry = lockLine(lines, d.name, d.version ?? "");
    const startLine = exact !== -1 ? exact + 1 : field ? sourceLine(lines, entry, field) : entry;
    return [{ physicalLocation: { artifactLocation: { uri: relative(cwd, file).split("\\").join("/") }, region: { startLine } } }];
  };

  const { shown, injected } = summarize(r, 1); // médio ou alto, sem os aprovados
  const results = shown
    .map((e) => {
      const rep = e.report!;
      const rule = RULES[rep.level as Exclude<Level, "BAIXO">];
      const change = e.status === "novo" ? t(" (nova)", " (new)") : e.status === "atualizado" ? t(` (atualizada de ${e.prevVersion})`, ` (updated from ${e.prevVersion})`) : e.status === "origem-alterada" ? t(" (origem alterada no lockfile)", " (lockfile source changed)") : "";
      const reasons = rep.signals.map((s) => `- ${s.reason} (+${s.points})`).join("\n");
      return {
        ruleId: rule.id,
        level: rule.level,
        message: {
          text: `${rep.name}@${rep.version}${change}: ${t("risco", "risk")} ${rep.score}/100\n${reasons}\n` +
            t(`Depois de revisar: ${allowCommand(r.lockfile, `${rep.name}@${rep.version}`, cwd)}`, `After reviewing: ${allowCommand(r.lockfile, `${rep.name}@${rep.version}`, cwd)}`),
        },
        locations: location(e.dep, e.status === "origem-alterada" ? e.changedField ?? "resolved" : undefined),
        partialFingerprints: { "npmGuardPackage/v1": `${rep.name}@${rep.version}` },
        properties: { score: rep.score, signals: rep.signals.map((s) => s.id) },
      };
    });

  // Dependência que passou a vir de fora do registry (só no modo --base): não analisável, risco alto.
  for (const d of injected) {
    const id = `${d.name}@${d.version ?? "?"}`;
    results.push({
      ruleId: RULES.ALTO.id,
      level: RULES.ALTO.level,
      message: {
        text: t(`${id} passou a vir de fora do registry npm (${shortSource(d) || "sem URL de origem"}) e não pode ser analisada.\n` +
          `Trocar a origem de um pacote no lockfile é um jeito clássico de injetar código. Se for intencional: ${allowCommand(r.lockfile, id, cwd)}`,
          `${id} now comes from outside the npm registry (${shortSource(d) || "no source URL"}) and cannot be analyzed.\n` +
          `Changing a package's source in the lockfile is a classic way to inject code. If it is intended: ${allowCommand(r.lockfile, id, cwd)}`),
      },
      locations: location(d, "resolved"),
      partialFingerprints: { "npmGuardPackage/v1": `${id}|${d.source ?? ""}` },
      properties: { score: 100, signals: ["outside-registry"] },
    });
  }

  const rule = (r: (typeof RULES)[keyof typeof RULES], pt: string, en: string) => ({
    id: r.id,
    name: r.id.split("/")[1].replace(/-(\w)/g, (_, ch: string) => ch.toUpperCase()),
    shortDescription: { text: t(pt, en) },
    fullDescription: { text: t(`${pt}. Heurística: pede revisão manual, não prova que o pacote é malicioso.`, `${en}. A heuristic: it calls for manual review, it does not prove the package is malicious.`) },
    helpUri: "https://github.com/lucasschiavo95/npm-guard#readme",
    defaultConfiguration: { level: r.level },
    properties: { "security-severity": r.severity, tags: ["security", "supply-chain", "npm"] },
  });

  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "npm-guard",
          version,
          informationUri: "https://github.com/lucasschiavo95/npm-guard",
          rules: [
            rule(RULES.ALTO, "Dependência npm com risco ALTO de ser maliciosa", "npm dependency with HIGH risk of being malicious"),
            rule(RULES["MÉDIO"], "Dependência npm com risco MÉDIO de ser maliciosa", "npm dependency with MEDIUM risk of being malicious"),
          ],
        },
      },
      results,
    }],
  }, null, 2) + "\n";
}
