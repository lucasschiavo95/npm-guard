import type { Report } from "./types.js";
import type { ScanResult } from "./scan-lock.js";

export const c = {
  red: (s: string) => `\x1b[31m${s}\x1b[0m`,
  yellow: (s: string) => `\x1b[33m${s}\x1b[0m`,
  green: (s: string) => `\x1b[32m${s}\x1b[0m`,
  dim: (s: string) => `\x1b[2m${s}\x1b[0m`,
  bold: (s: string) => `\x1b[1m${s}\x1b[0m`,
};

export function printReport(r: Report, verbose: boolean): void {
  const color = r.level === "ALTO" ? c.red : r.level === "MÉDIO" ? c.yellow : c.green;
  console.log(`\n${c.bold(`${r.name}@${r.version}`)}  →  risco ${color(`${r.level} (${r.score}/100)`)}`);
  console.log(c.dim(`${r.filesScanned} arquivos JS analisados${r.comparedWith ? ` · comparado com a versão ${r.comparedWith}: só o comportamento novo pontua` : ""}\n`));

  if (!r.signals.length) console.log(c.green("  Nenhum sinal suspeito encontrado."));
  for (const s of r.signals) console.log(`  ${color("•")} ${s.reason} ${c.dim(`(+${s.points})`)}`);

  if (verbose && r.findings.length) {
    console.log(`\n${c.bold("Ocorrências:")}`);
    for (const f of r.findings.slice(0, 40))
      console.log(`  ${c.dim(`${f.file}${f.line ? ":" + f.line : ""}`)}  ${f.rule}${f.detail ? ` — ${f.detail}` : ""}`);
    if (r.findings.length > 40) console.log(c.dim(`  … e mais ${r.findings.length - 40}`));
  }
  console.log(c.dim("\nAviso: heurística, não garantia. Pontuação alta merece revisão manual; baixa não prova que é seguro.\n"));
}

const RANK = { BAIXO: 0, "MÉDIO": 1, ALTO: 2 } as const;
export const parseLevel = (s: string): number => (/^alto$/i.test(s) ? 2 : /^m[eé]dio$/i.test(s) ? 1 : 0);

export function printScan(r: ScanResult, minLevel: number): void {
  const ok = r.entries.filter((e) => e.report);
  const errors = r.entries.filter((e) => e.error);
  const cached = ok.filter((e) => e.fromCache).length;
  const allowed = ok.filter((e) => e.allowed).length;
  const metaOnly = ok.filter((e) => e.report!.metadataOnly).length;
  const shown = ok.filter((e) => !e.allowed && RANK[e.report!.level] >= minLevel);

  console.log(`\n${c.bold("npm-guard scan")}  ${c.dim(r.lockfile)}`);
  const parts = r.baseMode
    ? [`${r.entries.length} novo(s) ou alterado(s) de ${r.totalInLock}`, `${cached} do cache`]
    : [`${r.entries.length} pacotes`, `${cached} do cache`];
  if (allowed) parts.push(`${allowed} aprovados`);
  if (metaOnly) parts.push(`${metaOnly} só metadados (binários por plataforma)`);
  console.log(c.dim(parts.join(" · ")));

  const first = !r.baseMode && r.entries.length > 0 && r.entries.every((e) => e.status === "primeiro-scan");
  if (first) {
    console.log(c.dim("Primeiro scan deste lockfile. Ferramentas de build (vite, prisma, esbuild…) usam processos e rede por natureza."));
    console.log(c.dim("Depois de revisar, rode `npm-guard baseline` para aceitar o estado atual: daí em diante só o que mudar alerta."));
  }

  if (!shown.length) console.log(`\n${c.green("Nenhum pacote pede atenção.")}`);
  else console.log(`\n${c.bold(`${shown.length} pacote(s) pedem atenção:`)}\n`);

  for (const e of shown) {
    const rep = e.report!;
    const color = rep.level === "ALTO" ? c.red : rep.level === "MÉDIO" ? c.yellow : c.green;
    const tags: string[] = [];
    if (e.status === "novo") tags.push("novo");
    if (e.status === "atualizado") tags.push(`atualizado de ${e.prevVersion}`);
    if (e.dep.dev) tags.push("dev");
    console.log(`${color(`${rep.level.padEnd(5)} ${String(rep.score).padStart(3)}`)}  ${c.bold(`${rep.name}@${rep.version}`)}${tags.length ? c.dim(`  [${tags.join(", ")}]`) : ""}`);
    for (const s of rep.signals.slice(0, 4)) console.log(`        • ${s.reason}`);
    if (rep.signals.length > 4) console.log(c.dim(`        … e mais ${rep.signals.length - 4} sinal(is)`));
    console.log(c.dim(`        aprovar depois de revisar: npm-guard allow ${rep.name}@${rep.version}\n`));
  }

  if (r.skipped.length) {
    console.log(c.yellow(`${r.skipped.length} dependência(s) NÃO analisada(s):`));
    for (const s of r.skipped.slice(0, 8)) console.log(c.dim(`  ${s.name}@${s.version ?? "?"}: ${s.reason}`));
    if (r.skipped.length > 8) console.log(c.dim(`  … e mais ${r.skipped.length - 8}`));
    console.log();
  }
  if (errors.length) {
    console.log(c.yellow(`${errors.length} pacote(s) com erro (rede?). Rode de novo: os que deram certo ficam no cache.`));
    for (const e of errors.slice(0, 5)) console.log(c.dim(`  ${e.dep.name}@${e.dep.version}: ${e.error}`));
    console.log();
  }
  console.log(c.dim("Aviso: heurística, não garantia. Pontuação alta merece revisão manual; baixa não prova que é seguro.\n"));
}

const ICON = { ALTO: "🔴", "MÉDIO": "🟡", BAIXO: "🟢" } as const;
// O lockfile de um PR pode ser escrito por qualquer pessoa: nada que venha dele entra no Markdown sem sanitizar
// (evita links, imagens, menções @usuario, referências #123 e HTML injetados no comentário).
const esc = (t: string) =>
  t.replace(/[\r\n]+/g, " ").replace(/[&\\`*_\[\]<>|!~@:#]/g, (ch) => `&#${ch.charCodeAt(0)};`);
/** Para texto dentro de `código`: só impede que o trecho "escape" do code span. */
const code = (t: string) => "`" + t.replace(/[`|\r\n<>]/g, "'") + "`";

/** Relatório para comentário de PR / GitHub Step Summary. O marcador permite atualizar o mesmo comentário. */
export function renderMarkdown(r: ScanResult, minLevel: number): string {
  const ok = r.entries.filter((e) => e.report);
  const errors = r.entries.filter((e) => e.error);
  const allowed = ok.filter((e) => e.allowed).length;
  const shown = ok.filter((e) => !e.allowed && RANK[e.report!.level] >= minLevel);
  const out: string[] = ["<!-- npm-guard -->", "## 🛡️ npm-guard", ""];

  out.push(
    r.baseMode
      ? `Analisei **${r.entries.length}** dependência(s) nova(s) ou alterada(s) por este PR (de ${r.totalInLock} no lockfile).`
      : `Analisei **${r.entries.length}** dependência(s).`,
  );
  if (allowed) out.push(`${allowed} já aprovada(s) em \`.npm-guard.json\`.`);
  out.push("");

  if (!shown.length) out.push("✅ **Nenhuma dependência pede atenção.**", "");
  else {
    out.push(`**${shown.length} dependência(s) pedem atenção:**`, "", "| Risco | Pacote | Mudança | Motivos |", "|---|---|---|---|");
    for (const e of shown) {
      const rep = e.report!;
      const change = e.status === "novo" ? "nova" : e.status === "atualizado" ? `atualizada de ${esc(e.prevVersion ?? "?")}` : "—";
      const reasons = rep.signals.slice(0, 4).map((s) => esc(s.reason)).join("<br>") || "—";
      const more = rep.signals.length > 4 ? `<br>… e mais ${rep.signals.length - 4}` : "";
      out.push(`| ${ICON[rep.level]} ${rep.level} ${rep.score} | ${code(`${rep.name}@${rep.version}`)}${e.dep.dev ? " (dev)" : ""} | ${change} | ${reasons}${more} |`);
    }
    out.push("", "Depois de revisar, aprove com `npm-guard allow pacote@versão` e faça commit do `.npm-guard.json`.", "");
  }

  if (r.skipped.length) {
    out.push(`<details><summary>${r.skipped.length} dependência(s) <b>não analisada(s)</b></summary>`, "");
    for (const s of r.skipped.slice(0, 20)) out.push(`- ${code(`${s.name}@${s.version ?? "?"}`)}: ${esc(s.reason)}`);
    out.push("", "</details>", "");
  }
  if (errors.length) {
    out.push(`⚠️ ${errors.length} pacote(s) com erro de rede; rode o job de novo.`, "");
    for (const e of errors.slice(0, 5)) out.push(`- ${code(`${e.dep.name}@${e.dep.version}`)}: ${esc(e.error ?? "")}`);
    out.push("");
  }
  out.push("<sub>Heurística, não garantia: pontuação alta pede revisão manual; baixa não prova que é seguro.</sub>");
  return out.join("\n") + "\n";
}
