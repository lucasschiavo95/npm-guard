import { dirname, isAbsolute, relative, resolve } from "node:path";
import type { Level, Report } from "./types.js";
import type { ScanResult } from "./scan-lock.js";
import { shortSource } from "./lockfile.js";
import { LIMITS, summarize } from "./summary.js";
import { levelLabel as L, t } from "./i18n.js";

/**
 * Comando de aprovação para este lockfile. O `.npm-guard.json` fica ao lado do lockfile: rodado de outra pasta
 * (o lockfile numa subpasta do repositório), o comando precisa do `--lockfile` para gravar no lugar certo.
 */
export function allowCommand(lockfile: string, spec: string, cwd = process.cwd()): string {
  if (dirname(resolve(lockfile)) === resolve(cwd)) return `npm-guard allow ${spec}`;
  // Dentro da pasta atual, o caminho relativo (app/package-lock.json); fora dela, o absoluto, que é mais legível
  // que uma escada de ../../..
  const rel = relative(cwd, resolve(lockfile));
  const path = rel.startsWith("..") || isAbsolute(rel) ? resolve(lockfile) : rel;
  return `npm-guard allow ${spec} --lockfile ${path.split("\\").join("/")}`;
}

/** "1 dependency" / "2 dependencies" (em inglês; o português usa "dependência(s)"). */
const deps = (n: number) => `${n} ${n === 1 ? "dependency" : "dependencies"}`;
const pkgs = (n: number) => `${n} ${n === 1 ? "package" : "packages"}`;

/**
 * Cores só num terminal de verdade (ou no log do GitHub Actions, que as mostra), como fazem as ferramentas de
 * linha de comando em geral: `NO_COLOR` desliga, `FORCE_COLOR` liga, e um `> arquivo.txt` sai sem códigos.
 */
function colorOn(): boolean {
  const force = process.env.FORCE_COLOR;
  if (force !== undefined && force !== "") return force !== "0" && force !== "false";
  if (process.env.NO_COLOR) return false;
  return !!process.stdout.isTTY || process.env.GITHUB_ACTIONS === "true";
}
const paint = (code: number) => (s: string) => (colorOn() ? `\x1b[${code}m${s}\x1b[0m` : s);
export const c = { red: paint(31), yellow: paint(33), green: paint(32), dim: paint(2), bold: paint(1) };

/**
 * Nome, versão, motivos e ocorrências vêm de fora (lockfile, registry, código do pacote). Um pacote pode pôr no
 * script de instalação sequências de terminal que apagam linhas (escondendo o próprio alerta), mudam o título
 * da janela ou escrevem na área de transferência (OSC 52), e caracteres de direção (U+202E) reordenam o texto.
 * Tudo que é impresso passa por aqui: os controles viram texto visível (\x1b); só as cores do próprio
 * npm-guard ficam.
 */
export function terminalSafe(line: string): string {
  return line.replace(/(\x1b\[(?:0|1|2|3[123])m)|[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, (ch, ours?: string) =>
    ours ?? (ch.charCodeAt(0) > 0xff ? `\\u${ch.charCodeAt(0).toString(16)}` : `\\x${ch.charCodeAt(0).toString(16).padStart(2, "0")}`));
}
/** Texto de fora numa linha só: uma quebra de linha no motivo não pode imitar uma linha do relatório. */
export const one = (s: string) => s.replace(/[\r\n]+/g, " ");
/** console.log com o filtro de terminalSafe. */
export const log = (line = "") => console.log(terminalSafe(line));

/** Cor de cada nível no terminal. */
const levelColor = (l: Level) => (l === "ALTO" ? c.red : l === "MÉDIO" ? c.yellow : c.green);

/** Por que os pontos de comportamento estão pela metade (ver `settle` em score.ts). */
const settledNote = (days: number) => t(`Pacote estabelecido e versão no ar há ${days} dias: comportamentos comuns em ferramentas valem metade`,
  `Established package and version live for ${days} days: behaviors common in tools count half`);

/** Para quem digitou o nome: existe um bem mais baixado quase igual. */
export const resemblesNote = (r: Report): string => t(`"${r.name}" é um pacote pouco baixado com o nome parecido com "${r.resembles}". Confira se é este mesmo que você quer.`,
  `"${r.name}" is a rarely downloaded package with a name close to "${r.resembles}". Check that this is the one you want.`);

export function printReport(r: Report, verbose: boolean): void {
  const color = levelColor(r.level);
  log(`\n${c.bold(one(`${r.name}@${r.version}`))}  →  ${t("risco", "risk")} ${color(`${L(r.level)} (${r.score}/100)`)}`);
  const compared = r.comparedWith && r.establishedRef
    ? t(` · pacote estabelecido, comparado com a sua versão ${r.comparedWith}: só o que esta versão trouxe pontua`,
      ` · established package, compared with its version ${r.comparedWith}: only what this version brought scores`)
    : r.comparedWith
      ? t(` · comparado com a versão ${r.comparedWith}: só o comportamento novo pontua`, ` · compared with version ${r.comparedWith}: only new behavior scores`)
      : "";
  log(c.dim(`${r.filesScanned} ${t("arquivos JS analisados", "JS files analyzed")}${compared}\n`));

  if (r.settledDays) log(c.dim(`  ${settledNote(r.settledDays)}\n`));
  if (!r.signals.length) log(c.green(t("  Nenhum sinal suspeito encontrado.", "  No suspicious signals found.")));
  for (const s of r.signals) log(`  ${color("•")} ${one(s.reason)} ${c.dim(`(+${s.points})`)}`);

  if (r.resembles) log(`\n  ${c.yellow(one(resemblesNote(r)))}`);
  if (verbose && r.findings.length) {
    log(`\n${c.bold(t("Ocorrências:", "Occurrences:"))}`);
    for (const f of r.findings.slice(0, LIMITS.verboseFindings))
      log(`  ${c.dim(one(`${f.file}${f.line ? ":" + f.line : ""}`))}  ${f.rule}${f.detail ? ` — ${one(f.detail)}` : ""}`);
    const rest = r.findings.length - LIMITS.verboseFindings;
    if (rest > 0) log(c.dim(t(`  … e mais ${rest}`, `  … and ${rest} more`)));
  }
  if (r.directDeps) {
    const n = r.directDeps, all = `npm-guard install ${r.name}@${r.version} --dry-run`;
    log(c.dim("\n" + one(t(`Só este pacote foi analisado, não ${n === 1 ? "a dependência direta que ele traz" : `as ${n} dependências diretas que ele traz`}. Para analisar tudo, sem instalar: ${all}`,
      `Only this package was analyzed, not the ${n === 1 ? "direct dependency" : `${n} direct dependencies`} it brings. To analyze everything without installing: ${all}`))));
  }
  log(c.dim("\n" + DISCLAIMER() + "\n"));
}

/** 0 = baixo, 1 = médio, 2 = alto; -1 para um valor desconhecido (o CLI recusa em vez de adivinhar). */
export const parseLevel = (s: string): number =>
  /^(alto|high)$/i.test(s) ? 2 : /^(m[eé]dio|medium)$/i.test(s) ? 1 : /^(baixo|low)$/i.test(s) ? 0 : -1;
const DISCLAIMER = () => t("Aviso: heurística, não garantia. Pontuação alta merece revisão manual; baixa não prova que é seguro.",
  "Note: a heuristic, not a guarantee. A high score calls for manual review; a low one does not prove it is safe.");

/** No modo PR, as entradas "igual" são só as que o OSV acusou (já estavam no lockfile): não contam como mudança do PR. */
const changedCount = (r: ScanResult) => r.entries.filter((e) => e.status !== "igual").length;
const OSV_FAILED = () => t("A consulta à base de malware conhecido (OSV) falhou; o resto da análise rodou normalmente.",
  "The known-malware lookup (OSV) failed; the rest of the analysis ran normally.");
export const DOWNLOADS_FAILED = (n: number) => t(
  `A consulta de downloads do npm falhou para ${n} pacote(s): sem ela, um pacote conhecido pode aparecer com alerta à toa. Tente de novo mais tarde.`,
  `The npm download count lookup failed for ${pkgs(n)}: without it, a well-known package may show a needless alert. Try again later.`);
/** Patch do repositório: legítimo e comum, mas troca o código do pacote depois da análise. Avisa sem reprovar. */
const patchNote = (r: ScanResult, quote: (s: string) => string): string => {
  const list = r.patched!.slice(0, 10).map(quote).join(", ") + (r.patched!.length > 10 ? "…" : "");
  return r.baseMode
    ? t(`Este lockfile passou a aplicar um patch do repositório em: ${list}. O npm-guard analisa o pacote publicado, não o patch: revise o arquivo .patch.`,
      `This lockfile now applies a patch from the repository to: ${list}. npm-guard analyzes the published package, not the patch: review the .patch file.`)
    : t(`Recebem um patch do repositório, que não é analisado: ${list}.`, `Patched from the repository, which is not analyzed: ${list}.`);
};
/** Fora do modo --base, nada analisado e algo pulado: um "tudo certo" ali seria falso (ex.: lockfile de registry próprio). */
const nothingAnalyzed = (r: ScanResult) => !r.baseMode && r.entries.length === 0 && r.skipped.length > 0;

export function printScan(r: ScanResult, minLevel: number, title = "scan"): void {
  const { errors, cached, allowed, metaOnly, shown, injected } = summarize(r, minLevel);

  log(`\n${c.bold(`npm-guard ${title}`)}  ${c.dim((r.lockfiles ?? [r.lockfile]).join(" + "))}`);
  const parts = r.baseMode
    ? [t(`${changedCount(r)} novo(s) ou alterado(s) de ${r.totalInLock}`, `${changedCount(r)} new or changed of ${r.totalInLock}`), t(`${cached} do cache`, `${cached} from cache`)]
    : [t(`${r.entries.length} pacotes`, `${r.entries.length} packages`), t(`${cached} do cache`, `${cached} from cache`)];
  if (allowed) parts.push(t(`${allowed} aprovados`, `${allowed} approved`));
  if (metaOnly) parts.push(t(`${metaOnly} só metadados (binários por plataforma)`, `${metaOnly} metadata only (per-platform binaries)`));
  log(c.dim(parts.join(" · ")));

  const first = !r.baseMode && r.entries.length > 0 && r.entries.every((e) => e.status === "primeiro-scan");
  if (first) {
    log(c.dim(t("Primeiro scan deste lockfile. Pacotes com script de instalação, pouco baixados ou recém-criados costumam aparecer.",
      "First scan of this lockfile. Packages with an install script, rarely downloaded or freshly created usually show up.")));
    if (shown.length) log(c.dim(t("Depois de revisar, rode `npm-guard baseline` para aceitar o estado atual: daí em diante só o que mudar alerta.",
      "After reviewing, run `npm-guard baseline` to accept the current state: from then on only what changes alerts.")));
  }

  if (injected.length) {
    log(`\n${c.red(c.bold(t(`${injected.length} dependência(s) passaram a vir de FORA do registry npm e não podem ser analisadas:`,
      `${injected.length} dependenc${injected.length === 1 ? "y now comes" : "ies now come"} from OUTSIDE the npm registry and cannot be analyzed:`)))}`);
    for (const s of injected) log(`  ${c.red("•")} ${one(`${s.name}@${s.version ?? "?"}`)}  ${c.dim(one(shortSource(s) || t("(sem URL de origem)", "(no source URL)")))}`);
    log(c.dim(one(t(`  Trocar a origem de um pacote no lockfile é um jeito clássico de injetar código. Se for intencional: ${allowCommand(r.lockfile, "pacote@versão")}`,
      `  Changing a package's source in the lockfile is a classic way to inject code. If it is intended: ${allowCommand(r.lockfile, "package@version")}`))));
  }
  if (nothingAnalyzed(r)) log(`\n${c.yellow(t("⚠️  Nenhuma dependência foi analisada: veja abaixo por quê.", "⚠️  No dependency was analyzed: see below why."))}`);
  else if (!shown.length && !injected.length) log(`\n${c.green(t("Nenhum pacote pede atenção.", "No package needs attention."))}`);
  else if (!shown.length) log();
  else log(`\n${c.bold(t(`${shown.length} pacote(s) pedem atenção:`, `${pkgs(shown.length)} ${shown.length === 1 ? "needs" : "need"} attention:`))}\n`);

  for (const e of shown) {
    const rep = e.report!;
    const color = levelColor(rep.level);
    const tags: string[] = [];
    if (e.status === "novo") tags.push(rep.establishedRef ? t(`novo, comparado com a ${one(rep.comparedWith!)}`, `new, compared with ${one(rep.comparedWith!)}`) : t("novo", "new"));
    if (e.status === "origem-alterada") tags.push(t("origem alterada no lockfile", "lockfile source changed"));
    if (e.status === "igual") tags.push(t("já estava no lockfile", "already in the lockfile"));
    if (e.status === "atualizado") tags.push(t(`atualizado de ${one(e.prevVersion ?? "?")}`, `updated from ${one(e.prevVersion ?? "?")}`));
    if (e.dep.dev) tags.push("dev");
    log(`${color(`${L(rep.level).padEnd(6)} ${String(rep.score).padStart(3)}`)}  ${c.bold(one(`${rep.name}@${rep.version}`))}${tags.length ? c.dim(`  [${tags.join(", ")}]`) : ""}`);
    for (const s of rep.signals.slice(0, LIMITS.reasons)) log(`        • ${one(s.reason)}`);
    const more = rep.signals.length - LIMITS.reasons;
    if (more > 0) log(c.dim(t(`        … e mais ${more} sinal(is)`, `        … and ${more} more signal(s)`)));
    if (rep.settledDays) log(c.dim(`        ${settledNote(rep.settledDays)}`));
    log(c.dim(`        ${t("aprovar depois de revisar", "approve after reviewing")}: ${one(allowCommand(r.lockfile, `${rep.name}@${rep.version}`))}\n`));
  }

  if (r.skipped.length) {
    log(c.yellow(t(`${r.skipped.length} dependência(s) NÃO analisada(s):`, `${deps(r.skipped.length)} NOT analyzed:`)));
    for (const s of r.skipped.slice(0, LIMITS.skippedTerminal)) log(c.dim(one(`  ${s.name}@${s.version ?? "?"}: ${s.reason}`)));
    const rest = r.skipped.length - LIMITS.skippedTerminal;
    if (rest > 0) log(c.dim(t(`  … e mais ${rest}`, `  … and ${rest} more`)));
    log();
  }
  if (r.patched) log(c.yellow(`⚠️  ${one(patchNote(r, (s) => s))}`));
  if (r.downloadsUnknown) log(c.yellow(`⚠️  ${DOWNLOADS_FAILED(r.downloadsUnknown)}`));
  if (r.osv === "falhou") log(c.yellow(`⚠️  ${OSV_FAILED()}`));
  if (errors.length) {
    log(c.yellow(t(`${errors.length} pacote(s) com erro (rede?). Rode de novo: os que deram certo ficam no cache.`,
      `${pkgs(errors.length)} failed (network?). Run again: the ones that worked stay in the cache.`)));
    for (const e of errors.slice(0, LIMITS.errors)) log(c.dim(one(`  ${e.dep.name}@${e.dep.version}: ${e.error}`)));
    log();
  }
  log(c.dim(DISCLAIMER() + "\n"));
}

/** Página que explica cada sinal, com exemplos. */
const DOCS = "https://github.com/lucasschiavo95/npm-guard/blob/main/docs";
const ICON: Readonly<Record<Level, string>> = { ALTO: "🔴", "MÉDIO": "🟡", BAIXO: "🟢" };
// O lockfile de um PR pode ser escrito por qualquer pessoa: nada que venha dele entra no Markdown sem sanitizar
// (evita links, imagens, menções @usuario, referências #123 e HTML injetados no comentário).
const esc = (text: string) =>
  text.replace(/[\r\n]+/g, " ").replace(/[&\\`*_\[\]<>|!~@:#]/g, (ch) => `&#${ch.charCodeAt(0)};`);
/** Para texto dentro de `código`: só impede que o trecho "escape" do code span. */
export const code = (text: string) => "`" + text.replace(/[`|\r\n<>]/g, "'") + "`";

/** Caminho do lockfile relativo à pasta atual (a raiz do repositório, na Action), com `/`. */
const relLock = (lockfile: string) => relative(process.cwd(), lockfile).split("\\").join("/");

/**
 * Marcador do comentário do PR: o comentário com o mesmo marcador é atualizado. Um por lockfile: num monorepo com
 * um job por pasta, cada job tem o seu comentário (com um marcador só, o último job a terminar sobrescrevia o dos
 * outros, e um ✅ de uma pasta escondia o 🔴 de outra). O lockfile da raiz mantém o marcador de sempre, para
 * continuar atualizando os comentários das versões anteriores.
 */
export function commentMarker(lockfile: string): string {
  const rel = relLock(lockfile);
  return rel.includes("/") ? `<!-- npm-guard lockfile=${rel.replace(/[^\w./@+-]/g, "")} -->` : "<!-- npm-guard -->";
}

/** Relatório para comentário de PR / GitHub Step Summary. O marcador permite atualizar o mesmo comentário. */
export function renderMarkdown(r: ScanResult, minLevel: number): string {
  const { errors, allowed, shown, injected } = summarize(r, minLevel);
  const marker = commentMarker(r.lockfile);
  const out: string[] = [marker, marker === "<!-- npm-guard -->" ? "## 🛡️ npm-guard" : `## 🛡️ npm-guard · ${code(relLock(r.lockfile))}`, ""];

  out.push(
    r.baseMode
      ? t(`Analisei **${changedCount(r)}** dependência(s) nova(s) ou alterada(s) por este PR (de ${r.totalInLock} no lockfile).`,
          `Analyzed **${changedCount(r)}** ${changedCount(r) === 1 ? "dependency" : "dependencies"} added or changed by this PR (out of ${r.totalInLock} in the lockfile).`)
      : t(`Analisei **${r.entries.length}** dependência(s).`, `Analyzed **${r.entries.length}** ${r.entries.length === 1 ? "dependency" : "dependencies"}.`),
  );
  if (r.lockfiles) out.push(`Lockfiles: ${r.lockfiles.map((f) => code(relLock(f))).join(" + ")}.`);
  if (allowed) out.push(t(`${allowed} já aprovada(s) em \`.npm-guard.json\`.`, `${allowed} already approved in \`.npm-guard.json\`.`));
  out.push("");

  if (injected.length) {
    out.push(t(`🔴 **${injected.length} dependência(s) passaram a vir de fora do registry npm** e não podem ser analisadas:`,
      `🔴 **${deps(injected.length)} now ${injected.length === 1 ? "comes" : "come"} from outside the npm registry** and cannot be analyzed:`), "");
    for (const s of injected) out.push(`- ${code(`${s.name}@${s.version ?? "?"}`)}: ${code(shortSource(s) || t("sem URL de origem", "no source URL"))}`);
    out.push("", t(`Trocar a origem de um pacote no lockfile é um jeito clássico de injetar código por um PR. Se for intencional, aprove com ${code(allowCommand(r.lockfile, "pacote@versão"))}.`,
      `Changing a package's source in the lockfile is a classic way to inject code through a PR. If it is intended, approve it with ${code(allowCommand(r.lockfile, "package@version"))}.`), "");
  }
  if (nothingAnalyzed(r)) out.push(t("⚠️ **Nenhuma dependência foi analisada**: veja abaixo por quê.", "⚠️ **No dependency was analyzed**: see below why."), "");
  else if (!shown.length && !injected.length) out.push(t("✅ **Nenhuma dependência pede atenção.**", "✅ **No dependency needs attention.**"), "");
  else if (!shown.length) { /* só as de fora do registry, já listadas acima */ }
  else {
    out.push(t(`**${shown.length} dependência(s) pedem atenção:**`, `**${deps(shown.length)} ${shown.length === 1 ? "needs" : "need"} attention:**`), "",
      t("| Risco | Pacote | Mudança | Motivos |", "| Risk | Package | Change | Reasons |"), "|---|---|---|---|");
    // O GitHub recusa comentários com mais de 65.536 caracteres: num PR com centenas de alertas, a tabela
    // para antes do limite e aponta para onde está a lista completa.
    let size = out.join("\n").length;
    let listed = 0;
    for (const e of shown) {
      const rep = e.report!;
      const change = e.status === "novo" ? (rep.establishedRef ? t(`nova (comparada com a ${esc(rep.comparedWith!)})`, `new (compared with ${esc(rep.comparedWith!)})`) : t("nova", "new")) : e.status === "atualizado" ? t(`atualizada de ${esc(e.prevVersion ?? "?")}`, `updated from ${esc(e.prevVersion ?? "?")}`) : e.status === "origem-alterada" ? t("origem alterada no lockfile", "lockfile source changed") : e.status === "igual" ? t("já estava no lockfile", "already in the lockfile") : "—";
      const reasons = rep.signals.slice(0, LIMITS.reasons).map((s) => esc(s.reason)).join("<br>") || "—";
      const more = rep.signals.length > LIMITS.reasons ? t(`<br>… e mais ${rep.signals.length - LIMITS.reasons}`, `<br>… and ${rep.signals.length - LIMITS.reasons} more`) : "";
      const settled = rep.settledDays ? `<br><sub>${settledNote(rep.settledDays)}</sub>` : "";
      const row = `| ${ICON[rep.level]} ${L(rep.level)} ${rep.score} | ${code(`${rep.name}@${rep.version}`)}${e.dep.dev ? " (dev)" : ""} | ${change} | ${reasons}${more}${settled} |`;
      if (size + row.length > LIMITS.markdownChars) break;
      out.push(row);
      size += row.length + 1;
      listed++;
    }
    const hidden = shown.length - listed;
    if (hidden > 0)
      out.push("", t(`… e mais **${hidden}** que não cabem num comentário: a lista completa está no log do job (e na aba Security, com a entrada \`sarif\`).`,
        `… and **${hidden}** more that do not fit in a comment: the full list is in the job log (and in the Security tab, with the \`sarif\` input).`));
    if (shown.some((e) => e.report!.signals.some((s) => s.id === "known-malware")))
      out.push("", t("⛔ **Malware conhecido não pode ser aprovado**: remova a dependência ou troque a versão. Se ela já foi instalada, troque os tokens e as chaves que estavam na máquina.",
        "⛔ **Known malware cannot be approved**: remove the dependency or change the version. If it was already installed, rotate the tokens and keys that were on the machine."));
    out.push("", t(`Depois de revisar, aprove com ${code(allowCommand(r.lockfile, "pacote@versão"))} e faça commit do \`.npm-guard.json\`.`,
      `After reviewing, approve with ${code(allowCommand(r.lockfile, "package@version"))} and commit \`.npm-guard.json\`.`),
      t(`[O que cada alerta significa](${DOCS}/ALERTAS.md)`, `[What each alert means](${DOCS}/ALERTS.md)`), "");
  }

  if (r.skipped.length) {
    out.push(t(`<details><summary>${r.skipped.length} dependência(s) <b>não analisada(s)</b></summary>`, `<details><summary>${deps(r.skipped.length)} <b>not analyzed</b></summary>`), "");
    for (const s of r.skipped.slice(0, LIMITS.skippedMarkdown)) out.push(`- ${code(`${s.name}@${s.version ?? "?"}`)}: ${esc(s.reason)}`);
    out.push("", "</details>", "");
  }
  if (errors.length) {
    out.push(t(`⚠️ ${errors.length} pacote(s) com erro de rede; rode o job de novo.`, `⚠️ ${pkgs(errors.length)} failed with a network error; run the job again.`), "");
    for (const e of errors.slice(0, LIMITS.errors)) out.push(`- ${code(`${e.dep.name}@${e.dep.version}`)}: ${esc(e.error ?? "")}`);
    out.push("");
  }
  if (r.patched) out.push(`⚠️ ${patchNote(r, code)}`, "");
  if (r.downloadsUnknown) out.push(`⚠️ ${DOWNLOADS_FAILED(r.downloadsUnknown)}`, "");
  if (r.osv === "falhou") out.push(`⚠️ ${OSV_FAILED()}`, "");
  out.push(t("<sub>Heurística, não garantia: pontuação alta pede revisão manual; baixa não prova que é seguro.</sub>",
    "<sub>A heuristic, not a guarantee: a high score calls for manual review; a low one does not prove it is safe.</sub>"));
  return out.join("\n") + "\n";
}
