import { dirname, resolve } from "node:path";
import { cacheTtlMs, loadCache, saveCache, type CacheData, type CacheEntry } from "./cache.js";
import { addAllow, isAllowed, loadConfig, type Config } from "./config.js";
import { parseLockfiles, sourceOf, type LockDep, type LockFormat, type SkippedDep } from "./lockfile.js";
import { mapLimit } from "./pool.js";
import { compareVersions, downloadsUnknown, fetchWeeklyDownloads, forgetPackument, NotOnNpm, prefetchWeeklyDownloads } from "./registry.js";
import { scanPackage } from "./scan.js";
import { knownMalwareReport, NEVER_BASELINE, NEW_BEHAVIOR_IDS, UNALLOWABLE, withKnownMalware, withReleaseAge } from "./score.js";
import { knownMalicious } from "./osv.js";
import type { Report } from "./types.js";
import { LIMITS } from "./summary.js";
import { t } from "./i18n.js";

/** `origem-alterada`: mesma versão da base, mas o lockfile passou a baixar de outra URL ou com outra integridade. */
export type Status = "primeiro-scan" | "novo" | "atualizado" | "igual" | "origem-alterada";

/** Sinais de comportamento novo: o `baseline` nunca os aceita sozinho. */
const STRONG_NEW: ReadonlySet<string> = new Set([...NEW_BEHAVIOR_IDS, "new-install-script"]);

export interface Entry {
  dep: LockDep;
  status: Status;
  prevVersion?: string;
  /**
   * Só em `igual`: a versão da qual esta chegou, num scan anterior deste lockfile. Continua sendo a referência do
   * diff, para o resultado não mudar só porque o lockfile foi escaneado de novo.
   */
  origin?: string;
  report?: Report;
  error?: string;
  fromCache: boolean;
  allowed: boolean;
  /** Veio de um mirror e não está no npm: pacote privado, que não tem como ser analisado. */
  private?: boolean;
  /** Só em `origem-alterada`: o campo do lockfile que mudou (a linha que o alerta do Code scanning aponta). */
  changedField?: "resolved" | "integrity";
}

export interface ScanResult {
  lockfile: string;
  /** Só com lockfiles de mais de um gerenciador na pasta: todos os analisados, com o principal primeiro. */
  lockfiles?: string[];
  entries: Entry[];
  skipped: SkippedDep[];
  /** Total de dependências no lockfile (no modo --base, `entries` traz só as que mudaram). */
  totalInLock: number;
  baseMode: boolean;
  /** Formato do lockfile; com yarn, `--prod` não tem como separar as devDependencies. */
  format: LockFormat;
  prodIgnored?: boolean;
  /**
   * Só no modo --base: dependências que este lockfile passou a buscar FORA do registry npm (URL, git…)
   * e que não podem ser analisadas. Trocar o `resolved` de um pacote por uma URL própria é o jeito
   * clássico de injetar código por um PR que só mexe no lockfile, então elas contam como risco alto.
   */
  newUnanalyzed?: SkippedDep[];
  /** Dependências que recebem um patch do repositório na instalação: o código instalado não é só o analisado. No modo --base, só as novas ou com outro patch. */
  patched?: string[];
  /** Consulta à base de malware conhecido do OSV: feita, falhou (sem rede, fora do ar) ou desligada (`--no-osv`). */
  osv: "ok" | "falhou" | "desligado";
  /** Quantos pacotes foram analisados sem o número de downloads, porque a consulta falhou. */
  downloadsUnknown?: number;
}

export interface LockScanOptions {
  concurrency: number;
  useCache: boolean;
  prodOnly: boolean;
  /** Lockfile (ou lockfiles) de referência, ex.: o da branch base do PR: analisa só o que é novo ou mudou em relação a ele. */
  baseLock?: string | readonly string[];
  /** Quarentena: versões publicadas há menos dias que isso são risco ALTO (0 ou ausente: desligada). */
  minAgeDays?: number;
  /** Consulta o OSV (malware conhecido). Padrão: true. */
  osv?: boolean;
  onProgress?: (done: number, total: number) => void;
}

/** Nome → versões. Um Map, e não um objeto: há pacotes no npm chamados `constructor` e `tostring`. */
type Snapshot = Map<string, string[]>;

function toSnapshot(list: LockDep[]): Snapshot {
  const snap: Snapshot = new Map();
  for (const { name, version } of list) {
    const vs = snap.get(name);
    if (vs) vs.push(version);
    else snap.set(name, [version]);
  }
  return snap;
}

/**
 * Com qual versão já vista comparar: a anterior mais próxima da mesma linha principal (3.4.18 para a 3.4.19,
 * mesmo com a 4.1.17 também no lockfile), senão a anterior mais próxima de qualquer linha, senão (versão mais
 * velha que todas) a mais próxima acima. Comparar com outra linha principal mostra diferenças que não são da
 * atualização e esconde as que são: uma 3.x que passa a usar rede não alertaria contra uma 4.x que já usa.
 */
export function closestPrevious(seen: readonly string[], version: string): string | undefined {
  const sorted = [...seen].sort(compareVersions);
  const below = sorted.filter((v) => compareVersions(v, version) < 0);
  const major = (v: string) => v.split(".")[0];
  return below.filter((v) => major(v) === major(version)).at(-1) ?? below.at(-1) ?? sorted.find((v) => compareVersions(v, version) > 0);
}

/**
 * Só no modo --base: dependências com a mesma versão da base cuja origem mudou no lockfile (outra URL de download
 * ou outra integridade). Um PR que só troca o `resolved` de uma dependência que já existia instala outro tarball:
 * tem de ser analisado como novo, e não passar como "igual". Tirar o `resolved` ou a integridade não conta: sem
 * URL, o gerenciador baixa a versão do registry pelo nome (o `npm` com `omit-lockfile-registry-resolved` faz
 * isso no lockfile todo), e trocar o registry passa pelo `.npmrc`, que a Action avisa à parte.
 */
export function markChangedSources(entries: Entry[], base: LockDep[]): void {
  const seen = new Map<string, LockDep[]>();
  for (const d of base) {
    const k = `${d.name}@${d.version}`;
    const list = seen.get(k);
    if (list) list.push(d);
    else seen.set(k, [d]);
  }
  for (const e of entries) {
    if (e.status !== "igual") continue;
    const same = (b: LockDep) => (!b.integrity || !e.dep.integrity || b.integrity === e.dep.integrity) &&
      (!e.dep.resolved || sourceOf(e.dep.resolved) === sourceOf(b.resolved));
    const before = seen.get(`${e.dep.name}@${e.dep.version}`) ?? [];
    if (before.some(same)) continue;
    e.status = "origem-alterada";
    e.changedField = before.some((b) => !e.dep.resolved || sourceOf(e.dep.resolved) === sourceOf(b.resolved)) ? "integrity" : "resolved";
  }
}

/** "nome@versão" → a versão da qual ela chegou como atualização (ver CacheData.origins). */
type Origins = Map<string, string>;
const depKey = (d: LockDep) => `${d.name}@${d.version}`;

/** Classifica cada dependência em relação ao estado anterior (o lockfile base ou o último scan). */
export function classify(deps: LockDep[], snapshot: Snapshot | undefined, origins?: Origins): Entry[] {
  return deps.map((dep) => {
    let status: Status = "primeiro-scan";
    let prevVersion: string | undefined;
    let origin: string | undefined;
    if (snapshot) {
      const seen = snapshot.get(dep.name);
      if (!seen) status = "novo";
      else if (seen.includes(dep.version)) {
        status = "igual";
        origin = origins?.get(depKey(dep));
      } else {
        status = "atualizado";
        prevVersion = closestPrevious(seen, dep.version);
      }
    }
    return { dep, status, prevVersion, origin, fromCache: false, allowed: false };
  });
}

/** As origens a gravar com o novo snapshot: as atualizações deste scan e as que continuam no lockfile. */
function nextOrigins(entries: Entry[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const e of entries) {
    const from = e.status === "atualizado" ? e.prevVersion : e.status === "igual" ? e.origin : undefined;
    if (from) out[depKey(e.dep)] = from;
  }
  return out;
}

/** A integridade e a URL do lockfile entram na chave: um lockfile adulterado nunca reaproveita um resultado "limpo". */
const cacheKey = (d: LockDep) => `${d.name}@${d.version}|${d.integrity ?? ""}|${d.resolved ?? ""}`;
const isFresh = (hit: CacheEntry | undefined): hit is CacheEntry => !!hit && Date.now() - hit.at < cacheTtlMs;

/** Analisa uma entrada (ou reaproveita o cache) e aplica a allowlist. Erros ficam na própria entrada. */
async function scanEntry(e: Entry, cache: CacheData, cfg: Config, useCache: boolean, minAgeDays?: number): Promise<void> {
  const key = cacheKey(e.dep);
  const hit: CacheEntry | undefined = cache.reports[key];
  // Um pacote atualizado precisa do diff com a MESMA versão. Um pacote novo é comparado com uma versão estabelecida
  // do próprio pacote, quando ele se qualifica (ver establishedReference), e o que já estava no lockfile ("igual")
  // reaproveita esse mesmo relatório; com a origem alterada no lockfile, nunca. Cada caso tem a sua marca no cache:
  // um relatório comparado com outra versão esconde o que as duas têm em comum.
  const established = e.status === "novo" || e.status === "primeiro-scan" || e.status === "igual";
  // Uma versão aprovada do mesmo pacote é a melhor referência: foi revisada. Sem isso, a atualização de um pacote
  // aprovado passava no 1º scan (diff limpo com a versão do snapshot) e voltava a alertar no 2º, já como "igual",
  // e também num clone novo ou no CI sem --base, onde não há snapshot.
  const approvedRef = established && !isAllowed(cfg, e.dep.name, e.dep.version)
    ? closestPrevious([...(cfg.allow.get(e.dep.name) ?? [])].filter((v) => compareVersions(v, e.dep.version) < 0), e.dep.version)
    : undefined;
  // A versão da qual esta chegou num scan anterior vem antes da aprovada: é a mesma comparação daquele scan.
  const originRef = e.status === "igual" ? e.origin : undefined;
  const diffAgainst = e.status === "atualizado" ? e.prevVersion : originRef ?? approvedRef;
  const diffedFrom = e.status === "atualizado" ? e.prevVersion : originRef ?? approvedRef ?? (established ? "~estabelecida" : undefined);
  let usable = useCache && isFresh(hit) && hit.diffedFrom === diffedFrom;
  // Analisado quando a API de downloads não respondia: se agora ela responde, analisa de novo com o dado completo.
  if (usable && hit.report.downloadsUnknown) {
    await fetchWeeklyDownloads(e.dep.name);
    usable = downloadsUnknown(e.dep.name);
  }
  try {
    if (usable) {
      e.report = hit.report;
      e.fromCache = true;
    } else {
      e.report = await scanPackage(`${e.dep.name}@${e.dep.version}`, {
        skipPrebuilt: true,
        lockIntegrity: e.dep.integrity,
        lockResolved: e.dep.resolved,
        diffAgainst,
        establishedDiff: established,
      });
      e.report.findings = e.report.findings.slice(0, LIMITS.storedFindings);
      cache.reports[key] = { at: Date.now(), report: e.report, diffedFrom };
    }
    // A idade da versão muda com o tempo: entra depois do cache, num relatório novo (o guardado fica sem ela).
    e.report = withReleaseAge(e.report, { minAgeDays });
    // Aprovar não silencia divergência de integridade: isso nunca é "comportamento esperado".
    const tampered = e.report.signals.some((s) => UNALLOWABLE.has(s.id));
    e.allowed = isAllowed(cfg, e.dep.name, e.dep.version) && !tampered;
  } catch (err) {
    if (e.dep.mirror && err instanceof NotOnNpm) e.private = true;
    else e.error = (err as Error).message;
  }
}

const absolute = (paths: string | readonly string[]) => (typeof paths === "string" ? [paths] : paths).map((p) => resolve(p));

export async function scanLockfile(lockPaths: string | readonly string[], opts: LockScanOptions): Promise<ScanResult> {
  const files = absolute(lockPaths);
  const abs = files[0];
  const parsed = parseLockfiles(files);
  const deps = opts.prodOnly ? parsed.deps.filter((d) => !d.dev) : parsed.deps;
  const cfg = loadConfig(dirname(abs));
  const cache = loadCache();

  // Estado anterior: o lockfile base (PR) ou o snapshot do último scan deste lockfile.
  const baseMode = !!opts.baseLock?.length;
  const baseParsed = baseMode ? parseLockfiles(absolute(opts.baseLock!)) : null;
  const cached = cache.snapshots[abs];
  const snapshot = baseParsed ? toSnapshot(baseParsed.deps) : cached ? new Map(Object.entries(cached)) : undefined;
  const origins: Origins | undefined = baseParsed || !cached ? undefined : new Map(Object.entries(cache.origins[abs] ?? {}));

  // Só no modo --base: o que passou a vir de fora do registry (não analisável).
  const sourceKey = (s: SkippedDep) => `${s.name}@${s.version}|${s.source}`;
  const baseSources = new Map(baseParsed?.skipped.map((s) => [sourceKey(s), s.hash]));
  // A mesma URL com outro hash é outro arquivo: os de uma release do GitHub podem ser trocados por quem a publicou.
  const inBase = (s: SkippedDep) => baseSources.has(sourceKey(s)) && (!s.hash || !baseSources.get(sourceKey(s)) || baseSources.get(sourceKey(s)) === s.hash);
  const newUnanalyzed = baseParsed
    ? parsed.skipped.filter((s) => s.source !== undefined && !inBase(s) &&
        !(s.version && isAllowed(cfg, s.name, s.version)))
    : undefined;

  const all = classify(deps, snapshot, origins);
  if (baseParsed) markChangedSources(all, baseParsed.deps);
  const entries = baseMode ? all.filter((e) => e.status !== "igual") : all;

  // Quantas entradas ainda usam cada nome: depois da última, o packument sai da memória.
  const pending = new Map<string, number>();
  for (const e of entries) pending.set(e.dep.name, (pending.get(e.dep.name) ?? 0) + 1);

  // O que está no cache não precisa do número de downloads (se precisar mesmo assim, é consultado sozinho).
  await prefetchWeeklyDownloads(entries.filter((e) => !(opts.useCache && isFresh(cache.reports[cacheKey(e.dep)]))).map((e) => e.dep.name));
  let done = 0;
  await mapLimit(entries, opts.concurrency, async (e) => {
    await scanEntry(e, cache, cfg, opts.useCache, opts.minAgeDays);
    const left = pending.get(e.dep.name)! - 1;
    pending.set(e.dep.name, left);
    if (left === 0) forgetPackument(e.dep.name);
    opts.onProgress?.(++done, entries.length);
  });

  const osv = opts.osv === false ? "desligado" : await checkKnownMalware(deps, entries);

  // Novo snapshot: base do diff automático no próximo scan.
  // (No modo --base o snapshot vem do lockfile de referência e não é gravado.)
  if (!baseMode) {
    cache.snapshots[abs] = Object.fromEntries(toSnapshot(deps));
    cache.origins[abs] = nextOrigins(all);
  }
  saveCache(cache);

  // Pacote privado do mirror: não está no npm, então não foi analisado (fica na lista de não analisados).
  const privates: SkippedDep[] = entries.filter((e) => e.private).map((e) => ({ name: e.dep.name, version: e.dep.version,
    reason: t("pacote privado (está no mirror, não no registry npm)", "private package (on the mirror, not on the npm registry)"),
    source: e.dep.resolved ?? "" }));
  const analyzed = entries.filter((e) => !e.private);
  analyzed.sort((a, b) => (b.report?.score ?? -1) - (a.report?.score ?? -1));
  // No modo --base, só o que este lockfile passou a não poder analisar: o que já estava na base não é deste PR.
  const skipped = [...privates, ...(baseParsed ? parsed.skipped.filter((s) => !inBase(s)) : parsed.skipped)];
  const oldPatches = new Set(baseParsed?.patches.map((p) => `${p.id}|${p.hash}`));
  const unknown = analyzed.filter((e) => e.report?.downloadsUnknown).length;
  const patched = [...new Set(parsed.patches.filter((p) => !oldPatches.has(`${p.id}|${p.hash}`)).map((p) => p.id))];
  return { lockfile: abs, ...(files.length > 1 ? { lockfiles: files } : {}), entries: analyzed, skipped, totalInLock: all.length, baseMode, format: parsed.format,
    prodIgnored: opts.prodOnly && !parsed.knowsDev ? true : undefined, newUnanalyzed, ...(patched.length ? { patched } : {}), osv, ...(unknown ? { downloadsUnknown: unknown } : {}) };
}

/**
 * Consulta o OSV com TODAS as dependências do lockfile, não só as que o PR mudou: um pacote descoberto como
 * malicioso depois de entrar no lockfile alerta no próximo PR. A que não estava entre as analisadas entra no
 * resultado como "igual" (já estava no lockfile). Dependências de mirror ficam de fora: podem ser pacotes privados,
 * e o nome deles não deve sair da empresa. Sem resposta do OSV, a análise segue sem essa camada.
 */
async function checkKnownMalware(deps: LockDep[], entries: Entry[]): Promise<"ok" | "falhou"> {
  let found: Map<string, string[]>;
  try {
    found = await knownMalicious(deps.filter((d) => !d.mirror));
  } catch {
    return "falhou";
  }
  if (!found.size) return "ok";
  for (const [key, ids] of found) {
    const same = entries.filter((e) => depKey(e.dep) === key);
    for (const e of same) {
      e.report = e.report ? withKnownMalware(e.report, ids) : knownMalwareReport(e.dep.name, e.dep.version, ids);
      e.error = undefined;
      e.allowed = false;
    }
    if (same.length) continue;
    const dep = deps.find((d) => `${d.name}@${d.version}` === key);
    if (dep) entries.push({ dep, status: "igual", fromCache: false, allowed: false, report: knownMalwareReport(dep.name, dep.version, ids) });
  }
  return "ok";
}

export interface BaselineResult {
  lockfile: string;
  accepted: { name: string; version: string }[];
  /** Ficaram de fora por terem sinal forte (typosquat, script perigoso, integridade, comportamento novo). */
  excluded: Entry[];
}

/**
 * Aceita o estado atual do lockfile como ponto de partida: grava na allowlist as versões com alerta
 * MÉDIO/ALTO que NÃO têm sinal forte. Daí em diante só o que mudar volta a alertar.
 * Atenção: um pacote já comprometido hoje, sem sinal forte, seria aceito. É o preço de ter um ponto de partida.
 */
export async function baselineLockfile(lockPaths: string | readonly string[], opts: LockScanOptions): Promise<BaselineResult> {
  const result = await scanLockfile(lockPaths, opts);
  const accepted: { name: string; version: string }[] = [];
  const excluded: Entry[] = [];
  for (const e of result.entries) {
    if (!e.report || e.allowed || e.report.level === "BAIXO") continue;
    // Comportamento novo (new-network, new-install-script…) é sinal forte; new-package e new-publisher não:
    // são metadados comuns em pacotes legítimos (o express troca de quem publica) e não dizem o que o código faz.
    const strong = e.report.installSteals || e.report.signals.some((s) => NEVER_BASELINE.includes(s.id) || STRONG_NEW.has(s.id));
    if (strong) excluded.push(e);
    else accepted.push({ name: e.dep.name, version: e.dep.version });
  }
  if (accepted.length) addAllow(dirname(result.lockfile), accepted);
  return { lockfile: result.lockfile, accepted, excluded };
}
