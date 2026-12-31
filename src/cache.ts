import { homedir } from "node:os";
import { join } from "node:path";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import type { Report } from "./types.js";
import { lang, type Lang } from "./i18n.js";

/** Aumente quando regras ou pesos mudarem: invalida resultados antigos. */
export const RULES_VERSION = 45;
const TTL_MS = 7 * 86_400_000;

export interface CacheEntry { at: number; report: Report; diffedFrom?: string }
export interface CacheData {
  rules: number;
  /** Idioma dos textos guardados nos relatórios: noutro idioma, os relatórios são refeitos. */
  lang?: Lang;
  reports: Record<string, CacheEntry>;
  /** Por lockfile: nome → versões vistas no último scan (base do diff automático). */
  snapshots: Record<string, Record<string, string[]>>;
  /**
   * Por lockfile: "nome@versão" → a versão da qual ela veio, quando um scan a viu chegar como atualização. Sem isso,
   * o scan seguinte via a versão como "igual" e perdia o diff: a mesma atualização mudava de nível do 1º para o 2º
   * scan, e um `baseline` rodado depois de um `scan` aceitava comportamento novo. Gravado junto com o snapshot.
   */
  origins: Record<string, Record<string, string>>;
}

export const cacheDir = () => process.env.NPM_GUARD_CACHE_DIR ?? join(homedir(), ".npm-guard");
const file = () => join(cacheDir(), "cache.json");

/** Snapshots como vieram do disco: o que o scan não trocou é do disco na hora de gravar (outro scan pode tê-lo atualizado). */
const fromDisk = new WeakSet<object>();

function readDisk(): Partial<CacheData> | null {
  try {
    const data = JSON.parse(readFileSync(file(), "utf8")) as Partial<CacheData>;
    return data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } catch {
    return null; // sem cache ou ilegível: começa do zero
  }
}

const isRecord = (v: unknown): v is Record<string, never> => !!v && typeof v === "object" && !Array.isArray(v);
const snapshotsOf = (data: Partial<CacheData> | null): CacheData["snapshots"] => isRecord(data?.snapshots) ? data.snapshots : {};
const originsOf = (data: Partial<CacheData> | null): CacheData["origins"] => isRecord(data?.origins) ? data.origins : {};

export function loadCache(): CacheData {
  const data = readDisk();
  // Os snapshots (versões vistas em cada lockfile, base do diff) valem em qualquer idioma e com quaisquer
  // regras; os relatórios, não. Sem isso, atualizar o npm-guard fazia o próximo scan perder o diff.
  const snapshots = { ...snapshotsOf(data) };
  const origins = { ...originsOf(data) };
  for (const s of [...Object.values(snapshots), ...Object.values(origins)]) if (s && typeof s === "object") fromDisk.add(s);
  const reports = data?.rules === RULES_VERSION && data.lang === lang() && data.reports && typeof data.reports === "object" ? data.reports : {};
  return { rules: RULES_VERSION, lang: lang(), reports, snapshots, origins };
}

/**
 * Grava o cache. Outro scan pode ter gravado enquanto este rodava (monorepo, dois terminais, um hook): o que está no
 * disco é juntado, e não sobrescrito. Relatórios: o mais recente de cada pacote. Snapshots: o deste scan para o
 * lockfile dele, o do disco para os outros. Snapshot de lockfile que não existe mais (projeto apagado, pasta
 * temporária) sai: sem isso, o cache crescia para sempre. Grava num arquivo temporário próprio e renomeia, para
 * dois scans não escreverem no mesmo arquivo ao mesmo tempo.
 */
export function saveCache(data: CacheData): void {
  let tmp: string | undefined;
  try {
    const disk = readDisk();
    if (disk?.rules === data.rules && disk.lang === data.lang && disk.reports && typeof disk.reports === "object")
      for (const [k, e] of Object.entries(disk.reports)) if (e && !(data.reports[k]?.at >= e.at)) data.reports[k] = e;
    for (const [field, fromFile] of [["snapshots", snapshotsOf(disk)], ["origins", originsOf(disk)]] as const) {
      const mineAll: Record<string, object> = data[field] ??= {};
      for (const [k, s] of Object.entries(fromFile)) {
        const mine = mineAll[k];
        if (!mine || fromDisk.has(mine)) mineAll[k] = s;
      }
      for (const k of Object.keys(mineAll)) if (!existsSync(k)) delete mineAll[k];
    }
    const cutoff = Date.now() - TTL_MS;
    for (const [k, e] of Object.entries(data.reports)) if (!(e?.at >= cutoff)) delete data.reports[k];
    mkdirSync(cacheDir(), { recursive: true });
    tmp = `${file()}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`;
    writeFileSync(tmp, JSON.stringify(data));
    renameSync(tmp, file());
  } catch {
    // cache é opcional: nunca derruba o scan
    try { if (tmp) rmSync(tmp, { force: true }); } catch { /* nada a fazer */ }
  }
}

export const cacheTtlMs = TTL_MS;
