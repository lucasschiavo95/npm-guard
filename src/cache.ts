import { homedir } from "node:os";
import { join } from "node:path";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { Report } from "./types.js";
import { lang, type Lang } from "./i18n.js";

/** Aumente quando regras ou pesos mudarem: invalida resultados antigos. */
export const RULES_VERSION = 23;
const TTL_MS = 7 * 86_400_000;

export interface CacheEntry { at: number; report: Report; diffedFrom?: string }
export interface CacheData {
  rules: number;
  /** Idioma dos textos guardados nos relatórios: noutro idioma, os relatórios são refeitos. */
  lang?: Lang;
  reports: Record<string, CacheEntry>;
  /** Por lockfile: nome → versões vistas no último scan (base do diff automático). */
  snapshots: Record<string, Record<string, string[]>>;
}

const dir = () => process.env.NPM_GUARD_CACHE_DIR ?? join(homedir(), ".npm-guard");
const file = () => join(dir(), "cache.json");

export function loadCache(): CacheData {
  try {
    const data = JSON.parse(readFileSync(file(), "utf8")) as CacheData;
    if (data.rules === RULES_VERSION && data.lang === lang()) return data;
    // Os snapshots (versões vistas em cada lockfile, base do diff) valem em qualquer idioma e com quaisquer
    // regras; os relatórios, não. Sem isso, atualizar o npm-guard fazia o próximo scan perder o diff.
    const snapshots = data.snapshots && typeof data.snapshots === "object" && !Array.isArray(data.snapshots) ? data.snapshots : {};
    return { rules: RULES_VERSION, lang: lang(), reports: {}, snapshots };
  } catch { /* sem cache ou ilegível: começa do zero */ }
  return { rules: RULES_VERSION, lang: lang(), reports: {}, snapshots: {} };
}

export function saveCache(data: CacheData): void {
  try {
    const cutoff = Date.now() - TTL_MS;
    for (const [k, e] of Object.entries(data.reports)) if (e.at < cutoff) delete data.reports[k];
    mkdirSync(dir(), { recursive: true });
    const tmp = file() + ".tmp";
    writeFileSync(tmp, JSON.stringify(data));
    renameSync(tmp, file());
  } catch { /* cache é opcional: nunca derruba o scan */ }
}

export const cacheTtlMs = TTL_MS;
