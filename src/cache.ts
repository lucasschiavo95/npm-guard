import { homedir } from "node:os";
import { join } from "node:path";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { Report } from "./types.js";

/** Aumente quando regras ou pesos mudarem: invalida resultados antigos. */
export const RULES_VERSION = 10;
const TTL_MS = 7 * 86_400_000;

export interface CacheEntry { at: number; report: Report; diffedFrom?: string }
export interface CacheData {
  rules: number;
  reports: Record<string, CacheEntry>;
  /** Por lockfile: nome → versões vistas no último scan (base do diff automático). */
  snapshots: Record<string, Record<string, string[]>>;
}

const dir = () => process.env.NPM_GUARD_CACHE_DIR ?? join(homedir(), ".npm-guard");
const file = () => join(dir(), "cache.json");

export function loadCache(): CacheData {
  try {
    const data = JSON.parse(readFileSync(file(), "utf8")) as CacheData;
    if (data.rules === RULES_VERSION) return data;
  } catch { /* sem cache ou ilegível: começa do zero */ }
  return { rules: RULES_VERSION, reports: {}, snapshots: {} };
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
