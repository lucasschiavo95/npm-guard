import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { t } from "./i18n.js";

export interface Config {
  /** nome → versões exatas já revisadas. Uma versão nova volta a ser analisada. */
  allow: Record<string, string[]>;
}

const NAME = ".npm-guard.json";

export function loadConfig(dir: string): Config {
  const f = join(dir, NAME);
  if (!existsSync(f)) return { allow: {} };
  try {
    const raw = JSON.parse(readFileSync(f, "utf8"));
    return { allow: raw.allow ?? {} };
  } catch {
    throw new Error(t(`${f} não é um JSON válido.`, `${f} is not valid JSON.`));
  }
}

export function isAllowed(cfg: Config, name: string, version: string): boolean {
  return cfg.allow[name]?.includes(version) ?? false;
}

export function addAllow(dir: string, specs: { name: string; version: string }[]): string {
  const cfg = loadConfig(dir);
  for (const { name, version } of specs) {
    const list = (cfg.allow[name] ??= []);
    if (!list.includes(version)) list.push(version);
  }
  const f = join(dir, NAME);
  writeFileSync(f, JSON.stringify({ allow: cfg.allow }, null, 2) + "\n");
  return f;
}
