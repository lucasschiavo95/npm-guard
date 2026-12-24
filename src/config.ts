import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { t } from "./i18n.js";

export interface Config {
  /** nome → versões exatas já revisadas. Uma versão nova volta a ser analisada. */
  allow: Map<string, Set<string>>;
}

const NAME = ".npm-guard.json";

/**
 * Lê e valida o `.npm-guard.json`. A aprovação tem de ser exata: um arquivo editado à mão com
 * `"lodash": "4.17.21"` (texto em vez de lista) vira a lista `["4.17.21"]`, e não uma busca de texto
 * que aprovaria também `4.17.2` ou `7.2`. Qualquer outro formato é recusado com o nome do pacote.
 * Um Map (e não um objeto) evita que nomes como `constructor` ou `toString` caiam no protótipo.
 */
export function loadConfig(dir: string): Config {
  const f = join(dir, NAME);
  const allow = new Map<string, Set<string>>();
  if (!existsSync(f)) return { allow };
  let raw: unknown;
  try {
    raw = parse(f);
  } catch {
    throw new Error(t(`${f} não é um JSON válido.`, `${f} is not valid JSON.`));
  }
  const list = (raw as { allow?: unknown } | null)?.allow ?? {};
  if (typeof list !== "object" || Array.isArray(list))
    throw new Error(t(`${f}: "allow" deve ser um objeto { "pacote": ["versão"] }.`, `${f}: "allow" must be an object { "package": ["version"] }.`));
  for (const [name, versions] of Object.entries(list)) {
    const vs = typeof versions === "string" ? [versions] : versions;
    if (!Array.isArray(vs) || !vs.every((v) => typeof v === "string"))
      throw new Error(t(`${f}: as versões de "${name}" devem ser uma lista de textos, como ["1.2.3"].`,
        `${f}: the versions of "${name}" must be a list of strings, like ["1.2.3"].`));
    allow.set(name, new Set(vs));
  }
  return { allow };
}

export function isAllowed(cfg: Config, name: string, version: string): boolean {
  return cfg.allow.get(name)?.has(version) ?? false;
}

/** Sem o BOM que alguns editores do Windows põem no começo do arquivo, e que o JSON.parse recusa. */
const parse = (f: string): unknown => JSON.parse(readFileSync(f, "utf8").replace(/^\uFEFF/, ""));

/** Acrescenta versões aprovadas e grava o arquivo, mantendo as outras chaves que ele tiver. */
export function addAllow(dir: string, specs: { name: string; version: string }[]): string {
  const cfg = loadConfig(dir);
  for (const { name, version } of specs) {
    if (!cfg.allow.has(name)) cfg.allow.set(name, new Set());
    cfg.allow.get(name)!.add(version);
  }
  const f = join(dir, NAME);
  const rest = existsSync(f) ? (parse(f) as Record<string, unknown>) : {};
  const allow = Object.fromEntries([...cfg.allow].map(([name, vs]) => [name, [...vs]]));
  writeFileSync(f, JSON.stringify({ ...rest, allow }, null, 2) + "\n");
  return f;
}
