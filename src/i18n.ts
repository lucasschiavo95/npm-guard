import type { Level } from "./types.js";

/**
 * Idioma da saída: português ou inglês. Ordem: setLang() (opção --lang), NPM_GUARD_LANG, LC_ALL /
 * LC_MESSAGES / LANG e, por último, o idioma do sistema (Intl): no Windows as variáveis de locale
 * costumam não existir. Qualquer coisa que não seja português vira inglês.
 */
export type Lang = "pt" | "en";

const normalize = (s?: string): Lang | null => (s ? (/^pt/i.test(s) ? "pt" : /^en/i.test(s) ? "en" : null) : null);

function detect(): Lang {
  const forced = normalize(process.env.NPM_GUARD_LANG);
  if (forced) return forced;
  for (const v of [process.env.LC_ALL, process.env.LC_MESSAGES, process.env.LANG]) {
    if (!v || /^(C|POSIX)([.@]|$)/i.test(v)) continue;
    return normalize(v) ?? "en";
  }
  try {
    return normalize(Intl.DateTimeFormat().resolvedOptions().locale) ?? "en";
  } catch {
    return "en";
  }
}

let current: Lang = detect();

export const lang = (): Lang => current;
/** Aceita "pt", "pt-BR", "en", "en-US"…; devolve false se não reconhecer. */
export function setLang(l: string): boolean {
  const n = normalize(l);
  if (n) current = n;
  return !!n;
}
/** O texto no idioma atual. */
export const t = (pt: string, en: string): string => (current === "en" ? en : pt);

/** Nível de risco para exibição (o valor interno, inclusive no JSON, continua BAIXO/MÉDIO/ALTO). */
export const levelLabel = (level: Level): string =>
  current === "en" ? { BAIXO: "LOW", "MÉDIO": "MEDIUM", ALTO: "HIGH" }[level] : level;
