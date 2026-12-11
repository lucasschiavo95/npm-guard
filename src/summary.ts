import type { Entry, ScanResult } from "./scan-lock.js";
import type { SkippedDep } from "./lockfile.js";
import { LEVEL_RANK } from "./types.js";

/** Quanto cada saída mostra antes de resumir em "… e mais N". */
export const LIMITS = {
  /** Motivos por pacote (terminal e comentário de PR). */
  reasons: 4,
  /** Ocorrências no `check --verbose`. */
  verboseFindings: 40,
  /** Ocorrências guardadas por pacote no cache e no JSON. */
  storedFindings: 60,
  /** Dependências não analisadas listadas no terminal e no comentário. */
  skippedTerminal: 8,
  skippedMarkdown: 20,
  /** Pacotes com erro listados. */
  errors: 5,
  /**
   * Tamanho máximo do comentário de PR. O GitHub recusa comentários acima de 65.536 caracteres; a
   * folga cobre o rodapé e o que vem depois da tabela.
   */
  markdownChars: 60_000,
} as const;

/** O que as saídas (terminal, Markdown, SARIF) mostram de um scan, calculado num lugar só. */
export interface Summary {
  /** Analisados com sucesso. */
  ok: Entry[];
  errors: Entry[];
  cached: number;
  allowed: number;
  metaOnly: number;
  /** Pedem atenção: não aprovados e com nível >= o mínimo pedido, do mais grave para o menos. */
  shown: Entry[];
  /** Passaram a vir de fora do registry npm (modo --base). */
  injected: SkippedDep[];
}

export function summarize(r: ScanResult, minLevel: number): Summary {
  const ok = r.entries.filter((e) => e.report);
  return {
    ok,
    errors: r.entries.filter((e) => e.error),
    cached: ok.filter((e) => e.fromCache).length,
    allowed: ok.filter((e) => e.allowed).length,
    metaOnly: ok.filter((e) => e.report!.metadataOnly).length,
    shown: ok.filter((e) => !e.allowed && LEVEL_RANK[e.report!.level] >= minLevel),
    injected: r.newUnanalyzed ?? [],
  };
}
