export interface Finding {
  rule: string;
  file?: string;
  line?: number;
  detail?: string;
  /** sha256 do conteúdo (arquivos não analisados): mostra se o arquivo mudou entre versões. */
  hash?: string;
  /** O arquivo só é carregado pelo executável de linha de comando (`bin`), não pelo código que o projeto importa. */
  binOnly?: boolean;
  /** O arquivo é de teste, exemplo ou benchmark (`test/`, `*.test.js`…) e nada do pacote o carrega nem a instalação o executa. */
  testOnly?: boolean;
}

/** Nível de risco. O valor fica em português também no JSON (`--json`), por compatibilidade. */
export type Level = "BAIXO" | "MÉDIO" | "ALTO";
/** Ordem dos níveis: 0 = baixo, 1 = médio, 2 = alto. */
export const LEVEL_RANK: Readonly<Record<Level, number>> = { BAIXO: 0, "MÉDIO": 1, ALTO: 2 };
/** Nível a partir da pontuação (0–100). */
export const levelOf = (score: number): Level => (score >= 50 ? "ALTO" : score >= 25 ? "MÉDIO" : "BAIXO");

/** Scripts que o npm roda sozinho na instalação. */
export const INSTALL_SCRIPTS = ["preinstall", "install", "postinstall"] as const;

export interface Signal {
  id: string;
  points: number;
  reason: string;
}

export interface Report {
  name: string;
  version: string;
  score: number;
  level: Level;
  signals: Signal[];
  findings: Finding[];
  filesScanned: number;
  /** Quantas dependências diretas o pacote traz: o `check` avisa que elas não foram analisadas. */
  directDeps?: number;
  /** Versão anterior usada na comparação (só o comportamento novo pontua). */
  comparedWith?: string;
  /** true quando a comparação é de uma dependência NOVA com uma versão estabelecida do próprio pacote. */
  establishedRef?: boolean;
  /**
   * O pacote popular com nome parecido, quando este é bem menos baixado mas antigo demais para ser suspeito. Não
   * pontua: num lockfile é quase sempre coincidência. Só interessa a quem acabou de DIGITAR o nome (check e install).
   */
  resembles?: string;
  /** Dias no ar, quando a idade da versão reduziu à metade os pontos de comportamento (ver `settle` em score.ts). */
  settledDays?: number;
  /**
   * true quando os arquivos que a instalação carrega (o do script e os que ele importa) leem credenciais ou
   * carteiras e usam rede, e a versão comparada não fazia isso. Não pontua (os sinais de cada parte já pontuam): impede o `baseline` de aceitar sozinho.
   */
  installSteals?: boolean;
  /** true quando o tarball não foi baixado (pacotes de binário por plataforma). */
  metadataOnly?: boolean;
  /**
   * true quando a consulta de downloads semanais falhou: sem ela, um pacote conhecido pode ser analisado como se fosse
   * desconhecido e pontuar pelo que sempre fez. O resultado só é reaproveitado do cache enquanto a API não responder.
   */
  downloadsUnknown?: boolean;
  /** Quando esta versão foi publicada (ISO): a idade é calculada a cada scan, fora do cache. */
  publishedAt?: string;
}
