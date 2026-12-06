export interface Finding {
  rule: string;
  file?: string;
  line?: number;
  detail?: string;
}

export interface Signal {
  id: string;
  points: number;
  reason: string;
}

export interface Report {
  name: string;
  version: string;
  score: number;
  level: "BAIXO" | "MÉDIO" | "ALTO";
  signals: Signal[];
  findings: Finding[];
  filesScanned: number;
  /** true quando o tarball não foi baixado (pacotes de binário por plataforma). */
  metadataOnly?: boolean;
}
