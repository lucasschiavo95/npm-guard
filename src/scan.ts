import { fetchPackument, fetchWeeklyDownloads, parseSpec, previousVersion, type Packument } from "./registry.js";
import { downloadTarball, extractJsFiles, verifyIntegrity } from "./tarball.js";
import { analyzeAll } from "./analyzer.js";
import { buildReport } from "./score.js";
import type { Report, Finding } from "./types.js";

async function scanVersion(p: Packument, version: string) {
  const meta = p.versions[version];
  if (!meta) throw new Error(`Versão ${version} não encontrada em ${p.name}`);
  const buf = await downloadTarball(meta.dist.tarball);
  const files = extractJsFiles(buf);
  return { meta, files, findings: analyzeAll(files), integrityOk: verifyIntegrity(buf, meta.dist.integrity) };
}

export interface ScanOptions {
  /** Compara com a versão publicada imediatamente antes. */
  diff?: boolean;
  /** Compara com uma versão específica (usado pelo `scan` para o que mudou no lockfile). */
  diffAgainst?: string;
  /** Não baixa o tarball: só metadados (binários por plataforma). */
  metadataOnly?: boolean;
  /** Integridade registrada no package-lock.json. */
  lockIntegrity?: string;
}

export async function scanPackage(spec: string, opts: ScanOptions = {}): Promise<Report> {
  const { name, version: requested } = parseSpec(spec);
  const packument = await fetchPackument(name);
  const version = requested ?? packument["dist-tags"].latest;
  const meta = packument.versions[version];
  if (!meta) throw new Error(`Versão ${version} não encontrada em ${name}`);

  if (opts.metadataOnly) {
    const weeklyDownloads = await fetchWeeklyDownloads(name);
    return buildReport({
      packument, version, meta, weeklyDownloads, findings: [], filesScanned: 0,
      integrityOk: null, lockIntegrity: opts.lockIntegrity, metadataOnly: true,
    });
  }

  const [current, weeklyDownloads] = await Promise.all([scanVersion(packument, version), fetchWeeklyDownloads(name)]);

  let prevFindings: Finding[] | undefined;
  let prevMeta: { scripts?: Record<string, string> } | undefined;
  const prev = opts.diffAgainst ?? (opts.diff ? previousVersion(packument, version) : null);
  if (prev && packument.versions[prev]) {
    prevFindings = (await scanVersion(packument, prev)).findings;
    prevMeta = { scripts: packument.versions[prev].scripts };
  }

  return buildReport({
    packument, version, meta: current.meta, weeklyDownloads,
    findings: current.findings, filesScanned: current.files.length,
    integrityOk: current.integrityOk, prevFindings, prevMeta, lockIntegrity: opts.lockIntegrity,
  });
}
