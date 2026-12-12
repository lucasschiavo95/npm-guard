import { fetchRetry } from "./http.js";
import { t } from "./i18n.js";

const REGISTRY = "https://registry.npmjs.org";
const DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week";

export interface VersionMeta {
  version: string;
  scripts?: Record<string, string>;
  repository?: { url?: string } | string;
  deprecated?: string;
  /** Conta que publicou esta versão ("GitHub Actions" quando sai por Trusted Publishing). */
  _npmUser?: { name?: string; trustedPublisher?: unknown };
  dist: { tarball: string; integrity?: string; attestations?: { provenance?: unknown } };
}

export interface Packument {
  name: string;
  "dist-tags": Record<string, string>;
  versions: Record<string, VersionMeta>;
  time: Record<string, string>;
  maintainers?: { name: string }[];
}

export function parseSpec(spec: string): { name: string; version?: string } {
  const at = spec.lastIndexOf("@");
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) };
  return { name: spec };
}

/**
 * Só o que o npm-guard usa do packument. O original traz o README e o package.json inteiro de cada versão já
 * publicada (o do `next`, com milhares de canaries, tem dezenas de MB): guardar milhares deles até o fim do scan
 * levava um lockfile de 3 mil pacotes a 2,5 GB de memória.
 */
function compact(p: Packument): Packument {
  const versions: Record<string, VersionMeta> = {};
  for (const [v, m] of Object.entries(p.versions ?? {})) {
    if (!m || typeof m !== "object") continue;
    versions[v] = {
      version: m.version,
      scripts: m.scripts,
      repository: m.repository,
      deprecated: m.deprecated,
      _npmUser: m._npmUser ? { name: m._npmUser.name, trustedPublisher: m._npmUser.trustedPublisher } : undefined,
      dist: { tarball: m.dist?.tarball, integrity: m.dist?.integrity, attestations: m.dist?.attestations },
    };
  }
  return { name: p.name, "dist-tags": p["dist-tags"] ?? {}, versions, time: p.time ?? {}, maintainers: p.maintainers };
}

/** O pacote, ou a versão, não está no registry npm (num lockfile de mirror: pacote privado). */
export class NotOnNpm extends Error {}

// Vários pacotes do lockfile compartilham o mesmo nome em versões diferentes:
// guardamos a promessa para baixar cada packument uma única vez por execução.
const packumentCache = new Map<string, Promise<Packument>>();

export function fetchPackument(name: string): Promise<Packument> {
  let p = packumentCache.get(name);
  if (!p) {
    p = (async () => {
      const res = await fetchRetry(`${REGISTRY}/${name.replace(/\//g, "%2f")}`);
      if (res.status === 404) throw new NotOnNpm(t(`Pacote "${name}" não existe no npm.`, `Package "${name}" does not exist on npm.`));
      if (!res.ok) throw new Error(t(`Registry respondeu ${res.status} para ${name}`, `Registry answered ${res.status} for ${name}`));
      return compact((await res.json()) as Packument);
    })();
    packumentCache.set(name, p);
    p.catch(() => packumentCache.delete(name)); // não guarda falhas
  }
  return p;
}

/** Libera o packument de um nome que não vai mais ser usado: num lockfile grande, guardar todos passa de 1 GB. */
export function forgetPackument(name: string): void {
  packumentCache.delete(name);
}

export async function fetchWeeklyDownloads(name: string): Promise<number | null> {
  try {
    const res = await fetchRetry(`${DOWNLOADS}/${name}`, 2);
    if (!res.ok) return null;
    const data = (await res.json()) as { downloads?: number };
    return data.downloads ?? null;
  } catch {
    return null; // sem rede para a API de downloads: segue sem esse sinal
  }
}

/** Versões na ordem em que foram publicadas (a ordem semver não serve: linhas antigas recebem correções depois). */
export function versionsByDate(p: Packument): string[] {
  const at = (v: string) => Date.parse(p.time?.[v] ?? "");
  return Object.keys(p.versions ?? {})
    .filter((v) => Number.isFinite(at(v)))
    .sort((a, b) => at(a) - at(b));
}

/** Versão publicada imediatamente antes de `version`, pela ordem de publicação. */
export function previousVersion(p: Packument, version: string): string | null {
  const ordered = versionsByDate(p);
  const i = ordered.indexOf(version);
  return i > 0 ? ordered[i - 1] : null;
}
