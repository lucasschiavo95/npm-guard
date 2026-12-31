import { remoteDeps, type RemoteDep } from "./remote-deps.js";
import { builtinModules } from "node:module";
import { fetchBody, fetchRetry, FinalError } from "./http.js";
import { t } from "./i18n.js";
import { INSTALL_SCRIPTS } from "./types.js";
import { isPopular } from "./typosquat.js";

const REGISTRY = "https://registry.npmjs.org";
const DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week";

export interface VersionMeta {
  version: string;
  scripts?: Record<string, string>;
  /** Quantas dependências diretas esta versão traz. */
  directDeps?: number;
  repository?: { url?: string } | string;
  deprecated?: string;
  /** Conta que publicou esta versão ("GitHub Actions" quando sai por Trusted Publishing). */
  _npmUser?: { name?: string; trustedPublisher?: unknown };
  dist: { tarball: string; integrity?: string; unpackedSize?: number; attestations?: { provenance?: unknown } };
  /** Só um binário para uma plataforma (ver isPrebuilt): dispensa baixar o tarball. */
  prebuilt?: boolean;
  /** O npm removeu o pacote original e deixou este marcador vazio no lugar (ver isPlaceholder). */
  placeholder?: boolean;
  /** Dependências por endereço, fora do registry (ver remoteDeps). */
  remoteDeps?: RemoteDep[];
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
  if (at > 0) return { name: spec.slice(0, at), version: spec.slice(at + 1) || undefined }; // `express@` é o mesmo que `express`, como no npm
  return { name: spec };
}

/** Sistema ou processador no nome do pacote: `@esbuild/linux-x64`, `lightningcss-darwin-arm64`, `@rollup/rollup-win32-x64-msvc`. */
const PLATFORM_NAME = /(^|[-_./@])(linux|linuxmusl|darwin|macos|osx|win32|windows|freebsd|openbsd|netbsd|sunos|android|openharmony|aix|x64|x86|ia32|arm64|arm|aarch64|x86_64|amd64)([-_./]|$)/i;
const NATIVE_FILE = /\.(node|wasm|json|exe|dll|so|dylib|d\.[cm]?ts)$/i;
/** Se algum caminho de `main`/`exports` pode ser JavaScript. Sem extensão também: `"main": "index"` carrega o index.js. */
function hasCodeEntry(v: unknown, depth = 0): boolean {
  if (typeof v === "string") return !NATIVE_FILE.test(v);
  return !!v && typeof v === "object" && depth < 20 && Object.values(v).some((x) => hasCodeEntry(x, depth + 1));
}
interface Manifest { os?: unknown; cpu?: unknown; main?: unknown; exports?: unknown; scripts?: Record<string, string>; gypfile?: unknown; dist?: { unpackedSize?: unknown } }
/** Abaixo disto, baixar e analisar sai barato, e um pacote só de JavaScript dificilmente chega lá. */
const PREBUILT_MIN_BYTES = 1_000_000;
/**
 * Pacote que só traz um binário nativo para uma plataforma (esbuild, swc, rollup… publicam dezenas): baixar todos
 * custaria centenas de MB e não há JavaScript para analisar. Quem decide é o registry, e não o `os`/`cpu` do lockfile,
 * que um PR pode escrever à mão; e declarar `os` não basta (o systeminformation declara oito sistemas e é JavaScript):
 * o nome tem de citar a plataforma, o pacote tem de ser grande e não pode ter script de instalação nem ponto de
 * entrada em JavaScript. `versions` são todas as publicadas: se alguma tinha o binário como `main` e esta não tem
 * `main`, quem carrega o pacote pelo nome receberia um index.js.
 */
export function isPrebuilt(name: string, m: Manifest, versions: readonly (Manifest | null)[] = []): boolean {
  if (!Array.isArray(m.os) && !Array.isArray(m.cpu)) return false;
  if (!PLATFORM_NAME.test(name) || m.gypfile === true || !(Number(m.dist?.unpackedSize) >= PREBUILT_MIN_BYTES)) return false;
  if (remoteDeps(m).length || INSTALL_SCRIPTS.some((k) => m.scripts?.[k]) || hasCodeEntry(m.main) || hasCodeEntry(m.exports)) return false;
  return !!m.main || !!m.exports || !versions.some((v) => typeof v?.main === "string" && NATIVE_FILE.test(v.main));
}

/**
 * O marcador que o npm publica no nome de um pacote removido, quase sempre por malware (`lodahs`, `crossenv`). Os nomes
 * que ele só guarda, como o `fs`, usam o mesmo repositório e a mesma versão, mas com outra descrição, e ficam de fora.
 * Os de módulos do Node (`http`) também: o `require` carrega o do Node, e o marcador sobra em muitos projetos reais.
 */
function isPlaceholder(name: string, m: VersionMeta & { description?: unknown }): boolean {
  if (builtinModules.includes(name)) return false;
  const repo = typeof m.repository === "string" ? m.repository : m.repository?.url;
  return /^security holding package$/i.test(String(m.description ?? "").trim()) && /\bnpm\/security-holder\b/.test(String(repo ?? ""));
}

/**
 * Só o que o npm-guard usa do packument. O original traz o README e o package.json inteiro de cada versão já
 * publicada (o do `next`, com milhares de canaries, tem dezenas de MB): guardar milhares deles até o fim do scan
 * levava um lockfile de 3 mil pacotes a 2,5 GB de memória.
 */
function compact(p: Packument): Packument {
  const versions: Record<string, VersionMeta> = {};
  const all = Object.values(p.versions ?? {});
  for (const [v, m] of Object.entries(p.versions ?? {})) {
    if (!m || typeof m !== "object") continue;
    const remote = remoteDeps(m);
    versions[v] = {
      version: m.version,
      scripts: m.scripts,
      repository: m.repository,
      deprecated: m.deprecated,
      _npmUser: m._npmUser ? { name: m._npmUser.name, trustedPublisher: m._npmUser.trustedPublisher } : undefined,
      dist: { tarball: m.dist?.tarball, integrity: m.dist?.integrity, attestations: m.dist?.attestations },
      ...(isPrebuilt(p.name, m, all) ? { prebuilt: true } : {}),
      ...(isPlaceholder(p.name, m) ? { placeholder: true } : {}),
      ...(remote.length ? { remoteDeps: remote } : {}),
      ...(Object.keys((m as { dependencies?: object }).dependencies ?? {}).length ? { directDeps: Object.keys((m as { dependencies?: object }).dependencies!).length } : {}),
    };
  }
  return { name: p.name, "dist-tags": p["dist-tags"] ?? {}, versions, time: p.time ?? {}, maintainers: p.maintainers };
}

/** O pacote, ou a versão, não está no registry npm (num lockfile de mirror: pacote privado). */
export class NotOnNpm extends FinalError {}

// Vários pacotes do lockfile compartilham o mesmo nome em versões diferentes:
// guardamos a promessa para baixar cada packument uma única vez por execução.
const packumentCache = new Map<string, Promise<Packument>>();

export function fetchPackument(name: string): Promise<Packument> {
  let p = packumentCache.get(name);
  if (!p) {
    p = fetchBody(`${REGISTRY}/${name.replace(/\//g, "%2f")}`, async (res) => {
      if (res.status === 404) throw new NotOnNpm(t(`Pacote "${name}" não existe no npm.`, `Package "${name}" does not exist on npm.`));
      if (!res.ok) throw new FinalError(t(`Registry respondeu ${res.status} para ${name}`, `Registry answered ${res.status} for ${name}`));
      return compact((await res.json()) as Packument);
    });
    packumentCache.set(name, p);
    p.catch(() => packumentCache.delete(name)); // não guarda falhas
  }
  return p;
}

/** Libera o packument de um nome que não vai mais ser usado: num lockfile grande, guardar todos passa de 1 GB. */
export function forgetPackument(name: string): void {
  packumentCache.delete(name);
}

// Downloads por semana, uma consulta por nome e por execução. A API de downloads limita o número de requisições, e
// uma resposta que falha muda o resultado (o pacote deixa de contar como estabelecido): falhas não ficam guardadas.
const downloadsCache = new Map<string, Promise<number | null>>();
/** Nomes cuja consulta falhou nesta execução (diferente de "o npm não tem esse número"). */
const downloadsFailed = new Set<string>();
/** Falhas de rede seguidas. A partir de MAX_FAILURES, a API é dada como inacessível (rede de empresa, API fora do ar) e
 * ninguém mais espera por ela: com as repetições, cada pacote esperava quase 3 s. Um 429 é passageiro e não conta. */
let networkFailures = 0;
const MAX_FAILURES = 3;
const unreachable = () => networkFailures >= MAX_FAILURES;
const countFailure = (e: unknown) => { if ((e as Error)?.message !== "HTTP 429") networkFailures++; };

/** Não deu para saber quantos downloads o pacote tem, e ele também não está na lista dos mais baixados. */
export const downloadsUnknown = (name: string): boolean => downloadsFailed.has(name) && !isPopular(name);
/** Sem resposta da API, um pacote da lista dos 5 mil mais baixados (src/popular.ts) conta como muito baixado. */
export const presumedDownloads = (name: string, weekly: number | null): number | null =>
  weekly === null && downloadsFailed.has(name) && isPopular(name) ? ESTABLISHED.weeklyDownloads : weekly;

export function fetchWeeklyDownloads(name: string): Promise<number | null> {
  let p = downloadsCache.get(name);
  if (!p) {
    p = (async () => {
      // Sem a API de downloads, a análise segue sem esse sinal.
      const failed = () => { downloadsFailed.add(name); return null; };
      if (unreachable()) return failed();
      try {
        const res = await fetchRetry(`${DOWNLOADS}/${name}`, 4);
        if (!res.ok && res.status !== 404) throw new Error(`HTTP ${res.status}`);
        networkFailures = 0;
        downloadsFailed.delete(name);
        if (!res.ok) return null;
        const data = (await res.json()) as { downloads?: number };
        return data.downloads ?? null;
      } catch (e) {
        countFailure(e);
        return failed();
      }
    })();
    downloadsCache.set(name, p);
    void p.then((v) => { if (v === null) downloadsCache.delete(name); });
  }
  return p;
}

/**
 * Busca de uma vez os downloads de muitos pacotes, para o fetchWeeklyDownloads não precisar perguntar um por um: a
 * API aceita até 128 nomes sem escopo por requisição (os com escopo continuam um por um). Num lockfile com mil
 * dependências novas, são 8 requisições em vez de mil. Uma falha aqui só faz cair na consulta individual.
 */
export async function prefetchWeeklyDownloads(names: readonly string[]): Promise<void> {
  networkFailures = 0; // outro scan no mesmo processo: a rede pode ter voltado
  const todo = [...new Set(names)].filter((n) => !n.startsWith("@") && !downloadsCache.has(n));
  for (let i = 0; i < todo.length; i += 128) {
    const chunk = todo.slice(i, i + 128);
    if (chunk.length < 2 || unreachable()) continue; // com um nome só, a API responde no formato individual
    try {
      const res = await fetchRetry(`${DOWNLOADS}/${chunk.join(",")}`, 4);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      networkFailures = 0;
      const data = (await res.json()) as Record<string, { downloads?: number } | null>;
      for (const n of chunk) {
        const d = data[n]?.downloads;
        if (typeof d === "number") downloadsCache.set(n, Promise.resolve(d));
      }
    } catch (e) {
      countFailure(e);
      // segue: cada pacote é consultado sozinho quando for analisado
    }
  }
}

/** Versões na ordem em que foram publicadas (a ordem semver não serve: linhas antigas recebem correções depois). */
export function versionsByDate(p: Packument): string[] {
  const at = (v: string) => Date.parse(p.time?.[v] ?? "");
  return Object.keys(p.versions ?? {})
    .filter((v) => Number.isFinite(at(v)))
    .sort((a, b) => at(a) - at(b));
}

/** A versão de onde se atualizaria para `version`: a maior menor que ela, entre as publicadas antes dela. */
export function previousVersion(p: Packument, version: string): string | null {
  const ordered = versionsByDate(p);
  const i = ordered.indexOf(version);
  if (i <= 0) return null;
  // De onde se atualizaria para esta: a maior versão menor que ela, entre as publicadas antes. Por data apenas, um
  // patch de uma linha antiga (debug 2.6.9, em 2017) seria comparado com a 3.0.1 de outra linha, publicada um mês antes.
  // A 2.0.0 é comparada com a 2.0.0-rc.3, se houver: só o que mudou desde a última prévia pontua.
  return ordered.slice(0, i).filter((v) => compareVersions(v, version) < 0).sort(compareVersions).at(-1) ?? null;
}

/** Compara versões semver (suficiente para escolher "a maior"), inclusive pré-releases: beta.9 < beta.10 < (final). */
export function compareVersions(a: string, b: string): number {
  const [coreA, preA = ""] = a.split("+")[0].split(/-(.*)/s);
  const [coreB, preB = ""] = b.split("+")[0].split(/-(.*)/s);
  const na = coreA.split(".").map(Number), nb = coreB.split(".").map(Number);
  for (let i = 0; i < 3; i++) if ((na[i] ?? 0) !== (nb[i] ?? 0)) return (na[i] ?? 0) - (nb[i] ?? 0);
  if (preA === preB) return 0;
  if (!preA || !preB) return preA ? -1 : 1; // sem pré-release é maior
  const pa = preA.split("."), pb = preB.split(".");
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if (pa[i] === undefined) return -1;
    if (pb[i] === undefined) return 1;
    const numA = /^\d+$/.test(pa[i]), numB = /^\d+$/.test(pb[i]);
    if (numA && numB && +pa[i] !== +pb[i]) return +pa[i] - +pb[i];
    if (numA !== numB) return numA ? -1 : 1; // identificador numérico vem antes do texto
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

const DAY = 86_400_000;
/** Quando uma dependência NOVA é de um pacote estabelecido, e com que folga escolher a versão de referência. */
export const ESTABLISHED = { weeklyDownloads: 100_000, ageDays: 365, refAgeDays: 14 } as const;

/**
 * Dependência nova de um pacote estabelecido (muito baixado e publicado há mais de um ano): a versão do próprio
 * pacote com que comparar, para que pontue só o que ESTA versão trouxe, como numa atualização. Sem isso, adicionar
 * `vite` ou `next` a um projeto dava ALTO pelo que essas ferramentas sempre fizeram (processos, rede, eval).
 *
 * A referência é publicada pelo menos 14 dias antes desta: uma versão maliciosa é removida em horas ou dias, então
 * nunca serve de referência para outra da mesma leva (o nx publicou várias versões maliciosas em poucas horas). Fica a
 * maior dessas da mesma linha principal, senão a maior de qualquer linha; uma estável só compara com estáveis, e
 * versões marcadas como obsoletas ficam de fora. null quando o pacote não se qualifica (pacotes criados para atacar
 * não têm nem os downloads nem a idade, e continuam analisados por inteiro).
 */
export function establishedReference(p: Packument, version: string, weeklyDownloads: number | null): string | null {
  if ((weeklyDownloads ?? 0) < ESTABLISHED.weeklyDownloads) return null;
  const at = (v: string) => Date.parse(p.time?.[v] ?? "");
  const published = at(version);
  const created = Date.parse(p.time?.created ?? "");
  // A idade conta até a publicação DESTA versão, não até hoje: o resultado de uma versão não muda com o tempo.
  if (!Number.isFinite(published) || !Number.isFinite(created) || published - created < ESTABLISHED.ageDays * DAY) return null;
  const stable = !version.includes("-");
  const candidates = Object.keys(p.versions ?? {}).filter((v) =>
    v !== version && (!stable || !v.includes("-")) && !p.versions[v].deprecated &&
    at(v) <= published - ESTABLISHED.refAgeDays * DAY && compareVersions(v, version) < 0).sort(compareVersions);
  const major = (v: string) => v.split(".")[0];
  return candidates.filter((v) => major(v) === major(version)).at(-1) ?? candidates.at(-1) ?? null;
}
