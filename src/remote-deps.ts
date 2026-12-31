/** Uma dependência que o pacote manda instalar de fora do registry do npm. */
export interface RemoteDep {
  name: string;
  /** `git`: repositório no GitHub, GitLab ou Bitbucket, com histórico público. `url`: qualquer outro endereço. */
  kind: "url" | "git";
  url: string;
  /** De onde vem, sem a versão: o site, ou o site e o dono do repositório. É o que se compara entre duas versões. */
  origin: string;
  /** Em optionalDependencies: se a instalação dela falhar, ninguém vê. */
  optional?: true;
}

const FIELDS = ["dependencies", "optionalDependencies", "peerDependencies"] as const;
const REGISTRIES = new Set(["registry.npmjs.org", "registry.yarnpkg.com"]);
const GIT_HOSTS: Record<string, string> = { "github.com": "github", "www.github.com": "github", "codeload.github.com": "github", "gitlab.com": "gitlab", "bitbucket.org": "bitbucket", "gist.github.com": "gist" };

function classify(spec: string): Omit<RemoteDep, "name" | "optional"> | null {
  const url = spec.trim();
  // `git@github.com:dono/repo` é o mesmo que `ssh://git@github.com/dono/repo`.
  const full = url.replace(/^(?!\w+(?:\+\w+)?:\/\/)(git@)/i, "ssh://$1").replace(/^((?:git\+)?ssh:\/\/[^/:]+):(?!\d+\/)/i, "$1/");
  const short = /^(?:(github|gitlab|bitbucket|gist):)?([\w.-]+)\/[\w.-]+(?:#.*)?$/i.exec(url) ?? /^(gist):([\w.-]+)/i.exec(url);
  // `./pasta` e `../pasta` são do próprio pacote, e não `dono/repositório`.
  if (short && !/^\.{1,2}$/.test(short[2])) return { kind: "git", url, origin: `${(short[1] ?? "github").toLowerCase()}/${short[2].toLowerCase()}` };
  const scheme = /^(git\+)?(https?|git|ssh):/i.exec(full);
  if (!scheme) return null;
  let host = "", owner = "";
  try {
    // `git+ssh:` e afins não são esquemas que o URL entende como tendo host: troca só para ler o endereço.
    const u = new URL(full.replace(scheme[0], /^http:/i.test(scheme[0]) ? "http:" : "https:"));
    host = u.hostname.toLowerCase();
    owner = u.pathname.split("/")[1]?.toLowerCase() ?? "";
  } catch { /* endereço que nem o URL lê: continua sendo de fora do registry */ }
  if (REGISTRIES.has(host)) return null;
  if (Object.hasOwn(GIT_HOSTS, host)) return { kind: "git", url, origin: `${GIT_HOSTS[host]}/${owner}` };
  return { kind: "url", url, origin: host || url };
}

/**
 * As dependências por endereço de um package.json. O npm baixa e instala o que estiver lá, com os scripts de instalação,
 * e o registry nunca vê esse código: em 2025 e 2026 a campanha PhantomRaven publicou centenas de pacotes vazios que só
 * traziam `"ui-styles-pkg": "http://…"`. Nenhum dos 2.500 pacotes mais baixados depende de um endereço.
 */
export function remoteDeps(manifest: unknown): RemoteDep[] {
  const out: RemoteDep[] = [];
  for (const field of FIELDS) {
    const deps = (manifest as Record<string, unknown> | null)?.[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, spec] of Object.entries(deps)) {
      const found = typeof spec === "string" ? classify(spec) : null;
      if (found) out.push({ name, ...found, ...(field === "optionalDependencies" ? { optional: true as const } : {}) });
    }
  }
  return out;
}
