import { readFileSync } from "node:fs";

export interface LockDep {
  name: string;
  version: string;
  integrity?: string;
  dev: boolean;
  /** Pacote de binário por plataforma (os/cpu): só os metadados são analisados. */
  platformSpecific: boolean;
}
export interface SkippedDep { name: string; version?: string; reason: string }
export interface ParsedLock { deps: LockDep[]; skipped: SkippedDep[]; lockfileVersion: number }

const REGISTRY_PREFIX = "https://registry.npmjs.org/";

export function parseLockfile(file: string): ParsedLock {
  const lock = JSON.parse(readFileSync(file, "utf8"));
  const lockfileVersion: number = lock.lockfileVersion ?? 1;
  const deps = new Map<string, LockDep>();
  const skipped = new Map<string, SkippedDep>();

  const consider = (name: string, v: any) => {
    if (!v || !v.version || v.link) return;
    const skip = (reason: string) => skipped.set(`${name}@${v.version}|${reason}`, { name, version: v.version, reason });
    if (v.inBundle || v.bundled) return skip("embutido no pacote pai");
    const resolved: string | undefined = v.resolved;
    if (!resolved) return skip("sem URL de origem no lockfile");
    if (!resolved.startsWith(REGISTRY_PREFIX)) return skip(`fora do registry npm (${resolved.slice(0, 70)})`);

    const key = `${name}@${v.version}`;
    const dev = v.dev === true;
    const prev = deps.get(key);
    if (prev) { prev.dev = prev.dev && dev; return; }
    deps.set(key, {
      name, version: v.version, integrity: v.integrity, dev,
      platformSpecific: Array.isArray(v.os) || Array.isArray(v.cpu),
    });
  };

  if (lock.packages) {
    // lockfileVersion 2 e 3
    for (const [path, v] of Object.entries<any>(lock.packages)) {
      const idx = path.lastIndexOf("node_modules/");
      if (idx === -1) continue; // raiz e workspaces
      consider(v.name ?? path.slice(idx + "node_modules/".length), v);
    }
  } else if (lock.dependencies) {
    // lockfileVersion 1 (npm 6): árvore aninhada
    const walk = (tree: Record<string, any>) => {
      for (const [name, v] of Object.entries(tree)) {
        consider(name, v);
        if (v.dependencies) walk(v.dependencies);
      }
    };
    walk(lock.dependencies);
  } else {
    throw new Error("Arquivo não parece um package-lock.json (sem 'packages' nem 'dependencies').");
  }

  return { deps: [...deps.values()], skipped: [...skipped.values()], lockfileVersion };
}
