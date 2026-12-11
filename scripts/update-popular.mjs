// Gera src/popular.ts com os N pacotes mais baixados do npm, a partir do pacote npm-high-impact
// (MIT, https://github.com/wooorm/npm-high-impact). Sem dependência nova: baixa o tarball do registry,
// confere a integridade e lê só o arquivo de dados. Rode depois do build: node scripts/update-popular.mjs [N]
import { writeFileSync } from "node:fs";
import { downloadTarball, extractFiles, verifyIntegrity } from "../dist/tarball.js";

const N = Number(process.argv[2] ?? 5000);
const res = await fetch("https://registry.npmjs.org/npm-high-impact/latest");
if (!res.ok) throw new Error(`registry respondeu ${res.status}`);
const meta = await res.json();
const tgz = await downloadTarball(meta.dist.tarball);
if (verifyIntegrity(tgz, meta.dist.integrity) !== true) throw new Error("integridade do tarball não confere");
const file = extractFiles(tgz).files.find((f) => f.path === "lib/top-download.js");
if (!file) throw new Error("lib/top-download.js não encontrado no pacote");
const names = [...file.content.matchAll(/^\s*'([^']+)',?$/gm)].map((m) => m[1]);
if (names.length < N) throw new Error(`só ${names.length} nomes no arquivo`);

const top = names.slice(0, N);
writeFileSync(new URL("../src/popular.ts", import.meta.url), `// Gerado por scripts/update-popular.mjs: não edite à mão.
// Os ${N} pacotes mais baixados do npm, em ordem de downloads, segundo npm-high-impact@${meta.version}
// (MIT, https://github.com/wooorm/npm-high-impact).
export const POPULAR_SOURCE = "npm-high-impact@${meta.version}";
export const POPULAR: readonly string[] = [
${top.map((n) => `  ${JSON.stringify(n)},`).join("\n")}
];
`);
console.log(`src/popular.ts: ${top.length} nomes de npm-high-impact@${meta.version}`);
