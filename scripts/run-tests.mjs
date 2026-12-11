// Roda a suíte com o idioma fixo em português (as asserções conferem os textos), qualquer que seja o
// locale da máquina; test/i18n.test.mjs confere a saída em inglês separadamente.
// A lista de arquivos é explícita: sem argumentos, o `node --test` do Node 18 também trata como teste
// qualquer arquivo chamado test.mjs (inclusive um script como este, o que virava recursão infinita),
// e cada versão do Node procura arquivos de um jeito diferente.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";

const dir = new URL("../test/", import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith(".test.mjs")).sort().map((f) => new URL(f, dir).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
// --coverage: mede a cobertura do código compilado e falha abaixo dos limites (Node 22.8 ou mais novo).
// As opções ficam aqui, e não no package.json, porque aspas e globs mudam de um shell para outro.
const COVERAGE = [
  "--experimental-test-coverage", "--test-coverage-include=dist/**", "--test-coverage-exclude=dist/popular.js",
  "--test-coverage-lines=90", "--test-coverage-branches=80", "--test-coverage-functions=80",
];
const coverage = process.argv.includes("--coverage");
const args = process.argv.slice(2).flatMap((a) => (a === "--coverage" ? COVERAGE : [a]));
const r = spawnSync(process.execPath, ["--test", ...args, ...files], {
  stdio: "inherit",
  env: { ...process.env, NPM_GUARD_LANG: "pt", ...(coverage ? { NPM_GUARD_COVERAGE: "1" } : {}) },
});
process.exit(r.status ?? 1);
