// Roda a suíte com o idioma fixo em português (as asserções conferem os textos), qualquer que seja o
// locale da máquina. test/i18n.test.mjs confere a saída em inglês separadamente.
import { spawnSync } from "node:child_process";

const r = spawnSync(process.execPath, ["--test", ...process.argv.slice(2)], {
  stdio: "inherit",
  env: { ...process.env, NPM_GUARD_LANG: "pt" },
});
process.exit(r.status ?? 1);
