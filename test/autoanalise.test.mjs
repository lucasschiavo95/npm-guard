// O npm-guard analisado por ele mesmo, como num projeto que o instala como devDependency.
// Os textos dos alertas e as listas das regras não podem parecer malware: a v0.5.23 dava ALTO 100 em si mesma
// (o motivo de um alerta citava `toJSON(secrets)` e `webhook.site`; um ID de extensão de carteira ficava sozinho).
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { analyzeAll } from "../dist/analyzer.js";
import { buildReport } from "../dist/score.js";

const dir = new URL("../dist/", import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith(".js")).map((f) => ({ path: `dist/${f}`, content: readFileSync(new URL(f, dir), "utf8") }));
const findings = analyzeAll(files);
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

test("o próprio npm-guard não cita carteiras, serviços de coleta nem backdoor do GitHub", () => {
  const strong = ["github-backdoor", "exfil-endpoint", "wallet-path", "crypto-address", "browser-credentials", "persistence",
    "maintainer-enum", "npm-publish", "install-hook-inject", "hidden-code", "obfuscation", "encoded-blob"];
  const hits = findings.filter((f) => strong.includes(f.rule)).map((f) => `${f.rule} ${f.file}:${f.line} ${f.detail ?? ""}`);
  assert.deepEqual(hits, []);
});

test("o próprio npm-guard só recebe os sinais do que ele faz mesmo: usa a rede e, no install, executa o npm", () => {
  const version = pkg.version;
  const meta = { version, repository: pkg.repository, scripts: pkg.scripts, dist: { tarball: "x" } };
  const r = buildReport({
    packument: { name: pkg.name, "dist-tags": { latest: version }, versions: { [version]: meta }, time: { created: "2020-01-01T00:00:00.000Z", [version]: "2020-01-01T00:00:00.000Z" } },
    version, meta, weeklyDownloads: 1_000_000, findings, filesScanned: files.length, integrityOk: null,
  });
  assert.deepEqual(r.signals.map((s) => s.id).sort(), ["child_process", "network"]);
});
