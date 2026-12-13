// Mede os alarmes falsos do npm-guard em pacotes legítimos e trava a taxa no CI.
//
// A base (bench/benignos.json) tem versões FIXAS: os N pacotes mais baixados do npm (src/popular.ts) mais uma lista
// de pacotes grandes, nativos ou de linha de comando, que são os que mais parecem suspeitos sem ser. Cada versão
// fixada é analisada nos três cenários de um PR: dependência nova (como o scan do lockfile faz: comparada com uma versão
// estabelecida do próprio pacote, quando ele se qualifica), atualização dentro da major
// (comparada com a estável anterior) e atualização de major (comparada com a última estável da major anterior).
// A idade da versão e o OSV ficam de fora, porque mudam com o tempo e não com as regras.
//
// Rode depois do build:
//   node scripts/benignos.mjs            confere: sai com 1 se algum caso SUBIU de nível em relação à base
//   node scripts/benignos.mjs --rebase   reanalisa as MESMAS versões e grava os níveis novos (depois de mudar regras)
//   node scripts/benignos.mjs --update   refaz a base com as versões atuais (latest) e grava bench/benignos.json
// Opções: --top N (padrão 500, só com --update), --json (resumo em JSON), --salvar <arquivo> (grava o resultado da
// conferência no formato da base, para trocá-la sem rodar tudo de novo).
// Precisa do registry e da API de downloads do npm (registry.npmjs.org e api.npmjs.org).
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { scanPackage } from "../dist/scan.js";
import { fetchPackument, fetchWeeklyDownloads, prefetchWeeklyDownloads } from "../dist/registry.js";
import { mapLimit } from "../dist/pool.js";
import { compareVersions } from "../dist/scan-lock.js";
import { POPULAR } from "../dist/popular.js";
import { setLang } from "../dist/i18n.js";

setLang("pt");
const args = process.argv.slice(2);
const flag = (f) => args.includes(f);
const opt = (f, d) => (args.includes(f) ? args[args.indexOf(f) + 1] : d);
const FILE = new URL("../bench/benignos.json", import.meta.url);
const RANK = { BAIXO: 0, "MÉDIO": 1, ALTO: 2 };
const CENARIOS = ["novo", "menor", "major"];

// Pacotes legítimos que usam o que o npm-guard procura: script de instalação, binário nativo baixado na instalação,
// child_process, rede, código gerado. São os candidatos naturais a alarme falso.
const PESADOS = [
  "typescript", "esbuild", "@swc/core", "sharp", "puppeteer", "playwright", "@playwright/test", "electron", "prisma",
  "@prisma/client", "next", "vite", "webpack", "rollup", "turbo", "nx", "@biomejs/biome", "eslint", "prettier",
  "husky", "lint-staged", "nodemon", "pm2", "ts-node", "tsx", "jest", "vitest", "mocha", "cypress", "bcrypt",
  "sqlite3", "better-sqlite3", "canvas", "node-gyp", "@mapbox/node-pre-gyp", "node-sass", "sass", "fsevents",
  "dotenv", "cross-env", "concurrently", "npm-run-all", "rimraf", "@aws-sdk/client-s3", "firebase", "firebase-tools",
  "@sentry/node", "@sentry/cli", "@datadog/native-metrics", "newrelic", "dd-trace", "core-js", "protobufjs",
  "@grpc/grpc-js", "aws-cdk", "serverless", "vercel", "wrangler", "@angular/cli", "@nestjs/cli", "react-native",
  "expo", "@tailwindcss/oxide", "lightningcss", "@parcel/watcher", "msw", "nodemailer", "axios", "ws", "socket.io",
  "drizzle-kit", "@apminsight/native-stats", "node-pty", "keytar", "re2", "cpu-features", "ssh2", "kerberos",
];

const isStable = (v) => /^\d+\.\d+\.\d+$/.test(v);
const major = (v) => Number(v.split(".")[0]);

/** A estável anterior dentro da major e a última estável da major anterior (null quando não há). */
function previousVersions(p, version) {
  const lower = Object.keys(p.versions).filter((v) => isStable(v) && compareVersions(v, version) < 0).sort(compareVersions);
  return {
    menor: lower.filter((v) => major(v) === major(version)).at(-1) ?? null,
    major: lower.filter((v) => major(v) < major(version)).at(-1) ?? null,
  };
}

const brief = (r) => ({ level: r.level, score: r.score, signals: [...new Set(r.signals.map((s) => s.id))].sort() });

// Um tarball grande às vezes estoura o tempo da rede: tenta de novo antes de contar como erro.
async function scanOne(pkg) {
  const first = await scanOnce(pkg);
  return first.error ? scanOnce(pkg) : first;
}

async function scanOnce({ name, version }) {
  try {
    const prev = previousVersions(await fetchPackument(name), version);
    // Dependência nova como o scan do lockfile a analisa: comparada com uma versão estabelecida, se houver.
    const novo = await scanPackage(`${name}@${version}`, { establishedDiff: true });
    const out = { name, version, novo: { ...(novo.comparedWith ? { prev: novo.comparedWith } : {}), ...brief(novo) } };
    for (const c of ["menor", "major"]) {
      if (prev[c]) out[c] = { prev: prev[c], ...brief(await scanPackage(`${name}@${version}`, { diffAgainst: prev[c] })) };
    }
    return out;
  } catch (e) {
    return { name, version, error: String(e?.message ?? e).slice(0, 200) };
  }
}

async function pinLatest(names) {
  return (await mapLimit(names, 16, async (name) => {
    try {
      const p = await fetchPackument(name);
      // A latest de alguns pacotes é uma pré-release (prisma): fica a maior estável, que é o que um projeto instala.
      const latest = p["dist-tags"].latest;
      const version = isStable(latest) ? latest : Object.keys(p.versions).filter(isStable).sort(compareVersions).at(-1);
      return version ? { name, version } : null;
    } catch { return null; }
  })).filter(Boolean);
}

function summarize(rows) {
  const ok = rows.filter((r) => !r.error);
  const out = { total: rows.length, erros: rows.length - ok.length };
  for (const c of CENARIOS) {
    const has = ok.filter((r) => r[c]);
    const signals = {};
    for (const r of has) if (r[c].level !== "BAIXO") for (const s of r[c].signals) signals[s] = (signals[s] ?? 0) + 1;
    const n = (l) => has.filter((r) => r[c].level === l).length;
    out[c] = { analisados: has.length, ALTO: n("ALTO"), "MÉDIO": n("MÉDIO"), BAIXO: n("BAIXO"),
      sinaisEmAlertas: Object.fromEntries(Object.entries(signals).sort((a, b) => b[1] - a[1])) };
  }
  return out;
}

const write = (rows, meta) => {
  mkdirSync(new URL("../bench/", import.meta.url), { recursive: true });
  writeFileSync(FILE, JSON.stringify({ ...meta, resumo: summarize(rows), pacotes: rows }, null, 1) + "\n");
};

// Sem a API de downloads do npm (rede bloqueada), nenhum pacote conta como estabelecido e os resultados não são
// comparáveis com a base: melhor parar do que acusar regressões que não existem.
if ((await fetchWeeklyDownloads("react")) === null) {
  console.error("A API de downloads do npm (api.npmjs.org) não respondeu: sem ela os resultados não são comparáveis com a base.");
  process.exit(2);
}

const t0 = Date.now();
const secs = () => `${((Date.now() - t0) / 1000).toFixed(0)} s`;
if (flag("--update")) {
  const top = Number(opt("--top", 500));
  const pinned = await pinLatest([...new Set([...POPULAR.slice(0, top), ...PESADOS])]);
  await prefetchWeeklyDownloads(pinned.map((p) => p.name));
  const rows = await mapLimit(pinned, 8, scanOne);
  write(rows, { gerado: new Date().toISOString().slice(0, 10), fonte: `top ${top} de src/popular.ts + ${PESADOS.length} pacotes pesados` });
  console.log(JSON.stringify(summarize(rows), null, 2), `\n${secs()}`);
  process.exit(0);
}

const base = JSON.parse(readFileSync(FILE, "utf8"));
await prefetchWeeklyDownloads(base.pacotes.map((p) => p.name));
const rows = await mapLimit(base.pacotes.map(({ name, version }) => ({ name, version })), 8, scanOne);
if (flag("--rebase")) {
  write(rows, { gerado: base.gerado, fonte: base.fonte });
  console.log(JSON.stringify(summarize(rows), null, 2), `\n${secs()}`);
  process.exit(0);
}

const before = new Map(base.pacotes.map((r) => [`${r.name}@${r.version}`, r]));
const rose = (r) => {
  const b = before.get(`${r.name}@${r.version}`);
  return !r.error && b && !b.error && CENARIOS.some((c) => r[c] && b[c] && RANK[r[c].level] > RANK[b[c].level]);
};
// Uma falha de rede passageira (downloads que não vieram, tarball que estourou o tempo) pode subir um pacote de
// nível; uma mudança de regra sobe sempre. Antes de reprovar, o que subiu é analisado mais uma vez.
const again = rows.filter(rose);
if (again.length) {
  const second = new Map((await mapLimit(again, 4, scanOne)).map((r) => [`${r.name}@${r.version}`, r]));
  for (let i = 0; i < rows.length; i++) {
    const r2 = second.get(`${rows[i].name}@${rows[i].version}`);
    if (r2 && !rose(r2)) rows[i] = r2;
  }
}

const piores = [], melhores = [], novosErros = [];
for (const r of rows) {
  const b = before.get(`${r.name}@${r.version}`);
  if (r.error) { if (!b?.error) novosErros.push(`${r.name}@${r.version}: ${r.error}`); continue; }
  if (!b || b.error) continue;
  for (const c of CENARIOS) {
    if (!r[c] || !b[c]) continue;
    const d = RANK[r[c].level] - RANK[b[c].level];
    const line = `${r.name}@${r.version} (${c}${r[c].prev ? ` desde ${r[c].prev}` : ""}): ${b[c].level} ${b[c].score} → ${r[c].level} ${r[c].score} [${r[c].signals.join(", ")}]`;
    if (d > 0) piores.push(line); else if (d < 0) melhores.push(line);
  }
}
if (opt("--salvar")) writeFileSync(opt("--salvar"), JSON.stringify({ gerado: base.gerado, fonte: base.fonte, resumo: summarize(rows), pacotes: rows }, null, 1) + "\n");
const now = summarize(rows);
const fmt = (s) => CENARIOS.map((c) => `${c}: ALTO ${s[c].ALTO} · MÉDIO ${s[c]["MÉDIO"]} · BAIXO ${s[c].BAIXO}`).join("  |  ");
if (flag("--json")) console.log(JSON.stringify({ base: base.resumo, agora: now, piores, melhores, novosErros }, null, 2));
else {
  console.log(`Pacotes legítimos (${base.fonte}, versões de ${base.gerado}): ${now.total - now.erros} analisados`);
  console.log(`  agora: ${fmt(now)}`);
  console.log(`  base:  ${fmt(base.resumo)}`);
  for (const [t, l] of [["Subiram de nível (alarme falso novo)", piores], ["Desceram de nível", melhores], ["Erros novos (rede ou pacote removido; não reprovam)", novosErros]])
    if (l.length) console.log(`\n${t}:\n${l.map((x) => `  ${x}`).join("\n")}`);
  console.log(`\n${secs()}`);
}
if (piores.length) {
  console.error(`\n${piores.length} caso(s) de pacote legítimo subiram de nível. Se a mudança de regra for intencional, rode "node scripts/benignos.mjs --rebase" e explique no PR.`);
  process.exit(1);
}
if (melhores.length) console.log(`\n${melhores.length} caso(s) desceram: rode "node scripts/benignos.mjs --rebase" para gravar a melhora na base.`);
