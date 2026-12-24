// O que quem acabou de conhecer a ferramenta digita: cada caso aqui respondia errado, ou não ajudava a corrigir.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { installFakeRegistry, lockEntry } from "./_helpers.mjs";
import { forgetPackument } from "../dist/registry.js";
import { scanPackage } from "../dist/scan.js";
import { baselineLockfile } from "../dist/scan-lock.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const dir = () => mkdtempSync(join(tmpdir(), "ng-novo-"));
const cli = (cwd, ...args) => {
  const r = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
  return { status: r.status, out: r.stdout + r.stderr };
};
const EMPTY = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "app" } } });

test("scan package.json: erro, e não \"nenhum pacote pede atenção\"", () => {
  const d = dir();
  writeFileSync(join(d, "package.json"), JSON.stringify({ name: "app", dependencies: { lodash: "^4.0.0" } }));
  const r = cli(d, "scan", "package.json", "--fail-on", "alto");
  assert.equal(r.status, 2, r.out);
  assert.match(r.out, /passe o lockfile/);
  assert.doesNotMatch(r.out, /Nenhum pacote pede atenção/);
});

test("scan e baseline aceitam uma pasta", () => {
  const d = dir();
  mkdirSync(join(d, "app"));
  writeFileSync(join(d, "app", "package-lock.json"), EMPTY);
  for (const cmd of ["scan", "baseline"]) assert.equal(cli(d, cmd, "app", "--no-osv").status, 0, cmd);
});

test("package-lock.json trocado por npm-shrinkwrap.json: o caminho antigo continua valendo", () => {
  const d = dir();
  writeFileSync(join(d, "npm-shrinkwrap.json"), EMPTY);
  const r = cli(d, "scan", "package-lock.json", "--no-osv");
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /npm-shrinkwrap\.json/);
});

test("sem lockfile: diz o que fazer em cada caso", () => {
  const d = dir();
  for (const cmd of ["scan", "baseline"]) {
    const r = cli(d, cmd);
    assert.equal(r.status, 2);
    assert.match(r.out, /package-lock-only/, cmd);
  }
  mkdirSync(join(d, "src", "lib"), { recursive: true });
  writeFileSync(join(d, "package-lock.json"), EMPTY);
  assert.match(cli(join(d, "src", "lib"), "scan").out, /Há um lockfile em \.\.[\\/]\.\.: rode lá/);
  const b = dir();
  writeFileSync(join(b, "bun.lockb"), "\0");
  assert.match(cli(b, "scan").out, /--save-text-lockfile/);
  assert.match(cli(d, "scan", "nada.json").out, /Arquivo não encontrado: nada\.json/);
});

test("allow recusa faixa e tag, que não aprovariam nada, e aceita qualquer versão exata", () => {
  const d = dir();
  for (const v of ["^4", "~4.1.0", "4", "4.1", "4.x", "*", "latest", ">=4.0.0", "1.0.0 || 2.0.0", "v4.17.21", ""]) {
    const r = cli(d, "allow", `lodash@${v}`);
    assert.equal(r.status, 2, v);
    assert.match(r.out, /versão exata: lodash@1\.2\.3/, v);
  }
  assert.ok(!existsSync(join(d, ".npm-guard.json")));
  const exact = ["4.17.21", "1.0.0-beta.1", "0.0.0-experimental-ab12cd-20240101", "1.0.0+build.5"];
  assert.equal(cli(d, "allow", ...exact.map((v) => `a@${v}`)).status, 0);
  assert.deepEqual(JSON.parse(readFileSync(join(d, ".npm-guard.json"), "utf8")).allow.a, exact);
});

test("comando desconhecido aponta o check; -v é a versão", () => {
  const r = cli(dir(), "express");
  assert.equal(r.status, 2);
  assert.match(r.out, /npm-guard check express/);
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(cli(dir(), "-v").out.trim(), version);
  assert.equal(cli(dir(), "-v", "--lang", "en").out.trim(), version);
  assert.equal(cli(dir(), "--lang=en", "-v").out.trim(), version);
});

test("erro de uso sai com 2, no idioma da pessoa, e um comando quase certo é sugerido", () => {
  for (const [args, msg] of [[["instal", "express"], /Você quis dizer npm-guard install\?/], [["chek"], /Você quis dizer npm-guard check\?/],
    [["check"], /^Falta informar: pacote/], [["check", "x", "--jsn"], /^Opção desconhecida: --jsn\n\(Você quis dizer --json\?\)/],
    [["scan", "-c"], /^Falta o valor da opção/], [["scan", "a", "b"], /^Argumentos demais para scan/], [[], /^Uso: npm-guard/]]) {
    const r = cli(dir(), ...args);
    assert.equal(r.status, 2, args.join(" "));
    assert.match(r.out.trim(), msg);
  }
  const en = cli(dir(), "check", "--lang", "en");
  assert.match(en.out, /missing required argument/);
  for (const a of ["--help", "help"]) assert.equal(cli(dir(), a).status, 0);
  assert.doesNotMatch(cli(dir(), "install", "--help").out, /Usage:|Options:|display help/);
});

test("check de git, URL ou pasta explica em vez de repassar o erro do registry", () => {
  for (const s of ["github:a/b", "https://example.invalid/a.tgz", "./pasta", "a/b"]) {
    const r = cli(dir(), "check", s, "--no-osv");
    assert.equal(r.status, 2, s);
    assert.match(r.out, /só pacotes do registry npm/, s);
  }
});

const HOLDER = { files: { "package.json": "{}" }, npmUser: "npm", repository: "git+https://github.com/npm/security-holder.git" };

test("tag no check; num lockfile, a versão continua tendo de ser exata", async () => {
  const reg = installFakeRegistry({ tagteste: { "1.0.0": { files: { "index.js": "" } }, "2.0.0": { files: { "index.js": "" } } } });
  try {
    assert.equal((await scanPackage("tagteste@latest", { allowTag: true })).version, "2.0.0");
    assert.equal((await scanPackage("tagteste@", { allowTag: true })).version, "2.0.0", "`pacote@` é a mais recente, como no npm");
    await assert.rejects(scanPackage("tagteste@latest"), /Versão latest não encontrada/);
    await assert.rejects(scanPackage("tagteste@^1", { allowTag: true }), /a mais recente é tagteste@2\.0\.0/);
    await assert.rejects(scanPackage("tagteste@constructor", { allowTag: true }), /Versão constructor não encontrada/);
  } finally { reg.restore(); forgetPackument("tagteste"); }
});

test("pacote removido pelo npm (lodahs, crossenv): alerta, e o baseline não aceita", async () => {
  const old = { files: { "index.js": "" }, npmUser: "alguem" };
  const reg = installFakeRegistry({
    lodahs: { _downloads: 20, "0.0.1-security": { ...HOLDER, description: "security holding package" } },
    crossenv: { _downloads: 20, "6.1.0": old, "6.1.1": old, "6.1.2-security": { ...HOLDER, description: "security holding package" } },
    // Nome que o npm só reserva, muito usado de verdade: mesmo repositório e versão, outra descrição.
    fs: { "0.0.1-security": { ...HOLDER, description: "This package name is not currently in use, but was formerly occupied by another package." } },
    // Nome de módulo do Node: o require nem carrega o marcador.
    http: { "0.0.1-security": { ...HOLDER, description: "security holding package" } },
    // Nome que não imita ninguém: só este sinal impede o baseline de aceitar.
    "zzqw-removido": { "0.0.1-security": { ...HOLDER, description: "security holding package" } },
    // A descrição sozinha qualquer um escreve.
    imitador: { "1.0.0": { files: { "index.js": "" }, description: "security holding package" } },
  });
  const ids = async (n) => (await scanPackage(n)).signals.map((s) => s.id);
  try {
    for (const n of ["lodahs", "crossenv"]) {
      const r = await scanPackage(n);
      assert.equal(r.level, "ALTO", JSON.stringify(r.signals));
      const got = r.signals.map((s) => s.id);
      assert.ok(got.includes("removed-package") && got.includes("typosquat"), got.join());
      assert.ok(!got.includes("new-publisher"), "a conta do npm não é um publicador suspeito");
    }
    for (const n of ["fs", "http", "imitador"]) assert.ok(!(await ids(n)).includes("removed-package"), n);
    assert.deepEqual(await ids("zzqw-removido"), ["removed-package"]);
    const file = join(dir(), "package-lock.json");
    writeFileSync(file, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...lockEntry("lodahs", "0.0.1-security"), ...lockEntry("zzqw-removido", "0.0.1-security") } }));
    const b = await baselineLockfile(file, { concurrency: 1, useCache: false, osv: false });
    assert.equal(b.accepted.length, 0);
    assert.equal(b.excluded.length, 2);
  } finally { reg.restore(); for (const n of ["lodahs", "crossenv", "fs", "http", "zzqw-removido", "imitador"]) forgetPackument(n); }
});
