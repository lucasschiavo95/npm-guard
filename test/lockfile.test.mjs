import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseLockfile } from "../dist/lockfile.js";
import { lockEntry } from "./_helpers.mjs";

const write = (obj) => {
  const f = join(mkdtempSync(join(tmpdir(), "ng-lock-")), "package-lock.json");
  writeFileSync(f, typeof obj === "string" ? obj : JSON.stringify(obj));
  return f;
};

test("lockfile v3: dependências, dev, escopo, alias e plataforma", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { name: "app" },
      ...lockEntry("a", "1.0.0", { integrity: "sha512-aaa" }),
      ...lockEntry("@s/b", "2.0.0", { dev: true }),
      "node_modules/a/node_modules/c": { version: "3.0.0", resolved: "https://registry.npmjs.org/c/-/c-3.0.0.tgz", dev: true },
      "node_modules/alias": { name: "real-name", version: "4.0.0", resolved: "https://registry.npmjs.org/real-name/-/real-name-4.0.0.tgz" },
      ...lockEntry("@esbuild/linux-x64", "0.1.0", { optional: true, os: ["linux"], cpu: ["x64"] }),
      "packages/workspace-member": { version: "1.0.0" },
    },
  };
  const { deps, lockfileVersion } = parseLockfile(write(lock));
  assert.equal(lockfileVersion, 3);
  const by = Object.fromEntries(deps.map((d) => [d.name, d]));
  assert.deepEqual(Object.keys(by).sort(), ["@esbuild/linux-x64", "@s/b", "a", "c", "real-name"]);
  assert.equal(by["a"].dev, false);
  assert.equal(by["a"].integrity, "sha512-aaa");
  assert.equal(by["@s/b"].dev, true);
  assert.equal(by["@esbuild/linux-x64"].platformSpecific, true);
  assert.equal(by["a"].platformSpecific, false);
});

test("dependências fora do registry npm ou embutidas são listadas como não analisadas", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": {},
      "node_modules/gitdep": { version: "1.0.0", resolved: "git+ssh://git@github.com/x/y.git#abc" },
      "node_modules/semresolved": { version: "1.0.0" },
      "node_modules/embutido": { version: "1.0.0", inBundle: true, resolved: "https://registry.npmjs.org/embutido/-/embutido-1.0.0.tgz" },
      "node_modules/linked": { resolved: "../linked", link: true },
    },
  };
  const { deps, skipped } = parseLockfile(write(lock));
  // Sem `resolved` (omit-lockfile-registry-resolved): vem do registry configurado e é analisado pelo npm.
  assert.deepEqual(deps.map((d) => [d.name, d.mirror]), [["semresolved", true]]);
  assert.deepEqual(skipped.map((s) => s.name).sort(), ["embutido", "gitdep"]);
  assert.match(skipped.find((s) => s.name === "gitdep").reason, /fora do registry/);
});

test("lockfile v1: git e pasta local sem `resolved` (origem no `version`) continuam fora do registry", () => {
  const { deps, skipped } = parseLockfile(write({ lockfileVersion: 1, dependencies: {
    gitv1: { version: "git+ssh://git@github.com/x/y.git#abc", from: "github:x/y" },
    localv1: { version: "file:../local" },
    regv1: { version: "2.1.0" },
  } }));
  assert.deepEqual(deps.map((d) => d.name), ["regv1"]);
  assert.deepEqual(skipped.map((s) => s.name).sort(), ["gitv1", "localv1"]);
});

test("mesma versão em vários lugares da árvore: uma entrada, dev só se todas forem dev", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": {},
      ...lockEntry("dup", "1.0.0", { dev: true }),
      "node_modules/x/node_modules/dup": { version: "1.0.0", resolved: "https://registry.npmjs.org/dup/-/dup-1.0.0.tgz" },
    },
  };
  const { deps } = parseLockfile(write(lock));
  assert.equal(deps.length, 1);
  assert.equal(deps[0].dev, false);
});

test("integridade sha1 de lockfile antigo não é comparada; de várias, vale a sha512", () => {
  const sha1 = "sha1-hX/Kv8M5fSYluCKCYuhqp6ARsF0=";
  const v1 = parseLockfile(write({ lockfileVersion: 1, dependencies: {
    minimist: { version: "0.0.8", resolved: "https://registry.npmjs.org/minimist/-/minimist-0.0.8.tgz", integrity: sha1 } } }));
  assert.equal(v1.deps[0].integrity, undefined, "o registry publica sha512 até para a 0.0.8: comparar com sha1 acusaria adulteração falsa");
  const v3 = parseLockfile(write({ lockfileVersion: 3, packages: { "": {},
    ...lockEntry("a", "1.0.0", { integrity: `${sha1} sha512-abc` }),
    ...lockEntry("b", "1.0.0", { integrity: "sha512-def" }) } }));
  assert.deepEqual(v3.deps.map((d) => d.integrity), ["sha512-abc", "sha512-def"]);
});

test("lockfile v1 (árvore aninhada)", () => {
  const lock = {
    lockfileVersion: 1,
    dependencies: {
      a: { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", integrity: "sha512-x", dependencies: { b: { version: "2.0.0", resolved: "https://registry.npmjs.org/b/-/b-2.0.0.tgz", dev: true } } },
    },
  };
  const { deps, lockfileVersion } = parseLockfile(write(lock));
  assert.equal(lockfileVersion, 1);
  assert.deepEqual(deps.map((d) => d.name).sort(), ["a", "b"]);
});

test("arquivo que não é package-lock.json dá erro claro", () => {
  assert.throws(() => parseLockfile(write({ foo: 1 })), /não parece um package-lock/);
  assert.throws(() => parseLockfile(write("isto nao e json")));
});
