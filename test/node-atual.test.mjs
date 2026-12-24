// Formas de executar comandos e código que não passam pelo child_process nem pelo eval: Node 22 a 27, Bun e Deno.
import test from "node:test";
import assert from "node:assert/strict";
import { analyzeFile } from "../dist/analyzer.js";

const rules = (content, path = "i.mjs") => analyzeFile({ path, content }).map((f) => f.rule);
const all = (rule, codes) => { for (const code of codes) assert.ok(rules(code).includes(rule), code); };
const none = (rule, codes) => { for (const code of codes) assert.ok(!rules(code).includes(rule), code); };

test("comandos sem child_process: process.execve, FFI, Bun e Deno, também com outro nome", () => {
  all("child_process", [
    `process.execve("/bin/sh", ["sh", "-c", "id"])`, `import { execve as e } from "node:process"; e("/bin/sh")`, `const { execve } = process; execve("/bin/sh")`,
    `import { dlopen } from "node:ffi"; dlopen("libc.so.6", {})`, `process.getBuiltinModule("node:ffi").dlopen("x")`, `import { cc } from "bun:ffi"`, `require("koffi").load("kernel32.dll")`,
    `Bun.spawn(["sh"])`, "await Bun.$`id`", `globalThis.Bun.spawnSync(["sh"])`, `Bun["sp" + "awn"](["sh"])`, `const { spawn } = Bun; spawn(["sh"])`,
    "import { $ } from 'bun'; await $`id`", `import * as B from "bun"; B.spawn(["sh"])`, "require('bun').$`id`", `const { spawn } = await import("bun"); spawn(["sh"])`,
    `new Deno.Command("sh")`,
  ]);
  none("child_process", [`if (typeof Bun !== "undefined") Bun.serve({ port: 1 })`, `const { spawn } = lib; x.spawn(); y.$; z.run(); w.execve()`, `import { file } from "bun"; file("x")`, `Deno.version; process.exit()`]);
});

test("num arquivo que não dá para ler por inteiro (TypeScript), o texto mostra o mesmo", () => {
  for (const code of [`const a: string = "x"; import { dlopen } from "node:ffi";`, `const a: string = "x"; Bun.spawn([a]);`, `const a: string = "x"; process.execve(a);`])
    assert.ok(rules(code, "i.ts").includes("child_process"), code);
  assert.ok(!rules(`const a: string = "x"; Bun.serve({});`, "i.ts").includes("child_process"));
});

test("Runtime.evaluate pelo node:inspector executa texto; pelo Chrome (CDP) ou sem avaliar nada, não", () => {
  all("eval", [`import { Session } from "node:inspector"; const s = new Session(); s.post("Runtime.evaluate", { expression: x })`,
    `const i = require("inspector"); new i.Session().post("Runtime.evaluate", { expression: x })`]);
  none("eval", [`cdp.post("Runtime.evaluate", {})`, `import i from "node:inspector"; new i.Session().post("Profiler.start")`]);
});

test("rede: net/promises e WebSocket por globalThis", () => {
  all("network", [`import { connect } from "node:net/promises"; connect(1)`, `new globalThis.WebSocket(u)`, `new WebSocket(u)`]);
  none("network", [`new lib.WebSocket(u)`, `import { x } from "./net/promises.js"`]);
});

test("import source e import defer não escondem o resto do arquivo", () => {
  for (const line of [`import source x from "./a.wasm";`, `import defer * as x from "./a.js";`, `const x = await import.source("./a.wasm");`]) {
    const f = analyzeFile({ path: "i.mjs", content: `${line}\nimport { exec } from "node:child_process";` });
    assert.deepEqual(f.map((x) => [x.rule, x.line]), [["child_process", 2]], line);
  }
  // Nomes comuns continuam sendo nomes.
  assert.deepEqual(rules(`import source from "./x"; import defer, { a } from "./y"; source(defer);`), []);
});
