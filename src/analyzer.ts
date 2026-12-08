import * as acorn from "acorn";
import * as walk from "acorn-walk";
import type { Finding } from "./types.js";
import type { SourceFile } from "./tarball.js";

const NETWORK_MODULES = new Set(["net", "http", "https", "http2", "dns", "dgram", "tls", "node:net", "node:http", "node:https", "node:dns", "node:dgram", "node:tls"]);
const EXEC_MODULES = new Set(["child_process", "node:child_process"]);
// Só conta como "arquivo sensível" quando a string é um CAMINHO (ou um nome de arquivo inteiro), não prosa ou URL
// que apenas contém o texto (ex.: "docs.aws.amazon.com", "Loads variables from .env file").
// ".env" ficou de fora de propósito: dotenv, vite, next e afins o referenciam legitimamente.
const SENSITIVE_PATHS: RegExp[] = [
  /(^|[\/\\~])\.(ssh|aws|kube|gnupg)([\/\\]|$)/,
  /(^|[\/\\~])\.(npmrc|git-credentials|bash_history)$/,
  /(^|[\/\\])id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/,
  /(^|[\/\\])(wallet\.dat|Login Data)$/,
];
const isSensitivePath = (s: string) => s.length < 300 && SENSITIVE_PATHS.some((r) => r.test(s));
const LONG_ENCODED = /^[A-Za-z0-9+/=]{200,}$|^[0-9a-fA-F]{200,}$/;
const OBFUSCATED_IDENT = /^_0x[0-9a-f]{3,}$/i;
const SAFE_ENV = new Set(["NODE_ENV", "DEBUG", "CI", "TERM", "NO_COLOR", "FORCE_COLOR", "PATH", "HOME", "PWD", "LANG", "TZ", "NODE_DEBUG"]);
const SECRET_ENV = /(TOKEN|SECRET|KEY|PASS|AUTH|CRED|NPM_|AWS_|GITHUB|SSH)/i;

function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

function parse(code: string): acorn.Node | null {
  const base = { ecmaVersion: "latest" as const, locations: true, allowReturnOutsideFunction: true, allowHashBang: true };
  try {
    return acorn.parse(code, { ...base, sourceType: "module" });
  } catch {
    try {
      return acorn.parse(code, { ...base, sourceType: "script" });
    } catch {
      return null;
    }
  }
}

export function analyzeFile(file: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const add = (rule: string, node: any, detail?: string) =>
    findings.push({ rule, file: file.path, line: node?.loc?.start.line, detail });

  const ast = parse(file.content);
  if (!ast) {
    // Não deu para parsear: cai para heurísticas de texto.
    if (/_0x[0-9a-f]{4,}/i.test(file.content)) findings.push({ rule: "obfuscation", file: file.path, detail: "identificadores _0x… (arquivo não parseável)" });
    else findings.push({ rule: "unparseable", file: file.path });
    return findings;
  }

  const moduleName = (node: any): string | null =>
    node && node.type === "Literal" && typeof node.value === "string" ? node.value : null;

  walk.fullAncestor(ast, (node: any, _state: unknown, ancestors: any[]) => {
    switch (node.type) {
      case "CallExpression": {
        const callee = node.callee;
        if (callee.type === "Identifier" && callee.name === "require") {
          const m = moduleName(node.arguments[0]);
          if (m && EXEC_MODULES.has(m)) add("child_process", node, m);
          if (m && NETWORK_MODULES.has(m)) add("network", node, m);
        }
        if (callee.type === "Identifier" && callee.name === "eval") add("eval", node);
        if (callee.type === "Identifier" && callee.name === "atob") add("base64-decode", node);
        if (
          callee.type === "MemberExpression" &&
          callee.object.type === "Identifier" && callee.object.name === "Buffer" &&
          callee.property.name === "from" &&
          moduleName(node.arguments[1]) === "base64"
        ) add("base64-decode", node);
        break;
      }
      case "ImportDeclaration": {
        const m = node.source.value as string;
        if (EXEC_MODULES.has(m)) add("child_process", node, m);
        if (NETWORK_MODULES.has(m)) add("network", node, m);
        break;
      }
      case "NewExpression":
        if (node.callee.type === "Identifier" && node.callee.name === "Function") add("eval", node, "new Function()");
        break;
      case "MemberExpression": {
        const isProcessEnv =
          node.object.type === "Identifier" && node.object.name === "process" &&
          node.property.name === "env" && !node.computed;
        if (!isProcessEnv) break;
        const parent = ancestors[ancestors.length - 2];
        const readsKey = parent?.type === "MemberExpression" && parent.object === node;
        if (!readsKey) {
          add("env-bulk", node, "process.env (objeto inteiro)");
        } else {
          const key = parent.computed ? (parent.property.value as string | undefined) : parent.property.name;
          if (key === undefined) add("env-bulk", node, "process.env[dinâmico]");
          else if (SECRET_ENV.test(key)) add("env-bulk", node, `process.env.${key}`);
          else if (!SAFE_ENV.has(key)) add("env-access", node, `process.env.${key}`);
        }
        break;
      }
      case "Identifier":
        if (OBFUSCATED_IDENT.test(node.name)) add("obfuscation", node, node.name);
        break;
      case "Literal":
        if (typeof node.value === "string") {
          const s = node.value;
          if (isSensitivePath(s)) add("sensitive-path", node, s.slice(0, 80));
          if (LONG_ENCODED.test(s)) add("encoded-blob", node, `${s.length} chars`);
          else if (s.length > 300 && entropy(s) > 5.2) add("encoded-blob", node, `entropia alta (${s.length} chars)`);
        }
        break;
    }
  });

  return findings;
}

export function analyzeAll(files: SourceFile[]): Finding[] {
  return files.flatMap(analyzeFile);
}
