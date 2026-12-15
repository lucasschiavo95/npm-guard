import * as acorn from "acorn";
import * as walk from "acorn-walk";
import type { Finding } from "./types.js";
import type { SourceFile } from "./tarball.js";
import { createHash } from "node:crypto";
import { lang, t } from "./i18n.js";

const NETWORK_BASE = ["net", "http", "https", "http2", "dns", "dgram", "tls", "undici", "ws"];
/** Bibliotecas de HTTP mais usadas: um `require("axios")` faz o mesmo que um `require("https")`. */
const NETWORK_LIBS = ["axios", "node-fetch", "got", "request", "superagent", "needle", "cross-fetch", "isomorphic-fetch", "phin", "ky", "socket.io-client"];
const NETWORK_MODULES = new Set([...NETWORK_BASE, ...NETWORK_BASE.map((m) => `node:${m}`), "dns/promises", "node:dns/promises", ...NETWORK_LIBS]);
const EXEC_MODULES = new Set(["child_process", "node:child_process"]);
/**
 * Bibliotecas que executam comandos por cima do `child_process`. Não pontuam (o `execa` é dependência de muita
 * ferramenta legítima), mas contam na comparação entre versões: trocar o `execa` pelo `child_process`, como o
 * `default-browser` e o `run-applescript` fizeram, não é passar a executar comandos.
 */
const EXEC_LIBS = new Set(["execa", "cross-spawn", "shelljs", "tinyexec", "nano-spawn", "@npmcli/promise-spawn", "spawndamnit", "zx"]);
// Só conta como "arquivo sensível" quando a string é um CAMINHO (ou um nome de arquivo inteiro), não prosa ou URL
// que apenas contém o texto (ex.: "docs.aws.amazon.com", "Loads variables from .env file").
// ".env" ficou de fora de propósito: dotenv, vite, next e afins o referenciam legitimamente.
const SENSITIVE_PATHS: RegExp[] = [
  /(^|[\/\\~])\.(ssh|aws|kube|gnupg)([\/\\]|$)/,
  /(^|[\/\\~])\.(npmrc|git-credentials|bash_history)$/,
  /(^|[\/\\])id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/,
  /(^|[\/\\])wallet\.dat$/,
];
const isSensitivePath = (s: string) => s.length < 300 && SENSITIVE_PATHS.some((r) => r.test(s));

/**
 * Carteiras de criptomoedas: pastas de carteiras de desktop e os dados de extensões de carteira no navegador.
 * Ladrões de carteira procuram exatamente estes caminhos; uma biblioteca comum não tem por que citá-los.
 * Os IDs são das extensões MetaMask, Phantom, Coinbase Wallet, Trust Wallet, Binance Wallet, TronLink, Ronin e Rabby.
 * Uma URL (a loja do Chrome, a documentação) não conta: só um caminho ou o ID sozinho.
 */
// Num texto só: um pedaço com um ID sozinho faria o próprio npm-guard ser acusado de citar uma carteira.
const WALLET_EXTENSIONS = "nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|egjidjbpglichdcondbcbdnbeeppgdph|fhbohimaelbohpjbbldcngcnapndodjp|ibnejdfjmmkpcnlpebklmnkoeoihofec|fnjhmkhhmkbjkkabndcnnogagogbneec|acmacodkjbdgmoleebolmdjonilkdbch";
const WALLET_PATHS: RegExp[] = [
  new RegExp(`^(${WALLET_EXTENSIONS})$|(^|[\\/\\\\_])(${WALLET_EXTENSIONS})([\\/\\\\_]|$)`),
  /(^|[\/\\])Local Extension Settings([\/\\]|$)/,
  /(^|[\/\\])(exodus\.wallet|\.?electrum[\/\\]wallets|\.?[Ee]thereum[\/\\]keystore|atomic[\/\\]Local Storage|com\.liberty\.jaxx|Coinomi[\/\\]Coinomi|Guarda[\/\\]Local Storage)([\/\\]|$)/,
  /(^|[\/\\])\.?config[\/\\]solana[\/\\]id\.json$/,
];
const isWalletPath = (s: string) => s.length < 300 && !/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && WALLET_PATHS.some((r) => r.test(s));

/**
 * Persistência: o código se instala para rodar de novo depois (no login, no boot, de tempos em tempos).
 * Agendadores (cron, schtasks, launchctl, systemctl enable), pastas de inicialização (LaunchAgents, systemd,
 * autostart, Startup do Windows), a chave Run do registro e os arquivos de inicialização do shell.
 */
const PERSISTENCE: RegExp[] = [
  // crontab como comando (`crontab -`, `| crontab`), não a palavra solta (o @sentry/node a usa como nome de parâmetro).
  /(^|[;&|(]\s*)crontab\s+-|\|\s*crontab\b|\/etc\/cron|\/var\/spool\/cron/,
  /\bschtasks(\.exe)?\s+\/create\b|\blaunchctl\s+(load|bootstrap|submit)\b|\bsystemctl\s+(--user\s+)?enable\b/i,
  /(^|[\/\\])(Library[\/\\])?Launch(Agents|Daemons)([\/\\]|$)/,
  /(^|[\/\\])(etc[\/\\]systemd[\/\\]system|\.config[\/\\]systemd[\/\\]user|\.config[\/\\]autostart)([\/\\]|$)/,
  /CurrentVersion\\+Run(Once)?\b|Start Menu[\/\\]+Programs[\/\\]+Startup/i,
];
/**
 * Arquivos de inicialização do shell: um caminho, não prosa ("Install completion to ~/.bashrc") nem um comando que
 * imprime a linha. ".profile" sozinho é nome de propriedade (o webpack tem um). CLIs gravam o completion ali
 * (nx, cf), então sozinho não pontua: só quando surge numa versão nova (`new-shell-rc`).
 */
const SHELL_RC = /^[^\s]*([\/\\~]|^)\.(bashrc|bash_profile|zshrc|zprofile)$|^[^\s]*[\/\\~]\.profile$/;
/** Agendadores chamados direto: spawn("crontab", ["-"]), execFile("schtasks", ["/create", …]). */
const SCHEDULERS = /(^|[\/\\])(crontab|schtasks(\.exe)?|launchctl)$/;
const isPersistence = (s: string) => s.length < 300 && !/^https?:\/\//i.test(s) && PERSISTENCE.some((r) => r.test(s));

/**
 * Senhas, cookies e cartões salvos no navegador, e a chave que os decifra. Ladrões de credenciais leem os arquivos
 * do perfil (Chrome, Edge, Brave, Opera, Vivaldi e Firefox) e pedem a chave ao sistema: Keychain no macOS
 * ("Chrome Safe Storage"), DPAPI no Windows, chaveiro no Linux. Abrir o navegador com um perfil (puppeteer,
 * playwright) não lê nenhum desses arquivos.
 */
const BROWSER_CREDENTIALS: RegExp[] = [
  // Chromium: senhas e cartões. "Login Data" e "Web Data" sozinhos só no fim de um caminho ou como nome inteiro.
  /(^|[\/\\])(Login Data|Login Data For Account)$/,
  /(^|[\/\\])(Default|Profile \d+|Guest Profile)[\/\\](Network[\/\\])?(Cookies|Web Data)$/,
  /(^|[\/\\])User Data[\/\\]Local State$/,
  // Firefox: senhas (logins.json + key4.db), cookies; Safari e Keychain do macOS.
  /(^|[\/\\])(logins\.json|key[34]\.db|signons\.sqlite|cookies\.sqlite|Cookies\.binarycookies|login\.keychain(-db)?)$/,
  // A chave que decifra as senhas do Chromium, pedida ao sistema.
  /\b(Chrome|Chromium|Brave|Microsoft Edge|Opera|Vivaldi) Safe Storage\b/,
  /\bsecurity\s+(find-generic-password|find-internet-password|dump-keychain)\b|\bsecret-tool\s+lookup\b/,
  /\bCryptUnprotectData\b|ProtectedData\]?::Unprotect\b/,
];
const isBrowserCredential = (s: string) => s.length < 300 && !/^https?:\/\//i.test(s) && BROWSER_CREDENTIALS.some((r) => r.test(s));
/** Módulos que decifram dados protegidos pela DPAPI do Windows (onde ficam as chaves das senhas do Chromium). */
const DPAPI_MODULES = new Set(["win-dpapi", "node-dpapi", "@primno/dpapi", "dpapi-addon", "windpapi"]);

/**
 * Malware que se espalha sozinho (Shai-Hulud, 2025): com o token do npm da vítima, lista os pacotes dela,
 * injeta um script de instalação e republica cada um; com o token do GitHub, registra a máquina como runner
 * ou cria um workflow que despeja todos os segredos.
 */
// `npm publish` como comando (não prosa: "Run npm publish to release" não conta).
const PUBLISH_CMD = /(^|&&|\|\||;|\()\s*(npm|pnpm|bun|yarn(\s+npm)?)\s+publish\b/;
// A busca do registry pelos pacotes de um mantenedor: é como o worm acha o que republicar. (O `whoami` sozinho
// não entra: ferramentas de release, como lerna e semantic-release, conferem o token com ele antes de publicar.)
const MAINTAINER_ENUM = /\/-\/v1\/search\?[^"'`]*maintainer:|^maintainer:$/;
// Runner auto-hospedado registrado pelo próprio pacote, ou workflow que imprime todos os segredos.
const GITHUB_BACKDOOR = /\/actions\/runners\/registration-token\b|\bconfig\.(sh|cmd)\s+(--unattended\s+)?--(url|token)\b|\btoJSON\(\s*secrets\s*\)/;
const API_ROUTE = /\/\{[a-z_]+\}\//;
// Ferramentas que vasculham o disco atrás de segredos (o Shai-Hulud baixava o TruffleHog).
const SECRET_SCANNER = /\b(trufflehog|gitleaks)\b/i;
/**
 * Serviços de coleta usados para receber dados roubados ou confirmar que o código rodou: os de teste de segurança
 * (Burp Collaborator, interactsh, oast.*), os de inspecionar requisições (webhook.site, requestbin, pipedream) e
 * webhooks do Discord com id. Nas amostras reais de malware do npm, o pacote manda o nome da máquina, o usuário e a
 * pasta para um deles; nos 3.000 pacotes legítimos testados, nenhum os cita.
 */
export const EXFIL_ENDPOINT = /\b(?:oastify\.com|burpcollaborator\.net|oast\.(?:fun|me|pro|live|site|online)|interact\.sh|interactsh\.com|webhook\.site|requestbin\.(?:net|com)|pipedream\.net|canarytokens\.com|dnslog\.cn|ceye\.io)\b|discord(?:app)?\.com\/api\/webhooks\/\d{6,}/i;
/** Um trecho de código depois de 150 espaços na mesma linha: fica fora da tela no editor e no diff do GitHub. */
const HIDDEN_GAP = /\S[ \t]{150,}\S/;
const EXEC_FNS = /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaSync|execaCommand|execaCommandSync)$/;
const PKG_MANAGERS = /(^|[\/\\])(npm|pnpm|yarn|bun)(\.cmd|\.exe)?$/;
const INSTALL_HOOKS = new Set(["preinstall", "install", "postinstall"]);

/** Comandos que leem a área de transferência (macOS, Linux, Windows). */
const CLIPBOARD_CMD = /\bpbpaste\b|\bxclip\b[^"'`]*\s-o(ut)?\b|\bxsel\b[^"'`]*\s(-o|--output)\b|\bwl-paste\b|\bGet-Clipboard\b/;
const CLIPBOARD_MODULES = new Set(["clipboardy", "copy-paste", "node-clipboardy", "@napi-rs/clipboard", "clipboard-event"]);

/** Endereço de carteira escrito no código. A criptomoeda vai no resultado: endereços de mais de uma rede no mesmo
 *  arquivo, ou um endereço junto da leitura da área de transferência, é o padrão de quem troca o destino de pagamentos. */
const ETH_ADDR = /^0x[0-9a-fA-F]{40}$/;
const BECH32 = /^(bc1|ltc1)[02-9ac-hj-np-z]{25,87}$/;
const BASE58 = /^[1-9A-HJ-NP-Za-km-z]{25,35}$/;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** Base58Check: o checksum confere (evita confundir um texto aleatório com endereço). Devolve o byte de versão. */
function base58Version(s: string): number | null {
  let n = 0n;
  for (const c of s) n = n * 58n + BigInt(B58.indexOf(c));
  const bytes: number[] = [];
  for (; n > 0n; n >>= 8n) bytes.unshift(Number(n & 255n));
  for (const c of s) { if (c !== "1") break; bytes.unshift(0); }
  if (bytes.length !== 25) return null;
  const body = Uint8Array.from(bytes.slice(0, 21));
  const sum = createHash("sha256").update(createHash("sha256").update(body).digest()).digest();
  for (let i = 0; i < 4; i++) if (sum[i] !== bytes[21 + i]) return null;
  return bytes[0];
}
function cryptoAddress(s: string): string | null {
  if (ETH_ADDR.test(s)) return "eth";
  if (BECH32.test(s)) return s.startsWith("bc1") ? "btc" : "ltc";
  if (!BASE58.test(s)) return null;
  const v = base58Version(s);
  return v === 0 || v === 5 ? "btc" : v === 0x41 ? "trx" : v === 0x30 || v === 0x32 ? "ltc" : v === 0x1e ? "doge" : null;
}
const LONG_ENCODED = /^[A-Za-z0-9+/=]{200,}$|^[0-9a-fA-F]{200,}$/;
const OBFUSCATED_IDENT = /^_0x[0-9a-f]{3,}$/i;
const SAFE_ENV = new Set(["NODE_ENV", "DEBUG", "CI", "TERM", "NO_COLOR", "FORCE_COLOR", "PATH", "HOME", "PWD", "LANG", "TZ", "NODE_DEBUG"]);
const SECRET_ENV = /(TOKEN|SECRET|KEY|PASS|AUTH|CRED|NPM_|AWS_|GITHUB|SSH)/i;
/** Um nome de variável de segredo escrito como texto: "NPM_TOKEN", 'GITHUB_TOKEN', `AWS_SECRET_ACCESS_KEY`. */
const SECRET_NAME_LITERAL = /["'`][A-Z][A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*["'`]/;

function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** Resultado do parse: a árvore, ou por que não deu ("syntax": sintaxe que o acorn não lê, como Flow/JSX;
 *  "depth": aninhamento fundo demais para a pilha, o que também serve para esconder código do analisador). */
type Parsed = { ast: acorn.Node } | { error: "syntax" | "depth" };

const tooDeep = (e: unknown) => e instanceof RangeError || /stack/i.test((e as Error)?.message ?? "");

function parse(code: string): Parsed {
  const base = { ecmaVersion: "latest" as const, locations: true, allowReturnOutsideFunction: true, allowHashBang: true };
  let depth = false;
  for (const sourceType of ["module", "script"] as const) {
    try {
      return { ast: acorn.parse(code, { ...base, sourceType }) };
    } catch (e) {
      depth ||= tooDeep(e);
    }
  }
  return { error: depth ? "depth" : "syntax" };
}

/**
 * Quando a árvore não sai (sintaxe desconhecida ou aninhamento fundo demais), procura no TEXTO os mesmos
 * comportamentos que a análise por AST procura. Menos preciso, mas um arquivo ilegível não pode virar ponto cego:
 * sem isso, bastava pôr o código malicioso depois de mil parênteses aninhados para ele passar sem alerta.
 */
const TEXT_RULES: [rule: string, re: RegExp][] = [
  ["child_process", /\bchild_process\b/],
  ["network", /(\brequire\s*\(|\bimport\s*\(|\bgetBuiltinModule\s*\(|\bfrom)\s*['"`](node:)?(net|http|https|http2|dns|dgram|tls|undici|ws|axios|node-fetch|got|request|superagent|needle|cross-fetch|isomorphic-fetch|phin|ky|socket\.io-client)['"`]|\bfetch\s*\(|\bnew\s+(WebSocket|XMLHttpRequest|EventSource)\b/],
  ["eval", /\beval\s*\(|\bnew\s+Function\s*\(|\bnew\s+module\.constructor\b|\.constructor\.constructor\s*\(|\}\s*\)\.constructor\s*\(/],
  ["code-load", /\.(_compile|runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\b/],
  ["base64-decode", /\batob\s*\(|['"`]base64['"`]|\bcreateDecipher(iv)?\s*\(/],
];

/** Linha (1-based) de uma posição do texto. */
function lineAt(s: string, index: number): number {
  let line = 1;
  for (let i = s.indexOf("\n"); i !== -1 && i < index; i = s.indexOf("\n", i + 1)) line++;
  return line;
}

function textFindings(file: SourceFile): Finding[] {
  const out: Finding[] = [];
  const s = file.content;
  const add = (rule: string, index: number, detail: string) =>
    out.push({ rule, file: file.path, line: lineAt(s, index), detail });
  const asText = t("texto (arquivo não parseável)", "text (unparseable file)");
  // Identificador inteiro, como na análise por AST: "between_0x0_and_0x10FFFF" (texto do TypeScript) não conta.
  const obf = s.search(/(?<![\w$])_0x[0-9a-f]{4,}(?![\w$])/i);
  if (obf !== -1) add("obfuscation", obf, t("identificadores _0x… (arquivo não parseável)", "_0x… identifiers (unparseable file)"));
  for (const [rule, re] of TEXT_RULES) {
    const at = s.search(re);
    if (at !== -1) add(rule, at, asText);
  }
  // process.env inteiro ou com nome de segredo; process.env.NODE_ENV e afins não contam.
  for (const m of s.matchAll(/\bprocess\.env\b(?:\s*\.\s*([A-Za-z_$][\w$]*))?/g)) {
    const key = m[1];
    if (!key || SECRET_ENV.test(key)) { add("env-bulk", m.index, `process.env${key ? "." + key : ""} (${asText})`); break; }
  }
  // Strings: a primeira de cada tipo basta.
  const strings: [rule: string, test: (x: string) => boolean][] = [
    ["sensitive-path", isSensitivePath], ["browser-credentials", isBrowserCredential], ["wallet-path", isWalletPath], ["persistence", isPersistence], ["shell-rc", (x) => x.length < 300 && SHELL_RC.test(x)], ["clipboard", (x) => CLIPBOARD_CMD.test(x)],
    ["npm-publish", (x) => PUBLISH_CMD.test(x)], ["maintainer-enum", (x) => MAINTAINER_ENUM.test(x)],
    ["github-backdoor", (x) => GITHUB_BACKDOOR.test(x) && !API_ROUTE.test(x)], ["secret-scanner", (x) => SECRET_SCANNER.test(x)],
    ["exfil-endpoint", (x) => EXFIL_ENDPOINT.test(x)],
  ];
  const seen = new Set<string>();
  for (const m of s.matchAll(/(["'`])((?:\\.|(?!\1)[^\\\n]){1,299})\1/g)) {
    for (const [rule, test] of strings) if (!seen.has(rule) && test(m[2])) { seen.add(rule); add(rule, m.index, m[2].slice(0, 80)); }
  }
  const clip = s.search(/\bclipboard\s*\.\s*read(Text)?\s*\(|\brequire\s*\(\s*['"`]clipboardy['"`]|\bfrom\s*['"`]clipboardy['"`]/);
  if (clip !== -1 && !seen.has("clipboard")) add("clipboard", clip, asText);
  // Espaços numa linha de comentário ou numa tabela de documentação (`| Setting     | Description |`) não contam.
  for (const m of s.matchAll(/\S[ \t]{150,}(\S)/g)) {
    const line = s.slice(s.lastIndexOf("\n", m.index) + 1, m.index + 1).trimStart();
    if (m[1] === "|" || /^(\*|\/\/|\/\*)/.test(line)) continue;
    add("hidden-code", m.index, asText);
    break;
  }
  const hook = s.search(/\.scripts\s*(\.\s*|\[\s*["'`])(pre|post)?install["'`]?\s*\]?\s*=[^=]/);
  if (hook !== -1) add("install-hook-inject", hook, asText);
  const chains = new Set<string>();
  for (const m of s.matchAll(/["'`]([0-9A-Za-z]{25,90})["'`]/g)) {
    const c = cryptoAddress(m[1]);
    if (c && !chains.has(c)) { chains.add(c); add("crypto-address", m.index, `${c}: ${m[1]}`); }
  }
  return out;
}

/** Valor de uma string conhecida em tempo de análise: "x", `x` sem ${} e concatenações de ambos ("child_"+"process"). */
function staticString(node: acorn.AnyNode | null | undefined): string | null {
  if (!node) return null;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral") {
    // `child_${"process"}`: as partes fixas e as expressões de texto conhecido.
    let out = node.quasis[0].value.cooked ?? null;
    for (let i = 0; out !== null && i < node.expressions.length; i++) {
      const e = staticString(node.expressions[i]);
      const q = node.quasis[i + 1].value.cooked;
      out = e === null || q == null ? null : out + e + q;
    }
    return out;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const l = staticString(node.left);
    const r = l === null ? null : staticString(node.right);
    return l !== null && r !== null ? l + r : null;
  }
  return null;
}

/** Nome da propriedade em `a.b` ou `a["b"]`; null se for dinâmica. */
function propName(node: acorn.AnyNode): string | null {
  if (node.type !== "MemberExpression") return null;
  if (!node.computed) return node.property.type === "Identifier" ? node.property.name : null;
  return staticString(node.property);
}

/** Nome de uma chave de objeto: `{ env }`, `{ "env": x }`. */
function staticKey(key: acorn.AnyNode): string | null {
  return key.type === "Identifier" ? key.name : staticString(key);
}

/**
 * `const env = process.env` usado só para ler variáveis: `env[nome]`, `env.X`, `nome in env`,
 * `hasOwnProperty.call(env, nome)` ou `Object.hasOwn(env, nome)` (o axios 1.22 lê HTTP_PROXY assim). Devolve as chaves
 * lidas (undefined = dinâmica), ou null se o apelido é usado de qualquer outro jeito: copiado, serializado, passado
 * adiante, reatribuído ou declarado de novo com o mesmo nome dentro da função. Aí o objeto inteiro conta como lido.
 */
function envAliasKeys(scope: acorn.Node, name: string): (string | undefined)[] | null {
  const keys: (string | undefined)[] = [];
  let ok = true, decls = 0;
  walk.fullAncestor(scope, (n, _state, anc) => {
    const node = n as acorn.AnyNode;
    if (!ok || node.type !== "Identifier" || node.name !== name) return;
    const p = anc[anc.length - 2] as acorn.AnyNode | undefined;
    if (p?.type === "VariableDeclarator" && p.id === node) { decls++; return; }
    if (p?.type === "MemberExpression" && p.object === node) { keys.push(propName(p) ?? undefined); return; }
    if (p?.type === "BinaryExpression" && p.operator === "in" && p.right === node) return;
    if (p?.type === "CallExpression" && p.arguments[0] === node && p.callee.type === "MemberExpression") {
      const fn = p.callee.object, method = propName(p.callee);
      const isHasOwn = (fn.type === "Identifier" && fn.name === "hasOwnProperty") || propName(fn) === "hasOwnProperty";
      if (method === "call" && isHasOwn) return;
      if (method === "hasOwn" && fn.type === "Identifier" && fn.name === "Object") return;
    }
    ok = false;
  });
  return ok && decls === 1 ? keys : null;
}

const GLOBALS = new Set(["globalThis", "global", "window", "self"]);
/** `eval`, `globalThis.eval`, `(0, eval)`; e o mesmo para `Function`. */
function isGlobalRef(callee: acorn.AnyNode, name: string): boolean {
  if (callee.type === "SequenceExpression") return isGlobalRef(callee.expressions[callee.expressions.length - 1], name);
  if (callee.type === "Identifier") return callee.name === name;
  return callee.type === "MemberExpression" && callee.object.type === "Identifier" && GLOBALS.has(callee.object.name) && propName(callee) === name;
}

/** `require`, `module.require`, `process.mainModule.require`, `(0, require)`. */
function isRequireRef(callee: acorn.AnyNode): boolean {
  if (callee.type === "SequenceExpression") return isRequireRef(callee.expressions[callee.expressions.length - 1]);
  if (callee.type === "Identifier") return callee.name === "require";
  return callee.type === "MemberExpression" && propName(callee) === "require" &&
    (callee.object.type === "Identifier" || callee.object.type === "MemberExpression");
}

/** Nome de quem é chamado: `f()` → "f", `a.b.f()` → "f". */
function calleeName(callee: acorn.AnyNode): string | null {
  return callee.type === "Identifier" ? callee.name : callee.type === "MemberExpression" ? propName(callee) : null;
}

/** `process.getBuiltinModule` (Node 22.3+): carrega um módulo do Node sem passar por `require`. */
const isGetBuiltin = (n: acorn.AnyNode) => n.type === "MemberExpression" && propName(n) === "getBuiltinModule";
/** `createRequire(import.meta.url)`: devolve um `require` comum, inclusive em módulos ES. */
const isCreateRequire = (n: acorn.AnyNode) =>
  n.type === "CallExpression" && /^createRequire(FromPath)?$/.test(calleeName(n.callee) ?? "");

/** Uma referência a algo que carrega módulos: `require` e afins, ou um nome que recebeu um deles. */
function isLoader(n: acorn.AnyNode, aliases: Set<string>): boolean {
  if (n.type === "SequenceExpression") return isLoader(n.expressions[n.expressions.length - 1], aliases);
  return isRequireRef(n) || isGetBuiltin(n) || isCreateRequire(n) || (n.type === "Identifier" && aliases.has(n.name));
}

/**
 * O construtor de funções alcançado sem escrever `Function`: `(function(){}).constructor`, `[].constructor.constructor`,
 * `Object.getPrototypeOf(async function(){}).constructor` (AsyncFunction). Chamado com um texto, é um `eval`.
 */
function isFunctionCtor(n: acorn.AnyNode, aliases: Set<string>): boolean {
  if (n.type === "Identifier") return aliases.has(n.name);
  if (n.type !== "MemberExpression" || propName(n) !== "constructor") return false;
  const o = n.object;
  const fnLiteral = (x: acorn.AnyNode | undefined) => x?.type === "FunctionExpression" || x?.type === "ArrowFunctionExpression";
  return fnLiteral(o) || (o.type === "MemberExpression" && propName(o) === "constructor") ||
    (o.type === "CallExpression" && calleeName(o.callee) === "getPrototypeOf" && fnLiteral(o.arguments[0] as acorn.AnyNode));
}

/** Nomes que guardam uma referência: `const r = require`, `const load = createRequire(import.meta.url)`,
 *  `const AF = (async () => {}).constructor`… Uma só passada pela árvore junta as atribuições a um nome
 *  (`const x = …`, `x = …`), na ordem do arquivo; cada tipo de referência é resolvido sobre essa lista. */
function aliasesOf(ast: acorn.Node, ...kinds: ((n: acorn.AnyNode, aliases: Set<string>) => boolean)[]): Set<string>[] {
  const pairs: [string, acorn.AnyNode][] = [];
  walk.simple(ast, {
    VariableDeclarator(n) {
      const d = n as acorn.VariableDeclarator;
      if (d.id.type === "Identifier" && d.init) pairs.push([d.id.name, d.init as acorn.AnyNode]);
    },
    AssignmentExpression(n) {
      const a = n as acorn.AssignmentExpression;
      if (a.left.type === "Identifier") pairs.push([a.left.name, a.right as acorn.AnyNode]);
    },
  });
  return kinds.map((isRef) => {
    const aliases = new Set<string>();
    // Repete até estabilizar: `const a = require; const b = a;` em qualquer ordem no arquivo.
    for (let size = -1; size !== aliases.size; ) {
      size = aliases.size;
      for (const [name, value] of pairs) if (isRef(value, aliases)) aliases.add(name);
    }
    return aliases;
  });
}

/** O módulo pedido numa chamada a um carregador: `require(x)`, `r(x)`, `require.call(null, x)`, `require.apply(null, [x])`. */
function loadedModule(node: acorn.CallExpression, aliases: Set<string>): string | null | undefined {
  const callee = node.callee as acorn.AnyNode;
  if (isLoader(callee, aliases)) return staticString(node.arguments[0] as acorn.AnyNode);
  if (callee.type === "MemberExpression" && isLoader(callee.object, aliases)) {
    if (propName(callee) === "call") return staticString(node.arguments[1] as acorn.AnyNode);
    const list = node.arguments[1];
    if (propName(callee) === "apply" && list?.type === "ArrayExpression") return staticString(list.elements[0] as acorn.AnyNode);
  }
  return undefined;
}

/**
 * Chamadas que fazem uma requisição e o argumento que leva o endereço: `fetch(url)`, `axios.post(url)`,
 * `https.request(url)`, `got(url)`, `new WebSocket(url)`, `xhr.open("POST", url)`, `navigator.sendBeacon(url)`.
 * Também `axios({ url })` e `https.request({ hostname })`.
 */
const NET_CALLS = /^(fetch|request|get|post|put|patch|del|delete|head|open|ajax|axios|got|ky|needle|superagent|phin|sendBeacon|WebSocket|EventSource|connect)$/;
const URL_KEYS = new Set(["url", "uri", "baseURL", "baseUrl", "hostname", "host", "endpoint"]);
/** Hosts que não saem da máquina ou da rede local, e os domínios de exemplo (example.com). */
const LOCAL_HOST = /^(localhost|0\.0\.0\.0|127\.\d+\.\d+\.\d+|\[?::1\]?|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)$|(^|\.)(local|localhost|internal)$|(^|\.)example\.(com|org|net)$/;

/** O começo fixo de um texto: "https://x.com/a", `https://x.com/${p}`, "https://x.com/" + p. `whole` diz se é o texto todo. */
function textPrefix(node: acorn.AnyNode | null | undefined): { text: string; whole: boolean } | null {
  if (!node) return null;
  const full = staticString(node);
  if (full !== null) return { text: full, whole: true };
  if (node.type === "TemplateLiteral") return { text: node.quasis[0].value.cooked ?? "", whole: false };
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = textPrefix(node.left as acorn.AnyNode);
    return left && { text: left.text, whole: false };
  }
  return null;
}

/** O host de um endereço absoluto escrito no código, ou de um `hostname` solto. Só se o host inteiro for fixo. */
function urlHost(node: acorn.AnyNode | null | undefined, bare = false): string | null {
  const p = textPrefix(node);
  if (!p || p.text.length > 2000) return null;
  const m = /^(?:(?:https?|wss?):)?\/\/([^\/?#\s:@]+)(.?)/i.exec(p.text) ?? (bare && p.whole ? /^([a-z0-9-]+(?:\.[a-z0-9-]+)+)()$/i.exec(p.text) : null);
  if (!m || (!m[2] && !p.whole) || !/\.[a-z]{2,}$|^\d+\.\d+\.\d+\.\d+$/i.test(m[1])) return null;
  const host = m[1].toLowerCase().replace(/\.$/, "");
  return LOCAL_HOST.test(host) ? null : host;
}

/** O host para onde uma chamada de rede manda a requisição, se estiver escrito nela (ou numa constante do arquivo). */
function requestHost(node: acorn.CallExpression | acorn.NewExpression, urls: Map<string, string>): string | null {
  let callee = node.callee as acorn.AnyNode;
  if (callee.type === "SequenceExpression") callee = callee.expressions[callee.expressions.length - 1];
  const name = callee.type === "Identifier" ? callee.name : callee.type === "MemberExpression" ? propName(callee) : null;
  if (!name || !NET_CALLS.test(name)) return null;
  for (const a of node.arguments.slice(0, 2) as acorn.AnyNode[]) {
    const host = a.type === "Identifier" ? urls.get(a.name) ?? null : urlHost(a);
    if (host) return host;
    if (a.type === "ObjectExpression") {
      for (const pr of a.properties) {
        if (pr.type === "Property" && URL_KEYS.has(staticKey(pr.key) ?? "")) {
          const v = pr.value as acorn.AnyNode;
          const h = v.type === "Identifier" ? urls.get(v.name) ?? null : urlHost(v, true);
          if (h) return h;
        }
      }
    }
  }
  return null;
}

/** Ligações internas do Node (`process.binding("spawn_sync")`) que fazem o mesmo que child_process e net. */
const BINDING_EXEC = new Set(["spawn_sync", "process_wrap"]);
const BINDING_NET = new Set(["tcp_wrap", "udp_wrap", "cares_wrap", "tls_wrap", "pipe_wrap"]);

export function analyzeFile(file: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const add = (rule: string, node: acorn.Node, detail?: string) =>
    findings.push({ rule, file: file.path, line: node.loc?.start.line, detail });

  // Grande demais para a árvore (memória e tempo): só o texto. O sinal `skipped-file` diz que foi assim.
  if (file.textOnly) return textFindings(file);
  const parsed = parse(file.content);
  if ("error" in parsed) {
    // Arquivo lido só porque o Node poderia carregá-lo (ex.: um .ts num `exports`): se nem é JavaScript, não roda.
    if (parsed.error === "syntax" && file.loose) return [];
    // "unparseable" sozinho não pontua (Flow e JSX em .js são legítimos); o que o texto mostra, sim.
    findings.push({ rule: parsed.error === "depth" ? "too-deep" : "unparseable", file: file.path });
    return findings.concat(textFindings(file));
  }
  const ast = parsed.ast;
  let aliases: Set<string>;
  let ctors: Set<string>;
  const urls = new Map<string, string>();
  try {
    [aliases, ctors] = aliasesOf(ast, isLoader, isFunctionCtor);
    // Só as do topo do arquivo: em código minificado, `r` numa função e `r` noutra são variáveis diferentes.
    for (const st of (ast as acorn.Program).body) {
      const decl = st.type === "ExportNamedDeclaration" ? st.declaration : st;
      if (decl?.type !== "VariableDeclaration") continue;
      for (const d of decl.declarations) {
        const h = d.id.type === "Identifier" ? urlHost(d.init as acorn.AnyNode) : null;
        if (h) urls.set((d.id as acorn.Identifier).name, h);
      }
    }
  } catch (e) {
    if (!tooDeep(e)) throw e;
    return [{ rule: "too-deep", file: file.path }, ...textFindings(file)];
  }

  const secretNames = SECRET_NAME_LITERAL.test(file.content);
  // Só procura instruções escondidas se a linha longa existe: o caso comum não paga nada.
  const gapInFile = HIDDEN_GAP.test(file.content);
  let hidden = false;
  const checkModule = (m: string | null, node: acorn.Node) => {
    if (!m) return;
    if (EXEC_MODULES.has(m)) add("child_process", node, m);
    if (EXEC_LIBS.has(m)) add("exec-lib", node, m);
    if (NETWORK_MODULES.has(m)) add("network", node, m);
    if (CLIPBOARD_MODULES.has(m)) add("clipboard", node, m);
    if (DPAPI_MODULES.has(m)) add("browser-credentials", node, m);
  };
  // Constantes com um endereço (`const API = "https://x.com/api"; fetch(API)`) e um host por arquivo.
  const hosts = new Set<string>();
  const endpoint = (node: acorn.CallExpression | acorn.NewExpression) => {
    const h = requestHost(node, urls);
    if (h && !hosts.has(h)) { hosts.add(h); add("endpoint", node, h); }
  };
  // Um endereço por criptomoeda e por arquivo basta: bibliotecas de web3 têm centenas de endereços de contrato.
  const chains = new Set<string>();
  const checkString = (s: string, node: acorn.Node) => {
    if (isSensitivePath(s)) add("sensitive-path", node, s.slice(0, 80));
    if (isBrowserCredential(s)) add("browser-credentials", node, s.slice(0, 80));
    if (isWalletPath(s)) add("wallet-path", node, s.slice(0, 80));
    if (isPersistence(s)) add("persistence", node, s.slice(0, 80));
    if (s.length < 300 && SHELL_RC.test(s)) add("shell-rc", node, s.slice(0, 80));
    if (CLIPBOARD_CMD.test(s)) add("clipboard", node, s.slice(0, 80));
    if (s.length < 2000) {
      if (PUBLISH_CMD.test(s)) add("npm-publish", node, s.slice(0, 80));
      if (MAINTAINER_ENUM.test(s)) add("maintainer-enum", node, s.slice(0, 80));
      // Uma rota com {placeholder} é a lista de endpoints de um cliente da API (o @octokit tem todas), não uma chamada.
      if (GITHUB_BACKDOOR.test(s) && !API_ROUTE.test(s)) add("github-backdoor", node, s.slice(0, 80));
      if (SECRET_SCANNER.test(s)) add("secret-scanner", node, s.slice(0, 80));
      if (EXFIL_ENDPOINT.test(s)) add("exfil-endpoint", node, s.slice(0, 80));
    }
    const chain = s.length <= 90 ? cryptoAddress(s) : null;
    if (chain && !chains.has(chain)) { chains.add(chain); add("crypto-address", node, `${chain}: ${s}`); }
  };

  try {
    walk.fullAncestor(ast, (n, _state, ancestorNodes) => {
      const node = n as acorn.AnyNode;
      const ancestors = ancestorNodes as acorn.AnyNode[];
      // Uma instrução que começa depois de 150 espaços na mesma linha (o ataque ao @react-native-aria, em 2025,
      // escondeu assim o código no fim de uma linha legítima). Espaços dentro de um texto não contam: é a instrução que conta.
      if (gapInFile && !hidden && /(Statement|Declaration)$/.test(node.type) && node.type !== "BlockStatement") {
        const lineStart = file.content.lastIndexOf("\n", node.start - 1) + 1;
        if (/\S[ \t]{150,}$/.test(file.content.slice(lineStart, node.start))) { hidden = true; add("hidden-code", node, t("instrução depois de 150+ espaços na mesma linha", "statement after 150+ spaces on the same line")); }
      }
      switch (node.type) {
        case "CallExpression": {
          const callee = node.callee;
          endpoint(node);
          const loaded = loadedModule(node, aliases);
          if (loaded) checkModule(loaded, node);
          if (callee.type === "MemberExpression" && /^(binding|_linkedBinding)$/.test(propName(callee) ?? "")) {
            const b = staticString(node.arguments[0]);
            if (b && BINDING_EXEC.has(b)) add("child_process", node, `process.binding("${b}")`);
            if (b && BINDING_NET.has(b)) add("network", node, `process.binding("${b}")`);
          }
          // navigator.clipboard.readText() / .read(): lê a área de transferência (no navegador ou no Electron).
          if (callee.type === "MemberExpression" && /^read(Text)?$/.test(propName(callee) ?? "") &&
              callee.object.type === "MemberExpression" && propName(callee.object) === "clipboard") add("clipboard", node, "clipboard.readText()");
          if (EXEC_FNS.test(calleeName(callee) ?? "") && SCHEDULERS.test(staticString(node.arguments[0]) ?? ""))
            add("persistence", node, `${staticString(node.arguments[0])} (${calleeName(callee)})`);
          // spawn("npm", ["publish"]), execa("pnpm", ["publish", …])
          if (EXEC_FNS.test(calleeName(callee) ?? "") && PKG_MANAGERS.test(staticString(node.arguments[0]) ?? "")) {
            const args = node.arguments[1];
            if (args?.type === "ArrayExpression" && args.elements.some((el) => el && el.type !== "SpreadElement" && staticString(el) === "publish"))
              add("npm-publish", node, `${staticString(node.arguments[0])} publish`);
          }
          if (isGlobalRef(callee, "eval")) add("eval", node);
          if (isGlobalRef(callee, "Function")) add("eval", node, "Function()");
          if (isFunctionCtor(callee, ctors)) add("eval", node, "Function() via .constructor");
          if (isGlobalRef(callee, "fetch")) add("network", node, "fetch");
          // Reflect.get(process, "env"): o objeto inteiro, sem escrever process.env
          if (callee.type === "MemberExpression" && callee.object.type === "Identifier" && callee.object.name === "Reflect" &&
              propName(callee) === "get" && node.arguments[0]?.type === "Identifier" && node.arguments[0].name === "process" &&
              staticString(node.arguments[1]) === "env") add("env-bulk", node, 'Reflect.get(process, "env")');
          // Compilar código em tempo de execução por outras portas: m._compile(src), vm.runInThisContext…
          // Carregadores legítimos (jiti, pirates, babel/register) fazem isso; vale menos que eval.
          const method = callee.type === "MemberExpression" ? propName(callee) : null;
          if (method === "_compile") add("code-load", node, "module._compile()");
          if (method && /^(runInThisContext|runInNewContext|runInContext|compileFunction)$/.test(method)) add("code-load", node, `vm.${method}()`);
          // Decifrar um payload embutido conta como decodificação (decifrar + executar = dropper).
          if (method === "createDecipher" || method === "createDecipheriv") add("base64-decode", node, method);
          const isDecode =
            isGlobalRef(callee, "atob") ||
            (callee.type === "MemberExpression" && callee.object.type === "Identifier" && callee.object.name === "Buffer" &&
              propName(callee) === "from" && staticString(node.arguments[1]) === "base64");
          if (isDecode) {
            add("base64-decode", node);
            // a decodificação está DENTRO dos argumentos de uma chamada exec/spawn: exec(Buffer.from(x,"base64")…)
            const runs = ancestors.some((a) => a.type === "CallExpression" && a !== node &&
              /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/.test(
                a.callee.type === "Identifier" ? a.callee.name : (propName(a.callee) ?? "")));
            if (runs) add("decode-exec-direct", node);
          }
          break;
        }
        case "ImportExpression": // import("child_process")
          checkModule(staticString(node.source), node);
          break;
        case "ImportDeclaration":
        case "ExportAllDeclaration":
        case "ExportNamedDeclaration": // export { exec } from "child_process"
          if (node.source) checkModule(staticString(node.source), node);
          if (node.type === "ImportDeclaration" && (node.source.value === "process" || node.source.value === "node:process") &&
              node.specifiers.some((sp) => sp.type === "ImportSpecifier" && sp.imported.type === "Identifier" && sp.imported.name === "env")) add("env-bulk", node, "import { env } from process");
          break;
        case "NewExpression":
          endpoint(node);
          if (isGlobalRef(node.callee, "Function")) add("eval", node, "new Function()");
          if (isFunctionCtor(node.callee, ctors)) add("eval", node, "new Function() via .constructor");
          if (node.callee.type === "MemberExpression" && propName(node.callee) === "Script") add("code-load", node, "new vm.Script()");
          // new module.constructor(): módulo criado em memória para compilar código vindo de uma string (event-stream).
          if (node.callee.type === "MemberExpression" && node.callee.object.type === "Identifier" && node.callee.object.name === "module" &&
              propName(node.callee) === "constructor") add("eval", node, "new module.constructor()");
          if (node.callee.type === "Identifier" && ["WebSocket", "XMLHttpRequest", "EventSource"].includes(node.callee.name)) add("network", node, node.callee.name);
          // new Worker(código, { eval: true }): a thread nova executa o texto como JavaScript.
          if (calleeName(node.callee) === "Worker") {
            const opts = node.arguments[1];
            if (opts?.type === "ObjectExpression" && opts.properties.some((pr) => pr.type === "Property" && staticKey(pr.key) === "eval" &&
                pr.value.type === "Literal" && pr.value.value === true)) add("eval", node, "new Worker({ eval: true })");
          }
          break;
        case "AssignmentExpression": {
          // pkg.scripts.postinstall = "node bundle.js": o pacote reescreve o package.json de outro para instalar a si mesmo.
          const l = node.left;
          if (l.type === "MemberExpression" && INSTALL_HOOKS.has(propName(l) ?? "") && l.object.type === "MemberExpression" &&
              propName(l.object) === "scripts") add("install-hook-inject", node, `scripts.${propName(l)} =`);
          break;
        }
        case "VariableDeclarator": // const { env } = process
          if (node.id.type === "ObjectPattern" && node.init?.type === "Identifier" && node.init.name === "process" &&
              node.id.properties.some((pr) => pr.type === "Property" && staticKey(pr.key) === "env"))
            add("env-bulk", node, "const { env } = process");
          break;
        case "MemberExpression": {
          // process.env, e também globalThis.process.env / global.process.env
          const obj = node.object;
          const isProcess = (obj.type === "Identifier" && obj.name === "process") ||
            (obj.type === "MemberExpression" && obj.object.type === "Identifier" && GLOBALS.has(obj.object.name) && propName(obj) === "process");
          const isProcessEnv = isProcess && propName(node) === "env";
          if (!isProcessEnv) break;
          const parent = ancestors[ancestors.length - 2];
          const readKey = (key: string | undefined) => {
            // process.env[nome]: ler uma variável escolhida em tempo de execução é comum (o axios lê HTTP_PROXY e NO_PROXY
            // assim). Só conta como leitura de segredos se o arquivo também cita um nome de segredo ("NPM_TOKEN"…).
            if (key === undefined) add(secretNames ? "env-bulk" : "env-access", node, t("process.env[dinâmico]", "process.env[dynamic]"));
            else if (SECRET_ENV.test(key)) add("env-bulk", node, `process.env.${key}`);
            else if (!SAFE_ENV.has(key)) add("env-access", node, `process.env.${key}`);
          };
          if (parent?.type === "MemberExpression" && parent.object === node) { readKey(propName(parent) ?? undefined); break; }
          // Os usos do apelido são procurados na função que o declara (num bundle, outro `env` em outra função é outra variável).
          const scope = [...ancestors].reverse().find((a) => /^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|Program)$/.test(a.type)) ?? ast;
          const alias = parent?.type === "VariableDeclarator" && parent.init === node && parent.id.type === "Identifier"
            ? envAliasKeys(scope, parent.id.name) : null;
          if (!alias) add("env-bulk", node, t("process.env (objeto inteiro)", "process.env (whole object)"));
          else if (alias.length === 0) add("env-access", node, `const ${(parent as acorn.VariableDeclarator & { id: acorn.Identifier }).id.name} = process.env`);
          else for (const key of new Set(alias)) readKey(key);
          break;
        }
        case "TemplateElement": {
          // `${os.homedir()}/.ssh/id_rsa`: as partes fixas de um template também são caminhos.
          const s = node.value.cooked;
          if (s) checkString(s, node);
          break;
        }
        case "Identifier":
          if (OBFUSCATED_IDENT.test(node.name)) add("obfuscation", node, node.name);
          break;
        case "Literal":
          if (typeof node.value === "string") {
            const s = node.value;
            checkString(s, node);
            if (LONG_ENCODED.test(s)) add("encoded-blob", node, `${s.length} chars`);
            else if (s.length > 300 && entropy(s) > 5.2) add("encoded-blob", node, t(`entropia alta (${s.length} chars)`, `high entropy (${s.length} chars)`));
          }
          break;
      }
    });
  } catch (e) {
    // A árvore saiu, mas é funda demais para percorrer (ex.: a.b().c()… milhares de vezes): vale o texto.
    if (!tooDeep(e)) throw e;
    return [{ rule: "too-deep", file: file.path }, ...textFindings(file)];
  }

  return findings;
}

/**
 * Achados por arquivo já analisado (caminho, modo e hash do conteúdo). A comparação entre versões analisa a anterior
 * e a nova, e quase todos os arquivos são iguais nas duas: cada um é lido pelo parser uma vez só. Cópias, porque
 * quem recebe os achados os altera (`binOnly`).
 */
const analyzed = new Map<string, Finding[]>();
const ANALYZED_MAX = 20_000;

export function analyzeAll(files: SourceFile[]): Finding[] {
  return files.flatMap((file) => {
    const key = `${lang()}\0${file.loose ? 1 : 0}${file.textOnly ? 1 : 0}\0${file.path}\0${createHash("sha256").update(file.content).digest("base64")}`;
    let findings = analyzed.get(key);
    if (!findings) {
      findings = analyzeFile(file);
      if (analyzed.size >= ANALYZED_MAX) analyzed.delete(analyzed.keys().next().value!);
      analyzed.set(key, findings);
    }
    return findings.map((f) => ({ ...f }));
  });
}
