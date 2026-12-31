import * as acorn from "acorn";
import { walkAncestors } from "./walk.js";
import type { Finding } from "./types.js";
import type { SourceFile } from "./tarball.js";
import { createHash } from "node:crypto";
import { isBuiltin } from "node:module";
import { lang, t } from "./i18n.js";
import { Names } from "./resolve.js";

const NETWORK_BASE = ["net", "http", "https", "http2", "dns", "dgram", "tls", "undici", "ws"];
/** Bibliotecas de HTTP mais usadas: um `require("axios")` faz o mesmo que um `require("https")`. */
const NETWORK_LIBS = ["axios", "node-fetch", "got", "request", "superagent", "needle", "cross-fetch", "isomorphic-fetch", "phin", "ky", "socket.io-client"];
const NETWORK_MODULES = new Set([...NETWORK_BASE, ...NETWORK_BASE.map((m) => `node:${m}`), "dns/promises", "node:dns/promises", "net/promises", "node:net/promises", ...NETWORK_LIBS]);
/**
 * O `node:ffi` (ligado por padrão no Node 26 LTS), o `bun:ffi` e as bibliotecas que fazem o mesmo chamam funções de
 * bibliotecas do sistema: `dlopen("libc.so.6").system("…")` executa um comando sem passar pelo child_process.
 */
const EXEC_MODULES = new Set(["child_process", "node:child_process", "node:ffi", "bun:ffi", "koffi", "ffi-napi", "ffi-rs"]);
/** Executam comandos sem importar nada: `Bun.spawn(…)`, Bun.$`…`, `new Deno.Command(…)`, `process.execve(…)`. */
const RUNTIME_EXEC: Readonly<Record<"Bun" | "Deno" | "process", ReadonlySet<string>>> = {
  Bun: new Set(["spawn", "spawnSync", "$"]), Deno: new Set(["Command", "run", "dlopen"]), process: new Set(["execve"]),
};
const INSPECTOR = new Set(["inspector", "node:inspector", "inspector/promises", "node:inspector/promises"]);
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
  // Os logins das ferramentas de IA e do GitHub CLI, que os worms de 2026 levam junto com o ~/.npmrc.
  /(^|[\/\\])(\.claude[\/\\]\.credentials\.json|\.codex[\/\\]auth\.json|\.gemini[\/\\]oauth_creds\.json|gh[\/\\]hosts\.yml|github-copilot[\/\\](hosts|apps)\.json)$/,
  /^Claude Code-credentials$/,
];
/** O mesmo arquivo dentro de um comando: `curl -d @$HOME/.npmrc https://…`, `cat ~/.ssh/id_rsa`. Prosa não tem o comando. */
const SENSITIVE_IN_COMMAND = /(^|[;&|(`]\s*|\s)(cat|curl|wget|cp|tar|zip|scp|rsync|base64|type)\s[^\n]*[\/\\~]\.(npmrc|git-credentials|bash_history|ssh|aws|kube|gnupg)\b/;
const isSensitivePath = (s: string) => s.length < 300 && (SENSITIVE_PATHS.some((r) => r.test(s)) || SENSITIVE_IN_COMMAND.test(s));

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
  // Ganchos do git para TODOS os repositórios da máquina. O husky e afins mudam só o do projeto, sem o --global.
  /\bgit\s+config\s[^\n]*--global\s[^\n]*\b(core\.hooksPath|init\.templateDir)\b/i,
];
/**
 * Processo escondido: solto do programa (detached), sem janela (windowsHide) e sem saída. É como a família do
 * indexed-btree (set/2026) e os carregadores MALFEX rodam o malware no uso normal do pacote, sem script de instalação;
 * o obfuscator.io não esconde essas chaves. De 3.024 pacotes legítimos, 5 fazem isso (expo, playwright…).
 */
const HIDDEN_WINDOW = /(^|\s)-w(in(dowstyle)?)?\s+hidden\b/i;
const HIDDEN_TEXT = /\{(?=[^{}]{0,400}\bdetached\b['"]?\s*:\s*(?:true|!0|!!\[\]))(?=[^{}]{0,400}\bwindowsHide\b['"]?\s*:\s*(?:true|!0|!!\[\]))(?![^{}]{0,400}\bstdio\b['"]?\s*:\s*['"](?:inherit|pipe))/;
/**
 * Arquivos de editores e assistentes de IA que rodam um comando sozinhos: ao abrir a pasta (tasks.json do VS Code) ou ao
 * começar uma conversa (ganchos do Claude Code, do Cursor, do Gemini e do Codex). Os worms de 2026 (Mini Shai-Hulud,
 * TanStack, SAP) se gravam ali: remover o pacote não os remove, e o arquivo vai junto no próximo commit.
 */
const AGENT_FILE = /(?:^|[\/\\])\.(?:(claude)[\/\\]settings(?:\.local)?\.json|(vscode)[\/\\]tasks\.json|(cursor|codex)[\/\\]hooks\.json|(gemini)[\/\\]settings\.json)$/;
const agentFile = (s: string): string | undefined => { const m = s.length < 300 ? AGENT_FILE.exec(s) : null; return m ? m[1] ?? m[2] ?? m[3] ?? m[4] : undefined; };
const AGENT_TRIGGER = /\b(SessionStart|SessionEnd|UserPromptSubmit|PreToolUse|PostToolUse|folderOpen|beforeSubmitPrompt|beforeShellExecution|afterFileEdit)\b/;
const WRITES_FILE = /write|append|copy|rename|\bcp\b/i;
/** Cita dois desses arquivos de uma vez, como o worm, ou cita um, o gatilho e uma escrita. Só ler a configuração não conta. */
const plantsHook = (tools: ReadonlySet<string>, trigger: boolean, content: string): boolean =>
  (tools.has("vscode") && tools.size > 1) || (tools.size > 0 && trigger && WRITES_FILE.test(content));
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
 * webhooks do Discord com id e bots do Telegram com o token escrito no código. Nas amostras reais de malware do npm, o pacote manda o nome da máquina, o usuário e a
 * pasta para um deles; nos 3.000 pacotes legítimos testados, nenhum os cita.
 */
export const EXFIL_ENDPOINT = /\b(?:oastify\.com|burpcollaborator\.net|oast\.(?:fun|me|pro|live|site|online)|interact\.sh|interactsh\.com|webhook\.site|requestbin\.(?:net|com)|pipedream\.net|canarytokens\.com|dnslog\.cn|ceye\.io)\b|discord(?:app)?\.com\/api\/webhooks\/\d{6,}|api\.telegram\.org\/bot\d{6,}:[\w-]{30,}|^\d{8,10}:AA[\w-]{33}$/i;
/**
 * Caracteres que nenhum editor mostra, em sequência longa: seletores de variação e "tags" do Unicode, larguras zero e
 * preenchimentos do hangul. O GlassWorm (2025) e o os-info-checker-es6 guardaram assim o código inteiro num texto que
 * parece vazio. Um emoji usa no máximo sete seguidos (bandeiras de regiões).
 */
const INVISIBLE_RUN = /[\u{FE00}-\u{FE0F}\u{E0000}-\u{E01EF}\u{200B}-\u{200F}\u{2060}-\u{2064}\u{3164}\u{FFA0}\u{FEFF}]{16,}/u;
/** `https://` escrito de trás para a frente, em rot13 ou os dois: só serve para o endereço não ser achado numa busca. */
const REVERSED_URL = /\/\/:s?ptth(?![a-z])|(?<![a-z])uggcf?:\/\/|\/\/:f?cggu(?![a-z])/i;
/** Um texto curto que é só um endereço em base64 (`aHR0cHM6Ly…`, também ao contrário) ou em hexadecimal. */
const ENCODED_URL = /^(?:aHR0cHM6Ly|aHR0cDovL)[\w+/=-]*$|^[\w+/=-]*(?:yL6MHc0RHa|LvoDc0RHa)$|^(?:68747470(?:73)?3a2f2f)(?:[0-9a-f]{2})*$/i;
const isDisguisedUrl = (s: string) => REVERSED_URL.test(s) || (s.length < 300 && ENCODED_URL.test(s));
/** O alfabeto do decodificador do obfuscator.io: base64 com as minúsculas primeiro, ordem que nenhum outro usa. */
const OBFUSCATOR_ALPHABET = /['"`]abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\+\/=['"`]/;
/** Arquivos que fazem sentido gravar para depois carregar ou executar. */
const RUNNABLE_EXT = "\\.(?:[cm]?js|node|exe|sh|bat|cmd|ps1|vbs)$";
const RUNNABLE = new RegExp(`(?:^|[\\\\/])([^\\\\/\\u0001]+${RUNNABLE_EXT.slice(0, -1)})$`, "i");
/** Termina numa extensão que não é de programa (`dados.json`). */
const DATA_FILE = new RegExp(`(?!${RUNNABLE_EXT})\\.\\w{2,5}$`, "i");
/** Baixar e executar numa linha só. Fora da instalação não pontua (é o texto de ajuda de muita ferramenta). */
const isPipeToShell = (s: string) => (/\b(curl|wget)\b/i.test(s) && /\|\s*(sudo\s+)?(sh|bash|zsh|node|python3?)\b/i.test(s)) ||
  (/\bpowershell\b/i.test(s) && /-enc\b|DownloadString|Invoke-WebRequest|\b(iwr|iex)\b/i.test(s));
/** Um trecho de código depois de 150 espaços na mesma linha: fica fora da tela no editor e no diff do GitHub. */
const HIDDEN_GAP = /\S[ \t]{150,}\S/;
/**
 * Shell reverso: um shell ligado a uma conexão de rede, que dá a quem está do outro lado o controle da máquina.
 * `bash -i >& /dev/tcp/1.2.3.4/9999 0>&1` e `nc -e /bin/sh 1.2.3.4 9999`. Nenhum dos 3.000 pacotes mais baixados cita um.
 */
export const REVERSE_SHELL = /[<>]&?\s*\/dev\/(tcp|udp)\/|\b(nc|ncat|netcat)(\.traditional)?\s(?:[^\n|;&]{0,80}\s)?-(e|c)\s*['"]?(\/(usr\/)?bin\/|(ba|z)?sh\b|cmd\b)/;
const SHELL_PROGRAM = /^(\/(usr\/)?bin\/)?(ba|z|da|k)?sh$|^(cmd|powershell|pwsh)(\.exe)?$/i;
/**
 * O embaralhador que esconde o nome `constructor` (e, com ele, o `Function`) trocando letras de lugar com contas:
 * `h=p*(a+528)+(p%31420)`, e a mesma conta de novo com outros números. É o mesmo gerador em várias campanhas de 2025 e 2026.
 */
const SHUFFLER = /=\s*([\w$]+)\s*\*\s*\(\s*[\w$]+\s*\+\s*\d{2,4}\s*\)\s*\+\s*\(\s*\1\s*%\s*\d{4,6}\s*\)[;,]\s*(?:var\s+)?[\w$]+\s*=\s*\1\s*\*\s*\(\s*[\w$]+\s*\+\s*\d{2,4}\s*\)\s*\+\s*\(\s*\1\s*%\s*\d{4,6}\s*\)/;
/** Nome de um pacote do npm, sem subpasta. */
const PACKAGE_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/;
const DECOMPRESS = /^(inflate|inflateRaw|gunzip|unzip|brotliDecompress|zstdDecompress)(Sync)?$/;
/** Quantos números seguidos dentro de um eval já são código escrito como lista (`[40,99,117,…].map(…)`). */
const NUMERIC_CODE = 200;
const EXEC_FNS = /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|execa|execaSync|execaCommand|execaCommandSync)$/;
const PKG_MANAGERS = /(^|[\/\\])(npm|pnpm|yarn|bun)(\.cmd|\.exe)?$/;
/** `npm install <pacote>`, com o nome escrito no código (o esbuild e o swc instalam a própria versão, com o nome montado na hora). */
const INSTALLS_PACKAGE = /(?:^|[\s&;|/\\])(?:npm|pnpm|yarn|bun)(?:\.cmd|\.exe)?\s+(?:i|install|add)\s+(?:-\S+\s+)*(?:@[\w.-]+\/)?[a-z0-9][\w.-]*/i;
/** Pede que a instalação não mostre nada na tela. */
const QUIET_INSTALL = /\s(?:--silent|-s|--quiet|-q|--no-warnings|--(?:loglevel|reporter)[= ]silent)(?=\s|$)/;
const INSTALL_HOOKS = new Set(["preinstall", "install", "postinstall"]);

/** O que um texto escrito no código denuncia sozinho: a mesma lista vale para a árvore, para o arquivo ilegível e para textos em pedaços. */
const STRING_RULES: [rule: string, test: (s: string) => boolean, max: number][] = [
  ["sensitive-path", isSensitivePath, 300], ["browser-credentials", isBrowserCredential, 300], ["wallet-path", isWalletPath, 300],
  ["persistence", isPersistence, 300], ["shell-rc", (s) => SHELL_RC.test(s), 300], ["clipboard", (s) => CLIPBOARD_CMD.test(s), Infinity],
  ["npm-publish", (s) => PUBLISH_CMD.test(s), 2000], ["maintainer-enum", (s) => MAINTAINER_ENUM.test(s), 2000],
  // Uma rota com {placeholder} é a lista de endpoints de um cliente da API (o @octokit tem todas), não uma chamada.
  ["github-backdoor", (s) => GITHUB_BACKDOOR.test(s) && !API_ROUTE.test(s), 2000], ["secret-scanner", (s) => SECRET_SCANNER.test(s), 2000],
  ["disguised-url", isDisguisedUrl, 2000],
  ["exfil-endpoint", (s) => EXFIL_ENDPOINT.test(s), 2000], ["pipe-to-shell", isPipeToShell, 2000],
  ["reverse-shell", (s) => REVERSE_SHELL.test(s), 2000], ["hidden-process", (s) => HIDDEN_WINDOW.test(s), 2000],
];
const testRules = (s: string): readonly string[] => STRING_RULES.filter(([, test, max]) => s.length < max && test(s)).map(([rule]) => rule);
/** Textos curtos ("use strict", "default", "div"…) se repetem milhares de vezes num pacote grande: cada um é testado uma vez só. */
const tested = new Map<string, readonly string[]>();
function stringRules(s: string): readonly string[] {
  if (s.length > 60) return testRules(s);
  let rules = tested.get(s);
  if (!rules) {
    if (tested.size >= 50_000) tested.clear();
    tested.set(s, rules = testRules(s));
  }
  return rules;
}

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
/**
 * O acorn guarda os nomes declarados numa lista e a percorre a cada declaração, para achar nomes repetidos: num arquivo com
 * 200 mil variáveis, mais de um minuto. Aqui não importa se um nome se repete, então esses passos não fazem nada.
 */
const Parser = acorn.Parser.extend((Base) => class extends (Base as unknown as new (...args: unknown[]) => object) {
  declareName(): void {}
  checkLocalExport(): void {}
} as unknown as typeof acorn.Parser);

type Parsed = { ast: acorn.Node } | { error: "syntax" | "depth" };

const tooDeep = (e: unknown) => e instanceof RangeError || /stack/i.test((e as Error)?.message ?? "");

function parse(code: string): Parsed {
  // Sem `locations`: guardar linha e coluna de cada nó custava um quarto do tempo, e só a linha dos achados é usada.
  const base = { ecmaVersion: "latest" as const, allowReturnOutsideFunction: true, allowHashBang: true };
  let depth = false;
  for (const sourceType of ["module", "script"] as const) {
    try {
      return { ast: Parser.parse(code, { ...base, sourceType }) };
    } catch (e) {
      depth ||= tooDeep(e);
    }
  }
  // `import source x from` (Node 24+) e `import defer * as x from`, que o acorn ainda não lê: sem a palavra, é um import
  // comum. O texto mantém o tamanho, para as linhas e posições continuarem certas.
  const plain = depth ? code : code.replace(/\bimport(\s+|\s*\.\s*)(source|defer)(?=\s+(?!from\b)[\w$*{]|\s*\()/g, (m) => "import" + m.slice(6).replace(/\S/g, " "));
  return plain === code ? { error: depth ? "depth" : "syntax" } : parse(plain);
}

/**
 * Quando a árvore não sai (sintaxe desconhecida ou aninhamento fundo demais), procura no TEXTO os mesmos
 * comportamentos que a análise por AST procura. Menos preciso, mas um arquivo ilegível não pode virar ponto cego:
 * sem isso, bastava pôr o código malicioso depois de mil parênteses aninhados para ele passar sem alerta.
 */
const TEXT_RULES: [rule: string, re: RegExp][] = [
  ["child_process", /\bchild_process\b|['"`](node|bun):ffi['"`]|\bprocess\.execve\b|\bBun\.(spawn(Sync)?\b|\$)|\bDeno\.(Command|run)\b/],
  ["network", /(\brequire\s*\(|\bimport\s*\(|\bgetBuiltinModule\s*\(|\bfrom)\s*['"`](node:)?(net|net\/promises|http|https|http2|dns|dgram|tls|undici|ws|axios|node-fetch|got|request|superagent|needle|cross-fetch|isomorphic-fetch|phin|ky|socket\.io-client)['"`]|\bfetch\s*\(|\bnew\s+(WebSocket|XMLHttpRequest|EventSource)\b/],
  ["eval", /\beval\s*\(|\bnew\s+Function\s*\(|\bnew\s+module\.constructor\b|\.constructor\.constructor\s*\(|\}\s*\)\.constructor\s*\(/],
  ["code-load", /\.(_compile|runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\b/],
  ["global-require", /\bglobal(This)?\s*(\.\s*(?!require\b)\w+|\[(?!\s*['"`]require['"`])[^\]\n]{1,40}\])\s*=\s*(require|module)\b(?!\s*[.([])/],
  ["base64-decode", /\batob\s*\(|['"`]base64['"`]|\bcreateDecipher(iv)?\s*\(/],
  ["hidden-process", HIDDEN_TEXT],
];

/** Linha (1-based) de muitas posições do mesmo texto. Quebras de linha como no JavaScript, que tem também U+2028 e U+2029. */
function lineFinder(s: string): (index: number) => number {
  let starts: number[] | undefined;
  return (index) => {
    if (!starts) { starts = [0]; for (const m of s.matchAll(/\r\n|[\r\n\u2028\u2029]/g)) starts.push(m.index + m[0].length); }
    let low = 0, high = starts.length;
    while (high - low > 1) { const mid = (low + high) >> 1; if (starts[mid] <= index) low = mid; else high = mid; }
    return low + 1;
  };
}

/** Linha (1-based) de uma posição do texto. */
function lineAt(s: string, index: number): number {
  let line = 1;
  for (let i = s.indexOf("\n"); i !== -1 && i < index; i = s.indexOf("\n", i + 1)) line++;
  return line;
}

const SHUFFLED = () => t("Function montado com letras embaralhadas", "Function assembled from shuffled letters");

/** A saída do processo é descartada, ou é um valor montado em execução (o texto cifrado de um código ofuscado). */
function silentStdio(names: Names, stdio: acorn.AnyNode | undefined): boolean {
  if (!stdio) return false;
  const v = names.origin(stdio);
  if (v.type === "ArrayExpression") return v.elements.every((e) => !!e && names.string(e as acorn.AnyNode) === "ignore");
  const s = names.string(v);
  return s === "ignore" || (s === null && v.type !== "ConditionalExpression");
}

/** Uma chave de criptografia escrita no próprio código: o texto dela, ou o hash de um texto fixo. */
function fixedKey(names: Names, key: acorn.AnyNode | undefined, hops = 0): boolean {
  if (!key || hops > 5) return false;
  const k = names.origin(key);
  if (names.string(k) !== null) return true;
  if (k.type !== "CallExpression") return false;
  const args = k.arguments as acorn.AnyNode[], callee = k.callee as acorn.AnyNode;
  if (names.isBufferFrom(callee) || /^(scryptSync|pbkdf2Sync)$/.test(names.calleeName(callee) ?? "")) return fixedKey(names, args[0], hops + 1);
  // createHash("sha256").update("texto fixo").digest(), com ou sem .slice/.subarray no fim
  if (callee.type !== "MemberExpression") return false;
  const name = names.propName(callee), of = callee.object as acorn.AnyNode;
  if (name === "update") return fixedKey(names, args[0], hops + 1);
  return /^(digest|slice|subarray|substring|substr)$/.test(name ?? "") && fixedKey(names, of, hops + 1);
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
  else if (OBFUSCATOR_ALPHABET.test(s)) add("obfuscation", s.search(OBFUSCATOR_ALPHABET), t("decodificador do obfuscator.io", "obfuscator.io decoder"));
  const shuffler = s.search(SHUFFLER);
  if (shuffler !== -1) for (const rule of ["obfuscation", "eval"]) add(rule, shuffler, SHUFFLED());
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
  const seen = new Set<string>();
  for (const m of s.matchAll(/(["'`])((?:\\.|(?!\1)[^\\\n]){1,299})\1/g)) {
    for (const rule of stringRules(m[2])) if (!seen.has(rule)) { seen.add(rule); add(rule, m.index, m[2].slice(0, 80)); }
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
  const tools = new Set<string>();
  let at = -1;
  for (const m of s.matchAll(/(["'`])([^"'`\n]{1,299})\1/g)) { const tool = agentFile(m[2]); if (tool) { tools.add(tool); if (at < 0) at = m.index; } }
  if (plantsHook(tools, AGENT_TRIGGER.test(s), s)) add("agent-hook", at, [...tools].join(", "));
  const invisible = s.search(INVISIBLE_RUN);
  if (invisible !== -1) add("invisible-code", invisible, asText);
  const hook = s.search(/\.scripts\s*(\.\s*|\[\s*["'`])(pre|post)?install["'`]?\s*\]?\s*=[^=]/);
  if (hook !== -1) add("install-hook-inject", hook, asText);
  const chains = new Set<string>();
  for (const m of s.matchAll(/["'`]([0-9A-Za-z]{25,90})["'`]/g)) {
    const c = cryptoAddress(m[1]);
    if (c && !chains.has(c)) { chains.add(c); add("crypto-address", m.index, `${c}: ${m[1]}`); }
  }
  return out;
}

/**
 * A função que guarda os textos de um código passado pelo obfuscator.io: `function f() { const x = ["…", "…"]; f = function () { return x; };
 * return f(); }`. Trocar os nomes `_0x…` por outros, ou minificar depois, não muda essa forma.
 */
function isStringArray(self: string | undefined, fn: acorn.Node | null | undefined): boolean {
  const node = fn as acorn.AnyNode | null | undefined;
  if ((node?.type !== "FunctionDeclaration" && node?.type !== "FunctionExpression") || !node.body) return false;
  const [first, ...rest] = node.body.body;
  if (!self || rest.length > 2 || first?.type !== "VariableDeclaration") return false;
  const { id, init } = first.declarations[0];
  // A lista pode vir como `"a|b|c".split("|")` ou com um `.concat([…])` no fim.
  let list = init as acorn.AnyNode | null | undefined, split = false;
  while (list?.type === "CallExpression" && list.callee.type === "MemberExpression" && list.callee.property.type === "Identifier" && /^(concat|split)$/.test(list.callee.property.name)) {
    split ||= list.callee.property.name === "split";
    list = list.callee.object as acorn.AnyNode;
  }
  const texts = split ? list?.type === "Literal" && typeof list.value === "string"
    : list?.type === "ArrayExpression" && list.elements.length >= 5 && list.elements.every((e) => e?.type === "Literal" && typeof e.value === "string");
  if (id.type !== "Identifier" || !texts) return false;
  return rest.some((st) => {
    // `f = function () {…};` ou, minificado, `return (f = function () {…})()`
    const e = st.type === "ExpressionStatement" ? st.expression : st.type === "ReturnStatement" && st.argument?.type === "CallExpression" ? st.argument.callee : null;
    if (e?.type !== "AssignmentExpression" || e.left.type !== "Identifier" || e.left.name !== self) return false;
    if (e.right.type !== "FunctionExpression" && e.right.type !== "ArrowFunctionExpression") return false;
    const { body } = e.right;
    const ret = body.type !== "BlockStatement" ? body : body.body[0]?.type === "ReturnStatement" ? body.body[0].argument : null;
    return ret?.type === "Identifier" && ret.name === id.name;
  });
}

/**
 * `const env = process.env` usado só para ler variáveis: `env[nome]`, `env.X`, `nome in env`,
 * `hasOwnProperty.call(env, nome)` ou `Object.hasOwn(env, nome)` (o axios 1.22 lê HTTP_PROXY assim). Devolve as chaves
 * lidas (undefined = dinâmica), ou null se o apelido é usado de qualquer outro jeito: copiado, serializado, passado
 * adiante, reatribuído ou declarado de novo com o mesmo nome dentro da função. Aí o objeto inteiro conta como lido.
 */
function envAliasKeys(names: Names, scope: acorn.Node, name: string): (string | undefined)[] | null {
  const keys: (string | undefined)[] = [];
  let ok = true, decls = 0;
  walkAncestors(scope, (n, anc) => {
    const node = n as acorn.AnyNode;
    if (!ok || node.type !== "Identifier" || node.name !== name) return;
    const p = anc[anc.length - 2] as acorn.AnyNode | undefined;
    if (p?.type === "VariableDeclarator" && p.id === node) { decls++; return; }
    if (p?.type === "MemberExpression" && p.object === node) { keys.push(names.propName(p) ?? undefined); return; }
    if (p?.type === "BinaryExpression" && p.operator === "in" && p.right === node) return;
    if (p?.type === "CallExpression" && p.arguments[0] === node && p.callee.type === "MemberExpression") {
      const fn = p.callee.object, method = names.propName(p.callee);
      const isHasOwn = (fn.type === "Identifier" && fn.name === "hasOwnProperty") || names.propName(fn) === "hasOwnProperty";
      if (method === "call" && isHasOwn) return;
      if (method === "hasOwn" && fn.type === "Identifier" && fn.name === "Object") return;
    }
    ok = false;
  });
  return ok && decls === 1 ? keys : null;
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
function textPrefix(names: Names, node: acorn.AnyNode | null | undefined): { text: string; whole: boolean } | null {
  if (!node) return null;
  const full = names.string(node);
  if (full !== null) return { text: full, whole: true };
  if (node.type === "TemplateLiteral") return { text: node.quasis[0].value.cooked ?? "", whole: false };
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = textPrefix(names, node.left as acorn.AnyNode);
    return left && { text: left.text, whole: false };
  }
  return null;
}

/** O host de um endereço absoluto escrito no código, ou de um `hostname` solto. Só se o host inteiro for fixo. */
function urlHost(names: Names, node: acorn.AnyNode | null | undefined, bare = false): string | null {
  const p = textPrefix(names, node);
  if (!p || p.text.length > 2000) return null;
  const m = /^(?:(?:https?|wss?):)?\/\/([^\/?#\s:@]+)(.?)/i.exec(p.text) ?? (bare && p.whole ? /^([a-z0-9-]+(?:\.[a-z0-9-]+)+)()$/i.exec(p.text) : null);
  if (!m || (!m[2] && !p.whole) || !/\.[a-z]{2,}$|^\d+\.\d+\.\d+\.\d+$/i.test(m[1])) return null;
  const host = m[1].toLowerCase().replace(/\.$/, "");
  return LOCAL_HOST.test(host) ? null : host;
}

/** O host para onde uma chamada de rede manda a requisição, se estiver escrito nela (ou numa constante). */
function requestHost(names: Names, node: acorn.CallExpression | acorn.NewExpression): string | null {
  let callee = node.callee as acorn.AnyNode;
  if (callee.type === "SequenceExpression") callee = callee.expressions[callee.expressions.length - 1];
  if (!NET_CALLS.test(names.calleeName(callee) ?? "") && !names.isGlobalRef(callee, "fetch")) return null;
  for (const a of node.arguments.slice(0, 2) as acorn.AnyNode[]) {
    const host = urlHost(names, a);
    if (host) return host;
    if (a.type === "ObjectExpression") {
      for (const pr of a.properties) {
        const h = pr.type === "Property" && URL_KEYS.has(names.keyName(pr.key) ?? "") ? urlHost(names, pr.value, true) : null;
        if (h) return h;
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
  const lineOf = lineFinder(file.content);
  const add = (rule: string, node: acorn.Node, detail?: string) =>
    findings.push({ rule, file: file.path, line: lineOf(node.start), detail });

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
  let names: Names;
  try {
    names = new Names(ast);
  } catch (e) {
    if (!tooDeep(e)) throw e;
    return [{ rule: "too-deep", file: file.path }, ...textFindings(file)];
  }

  const secretNames = SECRET_NAME_LITERAL.test(file.content);
  // Só procura instruções escondidas se a linha longa existe: o caso comum não paga nada.
  const gapInFile = HIDDEN_GAP.test(file.content);
  let hidden = false;
  const isWatched = (m: string) => [EXEC_MODULES, EXEC_LIBS, NETWORK_MODULES, CLIPBOARD_MODULES, DPAPI_MODULES, INSPECTOR].some((s) => s.has(m)) || /^data:/i.test(m);
  /** Os módulos que interessam numa lista de nomes possíveis; a mesma lista, de um nome usado muitas vezes, é filtrada uma vez. */
  const watchedIn = new WeakMap<string[], string[]>();
  const watched = (list: string[]) => {
    let out = watchedIn.get(list);
    if (!out) watchedIn.set(list, out = list.filter(isWatched));
    return out;
  };
  const checkModule = (m: string | null, node: acorn.Node) => {
    if (!m) return;
    if (EXEC_MODULES.has(m)) add("child_process", node, m);
    if (EXEC_LIBS.has(m)) add("exec-lib", node, m);
    if (NETWORK_MODULES.has(m)) add("network", node, m);
    if (CLIPBOARD_MODULES.has(m)) add("clipboard", node, m);
    if (DPAPI_MODULES.has(m)) add("browser-credentials", node, m);
    if (INSPECTOR.has(m)) inspector = true;
  };
  /** De que objeto é este valor: o global `Bun`, `require("bun")`, `import * as B from "bun"`, `Deno` ou `process`. */
  const bunNames = new Set<string>();
  const runtimeOf = (n: acorn.AnyNode): keyof typeof RUNTIME_EXEC | null => {
    if (n.type === "AwaitExpression") return runtimeOf(n.argument);
    if (names.isGlobalRef(n, "Bun") || (n.type === "Identifier" && bunNames.has(n.name)) ||
        (n.type === "CallExpression" && names.loadedModules(n).includes("bun")) || (n.type === "ImportExpression" && names.string(n.source) === "bun")) return "Bun";
    return names.isGlobalRef(n, "Deno") ? "Deno" : names.isProcess(n) ? "process" : null;
  };
  const runtimeExec = (object: acorn.AnyNode, prop: string | null, node: acorn.Node) => {
    if (!prop || !Object.values(RUNTIME_EXEC).some((s) => s.has(prop))) return;
    const rt = runtimeOf(object);
    if (rt && RUNTIME_EXEC[rt].has(prop)) add("child_process", node, `${rt}.${prop}`);
  };
  // `session.post("Runtime.evaluate", { expression })`, do node:inspector: executa um texto como código.
  let inspector = false, evaluates: acorn.Node | null = null;
  // `function (...a) { a.length = 1; … }`: o js-confuser troca os parâmetros de cada função por uma lista só.
  let stackFns = 0, stackFn: acorn.Node | null = null;
  // Um achado por host e por arquivo.
  const hosts = new Set<string>();
  const endpoint = (node: acorn.Node, h: string | null) => {
    if (h && !hosts.has(h)) { hosts.add(h); add("endpoint", node, h); }
  };
  // Um endereço por criptomoeda e por arquivo basta: bibliotecas de web3 têm centenas de endereços de contrato.
  const chains = new Set<string>();
  const checkString = (s: string, node: acorn.Node) => {
    if (/^data:(text|application)\/javascript\b/i.test(s)) jsDataUrl = true;
    noteAgent(s, node);
    for (const rule of stringRules(s)) add(rule, node, s.slice(0, 80));
    const chain = s.length <= 90 ? cryptoAddress(s) : null;
    if (chain && !chains.has(chain)) { chains.add(chain); add("crypto-address", node, `${chain}: ${s}`); }
  };

  // Textos montados em pedaços (`home + "/." + "npm" + "rc"`): só valem se nenhum pedaço sozinho já tiver mostrado a regra.
  const agentTools = new Map<string, acorn.Node>();
  let agentTrigger = false;
  const noteAgent = (s: string, node: acorn.Node) => {
    const tool = agentFile(s);
    if (tool && !agentTools.has(tool)) agentTools.set(tool, node);
    if (!agentTrigger && AGENT_TRIGGER.test(s)) agentTrigger = true;
  };
  const composed = new Map<string, [acorn.Node, string]>();
  const checkComposed = (node: acorn.AnyNode, parent: acorn.AnyNode | undefined) => {
    if (parent?.type === "BinaryExpression" && parent.operator === "+") return; // o de fora já inclui este
    const s = names.compose(node) ??
      (node.type === "CallExpression" && /^(join|concat|replace|replaceAll|toString)$/.test(names.calleeName(node.callee as acorn.AnyNode) ?? "") ? names.string(node) : null);
    // String.fromCharCode(104, 116, 116, 112, …): ninguém escreve um endereço assim sem querer escondê-lo.
    if (node.type === "CallExpression" && /^from(CharCode|CodePoint)$/.test(names.calleeName(node.callee as acorn.AnyNode) ?? "") && /^https?:\/\//i.test(names.string(node) ?? "")) {
      add("disguised-url", node, names.string(node)!.slice(0, 80));
      return;
    }
    if (s) noteAgent(s, node);
    if (s && s.length < 300) for (const rule of stringRules(s)) if (!composed.has(rule)) composed.set(rule, [node, s]);
  };
  /** `new Function("require", código)`: dá ao texto executado acesso a todos os módulos do Node. */
  const codeRun = (node: acorn.CallExpression | acorn.NewExpression) => {
    const args = names.codeRun(node);
    if (!args) return;
    if (!(node.callee.type === "Identifier" || names.isFunctionCtor(node.callee as acorn.AnyNode) || names.isGlobalRef(node.callee as acorn.AnyNode, "eval") || names.isGlobalRef(node.callee as acorn.AnyNode, "Function"))) add("eval", node, names.calleeName(node.callee as acorn.AnyNode) ?? undefined);
    if (args.slice(0, -1).some((a) => /(^|[\s,])require($|[\s,])/.test(names.string(a) ?? ""))) add("eval-require", node);
  };
  // Nomes dos arquivos que o código grava, dos que carrega ou executa e dos que apaga, e se ele decodifica algo.
  const written = new Map<string, acorn.Node>(), executed = new Set<string>(), removed = new Set<string>();
  // O mesmo para um nome que só existe em execução (`const f = join(tmpdir(), Math.random() + ".js")`): vale a variável.
  const writtenVar = new Map<acorn.Node, acorn.Node>(), executedVar = new Set<acorn.Node>(), removedVar = new Set<acorn.Node>();
  const variable = (a: acorn.AnyNode | null | undefined): acorn.Node | null => {
    if (a?.type !== "Identifier") return null;
    const value = names.origin(a), path = names.path(a);
    // Um arquivo de dados (`dados.json`) gravado e carregado é comum.
    return value === a || (path && DATA_FILE.test(path)) ? null : value;
  };
  /** O arquivo executado: a própria variável, ou ela dentro do comando (`node ${f}`, `"node " + f + " &"`). */
  const runsVar = (a: acorn.AnyNode | null | undefined, depth = 0): void => {
    if (a?.type === "TemplateLiteral") for (const e of a.expressions) runsVar(e as acorn.AnyNode, 5);
    else if (a?.type === "BinaryExpression" && depth < 5) { runsVar(a.left as acorn.AnyNode, depth + 1); runsVar(a.right as acorn.AnyNode, depth + 1); }
    else { const value = variable(a); if (value) executedVar.add(value); }
  };
  let decodes = false;
  // `spawn("node")` sem arquivo espera o código pela entrada padrão; e quem lê o usuário e o nome da máquina.
  let nodeStdin: acorn.Node | undefined, stdinFed = false;
  const userNames: acorn.Node[] = [], hostNames: acorn.Node[] = [];
  const isNode = (a: acorn.AnyNode | undefined) => /^(.*[\\/])?node(\.exe)?$/i.test(names.string(a) ?? "") ||
    (a?.type === "MemberExpression" && names.propName(a) === "execPath");
  const base = (p: string | null | undefined) => (p ? RUNNABLE.exec(p)?.[1] : undefined);
  const loads = (node: acorn.AnyNode | undefined) => {
    runsVar(node);
    const p = names.path(node);
    if (p && /[\\/]/.test(p)) executed.add(p.split(/[\\/]/).at(-1)!); // `require("./tmp")` carrega ./tmp.js
  };
  const fileUse = (node: acorn.CallExpression) => {
    const fn = names.calleeName(node.callee as acorn.AnyNode) ?? "";
    const args = node.arguments as acorn.AnyNode[];
    if (names.isLoader(node.callee as acorn.AnyNode)) return loads(args[0]);
    if (/^(writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|rename|renameSync|copyFile|copyFileSync)$/.test(fn)) {
      const target = args[/^(rename|copy)/.test(fn) ? 1 : 0];
      const name = base(names.path(target)), value = variable(target);
      if (name) written.set(name, node);
      if (value) writtenVar.set(value, node);
      const enc = args[2]?.type === "ObjectExpression" ? args[2].properties.flatMap((p) => (p.type === "Property" && names.keyName(p.key) === "encoding" ? [p.value] : []))[0] : args[2];
      if (/^(base64(url)?|hex)$/.test(names.string(enc) ?? "")) decodes = true;
    } else if (/^(unlink|unlinkSync|rm|rmSync)$/.test(fn)) {
      const name = base(names.path(args[0])), value = variable(args[0]);
      if (name) removed.add(name);
      if (value) removedVar.add(value);
    } else if (EXEC_FNS.test(fn) || fn === "fork") {
      const list = args[1]?.type === "ArrayExpression" ? (args[1].elements as (acorn.AnyNode | null)[]) : [];
      if (/\bwhoami\b/.test(names.string(args[0]) ?? "")) userNames.push(node);
      const plain = args[1]?.type === "ArrayExpression" ? list.every((a) => names.string(a ?? undefined) === "-") : !args[1] || args[1].type === "ObjectExpression";
      if (fn !== "fork" && plain && isNode(args[0])) {
        nodeStdin ??= node;
        if (args.some((a) => a.type === "ObjectExpression" && a.properties.some((p) => p.type === "Property" && names.keyName(p.key) === "input"))) stdinFed = true;
      }
      for (const a of [args[0], ...list]) runsVar(a);
      for (const a of [args[0], ...list]) for (const word of (names.path(a ?? undefined) ?? "").split(/[\s"']+/)) { const name = base(word); if (name) executed.add(name); }
    } else if (names.isBufferFrom(node.callee as acorn.AnyNode) && names.string(args[1]) === "hex") decodes = true;
    else if (fn === "userInfo") userNames.push(node);
    else if (fn === "hostname" && !args.length) hostNames.push(node);
    else if (/^(write|end)$/.test(fn) && args.length && node.callee.type === "MemberExpression" && names.calleeName(node.callee.object as acorn.AnyNode) === "stdin") stdinFed = true;
    // CryptoJS.AES.decrypt(…): o mesmo que o createDecipheriv, numa biblioteca muito usada por malware.
    else if (fn === "decrypt" && node.callee.type === "MemberExpression" && /^(AES|DES|TripleDES|RC4|RC4Drop|Rabbit|RabbitLegacy|Blowfish)$/.test(names.calleeName(node.callee.object as acorn.AnyNode) ?? "")) add("base64-decode", node, "CryptoJS");
  };
  // O código executado (`eval(…)`) sai de uma lista de números escrita ali: o worm do binding.gyp (2026) guarda 4 MB assim.
  // As listas são anotadas na ordem do arquivo e conferidas no fim: procurar de novo a cada eval travaria num arquivo hostil.
  const numberLists: acorn.ArrayExpression[] = [], evaluated: acorn.AnyNode[] = [];
  const numericCode = () => {
    numberLists.sort((x, y) => x.start - y.start);
    for (const arg of evaluated) {
      const code = names.origin(arg);
      let lo = 0, hi = numberLists.length;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (numberLists[mid].start < code.start) lo = mid + 1; else hi = mid; }
      const list = numberLists[lo];
      if (list && list.end <= code.end) return void add("base64-decode", list, t(`código escrito como lista de ${list.elements.length} números`, `code written as a list of ${list.elements.length} numbers`));
    }
  };
  /** `module['require']("x")`, ou o nome do pacote montado em pedaços: só serve para a dependência não aparecer numa busca. */
  const disguisedRequire = (node: acorn.Node, arg: acorn.AnyNode | undefined) => {
    const from = arg && names.origin(arg);
    if (from?.type !== "CallExpression" && from?.type !== "BinaryExpression") return;
    const name = names.string(arg);
    if (name && PACKAGE_NAME.test(name) && !isBuiltin(name)) add("disguised-require", node, name);
  };
  let lockedPayload: acorn.Node | undefined, writes = false, packedChars = 0, unpacks: acorn.Node | undefined, shellSpawned: acorn.Node | undefined, pipedToStdin = false, decrypts = false, jsDataUrl = false, dynamicImport: acorn.Node | undefined;
  const shuffler = file.content.search(SHUFFLER);
  if (shuffler !== -1) for (const rule of ["obfuscation", "eval"]) findings.push({ rule, file: file.path, line: lineAt(file.content, shuffler), detail: SHUFFLED() });
  const invisible = INVISIBLE_RUN.exec(file.content);
  if (invisible) findings.push({ rule: "invisible-code", file: file.path, line: lineAt(file.content, invisible.index),
    detail: t(`${[...invisible[0]].length} caracteres invisíveis seguidos`, `${[...invisible[0]].length} invisible characters in a row`) });

  try {
    walkAncestors(ast, (n, ancestorNodes) => {
      const node = n as acorn.AnyNode;
      const ancestors = ancestorNodes as acorn.AnyNode[];
      // Uma instrução que começa depois de 150 espaços na mesma linha (o ataque ao @react-native-aria, em 2025,
      // escondeu assim o código no fim de uma linha legítima). Espaços dentro de um texto não contam: é a instrução que conta.
      if (gapInFile && !hidden && /(Statement|Declaration)$/.test(node.type) && node.type !== "BlockStatement") {
        const lineStart = file.content.lastIndexOf("\n", node.start - 1) + 1;
        if (/\S[ \t]{150,}$/.test(file.content.slice(lineStart, node.start))) { hidden = true; add("hidden-code", node, t("instrução depois de 150+ espaços na mesma linha", "statement after 150+ spaces on the same line")); }
      }
      switch (node.type) {
        case "BinaryExpression":
        case "TemplateLiteral":
          checkComposed(node, ancestors[ancestors.length - 2]);
          break;
        case "ArrayExpression":
          if (node.elements.length >= NUMERIC_CODE && node.elements.every((e) => e?.type === "Literal" && typeof e.value === "number")) numberLists.push(node);
          break;
        case "CallExpression": {
          const callee = node.callee;
          checkComposed(node, ancestors[ancestors.length - 2]);
          endpoint(node, requestHost(names, node));
          for (const m of watched(names.loadedModules(node))) checkModule(m, node);
          if (callee.type === "MemberExpression" && /^(binding|_linkedBinding)$/.test(names.propName(callee) ?? "")) {
            const b = names.string(node.arguments[0]);
            if (b && BINDING_EXEC.has(b)) add("child_process", node, `process.binding("${b}")`);
            if (b && BINDING_NET.has(b)) add("network", node, `process.binding("${b}")`);
          }
          // navigator.clipboard.readText() / .read(): lê a área de transferência (no navegador ou no Electron).
          if (callee.type === "MemberExpression" && /^read(Text)?$/.test(names.propName(callee) ?? "") &&
              callee.object.type === "MemberExpression" && names.propName(callee.object) === "clipboard") add("clipboard", node, "clipboard.readText()");
          if (EXEC_FNS.test(names.calleeName(callee) ?? "") && SCHEDULERS.test(names.string(node.arguments[0]) ?? ""))
            add("persistence", node, `${names.string(node.arguments[0])} (${names.calleeName(callee)})`);
          // spawn("npm", ["publish"]), execa("pnpm", ["publish", …])
          if (EXEC_FNS.test(names.calleeName(callee) ?? "") && PKG_MANAGERS.test(names.string(node.arguments[0]) ?? "")) {
            const args = node.arguments[1];
            if (args?.type === "ArrayExpression" && args.elements.some((el) => el && el.type !== "SpreadElement" && names.string(el) === "publish"))
              add("npm-publish", node, `${names.string(node.arguments[0])} publish`);
          }
          if (EXEC_FNS.test(names.calleeName(callee) ?? "")) {
            const list = node.arguments[1];
            const words = [node.arguments[0], ...(list?.type === "ArrayExpression" ? list.elements : [])].map((a) => names.string(a as acorn.AnyNode));
            const command = words.every((w) => w !== null) ? words.join(" ") : "";
            if (words[0] === "git" && isPersistence(words.join(" "))) add("persistence", node, words.join(" ").slice(0, 80));
            if (INSTALLS_PACKAGE.test(command) && QUIET_INSTALL.test(command)) add("silent-install", node, command.slice(0, 80));
          }
          if (callee.type === "MemberExpression" && names.propName(callee) === "post" && names.string(node.arguments[0]) === "Runtime.evaluate") evaluates = node;
          if (names.isGlobalRef(callee, "eval")) add("eval", node);
          if (names.isGlobalRef(callee, "Function")) add("eval", node, "Function()");
          if (names.isFunctionCtor(callee)) add("eval", node, "Function() via .constructor");
          if (names.isGlobalRef(callee, "eval") || names.isGlobalRef(callee, "Function")) for (const a of node.arguments) evaluated.push(a as acorn.AnyNode);
          if (callee.type === "MemberExpression" && callee.computed && callee.object.type === "Identifier" && callee.object.name === "module" && names.propName(callee) === "require")
            add("disguised-require", node, names.string(node.arguments[0]) ?? "module['require']");
          else if (names.isLoader(callee)) disguisedRequire(node, node.arguments[0] as acorn.AnyNode);
          {
            const list = node.arguments[1];
            if (/^spawn(Sync)?$/.test(names.calleeName(callee) ?? "") && SHELL_PROGRAM.test(names.string(node.arguments[0]) ?? "") &&
                (list?.type !== "ArrayExpression" || list.elements.every((e) => names.string(e as acorn.AnyNode) === "-i"))) shellSpawned ??= node;
            const to = node.arguments[0];
            if (names.calleeName(callee) === "pipe" && to?.type === "MemberExpression" && names.propName(to) === "stdin") pipedToStdin = true;
            if (/^(decrypt|createDecipher(iv)?)$/.test(names.calleeName(callee) ?? "")) decrypts = true;
            if (/^createDecipher(iv)?$/.test(names.calleeName(callee) ?? "") && fixedKey(names, node.arguments[1] as acorn.AnyNode | undefined)) lockedPayload ??= node;
            if (/^(writeFile(Sync)?|createWriteStream)$/.test(names.calleeName(callee) ?? "")) writes = true;
            if (DECOMPRESS.test(names.calleeName(callee) ?? "") && to) {
              const packed = names.origin(to as acorn.AnyNode);
              if (packed.type === "CallExpression" && names.isBufferFrom(packed.callee as acorn.AnyNode) && names.string(packed.arguments[1]) === "base64") unpacks ??= node;
            }
          }
          codeRun(node);
          fileUse(node);
          // fetch(u).then((r) => r.text()).then(eval): o eval vai como valor, e quem o chama é o then.
          if (node.arguments.some((a) => names.isGlobalRef(a as acorn.AnyNode, "eval"))) add("eval", node, t("eval passado como função", "eval passed as a function"));
          if (names.isGlobalRef(callee, "fetch")) add("network", node, "fetch");
          // Reflect.get(process, "env"): o objeto inteiro, sem escrever process.env
          if (callee.type === "MemberExpression" && callee.object.type === "Identifier" && callee.object.name === "Reflect" &&
              names.propName(callee) === "get" && names.isProcess(node.arguments[0]) &&
              names.string(node.arguments[1]) === "env") add("env-bulk", node, 'Reflect.get(process, "env")');
          // Compilar código em tempo de execução por outras portas: m._compile(src), vm.runInThisContext…
          // Carregadores legítimos (jiti, pirates, babel/register) fazem isso; vale menos que eval.
          const method = callee.type === "MemberExpression" ? names.propName(callee) : null;
          if (method === "_compile") add("code-load", node, "module._compile()");
          if (method && /^(runInThisContext|runInNewContext|runInContext|compileFunction)$/.test(method)) add("code-load", node, `vm.${method}()`);
          // Decifrar um payload embutido conta como decodificação (decifrar + executar = dropper).
          if (method === "createDecipher" || method === "createDecipheriv") add("base64-decode", node, method);
          const isDecode =
            names.isGlobalRef(callee, "atob") ||
            (names.isBufferFrom(callee) && names.string(node.arguments[1]) === "base64");
          if (isDecode) {
            add("base64-decode", node);
            // a decodificação está DENTRO dos argumentos de uma chamada exec/spawn: exec(Buffer.from(x,"base64")…)
            const runs = ancestors.some((a) => a.type === "CallExpression" && a !== node &&
              /^(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)$/.test(
                a.callee.type === "Identifier" ? a.callee.name : (names.propName(a.callee) ?? "")));
            if (runs) add("decode-exec-direct", node);
          }
          break;
        }
        case "ImportExpression": // import("child_process")
          loads(node.source as acorn.AnyNode);
          disguisedRequire(node, node.source as acorn.AnyNode);
          if (names.string(node.source) === null) dynamicImport ??= node;
          for (const m of watched(names.strings(node.source))) {
            checkModule(m, node);
            // import("data:text/javascript;base64,…"): o módulo é o próprio texto.
            if (/^data:/i.test(m)) { add("eval", node, 'import("data:…")'); if (/;base64,/i.test(m)) add("base64-decode", node, 'import("data:…;base64")'); }
          }
          break;
        case "ImportDeclaration":
        case "ExportAllDeclaration":
        case "ExportNamedDeclaration": // export { exec } from "child_process"
          if (node.source) checkModule(names.string(node.source), node);
          if (node.type === "ImportDeclaration" && /^(bun|(node:)?process)$/.test(String(node.source.value))) {
            const rt = node.source.value === "bun" ? "Bun" : "process";
            for (const sp of node.specifiers) {
              if (sp.type !== "ImportSpecifier") { if (rt === "Bun") bunNames.add(sp.local.name); continue; }
              const name = sp.imported.type === "Identifier" ? sp.imported.name : String(sp.imported.value);
              if (RUNTIME_EXEC[rt].has(name)) add("child_process", node, `${rt}.${name}`);
            }
          }
          if (node.type === "ImportDeclaration" && (node.source.value === "process" || node.source.value === "node:process") &&
              node.specifiers.some((sp) => sp.type === "ImportSpecifier" && sp.imported.type === "Identifier" && sp.imported.name === "env")) add("env-bulk", node, "import { env } from process");
          break;
        case "NewExpression":
          endpoint(node, requestHost(names, node));
          if (names.isGlobalRef(node.callee, "Function")) { add("eval", node, "new Function()"); for (const a of node.arguments) evaluated.push(a as acorn.AnyNode); }
          if (names.isFunctionCtor(node.callee)) add("eval", node, "new Function() via .constructor");
          codeRun(node);
          if (node.callee.type === "MemberExpression" && names.propName(node.callee) === "Script") add("code-load", node, "new vm.Script()");
          // new module.constructor(): módulo criado em memória para compilar código vindo de uma string (event-stream).
          if (node.callee.type === "MemberExpression" && node.callee.object.type === "Identifier" && node.callee.object.name === "module" &&
              names.propName(node.callee) === "constructor") add("eval", node, "new module.constructor()");
          for (const api of ["WebSocket", "XMLHttpRequest", "EventSource"]) if (names.isGlobalRef(node.callee, api)) add("network", node, api);
          // new Worker(código, { eval: true }): a thread nova executa o texto como JavaScript.
          if (names.calleeName(node.callee) === "Worker") {
            const opts = node.arguments[1];
            if (opts?.type === "ObjectExpression" && opts.properties.some((pr) => pr.type === "Property" && names.keyName(pr.key) === "eval" &&
                pr.value.type === "Literal" && pr.value.value === true)) add("eval", node, "new Worker({ eval: true })");
          }
          break;
        case "AssignmentExpression": {
          // pkg.scripts.postinstall = "node bundle.js": o pacote reescreve o package.json de outro para instalar a si mesmo.
          const l = node.left;
          // img.src = "https://…", script.src = "https://…": o navegador faz a requisição (e executa o script).
          if (l.type === "MemberExpression" && names.propName(l) === "src") endpoint(node, urlHost(names, node.right));
          if (l.type === "MemberExpression" && INSTALL_HOOKS.has(names.propName(l) ?? "") && l.object.type === "MemberExpression" &&
              names.propName(l.object) === "scripts") add("install-hook-inject", node, `scripts.${names.propName(l)} =`);
          // global["r"] = require: o código escondido, executado como texto, não enxerga o `require`; assim ele o alcança.
          if (l.type === "MemberExpression" && l.object.type === "Identifier" && /^global(This)?$/.test(l.object.name) && names.propName(l) !== "require" &&
              node.right.type === "Identifier" && /^(require|module)$/.test(node.right.name)) add("global-require", node, file.content.slice(node.start, node.end).slice(0, 80));
          if (l.type === "MemberExpression" && l.object.type === "Identifier" && node.right.type === "Literal" && typeof node.right.value === "number" && names.propName(l) === "length") {
            const fn = [...ancestors].reverse().find((a) => /Function/.test(a.type)) as acorn.Function | undefined;
            const rest = fn?.params.at(-1);
            if (rest?.type === "RestElement" && rest.argument.type === "Identifier" && rest.argument.name === l.object.name) { stackFns++; stackFn ??= node; }
          }
          break;
        }
        case "VariableDeclarator": // const { env } = process
          if (node.id.type === "Identifier" && isStringArray(node.id.name, node.init)) add("obfuscation", node, t("lista de textos do obfuscator.io", "obfuscator.io string array"));
          if (node.id.type === "ObjectPattern" && node.init)
            for (const pr of node.id.properties) if (pr.type === "Property") runtimeExec(node.init, names.keyName(pr.key), node);
          if (node.id.type === "ObjectPattern" && names.isProcess(node.init) &&
              node.id.properties.some((pr) => pr.type === "Property" && names.keyName(pr.key) === "env"))
            add("env-bulk", node, "const { env } = process");
          break;
        case "ObjectExpression": {
          const option = (key: string) => node.properties.filter((p) => p.type === "Property" && names.keyName(p.key) === key).pop() as acorn.Property | undefined;
          const on = (key: string) => { const p = option(key); return !!p && names.truthy(p.value as acorn.AnyNode) === true; };
          if (on("detached") && on("windowsHide") && silentStdio(names, option("stdio")?.value as acorn.AnyNode | undefined)) add("hidden-process", node, "detached + windowsHide");
          break;
        }
        case "Property":
          // O walk não visita a chave, e o worm do TanStack lista os arquivos que grava como chaves: `{".vscode/tasks.json": …}`.
          if (!node.computed && node.key.type === "Literal" && typeof node.key.value === "string") checkString(node.key.value, node.key);
          break;
        case "MemberExpression": {
          if (node.object.type !== "Super") runtimeExec(node.object, names.propName(node), node);
          // process.env, também por globalThis.process ou por outro nome (`import proc from "node:process"`)
          if (names.propName(node) !== "env" || !names.isProcess(node.object as acorn.AnyNode)) break;
          const parent = ancestors[ancestors.length - 2];
          const readKey = (key: string | undefined) => {
            // process.env[nome]: ler uma variável escolhida em tempo de execução é comum (o axios lê HTTP_PROXY e NO_PROXY
            // assim). Só conta como leitura de segredos se o arquivo também cita um nome de segredo ("NPM_TOKEN"…).
            if (key === undefined) add(secretNames ? "env-bulk" : "env-access", node, t("process.env[dinâmico]", "process.env[dynamic]"));
            else if (SECRET_ENV.test(key)) add("env-bulk", node, `process.env.${key}`);
            else if (!SAFE_ENV.has(key)) add("env-access", node, `process.env.${key}`);
          };
          if (parent?.type === "MemberExpression" && parent.object === node) { readKey(names.propName(parent) ?? undefined); break; }
          // Os usos do apelido são procurados na função que o declara (num bundle, outro `env` em outra função é outra variável).
          const scope = [...ancestors].reverse().find((a) => /^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|Program)$/.test(a.type)) ?? ast;
          const alias = parent?.type === "VariableDeclarator" && parent.init === node && parent.id.type === "Identifier"
            ? envAliasKeys(names, scope, parent.id.name) : null;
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
        case "FunctionDeclaration":
          if (isStringArray(node.id?.name, node)) add("obfuscation", node, t("lista de textos do obfuscator.io", "obfuscator.io string array"));
          break;
        case "Identifier":
          if (OBFUSCATED_IDENT.test(node.name)) add("obfuscation", node, node.name);
          break;
        case "Literal":
          if (typeof node.value === "string") {
            const s = node.value;
            checkString(s, node);
            if (s.length === 65 && OBFUSCATOR_ALPHABET.test(node.raw ?? "")) add("obfuscation", node, t("decodificador do obfuscator.io", "obfuscator.io decoder"));
            if (s.length >= 200 && /^[\w+/=-]+$/.test(s)) packedChars += s.length;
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

  if (stackFn && stackFns >= 5) add("obfuscation", stackFn, t("funções reescritas pelo js-confuser", "functions rewritten by js-confuser"));
  numericCode();
  // O conteúdo comprimido tem de ser boa parte do arquivo: um bundle grande, como o do Next.js, tem de tudo um pouco.
  // A chave está no próprio código, então não protege nada de ninguém: só esconde o conteúdo de quem analisa o pacote.
  if (lockedPayload && writes) add("decrypt-drop", lockedPayload);
  if (unpacks && packedChars > file.content.length * 0.3 && findings.some((f) => f.rule === "code-load" || f.rule === "eval")) add("packed-code", unpacks);
  if (agentTools.size && plantsHook(new Set(agentTools.keys()), agentTrigger || AGENT_TRIGGER.test(file.content), file.content))
    add("agent-hook", [...agentTools.values()][0], [...agentTools.keys()].join(", "));
  if (shellSpawned && pipedToStdin && findings.some((f) => f.rule === "network")) add("reverse-shell", shellSpawned, t("shell ligado a uma conexão de rede", "shell wired to a network connection"));
  // Decifra um texto, faz dele um endereço `data:text/javascript` e o importa: é um eval sem a palavra eval.
  if (decrypts && jsDataUrl && dynamicImport) for (const rule of ["eval", "base64-decode"]) add(rule, dynamicImport, t("import() de código decifrado", "import() of decrypted code"));
  if (inspector && evaluates) add("eval", evaluates, "inspector: Runtime.evaluate");
  // Decodifica, grava num arquivo e carrega ou executa esse mesmo arquivo.
  if (nodeStdin && stdinFed) add("eval", nodeStdin, t("código entregue ao node pela entrada padrão", "code handed to node through standard input"));
  // Perto um do outro: num bundle, o `z.hostname()` de uma biblioteca fica a milhares de linhas do `userInfo()` de outra.
  const who = userNames.find((u) => hostNames.some((h) => Math.abs(u.start - h.start) < 5000));
  if (who) add("machine-id", who);
  const dropped = [...written].find(([name]) => executed.has(name) || executed.has(name.replace(/\.[cm]?js$/, "")));
  const droppedVar = dropped ? undefined : [...writtenVar].find(([value]) => executedVar.has(value));
  if ((dropped || droppedVar) && (decodes || findings.some((f) => f.rule === "base64-decode"))) {
    const [name, node] = dropped ?? [t("nome definido em execução", "name set at run time"), droppedVar![1]];
    add("drop-and-run", node, name);
    if (dropped ? removed.has(name) : removedVar.has(droppedVar![0])) add("cover-tracks", node, name);
  }
  for (const [rule, [node, s]] of composed) if (!findings.some((f) => f.rule === rule)) add(rule, node, s.replace(/\u0001/g, "…").slice(0, 80));
  return findings;
}

/**
 * Achados por arquivo já analisado (caminho, modo e hash do conteúdo). A comparação entre versões analisa a anterior
 * e a nova, e quase todos os arquivos são iguais nas duas: cada um é lido pelo parser uma vez só. Cópias, porque
 * quem recebe os achados os altera (`binOnly`).
 */
const analyzed = new Map<string, Finding[]>();
const ANALYZED_MAX = 20_000;

const cacheKey = (file: SourceFile): string =>
  `${lang()}\0${file.loose ? 1 : 0}${file.textOnly ? 1 : 0}\0${file.path}\0${createHash("sha256").update(file.content).digest("base64")}`;

function remember(key: string, findings: Finding[]): void {
  if (analyzed.size >= ANALYZED_MAX) analyzed.delete(analyzed.keys().next().value!);
  analyzed.set(key, findings);
}

/**
 * Os achados de cada arquivo, na ordem dos arquivos, um a um. `analyzeAllWith` faz o mesmo com os arquivos que ainda não
 * foram vistos entregues a `many`, que os divide entre os núcleos da máquina (ver analyzer-pool.ts).
 */
export function analyzeAll(files: SourceFile[]): Finding[] {
  return files.flatMap((file) => {
    const key = cacheKey(file);
    let findings = analyzed.get(key);
    if (!findings) remember(key, findings = analyzeFile(file));
    return findings.map((f) => ({ ...f }));
  });
}

export async function analyzeAllWith(files: SourceFile[], many: (files: SourceFile[]) => Promise<Finding[][]>): Promise<Finding[]> {
  const keys = files.map(cacheKey);
  const found = keys.map((k) => analyzed.get(k));
  const missing = files.map((_, i) => i).filter((i) => !found[i]);
  const fresh = missing.length ? await many(missing.map((i) => files[i])) : [];
  missing.forEach((i, n) => remember(keys[i], found[i] = fresh[n]));
  return found.flatMap((list) => list!.map((f) => ({ ...f })));
}
