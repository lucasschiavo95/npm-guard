import type { RemoteDep } from "./remote-deps.js";
import { INSTALL_SCRIPTS, levelOf, type Finding, type Report, type Signal } from "./types.js";
import { versionsByDate, type Packument, type VersionMeta } from "./registry.js";
import { findLookalike } from "./typosquat.js";
import { analyzeFile, EXFIL_ENDPOINT, REVERSE_SHELL } from "./analyzer.js";
import { mirrorTarball } from "./lockfile.js";
import { t } from "./i18n.js";

const DAY = 86_400_000;

/**
 * Todos os sinais num lugar só: quanto cada um vale e o motivo mostrado (português e inglês).
 * Para mudar um peso, é aqui; a lógica de `buildReport` só decide QUANDO cada sinal entra.
 */
const SIGNALS = {
  // --- Metadados ---
  "new-package": { points: 15, reason: (days: number) => t(`Pacote criado há ${days} dias`, `Package created ${days} days ago`) },
  typosquat: { points: 30, reason: (like: string) => t(`Nome parecido com "${like}" (possível typosquatting)`, `Name close to "${like}" (possible typosquatting)`) },
  "low-downloads": { points: 10, reason: (n: number) => t(`Poucos downloads semanais (${n})`, `Few weekly downloads (${n})`) },
  "no-repo": { points: 10, reason: () => t("Sem repositório declarado", "No repository declared") },
  "install-script": { points: 25, reason: (keys: string) => t(`Script de instalação: ${keys}`, `Install script: ${keys}`) },
  "install-script-dangerous": {
    points: 20,
    reason: (body: string) => t(`Script de instalação baixa/executa comandos ou pacotes: "${body}"`, `Install script downloads/runs commands or packages: "${body}"`),
  },
  "new-install-script": {
    points: 30,
    reason: (version: string) => t(`Versão ${version} passou a ter script de instalação, o que a anterior não tinha`,
      `Version ${version} added an install script, which the previous one did not have`),
  },
  "provenance-lost": {
    points: 30,
    reason: (version: string, prev: string) => t(`Versão ${version} saiu sem o selo de provenance que a ${prev} tinha (publicada fora do CI?)`,
      `Version ${version} was published without the provenance badge ${prev} had (published outside CI?)`),
  },
  "new-publisher": {
    points: 15,
    reason: (who: string) => t(`Publicada por "${who}", que nunca tinha publicado este pacote`, `Published by "${who}", who had never published this package`),
  },
  "recent-release": {
    points: 20,
    reason: (age: string) => t(`Versão publicada há ${age}: versões maliciosas costumam ser removidas do npm em horas ou poucos dias`,
      `Version published ${age} ago: malicious versions are usually removed from npm within hours or a few days`),
  },
  "release-quarantine": {
    points: 50,
    reason: (age: string, days: number) => t(`Versão publicada há ${age}, menos que a quarentena de ${days} dia(s) (min-age): espere ou revise e aprove`,
      `Version published ${age} ago, less than the ${days}-day quarantine (min-age): wait or review and approve`),
  },
  "new-endpoint": {
    points: 40,
    reason: (version: string, host: string, more: number) => t(
      `Versão ${version} passou a mandar requisições para ${host}${more ? ` (e mais ${more})` : ""}, um domínio que a anterior não chamava`,
      `Version ${version} started sending requests to ${host}${more ? ` (and ${more} more)` : ""}, a domain the previous one did not call`),
  },
  "new-bin-behavior": {
    points: 10,
    reason: (version: string, r: string) => t(`Versão ${version} passou a usar "${r}", mas só no executável de linha de comando (bin), que o código importado pelo projeto não carrega`,
      `Version ${version} started using "${r}", but only in the command-line executable (bin), which the code the project imports does not load`),
  },
  "new-test-behavior": {
    points: 5,
    reason: (version: string, r: string) => t(`Versão ${version} passou a usar "${r}", mas só em testes, exemplos ou benchmarks publicados com o pacote, que nada do pacote carrega`,
      `Version ${version} started using "${r}", but only in tests, examples or benchmarks shipped with the package, which nothing in the package loads`),
  },
  "removed-package": {
    points: 25,
    reason: () => t("O npm removeu o pacote original (quase sempre por malware) e deixou um marcador vazio com este nome: confira se o nome está certo",
      "npm removed the original package (almost always for malware) and left an empty placeholder under this name: check that the name is right"),
  },
  deprecated: { points: 5, reason: () => t("Versão marcada como deprecated", "Version marked as deprecated") },
  "known-malware": {
    points: 100,
    reason: (ids: string) => t(`Versão marcada como maliciosa na base de malware conhecido do OSV (${ids}): não instale`,
      `Version flagged as malicious in OSV's known-malware database (${ids}): do not install`),
  },
  "integrity-mismatch": { points: 50, reason: () => t("Hash do tarball NÃO confere com o registry", "Tarball hash does NOT match the registry") },
  "lock-mismatch": {
    points: 50,
    reason: () => t("Integridade no lockfile difere da publicada no registry (lockfile adulterado?)",
      "Lockfile integrity differs from the one published in the registry (tampered lockfile?)"),
  },
  "lock-url-mismatch": {
    points: 50,
    reason: (url: string) => t(`O lockfile manda baixar outro tarball (${url}), não o publicado para esta versão (lockfile adulterado?)`,
      `The lockfile downloads a different tarball (${url}), not the one published for this version (tampered lockfile?)`),
  },

  // --- Análise estática ---
  child_process: { points: 20, reason: () => t("Executa comandos no sistema (child_process ou equivalente)", "Runs system commands (child_process or equivalent)") },
  network: { points: 10, reason: () => t("Usa módulos de rede (http/net/dns…)", "Uses network modules (http/net/dns…)") },
  eval: {
    points: 15,
    reason: (n: number) => t(`Executa código dinâmico (eval/new Function) em ${n} ponto(s)`, `Runs dynamic code (eval/new Function) in ${n} place(s)`),
  },
  "code-load": { points: 10, reason: () => t("Compila e executa código em tempo de execução (vm / module._compile)", "Compiles and runs code at runtime (vm / module._compile)") },
  "sensitive-path": { points: 25, reason: () => t("Referencia arquivos sensíveis (.ssh, .npmrc, .aws…)", "References sensitive files (.ssh, .npmrc, .aws…)") },
  "browser-credentials": {
    points: 30,
    reason: () => t("Lê senhas, cookies ou cartões salvos no navegador, ou a chave que os decifra (Login Data, logins.json, Keychain, DPAPI…)",
      "Reads passwords, cookies or cards saved in the browser, or the key that decrypts them (Login Data, logins.json, Keychain, DPAPI…)"),
  },
  "wallet-path": {
    points: 30,
    reason: () => t("Referencia dados de carteiras de criptomoedas (extensões de navegador, Exodus, Electrum, keystore…)",
      "References cryptocurrency wallet data (browser extensions, Exodus, Electrum, keystore…)"),
  },
  persistence: {
    points: 25,
    reason: () => t("Mexe com inicialização do sistema (cron, LaunchAgents, systemd, chave Run…): pode se instalar para rodar de novo",
      "Touches system startup (cron, LaunchAgents, systemd, Run key…): may install itself to run again"),
  },
  "clipboard-hijack": {
    points: 35,
    reason: () => t("Lê a área de transferência e tem endereço de carteira embutido no mesmo arquivo (troca de endereço de pagamento?)",
      "Reads the clipboard and has a hardcoded wallet address in the same file (payment address swap?)"),
  },
  "wallet-addresses": {
    points: 25,
    reason: (chains: string) => t(`Endereços de carteira de várias criptomoedas no mesmo arquivo (${chains})`,
      `Wallet addresses for several cryptocurrencies in the same file (${chains})`),
  },
  "worm-publish": {
    points: 50,
    reason: () => t("Publica pacotes no npm e, no mesmo arquivo, descobre os pacotes do dono do token ou injeta script de instalação (malware que se espalha, como o Shai-Hulud)",
      "Publishes npm packages and, in the same file, looks up the token owner's packages or injects an install script (self-spreading malware, like Shai-Hulud)"),
  },
  "github-backdoor": {
    points: 40,
    reason: () => t("Registra a máquina como runner do GitHub Actions ou cria workflow que despeja todos os segredos (toJSON de secrets)",
      "Registers the machine as a GitHub Actions runner or creates a workflow that dumps every secret (toJSON of secrets)"),
  },
  "secret-scanner": {
    points: 25,
    reason: () => t("Usa ferramenta que vasculha o disco atrás de segredos (TruffleHog, Gitleaks) e rede no mesmo arquivo",
      "Uses a tool that searches the disk for secrets (TruffleHog, Gitleaks) and the network in the same file"),
  },
  "exfil-endpoint": {
    points: 40,
    reason: () => t("Cita um serviço de coleta de dados (oastify, Burp Collaborator, interactsh, Webhook Site, pipedream, webhook do Discord, bot do Telegram…)",
      "References a data collection service (oastify, Burp Collaborator, interactsh, Webhook Site, pipedream, Discord webhook, Telegram bot…)"),
  },
  "hidden-code": {
    points: 40,
    reason: () => t("Código escondido depois de 150+ espaços na mesma linha (fica fora da tela no editor e no diff)",
      "Code hidden after 150+ spaces on the same line (off screen in the editor and in the diff)"),
  },
  "invisible-code": {
    points: 40,
    reason: () => t("Sequência longa de caracteres invisíveis (Unicode), que esconde código num texto que parece vazio (GlassWorm)",
      "Long run of invisible Unicode characters, which hides code inside text that looks empty (GlassWorm)"),
  },
  "bin-shadow": {
    points: 30,
    reason: (cmds: string) => t(`Instala um executável com o nome de um comando do sistema (${cmds}): dentro dos scripts do projeto, ele roda no lugar do verdadeiro`,
      `Installs an executable named after a system command (${cmds}): inside the project's scripts, it runs instead of the real one`),
  },
  "url-dependency": {
    points: 40,
    reason: (deps: string) => t(`Manda instalar uma dependência de um site, fora do npm: ${deps}. O código de lá pode mudar a qualquer momento e não foi analisado`,
      `Installs a dependency from a website, outside npm: ${deps}. That code can change at any time and was not analyzed`),
  },
  "git-dependency": {
    points: 15,
    reason: (deps: string) => t(`Manda instalar uma dependência direto de um repositório git, fora do npm: ${deps}. O código de lá não foi analisado`,
      `Installs a dependency straight from a git repository, outside npm: ${deps}. That code was not analyzed`),
  },
  "disguised-url": {
    points: 40,
    reason: () => t("Endereço disfarçado (de trás para a frente, em rot13, base64…), para não aparecer numa busca por https://",
      "Disguised address (backwards, in rot13, base64…), so a search for https:// does not find it"),
  },
  "drop-and-run": {
    points: 40,
    reason: () => t("Decodifica um conteúdo embutido, grava num arquivo e executa esse arquivo", "Decodes embedded content, writes it to a file and runs that file"),
  },
  "packed-code": {
    points: 40,
    reason: () => t("Descomprime um programa embutido em base64 no próprio arquivo e o executa", "Decompresses a program embedded in the file as base64 and runs it"),
  },
  "hidden-process": {
    points: 25,
    reason: () => t("Inicia um processo escondido em segundo plano: sem janela, sem saída, e que continua rodando depois que o programa termina",
      "Starts a hidden background process: no window, no output, and it keeps running after the program ends"),
  },
  "decrypt-drop": {
    points: 40,
    reason: () => t("Decifra um conteúdo com uma chave escrita no próprio código e grava o resultado em disco",
      "Decrypts content with a key written in the code itself and saves the result to disk"),
  },
  "disguised-binary": {
    points: 40,
    reason: (files: string) => t(`Programa executável com nome de arquivo de dados: ${files}`, `Executable program named like a data file: ${files}`),
  },
  "machine-id": {
    points: 25,
    reason: () => t("Lê o nome do usuário e o da máquina no mesmo arquivo que usa a rede (identifica quem instalou)",
      "Reads the user name and the machine name in the same file that uses the network (identifies who installed it)"),
  },
  "cover-tracks": {
    points: 20,
    reason: () => t("Apaga o arquivo que decodificou e executou, para não deixar rastro", "Deletes the file it decoded and ran, leaving no trace"),
  },
  "eval-require": {
    points: 25,
    reason: () => t("Executa texto como código dando a ele o `require` (acesso a arquivos, rede e comandos)",
      "Runs text as code and hands it `require` (access to files, network and commands)"),
  },
  "global-require": {
    points: 40,
    reason: () => t("Entrega o `require` ao escopo global com outro nome, para um código escondido poder usar arquivos, rede e comandos",
      "Hands `require` to the global scope under another name, so hidden code can use files, network and commands"),
  },
  "silent-install": {
    points: 30,
    reason: () => t("Instala outro pacote enquanto roda, sem mostrar nada na tela (esse pacote não aparece nas dependências)",
      "Installs another package while running, showing nothing on screen (that package is not listed in the dependencies)"),
  },
  "reverse-shell": {
    points: 50,
    reason: () => t("Abre um shell reverso: liga um terminal desta máquina a uma conexão de rede e entrega o controle a quem está do outro lado",
      "Opens a reverse shell: wires a terminal on this machine to a network connection and hands control to whoever is on the other end"),
  },
  "agent-hook": {
    points: 30,
    reason: (tools: string) => t(`Grava um gatilho num editor ou assistente de IA (${tools}): um comando que roda sozinho quando o projeto é aberto, mesmo depois de remover o pacote`,
      `Plants a trigger in an editor or AI assistant (${tools}): a command that runs by itself when the project is opened, even after the package is removed`),
  },
  "disguised-require": {
    points: 30,
    reason: () => t("Carrega outro pacote com o nome ou o `require` disfarçado, para a dependência não aparecer numa busca",
      "Loads another package with its name or the `require` disguised, so the dependency does not show up in a search"),
  },
  "manifest-payload": {
    points: 40,
    reason: (field: string) => t(`Guarda um programa em base64 no campo "${field}" do package.json`, `Stores a base64-encoded program in the "${field}" field of package.json`),
  },
  "install-inline-exec": {
    points: 20,
    reason: () => t("O script de instalação é um programa escrito na própria linha (node -e) que executa comandos",
      "The install script is a program written inline (node -e) that runs commands"),
  },
  "install-silenced": {
    points: 10,
    reason: () => t("O script de instalação esconde tudo o que mostraria na tela (> /dev/null 2>&1)", "The install script hides everything it would print (> /dev/null 2>&1)"),
  },
  "git-optional": {
    points: 25,
    reason: () => t("A dependência do git é opcional: se algo falhar, a instalação não avisa. Foi assim que o worm de maio de 2026 (TanStack, @antv) rodou o próprio código",
      "The git dependency is optional: if something fails, the install says nothing. This is how the May 2026 worm (TanStack, @antv) ran its code"),
  },
  obfuscation: { points: 25, reason: () => t("Código ofuscado (obfuscator.io, js-confuser e parecidos)", "Obfuscated code (obfuscator.io, js-confuser and similar)") },
  "encoded-blob": {
    points: 10,
    reason: () => t("Contém blobs codificados longos (comum em tabelas de dados embutidas)", "Contains long encoded blobs (common in embedded data tables)"),
  },
  "too-deep": {
    points: 10,
    reason: () => t("Arquivo aninhado demais para a análise por AST: verificado só como texto", "File nested too deeply for AST analysis: checked as text only"),
  },
  "opaque-install-file": {
    points: 25,
    reason: () => t("O script de instalação executa um arquivo que não é JavaScript legível", "The install script runs a file that is not readable JavaScript"),
  },
  "install-file-dangerous": {
    points: 30,
    reason: () => t("O script de instalação executa um arquivo que baixa, decodifica ou executa comandos",
      "The install script runs a file that downloads, decodes or runs commands"),
  },
  "skipped-file": {
    points: 20,
    reason: (n: number, changed: number) =>
      t(`${n} arquivo(s) JS grande(s) demais para a análise completa (verificado só como texto até 50 MB)`, `${n} JS file(s) too large for full analysis (checked as text only up to 50 MB)`) +
      (changed ? t(`; ${changed} mudou desde a versão anterior`, `; ${changed} changed since the previous version`) : ""),
  },
  "env-exfil": {
    points: 25,
    reason: () => t("Lê process.env inteiro ou variáveis de segredo e usa rede no mesmo arquivo (possível exfiltração)",
      "Reads all of process.env or secret variables and uses the network in the same file (possible exfiltration)"),
  },
  "decode-exec": { points: 20, reason: () => t("Decodifica um conteúdo (base64, cifra ou lista de números) e executa código no mesmo arquivo", "Decodes content (base64, cipher or list of numbers) and runs code in the same file") },
  "decode-spawn": { points: 10, reason: () => t("Decodifica base64 e usa child_process no mesmo arquivo", "Decodes base64 and uses child_process in the same file") },
} as const;

/** O domínio registrável de um host: api.x.com e x.com são o mesmo; em x.com.br e x.co.uk conta mais um nível. */
export function baseDomain(host: string): string {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
  const p = host.split(".");
  const sld = p.length > 2 && p[p.length - 1].length === 2 && /^(co|com|net|org|gov|edu|ac|or|ne|go)$/.test(p[p.length - 2]);
  return p.slice(sld ? -3 : -2).join(".");
}

/** Comportamentos cujo surgimento numa versão nova vira o sinal `new-<regra>`. */
const NEW_BEHAVIOR = ["child_process", "network", "sensitive-path", "browser-credentials", "wallet-path", "persistence", "shell-rc", "npm-publish", "obfuscation", "agent-hook"] as const;
const NEW_BEHAVIOR_POINTS = 30;
/**
 * Comportamentos que, quando surgem só no executável de linha de comando (`bin`) de um pacote que também é
 * biblioteca, valem menos: o código que o projeto importa não os carrega (o `dotenv run` do dotenv 18).
 * O alerta continua no relatório, mas sozinho não chega a ALTO.
 */
const BIN_AWARE: readonly string[] = ["child_process", "network"];
/** O que a versão anterior fazia por uma biblioteca: trocar o `execa` pelo `child_process` não é comportamento novo. */
const VIA_LIBRARY: Readonly<Partial<Record<string, string>>> = { child_process: "exec-lib" };
const newBehaviorReason = (version: string, r: string) =>
  t(`Versão ${version} passou a usar "${r}", o que a anterior não fazia`, `Version ${version} started using "${r}", which the previous one did not`);

type SignalId = keyof typeof SIGNALS;
/** Todos os sinais e os comportamentos que viram `new-<regra>` (a documentação em docs/ALERTAS.md cobre todos). */
export const SIGNAL_IDS: readonly string[] = Object.keys(SIGNALS);
export const NEW_BEHAVIOR_IDS: readonly string[] = NEW_BEHAVIOR.map((r) => `new-${r}`);
type ReasonArgs<K extends SignalId> = Parameters<(typeof SIGNALS)[K]["reason"]>;

/** Pontos de um sinal (para a documentação e os testes). */
export const signalPoints = (id: string): number | undefined =>
  id.startsWith("new-") && (NEW_BEHAVIOR as readonly string[]).includes(id.slice(4)) ? NEW_BEHAVIOR_POINTS : SIGNALS[id as SignalId]?.points;

/** Divergência de integridade: o que foi baixado não é o que foi publicado. A allowlist não silencia. */
const TAMPER: readonly SignalId[] = ["integrity-mismatch", "lock-mismatch", "lock-url-mismatch"];
export const TAMPER_SIGNALS: ReadonlySet<string> = new Set(TAMPER);
/** Sinais que a allowlist não silencia: o pacote baixado não é o publicado, ou o publicado é malware confirmado. */
export const UNALLOWABLE: ReadonlySet<string> = new Set([...TAMPER, "known-malware"]);

/**
 * Sinais que o `baseline` nunca aceita automaticamente: pedem revisão humana. Versão recém-publicada e versão
 * que perdeu o provenance também: o baseline aceita o presente, e é justamente aí que um ataque recente estaria.
 */
const NEVER: readonly SignalId[] = [...TAMPER, "known-malware", "typosquat", "removed-package", "install-script-dangerous", "install-file-dangerous", "opaque-install-file", "bin-shadow", "invisible-code", "disguised-url", "disguised-binary", "drop-and-run", "global-require", "silent-install", "reverse-shell", "disguised-require", "agent-hook", "packed-code", "decrypt-drop", "manifest-payload", "install-inline-exec", "git-optional",
  "provenance-lost", "recent-release", "release-quarantine"];
export const NEVER_BASELINE: readonly string[] = NEVER;

/** Um comando do sistema dentro de um `node -e` no script de instalação. */
const INLINE_EXEC = /child_process|\bexec(File)?(Sync)?\s*\(|\bspawn(Sync)?\s*\(/;
const SILENCED = />\s*(\/dev\/null|nul)\s+2>\s*(&1|\/dev\/null|nul)|&>\s*\/dev\/null/i;

export interface ScoreInput {
  packument: Packument;
  version: string;
  meta: VersionMeta;
  weeklyDownloads: number | null;
  findings: Finding[];
  filesScanned: number;
  integrityOk: boolean | null;
  prevFindings?: Finding[]; // para o diff entre versões
  prevMeta?: { scripts?: Record<string, string>; remoteDeps?: RemoteDep[] };
  lockIntegrity?: string; // integridade registrada no lockfile
  lockResolved?: string; // URL do tarball registrada no lockfile
  metadataOnly?: boolean;
}

const AGENT_NAMES: Readonly<Record<string, string>> = { claude: "Claude Code", vscode: "VS Code", cursor: "Cursor", codex: "Codex", gemini: "Gemini CLI" };
const AGENT_TOOLS = (detail = "") => detail.split(", ").map((x) => AGENT_NAMES[x] ?? x).join(", ");
const has = (f: Finding[], rule: string) => f.some((x) => x.rule === rule);
/** Duas regras no MESMO arquivo: muito mais específico do que "em algum lugar do pacote". */
const together = (f: Finding[], a: string, b: string[]) => {
  const files = new Set(f.filter((x) => x.rule === a).map((x) => x.file));
  return f.some((x) => b.includes(x.rule) && files.has(x.file));
};
const count = (f: Finding[], rule: string) => f.filter((x) => x.rule === rule).length;
/** Criptomoedas dos endereços embutidos, no arquivo que tem mais de uma. */
function mixedChains(f: Finding[]): string | null {
  const byFile = new Map<string | undefined, Set<string>>();
  for (const x of f) {
    if (x.rule !== "crypto-address") continue;
    const chain = x.detail?.split(":")[0] ?? "";
    byFile.set(x.file, (byFile.get(x.file) ?? new Set()).add(chain));
  }
  for (const chains of byFile.values()) if (chains.size >= 2) return [...chains].sort().join(", ");
  return null;
}

// Palavras inteiras: sem o \b, "rsync", "npm run sync" e "func" contavam como `nc` (netcat).
// npx/dlx/npm install na instalação baixam e executam pacotes que não estão no lockfile (nem foram analisados).
const SHELL_FETCH_EXEC = /(\b(curl|wget|powershell|nc|npx|bunx|crontab|schtasks|launchctl)\b|\b(pnpm|yarn)\s+dlx\b|\bnpm\s+(exec|x|i|install|add|publish)\b|\b(trufflehog|gitleaks)\b|\bbash\s+-c\b|\|\s*(sh|bash)\b)/i;
/** Código escrito na linha de comando de outra linguagem, ou programas que baixam e executam sem passar pelo curl. */
const OTHER_FETCH_EXEC = /\b(python3?|py)\s+-c\b|\b(ruby|perl)\s+-e\b|\bphp\s+-r\b|\b(deno|bun)\s+run\b[^;&|]*\bhttps?:|\b(certutil|bitsadmin|mshta|osascript)\b|\bgit\s+clone\b|\bpip3?\s+install\b/i;
/** Código inline (`node -e`) só é perigoso se baixar, decodificar ou executar algo: um
 *  `node -e "try{require('./postinstall')}catch(e){}"` (core-js) é só um jeito de rodar um arquivo. */
const NODE_INLINE = /\bnode\s+(?:-e|--eval|-p|--print)\b/i;
const INLINE_RISK = /(child_process|\b(exec|execSync|spawn|spawnSync|eval|Function|fetch|atob)\s*\(|require\(\s*['"](https?|net|dns|tls|dgram|child_process)['"]|https?:\/\/|base64)/i;
const INLINE_CODE = /\bnode\s+(?:-e|--eval|-p|--print|-pe)\s+(?:"((?:\\.|[^"\\])*)"|'([^']*)')/gi;
const INLINE_RULES = new Set(["child_process", "network", "eval", "code-load", "base64-decode", "sensitive-path", "env-bulk", "obfuscation"]);
/** Onde está o comando perigoso num script de instalação, ou -1. */
function dangerAt(body: string): number {
  const direct = body.search(SHELL_FETCH_EXEC);
  if (direct !== -1) return direct;
  const other = body.search(OTHER_FETCH_EXEC);
  if (other !== -1) return other;
  const inline = body.search(NODE_INLINE);
  if (inline === -1 || INLINE_RISK.test(body)) return inline;
  // O mesmo código com os nomes montados em pedaços: passa pela análise dos arquivos.
  const code = [...body.matchAll(INLINE_CODE)].find((m) =>
    analyzeFile({ path: "node -e", content: m[1]?.replace(/\\(["\\$`])/g, "$1") ?? m[2] ?? "" }).some((f) => INLINE_RULES.has(f.rule)));
  return code?.index ?? -1;
}
export const dangerousInstallScript = (body: string): boolean => dangerAt(body) !== -1;

/** O trecho do script que o motivo mostra: o que importa pode estar no fim, depois de muito texto inofensivo. */
function excerpt(body: string, at: number): string {
  const start = at < 60 ? 0 : at - 20;
  return `${start ? "…" : ""}${body.slice(start, start + 80)}`;
}

/** Cria o sinal `id` com os pontos e o motivo da tabela. */
function signal<K extends SignalId>(id: K, ...args: ReasonArgs<K>): Signal {
  const def = SIGNALS[id];
  return { id, points: def.points, reason: (def.reason as (...a: ReasonArgs<K>) => string)(...args) };
}

/** Caminho do tarball numa URL do registry (registry.yarnpkg.com é o mesmo registry). null se não for do registry. */
function registryTarball(url: string): string | null {
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" || !/^registry\.(npmjs\.org|yarnpkg\.com)$/.test(u.hostname) || u.port) return null;
    return decodeURIComponent(u.pathname);
  } catch {
    return null;
  }
}

/**
 * O npm baixa o que está em `resolved`, não o que o nome e a versão dizem. Sem esta conferência, um PR podia
 * apontar `lodash` para o tarball de outro pacote do registry (e apagar o `integrity`, que o npm não exige):
 * o npm-guard analisaria o lodash verdadeiro e o npm instalaria o outro.
 */
export function lockUrlMismatch(lockResolved: string | undefined, published: string, lockIntegrity?: string): boolean {
  if (!lockResolved) return false;
  // Mirror (Artifactory, Nexus…): só com sha512 no lockfile, que o gerenciador confere no download e que é
  // comparado com o publicado (lock-mismatch). O caminho depois do prefixo do mirror tem de ser o do tarball publicado.
  const viaMirror = lockIntegrity?.startsWith("sha512-") ? mirrorTarball(lockResolved)?.path : undefined;
  const mine = registryTarball(lockResolved) ?? viaMirror ?? null;
  return mine === null || mine !== registryTarball(published);
}

const major = (v: string) => v.split(".")[0];
const isPrerelease = (v: string) => v.split("+")[0].includes("-");
const hasProvenance = (m?: VersionMeta) => !!m?.dist?.attestations;

/**
 * Quem publica e como: um ataque com conta roubada costuma sair do computador do atacante, sem o selo
 * de provenance que as versões anteriores (publicadas pelo CI) tinham, ou por uma conta que nunca
 * tinha publicado o pacote. Compara com versões da mesma linha principal (1.x com 1.x): uma
 * linha antiga mantida à mão, sem provenance, não é alarme. A primeira de uma linha nova compara com a anterior.
 */
export function publishSignals(p: Packument, version: string, meta: VersionMeta): Signal[] {
  const out: Signal[] = [];
  const ordered = versionsByDate(p);
  const i = ordered.indexOf(version);
  if (i === -1) return out;
  const earlier = ordered.slice(0, i);
  // Uma versão estável compara só com estáveis: muitos projetos publicam as canary/alpha pelo CI, com provenance,
  // e as estáveis de outro jeito (o typescript-eslint 5.62.0 viria depois de uma 5.61.1-alpha.9 assinada).
  const comparable = isPrerelease(version) ? earlier : earlier.filter((v) => !isPrerelease(v));
  const sameLine = comparable.filter((v) => major(v) === major(version));
  // A primeira versão de uma linha nova (2.0.0 depois da 1.x) compara com a anterior de qualquer linha: senão
  // bastava publicar uma major nova, com a conta roubada, para fugir da comparação.
  const before = sameLine.length ? sameLine : comparable;
  const prev = before.length ? p.versions[before[before.length - 1]] : undefined;
  const signed = hasProvenance(meta);

  if (!signed && prev && hasProvenance(prev)) out.push(signal("provenance-lost", version, prev.version));

  const who = meta._npmUser?.name;
  const publishers = new Set(earlier.map((v) => p.versions[v]._npmUser?.name).filter(Boolean));
  if (!signed && who && earlier.length >= 2 && publishers.size && !publishers.has(who)) out.push(signal("new-publisher", who));
  return out;
}

export function buildReport(i: ScoreInput): Report {
  const s: Signal[] = [];
  const add = <K extends SignalId>(id: K, ...args: ReasonArgs<K>) => s.push(signal(id, ...args));
  const cur = i.findings;
  const prev = i.prevFindings;

  // Com uma versão anterior para comparar, só conta o comportamento NOVO: um `vite` que continua
  // fazendo o que o `vite` sempre fez não é alarme; um pacote que passa a fazer algo diferente é.
  const fresh = (test: (f: Finding[]) => boolean) => test(cur) && !(prev && test(prev));
  const rule = (r: string) => (f: Finding[]) => has(f, r);

  // --- Metadados ---
  const ageDays = (Date.now() - Date.parse(i.packument.time.created)) / DAY;
  if (ageDays < 30) add("new-package", Math.floor(ageDays));

  // Typosquat é um nome NOVO imitando um famoso: pacote antigo ou muito baixado é só um nome parecido (color, preact…).
  // No marcador do npm, a idade é a do pacote malicioso que estava ali: não prova que o nome é legítimo.
  const established = (ageDays > 730 && !i.meta.placeholder) || (i.weeklyDownloads ?? 0) >= 50_000;
  const lookalike = established ? null : findLookalike(i.packument.name);
  if (lookalike) add("typosquat", lookalike);
  const resembles = !lookalike && i.weeklyDownloads !== null && i.weeklyDownloads < 50_000 ? findLookalike(i.packument.name) : null;

  if (i.weeklyDownloads !== null && i.weeklyDownloads < 500) add("low-downloads", i.weeklyDownloads);
  if (!i.meta.repository) add("no-repo");

  let scriptShell = false; // o próprio script de instalação abre um shell reverso
  let scriptExfil = false; // o próprio script de instalação manda dados para um serviço de coleta
  const installScripts = INSTALL_SCRIPTS.filter((k) => i.meta.scripts?.[k]);
  if (installScripts.length) {
    const body = installScripts.map((k) => i.meta.scripts![k]).join(" ");
    const prevBody = i.prevMeta ? INSTALL_SCRIPTS.map((k) => i.prevMeta!.scripts?.[k] ?? "").filter(Boolean).join(" ") : null;
    if (prevBody !== body) add("install-script", installScripts.join(", "));
    // A anterior não tinha nenhum: o jeito mais comum de uma versão comprometida rodar código (Toptal, vant, is, Shai-Hulud).
    if (prevBody === "") add("new-install-script", i.version);
    const danger = dangerAt(body);
    if (danger !== -1) add("install-script-dangerous", excerpt(body, danger));
    if (prevBody !== body) {
      if (danger !== -1 && NODE_INLINE.test(body) && INLINE_EXEC.test(body)) add("install-inline-exec");
      if (SILENCED.test(body)) add("install-silenced");
    }
    scriptShell = REVERSE_SHELL.test(body) && !(prevBody && REVERSE_SHELL.test(prevBody));
    scriptExfil = EXFIL_ENDPOINT.test(body) && !(prevBody && EXFIL_ENDPOINT.test(prevBody));
  }

  for (const [kind, id] of [["url", "url-dependency"], ["git", "git-dependency"]] as const) {
    const known = new Set(i.prevMeta?.remoteDeps?.map((d) => d.origin));
    const added = new Map((i.meta.remoteDeps ?? []).filter((d) => d.kind === kind && !known.has(d.origin)).map((d) => [d.name, `${d.name} (${d.url.slice(0, 100)})`]));
    if (added.size) add(id, [...added.values()].slice(0, 3).join(", ") + (added.size > 3 ? t(` e mais ${added.size - 3}`, ` and ${added.size - 3} more`) : ""));
    if (kind === "git" && i.meta.remoteDeps?.some((d) => d.optional && added.has(d.name))) add("git-optional");
  }

  // O marcador é publicado pela conta do npm: "nunca tinha publicado" é verdade, mas só confunde.
  if (i.meta.placeholder) add("removed-package");
  else s.push(...publishSignals(i.packument, i.version, i.meta));

  if (i.meta.deprecated) add("deprecated");
  if (i.integrityOk === false) add("integrity-mismatch");
  if (i.lockIntegrity && i.meta.dist.integrity && i.lockIntegrity !== i.meta.dist.integrity) add("lock-mismatch");
  if (lockUrlMismatch(i.lockResolved, i.meta.dist.tarball, i.lockIntegrity)) add("lock-url-mismatch", i.lockResolved!.slice(0, 120));

  // --- Análise estática ---
  if (fresh(rule("child_process"))) add("child_process");
  if (fresh(rule("network"))) add("network");
  if (fresh(rule("eval"))) add("eval", count(cur, "eval"));
  if (!has(cur, "eval") && fresh(rule("code-load"))) add("code-load");
  if (fresh(rule("sensitive-path"))) add("sensitive-path");
  if (fresh(rule("browser-credentials"))) add("browser-credentials");
  if (fresh(rule("wallet-path"))) add("wallet-path");
  if (fresh(rule("persistence"))) add("persistence");
  if (fresh(rule("obfuscation"))) add("obfuscation");
  else if (!has(cur, "obfuscation") && fresh(rule("encoded-blob"))) add("encoded-blob");
  // Aninhamento fundo demais para o parser: o arquivo foi lido só como texto (o que o texto mostra pontua à parte).
  // Vale pouco: código gerado (concatenações e cadeias enormes) também chega lá.
  if (fresh(rule("too-deep"))) add("too-deep");
  // Pelo conteúdo, e não só pela regra: trocar o binário ou o .sh que a instalação já executava é código novo na máquina.
  const same = (x: Finding) => !!prev?.some((p) => p.rule === x.rule && p.file === x.file && p.hash === x.hash);
  for (const r of ["opaque-install-file", "install-file-dangerous"] as const) if (cur.some((x) => x.rule === r && !same(x))) add(r);
  const shadowed = cur.filter((x) => x.rule === "bin-shadow" && !prev?.some((p) => p.rule === x.rule && p.detail === x.detail)).map((x) => x.detail);
  if (shadowed.length) add("bin-shadow", shadowed.join(", "));

  const disguised = cur.filter((x) => x.rule === "disguised-binary" && !x.testOnly && !same(x)).map((x) => x.file);
  if (disguised.length) add("disguised-binary", `${disguised.slice(0, 3).join(", ")}${disguised.length > 3 ? "…" : ""}`);

  // Arquivo grande demais para analisar: no diff, pontua se for novo OU se o conteúdo mudou (hash diferente);
  // senão um ataque escondido num arquivo grande que o pacote já publicava passaria sem alerta.
  const skippedNew = cur.filter((x) => x.rule === "skipped-file" && !same(x));
  if (skippedNew.length) {
    const changed = prev ? skippedNew.filter((x) => prev.some((p) => p.rule === "skipped-file" && p.file === x.file)).length : 0;
    add("skipped-file", skippedNew.length, changed);
  }

  if (fresh((f) => together(f, "env-bulk", ["network"]))) add("env-exfil");
  if (fresh((f) => together(f, "machine-id", ["network"]))) add("machine-id");
  if (fresh((f) => together(f, "clipboard", ["crypto-address"]))) add("clipboard-hijack");
  if (fresh((f) => together(f, "npm-publish", ["maintainer-enum", "install-hook-inject"]))) add("worm-publish");
  if (fresh(rule("github-backdoor"))) add("github-backdoor");
  if (scriptExfil || fresh(rule("exfil-endpoint"))) add("exfil-endpoint");
  if (scriptShell || fresh(rule("reverse-shell"))) add("reverse-shell");
  // Uma ferramenta que já executava comandos e passa a deixar um em segundo plano (playwright, aws-cdk) não é novidade
  // que se note; uma biblioteca que não executava nada é, e qualquer uma cujo código novo veio ofuscado também.
  if (fresh(rule("hidden-process")) && (!prev || !has(prev, "child_process") || fresh(rule("obfuscation")))) add("hidden-process");
  if (fresh(rule("agent-hook"))) add("agent-hook", AGENT_TOOLS(cur.find((x) => x.rule === "agent-hook")?.detail));
  const payload = cur.find((x) => x.rule === "manifest-payload");
  if (payload && !(prev && has(prev, "manifest-payload"))) add("manifest-payload", payload.detail ?? "");
  if (fresh(rule("hidden-code"))) add("hidden-code");
  if (fresh(rule("invisible-code"))) add("invisible-code");
  for (const r of ["disguised-url", "drop-and-run", "cover-tracks", "eval-require", "global-require", "silent-install", "disguised-require", "packed-code", "decrypt-drop"] as const) if (fresh(rule(r))) add(r);
  // Ferramentas como o dotenvx integram o Gitleaks; o Shai-Hulud rodava o TruffleHog e mandava o resultado pela rede.
  if (fresh((f) => together(f, "secret-scanner", ["network"]))) add("secret-scanner");
  const chains = mixedChains(cur);
  if (chains && !(prev && mixedChains(prev))) add("wallet-addresses", chains);
  // base64 + eval, ou base64 passado direto a exec/spawn: o padrão clássico de dropper.
  // base64 e child_process só convivendo no mesmo arquivo é comum em ferramentas legítimas (typescript, esbuild…): vale menos.
  if (fresh((f) => together(f, "base64-decode", ["eval", "decode-exec-direct"]))) add("decode-exec");
  else if (fresh((f) => together(f, "base64-decode", ["child_process"]))) add("decode-spawn");

  // --- Diff entre versões ---
  if (prev) {
    for (const r of NEW_BEHAVIOR) {
      if (BIN_AWARE.includes(r)) {
        // Fora do bin e dos testes: o que o projeto importa passou a fazer isso (mesmo que o bin já fizesse antes).
        const inLib = (f: Finding[], rr: string = r) => f.some((x) => x.rule === rr && !x.binOnly && !x.testOnly);
        const inCode = (f: Finding[], rr: string = r) => f.some((x) => x.rule === rr && !x.testOnly);
        const via = VIA_LIBRARY[r];
        const before = (f: Finding[], scope: typeof inLib) => scope(f) || (via !== undefined && scope(f, via));
        if (inLib(cur) && !before(prev, inLib)) s.push({ id: `new-${r}`, points: NEW_BEHAVIOR_POINTS, reason: newBehaviorReason(i.version, r) });
        else if (inCode(cur) && !before(prev, inCode)) add("new-bin-behavior", i.version, r);
        else if (has(cur, r) && !has(prev, r) && !(via && has(prev, via))) add("new-test-behavior", i.version, r);
        continue;
      }
      if (has(cur, r) && !has(prev, r)) s.push({ id: `new-${r}`, points: NEW_BEHAVIOR_POINTS, reason: newBehaviorReason(i.version, r) });
    }
  }

  // Uma biblioteca que já usava rede e passa a chamar um domínio novo, escrito no código: o backdoor do xrpl (2025) e do
  // @solana/web3.js (2024) mandava as chaves privadas para um domínio criado dias antes, sem nenhum outro sinal.
  if (prev) {
    const before = new Set(prev.filter((x) => x.rule === "endpoint" && x.detail).map((x) => baseDomain(x.detail!)));
    const added = [...new Set(cur.filter((x) => x.rule === "endpoint" && x.detail).map((x) => x.detail!))]
      .filter((h) => !before.has(baseDomain(h)));
    const domains = new Set(added.map(baseDomain));
    if (added.length) add("new-endpoint", i.version, added[0], domains.size - 1);
  }

  const score = Math.min(100, s.reduce((a, x) => a + x.points, 0));
  return {
    name: i.packument.name,
    version: i.version,
    score,
    level: levelOf(score),
    signals: s.sort((a, b) => b.points - a.points),
    findings: i.findings,
    filesScanned: i.filesScanned,
    metadataOnly: i.metadataOnly || undefined,
    resembles: resembles ?? undefined,
    directDeps: i.meta.directDeps,
    publishedAt: i.packument.time?.[i.version],
  };
}

/** O mesmo relatório com outros sinais: pontuação e nível recalculados. Não altera o original (que pode estar no cache). */
export function withSignals(r: Report, signals: Signal[]): Report {
  const score = Math.min(100, signals.reduce((a, x) => a + x.points, 0));
  return { ...r, signals: [...signals].sort((a, b) => b.points - a.points), score, level: levelOf(score) };
}

/** Janela em que uma versão conta como recém-publicada, mesmo sem `min-age`. */
export const RECENT_RELEASE_HOURS = 72;
const AGE_SIGNALS = new Set(["recent-release", "release-quarantine"]);

function formatAge(hours: number): string {
  if (hours < 1) return t("menos de 1 hora", "less than 1 hour");
  if (hours < 48) { const h = Math.floor(hours); return h === 1 ? t("1 hora", "1 hour") : t(`${h} horas`, `${h} hours`); }
  const d = Math.floor(hours / 24);
  return t(`${d} dias`, `${d} days`);
}

/** Dias no ar a partir dos quais uma versão de um pacote estabelecido conta como assentada (ver `settle`). */
export const SETTLED_DAYS = 30;
/**
 * O que ferramentas legítimas também passam a fazer: vale metade numa versão assentada. O que quase só ataque faz
 * (script de instalação novo, domínio novo, código escondido, senhas, carteiras…) continua valendo tudo.
 */
const SETTLES = new Set(["child_process", "network", "eval", "code-load", "sensitive-path", "env-exfil", "decode-spawn", "too-deep",
  "new-child_process", "new-network", "new-sensitive-path"]);

/**
 * Dependência nova de um pacote estabelecido, numa versão no ar há mais de 30 dias. De 1.416 versões comprometidas do
 * acervo da Datadog, 1.412 foram descobertas em até um dia e uma só passou de 14: um comportamento novo que milhares de
 * projetos instalam há semanas é quase sempre uma função nova. Sem isso, um projeto Next.js recém-criado já começava
 * com um ALTO (o napi-postinstall, que passou a ler o .npmrc para achar o registry). Reduz, e não apaga: vários sinais
 * juntos, como os de um ataque, continuam dando ALTO. Parte sempre do peso cheio: aplicar duas vezes dá o mesmo.
 */
const settle = (signals: Signal[]): Signal[] =>
  signals.map((s) => (SETTLES.has(s.id) ? { ...s, points: Math.floor(signalPoints(s.id)! / 2) } : s));

/**
 * Idade da versão, calculada na hora (o relatório fica até 7 dias no cache: a idade guardada nele envelhece).
 * Quase toda versão maliciosa (chalk/debug, nx, Shai-Hulud) é descoberta e removida em horas ou poucos dias:
 * - até 72 h, `recent-release` (20 pontos) só soma com os outros sinais;
 * - com `minAgeDays` (a quarentena), uma versão mais nova que isso é ALTO sozinha (`release-quarantine`);
 * - numa dependência nova de pacote estabelecido, 30 dias no ar reduzem os pontos de comportamento (`settle`).
 */
export function withReleaseAge(r: Report, o: { minAgeDays?: number; now?: number } = {}): Report {
  const base = r.signals.filter((s) => !AGE_SIGNALS.has(s.id));
  const at = Date.parse(r.publishedAt ?? "");
  const extra: Signal[] = [];
  if (Number.isFinite(at)) {
    const hours = Math.max(0, ((o.now ?? Date.now()) - at) / 3_600_000);
    if (o.minAgeDays && hours < o.minAgeDays * 24) extra.push(signal("release-quarantine", formatAge(hours), o.minAgeDays));
    else if (hours < RECENT_RELEASE_HOURS) extra.push(signal("recent-release", formatAge(hours)));
    // Instalação que lê credenciais e usa rede é o próprio ataque: não conta com o benefício do tempo.
    else if (r.establishedRef && !r.installSteals && hours >= SETTLED_DAYS * 24 && base.some((s) => SETTLES.has(s.id)))
      return { ...withSignals(r, settle(base)), settledDays: Math.floor(hours / 24) };
  }
  if (!extra.length && base.length === r.signals.length) return r;
  return withSignals(r, [...base, ...extra]);
}

const knownIds = (ids: string[]) => ids.slice(0, 3).join(", ") + (ids.length > 3 ? ", …" : "");

/** O relatório com o sinal `known-malware` (ids do OSV). */
export function withKnownMalware(r: Report, ids: string[]): Report {
  return withSignals(r, [...r.signals.filter((s) => s.id !== "known-malware"), signal("known-malware", knownIds(ids))]);
}

/** Relatório de uma versão que não foi analisada agora (já estava no lockfile), mas que o OSV lista como maliciosa. */
export function knownMalwareReport(name: string, version: string, ids: string[]): Report {
  return withKnownMalware({ name, version, score: 0, level: "BAIXO", signals: [], findings: [], filesScanned: 0, metadataOnly: true }, ids);
}
