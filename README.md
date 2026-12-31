<div align="center">

# 🛡️ npm-guard

**Descubra se uma dependência npm parece maliciosa _antes_ de ela rodar na sua máquina.**

Análise local, aberta e sem conta. Em cada pull request, comenta só o que as dependências mudaram.

[![CI](https://github.com/lucasschiavo95/npm-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/lucasschiavo95/npm-guard/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@lucasschiavo95/npm-guard.svg)](https://www.npmjs.com/package/@lucasschiavo95/npm-guard)
[![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green.svg)](LICENSE)
![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![Dependências de runtime: 3](https://img.shields.io/badge/depend%C3%AAncias%20de%20runtime-3-blue)

**Português** · [English](README.en.md)

_Finds npm packages that look malicious before they run on your machine. **[Read this in English →](README.en.md)**_

</div>

<p align="center">
  <img src="docs/demo.gif" alt="npm-guard: scan, baseline e o alerta de uma atualização comprometida" width="800">
</p>
<p align="center"><sub>Saída real do npm-guard 0.5.31. O projeto e os pacotes são reais, menos o <code>demo-widget-logger</code>: um pacote sintético, que só existe nesta demonstração e imita um ataque (nada dele é executado).</sub></p>

---

## Por que isso existe

Quando você roda `npm install`, você executa código escrito por centenas de pessoas que você nunca viu. Um script `postinstall` roda com as suas permissões, no seu computador ou no servidor de CI, onde costumam estar tokens e chaves.

Ataques à cadeia de suprimentos do npm acontecem de verdade: o `event-stream` (2018), o `ua-parser-js` (2021) e as campanhas de 2025 que comprometeram pacotes muito populares mostraram que o código malicioso quase sempre chega **como uma atualização de uma dependência confiável**.

O `npm audit` não ajuda nesse caso: ele só avisa sobre vulnerabilidades **já catalogadas**. Um pacote que acabou de ser comprometido ainda não está em nenhuma lista.

O npm-guard olha para o que o pacote **faz**: baixa o código publicado, lê com um parser de verdade (AST, não `grep`) e mostra os sinais suspeitos antes da instalação.

## Como fica na prática

### No pull request

Quando um PR altera o lockfile (`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` ou `bun.lock`), a Action analisa **só as dependências novas ou atualizadas** e comenta o resultado:

> ### 🛡️ npm-guard
>
> Analisei **2** dependência(s) nova(s) ou alterada(s) por este PR (de 214 no lockfile).
>
> **1 dependência(s) pedem atenção:**
>
> | Risco | Pacote | Mudança | Motivos |
> |---|---|---|---|
> | 🔴 ALTO 100 | `widget@1.0.1` | atualizada de 1.0.0 | Versão 1.0.1 passou a usar "network", o que a anterior não fazia<br>Versão 1.0.1 passou a usar "sensitive-path", o que a anterior não fazia<br>Lê process.env inteiro ou variáveis de segredo e usa rede no mesmo arquivo (possível exfiltração)<br>Referencia arquivos sensíveis (.ssh, .npmrc, .aws…) |
>
> Depois de revisar, aprove com `npm-guard allow pacote@versão` e faça commit do `.npm-guard.json`.

_Exemplo ilustrativo, baseado em um dos testes automatizados do projeto._

### No terminal

```text
$ npm-guard scan

npm-guard scan  ./package-lock.json
214 pacotes · 180 do cache · 12 aprovados · 31 só metadados (binários por plataforma)

1 pacote(s) pedem atenção:

ALTO   100  widget@1.0.1  [atualizado de 1.0.0]
        • Versão 1.0.1 passou a usar "network", o que a anterior não fazia
        • Versão 1.0.1 passou a usar "sensitive-path", o que a anterior não fazia
        • Lê process.env inteiro ou variáveis de segredo e usa rede no mesmo arquivo (possível exfiltração)
        • Referencia arquivos sensíveis (.ssh, .npmrc, .aws…)
        aprovar depois de revisar: npm-guard allow widget@1.0.1
```

## Resultados medidos

| O que foi medido | Resultado |
|---|---|
| Bibliotecas legítimas comprometidas em ataques reais, comparadas com a versão anterior | **201 de 206** com alerta, 180 em ALTO |
| Pacotes reais criados para atacar | **481 de 499** com alerta, 366 em ALTO |
| Alarme falso: atualização de pacote legítimo na mesma major | **0 ALTO** e 2 MÉDIO em 481 |
| Alarme falso: atualização de major de pacote legítimo | 13 ALTO e 14 MÉDIO em 452 |

As amostras de ataque são do [acervo público da Datadog](https://github.com/DataDog/malicious-software-packages-dataset), lidas só como texto. Os legítimos são os 500 pacotes mais baixados do npm e mais 63 ferramentas. Como foi medido e o que os números **não** provam: [Limitações](#limitações-leia-antes-de-confiar).

## O que ele faz

- 🔍 **Análise estática por AST** (acorn): `child_process`, rede, `eval`, leitura de `process.env` inteiro, caminhos sensíveis (`.ssh`, `.npmrc`, `.aws`), senhas, cookies e cartões salvos no navegador (e a chave que os decifra: Keychain, DPAPI), dados de carteiras de criptomoedas, persistência (cron, LaunchAgents, systemd, chave Run; `.bashrc` quando surge numa versão nova), leitura da área de transferência junto de endereço de carteira, malware que se espalha sozinho (publica no npm e busca os pacotes do mantenedor ou injeta script de instalação, como o Shai-Hulud), runner do GitHub registrado pelo pacote, base64 + execução, ofuscação.
- 🔀 **Diff entre versões**: o sinal mais forte contra ataques de supply chain é um pacote que **passa a fazer algo novo** numa atualização. O npm-guard compara cada versão com a anterior: executar processos, usar rede, ler credenciais ou chamar um domínio que a versão anterior não chamava.
- 📦 **Projeto inteiro de uma vez**: lê `package-lock.json` (v1 a v4, a do npm 12), `pnpm-lock.yaml` (v5, v6, v9 e o v13 que o pnpm 12 já grava, inclusive com vários documentos), `yarn.lock` (yarn 1 e yarn 2+) e `bun.lock` (Bun 1.2+), analisa tudo em paralelo e mostra só o que merece atenção.
- ⚡ **Cache local**: a segunda execução leva uma fração de segundo.
- ✅ **Allowlist por versão exata**: você revisa uma vez e aprova. Subiu a versão, o alerta volta.
- 🧭 **`baseline`**: aceita o estado atual do projeto de uma vez (menos pacotes com sinal forte). Daí em diante só o que **mudar** alerta.
- 🔐 **Verificação de integridade do lockfile**: compara o hash e a URL do tarball (`resolved`) do lockfile com os publicados no registry. Divergência é risco ALTO e **a allowlist não consegue silenciar**. No PR, um pacote que passa a vir de **fora do registry** (o `resolved` trocado por uma URL própria, a chamada _lockfile injection_) também alerta e reprova o `--fail-on`.
- 🪪 **Quem publicou**: alerta quando a versão sai **sem o selo de provenance** que as anteriores tinham (sinal típico de conta roubada, como no ataque ao axios em 2026) ou por uma conta que **nunca tinha publicado** o pacote.
- ☠️ **Malware conhecido**: consulta a base de pacotes maliciosos da OpenSSF pelo [OSV](https://osv.dev) com **todas** as dependências do lockfile, não só as que o PR mudou. Uma versão descoberta como maliciosa depois de entrar no projeto alerta no próximo PR, e a allowlist não silencia.
- ⏳ **Quarentena para versões recém-publicadas**: quase todo malware é removido do npm em horas ou poucos dias. Versões de até 72 horas somam pontos aos outros sinais, e com `min-age: 3` nenhuma versão com menos de 3 dias entra sem revisão.
- 🔤 **Typosquatting**: compara cada nome novo com os **5 mil pacotes mais baixados** do npm (`lodahs`, `crossenv`, `@type/node`). Também avisa quando o npm já removeu o pacote e deixou só um marcador no nome.
- 🌎 **Saída em português ou inglês**, conforme o idioma do sistema (ou `--lang`).
- 🚨 **SARIF**: os alertas podem ir para a aba Security do GitHub, apontando a linha no lockfile.
- 🤖 **GitHub Action** que comenta no PR e pode reprovar o job.
- 🧪 **Testado contra ataques reais**: a suíte reproduz 7 incidentes conhecidos (event-stream, ua-parser-js, coa/rc, nx s1ngularity, Shai-Hulud, chalk/debug, axios) e todos saem como ALTO. Roda em Linux, Windows e macOS, Node 18 a 26.

## Instalação

Requer Node.js 18 ou superior.

```bash
npm install -g @lucasschiavo95/npm-guard
npm-guard --version
```

Ou sem instalar nada: `npx @lucasschiavo95/npm-guard scan`.

Se o comando não for encontrado depois da instalação global (comum no Windows com Git Bash), adicione a pasta global do npm ao `PATH`. Para saber onde ela fica: `npm config get prefix`.

### A partir do código-fonte

Para contribuir ou testar mudanças:

```bash
git clone https://github.com/lucasschiavo95/npm-guard.git
cd npm-guard
npm install
npm run build
npm link          # cria o comando `npm-guard` no sistema
```

Sem o `npm link`, rode direto: `node dist/cli.js check express`.

## Uso

### Projeto inteiro

Dentro da pasta de um projeto que tenha `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` ou `bun.lock` (se houver mais de um, todos são analisados juntos; ou passe o caminho de um arquivo ou de uma pasta: `npm-guard scan apps/web`):

```bash
npm-guard scan
```

| Opção | O que faz |
|---|---|
| `--all` | Mostra todos os pacotes, inclusive os de risco baixo |
| `--min <nivel>` | Nível mínimo mostrado: `baixo`, `medio` (padrão) ou `alto` |
| `--prod` | Ignora `devDependencies` |
| `--base <lockfile>` | Analisa só o que é novo ou mudou em relação a outro lockfile (ou aos de uma pasta) |
| `--no-osv` | Não consulta a base de malware conhecido do OSV |
| `--min-age <dias>` | Quarentena: versão publicada há menos dias que isso é risco **ALTO** (ex.: `3`) |
| `--fail-on <nivel>` | Código de saída 1 se houver pacote **não aprovado** com risco >= `medio` ou `alto` (ou, com `--base`, um que passou a vir de fora do registry); 2 se algum pacote não pôde ser analisado |
| `--json` / `--markdown` | Saída para outras ferramentas / comentário de PR |
| `--sarif <arquivo>` | Também grava os alertas em SARIF (aba Security do GitHub) |
| `-c, --concurrency <n>` | Downloads em paralelo (padrão: 6) |
| `--no-cache` | Ignora o cache local |
| `--lang <pt\|en>` | Idioma da saída (padrão: o do sistema; também `NPM_GUARD_LANG`) |

### Primeiro uso: o `baseline`

Pacotes estabelecidos são comparados com uma versão deles mesmos de pelo menos 14 dias antes, então o primeiro scan costuma trazer poucos alertas: pacotes com script de instalação, pouco baixados ou recém-criados. O fluxo recomendado é:

```bash
npm-guard scan        # 1º scan: leia a lista
npm-guard baseline    # aceita o estado atual (menos pacotes com sinal forte)
git add .npm-guard.json && git commit -m "npm-guard: baseline"
```

Depois disso, `npm-guard scan` e a GitHub Action só alertam sobre o que for **novo ou mudar**. O `baseline` **não** aceita pacotes com sinal forte (nome parecido com popular, script de instalação que baixa e executa, direto ou por um arquivo que ele chama, instalação que lê credenciais e usa rede ou que não dá para ler, hash divergente, comportamento novo): esses continuam pedindo revisão.

### Aprovar o que você já revisou

```bash
npm-guard allow tsx@4.23.15 esbuild@0.28.2
```

Grava as versões exatas em `.npm-guard.json`, ao lado do lockfile. **Versione esse arquivo no Git**, para a aprovação valer em qualquer máquina e no CI. Rode na pasta do lockfile, ou indique o lockfile com `--lockfile app/package-lock.json`.

O formato é `{ "allow": { "pacote": ["1.2.3"] } }`. A aprovação vale só para a versão exata: uma versão nova do mesmo pacote volta a ser analisada, comparada com a versão aprovada mais próxima, e alerta pelo que trouxe de novo.

### Um pacote só

```bash
npm-guard check express
npm-guard check axios@1.7.0 -v      # -v mostra arquivo:linha de cada ocorrência
npm-guard check algum-pacote --diff # compara com a versão anterior
```

O `check` olha só o pacote pedido, não as dependências que ele traz. Muito ataque põe o malware numa dependência: para analisar tudo sem instalar nada, use `npm-guard install <pacote> --dry-run`.

### Instalar uma dependência nova com segurança

Um ataque pode estar numa dependência da dependência, como no axios em 2026. O `install` analisa o pacote **e tudo o que ele traz**, e só então instala:

```bash
npm-guard install algum-pacote
npm-guard install -D typescript prettier   # como devDependency, vários de uma vez
npm-guard install                          # sem pacote: o projeto inteiro, no lugar do npm install
```

Ele usa o gerenciador do projeto (npm, pnpm, yarn 2+ ou bun). Primeiro atualiza só o lockfile, sem rodar nenhum código dos pacotes. Depois da análise:

- **risco baixo:** instala;
- **risco médio**, pacote privado que não dá para comparar com o do npm, ou nome digitado quase igual ao de um pacote bem mais baixado (`expresss`): pergunta antes; fora de um terminal, não instala;
- **risco alto**, ou pacote de fora do npm: não instala. Se você revisou e confia, aprove com `npm-guard allow` e rode de novo.

Quando não instala, o `package.json` e o lockfile voltam ao que eram.

Sem pacote, ele serve para um projeto que você acabou de clonar: analisa todas as dependências antes de instalar. O código **do próprio projeto** não é analisado, mas os scripts que ele roda na instalação aparecem na tela. E se a configuração dele faz o gerenciador rodar código já antes da análise (`.pnpmfile.cjs`, `yarnPath` ou plugins do yarn, `scanner` do bun), o npm-guard mostra quais são e pergunta se você confia no projeto antes de chamar qualquer coisa. Um yarn guardado no repositório igual ao publicado no npm não conta. Fora de um terminal, sem `--yes`, ele não continua.

| Opção | O que faz |
|---|---|
| `-D`, `-E` | Como no npm: `devDependency` e versão exata |
| `--dry-run` | Só analisa, sem instalar nem mudar o projeto |
| `--ignore-scripts` | Instala sem rodar os scripts de instalação dos pacotes |
| `-y`, `--yes` | Aceita risco médio e a configuração do projeto sem perguntar (risco alto nunca é aceito): num projeto que não é seu, não use |
| `--min-age <dias>`, `--no-osv` | Como no `scan` |

O yarn 1 não sabe atualizar o lockfile sem instalar: nele, o `install` para sem fazer nada; use o `check`.

## GitHub Action

Crie `.github/workflows/npm-guard.yml` no seu projeto:

```yaml
name: npm-guard

on:
  pull_request:
    paths:
      - package-lock.json
      - npm-shrinkwrap.json
      - pnpm-lock.yaml
      - yarn.lock
      - bun.lock
      - .npmrc
      - .yarnrc.yml
      - .yarn/**
      - .npm-extension.*
      - .claude/**
      - .vscode/**
      - .cursor/**
      - pnpm-workspace.yaml
      - package.json

permissions:
  contents: read
  pull-requests: write # para comentar no PR

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: lucasschiavo95/npm-guard@v0.5.50
        with:
          fail-on: alto # ou "medio"; "none" só comenta
          lang: pt # relatório em português (padrão: inglês no GitHub)
```

| Entrada | Padrão | O que faz |
|---|---|---|
| `lockfile` | todos os da raiz | Caminho do `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` ou `bun.lock`, relativo à raiz do repositório |
| `fail-on` | `none` | Reprova o job se houver dependência não aprovada com risco >= `medio` ou `alto` |
| `min-level` | `medio` | Nível mínimo mostrado no relatório |
| `osv` | `true` | Consulta a base de malware conhecido do OSV (envia nome e versão das dependências do registry npm; as de mirror não vão) |
| `min-age` | — | Quarentena em dias: versão publicada há menos tempo que isso reprova como **ALTO** até ser aprovada ou envelhecer (recomendado: `3`) |
| `comment` | `true` | Comenta no PR (o resumo do job é sempre gerado) |
| `node-version` | `24` | Versão do Node usada para rodar o npm-guard |
| `lang` | o do runner (inglês) | Idioma do relatório e do comentário: `pt` ou `en` |
| `sarif` | — | Grava os alertas em SARIF neste arquivo (ver abaixo) |

O mesmo comentário é **atualizado** a cada push, em vez de abrir um novo.

O comentário também **avisa, sem reprovar,** quando o PR muda o que a instalação baixa ou executa fora do lockfile: `.npmrc`, `.yarnrc.yml`, o yarn guardado em `.yarn/releases/`, plugins, `.pnpmfile`, `.npm-extension` (npm 12), as configurações do `pnpm-workspace.yaml`, os scripts de instalação liberados (`allowScripts`, `trustedDependencies`, `onlyBuiltDependencies`), patches de dependências (`patchedDependencies`) e o próprio `.npm-guard.json`. Avisa também quando o PR muda um comando que **roda sozinho ao abrir o projeto** no editor ou no assistente de IA (`.vscode/tasks.json` com `folderOpen`, os `hooks` do Claude Code, do Cursor, do Gemini CLI e do Codex): os worms de 2026 se espalham por esses arquivos, sem tocar em nenhuma dependência.

**Quarentena com Dependabot ou Renovate**: eles abrem o PR no mesmo dia em que a versão sai, então, com `min-age`, todo PR deles reprova, e o job não roda de novo sozinho quando a versão envelhece. Configure neles a mesma espera, para o PR já chegar fora da quarentena:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 3
```

No Renovate, `"minimumReleaseAge": "3 days"` no `renovate.json`. Assim o `min-age` só segura o que chega por outro caminho, como um PR feito à mão. Uma correção de segurança urgente também espera: aprove a versão com `npm-guard allow` ou tire o pacote da espera (`cooldown.exclude` no Dependabot, `packageRules` no Renovate).

**PRs de fork**: o GitHub dá ao workflow um token só de leitura nos PRs que vêm de um fork, então a Action não consegue comentar no PR. A análise roda do mesmo jeito: o relatório fica no **resumo do job** (aba Checks do PR) e o `fail-on` continua reprovando. Os PRs do Dependabot recebem as permissões do workflow e comentam normalmente.

**Cache**: as análises ficam em cache por lockfile (`actions/cache`), salvo mesmo quando o job reprova: o próximo push do mesmo PR reaproveita o que já foi analisado. Num PR com 1.295 dependências novas, 110 s na primeira vez e 4 s no push seguinte.

**Monorepo com vários lockfiles**: um job por lockfile, com `matrix`. Cada lockfile tem o seu comentário no PR (com o caminho no título), e um não sobrescreve o outro:

```yaml
    strategy:
      fail-fast: false
      matrix:
        lockfile: [apps/web/pnpm-lock.yaml, apps/api/yarn.lock]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: lucasschiavo95/npm-guard@v0.5.50
        with:
          lockfile: ${{ matrix.lockfile }}
          fail-on: alto
```

Com `sarif`, use `category: ${{ matrix.lockfile }}` no `upload-sarif`, para os envios de um lockfile não substituírem os do outro. No `paths` do `on: pull_request`, inclua os lockfiles das subpastas (por exemplo `apps/*/pnpm-lock.yaml`).

### Alertas na aba Security (SARIF)

Com `sarif`, os alertas também vão para a aba **Security → Code scanning** do repositório, apontando para a linha da dependência no lockfile, ao lado dos alertas do CodeQL:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write # para enviar o SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: lucasschiavo95/npm-guard@v0.5.50
        with:
          sarif: npm-guard.sarif
      - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        if: always()
        with:
          sarif_file: npm-guard.sarif
```

No terminal, o mesmo arquivo sai com `npm-guard scan --sarif npm-guard.sarif`.

## Como funciona

```text
lockfile          ──► só o que mudou ──► baixa o tarball ──► lê o código (AST) ──► pontua ──► relatório
 (ou um pacote)        (--base / cache)    (em memória)        + metadados + diff
```

Cada sinal soma pontos, até o limite de 100. **BAIXO** vai até 24, **MÉDIO** de 25 a 49 e **ALTO** a partir de 50. **[docs/ALERTAS.md](docs/ALERTAS.md)** explica cada sinal, com exemplo, quando costuma ser legítimo e o que fazer.

| Sinal | Pontos |
|---|---|
| Versão listada como **malware conhecido** no OSV (avisos `MAL-…`) | 100 |
| Hash do tarball ou do lockfile, ou URL do tarball no lockfile, diferente do registry | 50 |
| Abre um shell reverso: liga um terminal da máquina a uma conexão de rede | 50 |
| Publica no npm **e** busca os pacotes do mantenedor ou injeta script de instalação, no mesmo arquivo (malware que se espalha, como o Shai-Hulud) | 50 |
| Versão nova passou a usar rede, `child_process`, caminhos sensíveis, senhas do navegador, dados de carteiras, persistência, `.bashrc`/`.zshrc`, gatilhos de editor, `npm publish` ou código ofuscado | 30 cada |
| Registra a máquina como runner do GitHub Actions ou cria workflow com `toJSON(secrets)` | 40 |
| Cita um serviço de coleta de dados (oastify, Burp Collaborator, interactsh, webhook.site, pipedream, webhook do Discord, bot do Telegram), no código ou no script de instalação | 40 |
| Código escondido depois de 150+ espaços na mesma linha (fora da tela no editor e no diff) | 40 |
| Sequência de 16+ caracteres invisíveis, que esconde código num texto que parece vazio (GlassWorm) | 40 |
| Endereço disfarçado: de trás para a frente, em rot13, base64… | 40 |
| Manda instalar uma dependência de um site, fora do npm (`"x": "http://…"`) | 40 |
| Guarda um programa em base64 num campo do `package.json` | 40 |
| Decodifica um conteúdo, grava num arquivo e executa esse arquivo | 40 |
| Descomprime um programa embutido no próprio arquivo e o executa | 40 |
| Inicia um processo escondido em segundo plano (sem janela e sem saída) | 25 |
| Decifra um conteúdo com uma chave escrita no próprio código e grava em disco | 40 |
| Programa executável com nome de arquivo de dados (`calc.dat`, `logo.png`) | 40 |
| Versão nova passou a ter script de instalação (a anterior não tinha nenhum) | 30 |
| Lê a área de transferência **e** tem endereço de carteira embutido, no mesmo arquivo | 35 |
| Senhas, cookies ou cartões salvos no navegador (`Login Data`, `logins.json`, `key4.db`…) ou a chave que os decifra (Keychain, DPAPI, chaveiro do Linux) | 30 |
| Referência a dados de carteiras de criptomoedas (extensões de navegador, Exodus, Electrum, keystore do Ethereum…) | 30 |
| Versão publicada há menos dias que a quarentena (`--min-age`) | 50 |
| Versão saiu **sem o selo de provenance** que a anterior da mesma linha (ou, na primeira de uma major nova, a anterior) tinha | 30 |
| Nome parecido com um pacote popular | 30 |
| Lê o nome do usuário **e** o da máquina, no mesmo arquivo que usa a rede | 25 |
| O npm removeu o pacote original, quase sempre por malware, e deixou um marcador vazio com o nome (`0.0.1-security`) | 25 |
| Script de instalação (`preinstall`/`install`/`postinstall`) | 25 |
| Referência a arquivos sensíveis (`.ssh`, `.npmrc`, `.aws`, os logins do Claude Code, do Codex e do GitHub CLI…) | 25 |
| Persistência: cron, `schtasks`, LaunchAgents, systemd, chave Run do registro (`.bashrc`/`.zshrc` só contam quando surgem numa versão nova) | 25 |
| Endereços de carteira de mais de uma criptomoeda no mesmo arquivo | 25 |
| Usa ferramenta que vasculha o disco atrás de segredos (TruffleHog, Gitleaks) **e** rede, no mesmo arquivo | 25 |
| Entrega o `require` ao escopo global com outro nome (`global['r'] = require`) | 40 |
| Instala outro pacote enquanto roda, sem mostrar nada na tela | 30 |
| Grava um gatilho no VS Code, Claude Code, Cursor, Gemini CLI ou Codex, que roda sozinho ao abrir o projeto | 30 |
| Carrega outro pacote com o nome ou o `require` disfarçado | 30 |
| Código ofuscado (`_0x…`, obfuscator.io, js-confuser) | 25 |
| Executa texto como código dando a ele o `require` | 25 |
| Essa dependência do git é opcional: se falhar, a instalação não avisa (soma com os 15 do git) | 25 |
| Lê `process.env` inteiro ou variáveis de segredo **e** usa rede, no mesmo arquivo | 25 |
| O script de instalação executa um arquivo que baixa, decodifica ou executa comandos | 30 |
| Instala um executável (`bin`) com o nome de um comando do sistema (`node`, `npm`, `git`…), que roda no lugar do verdadeiro | 30 |
| O script de instalação executa um arquivo ilegível (binário, cifrado, grande ou aninhado demais) | 25 |
| Arquivo JS grande demais para a análise completa (acima de 5 MB; até 50 MB, verificado como texto), novo ou alterado | 20 |
| Executa comandos no sistema: `child_process`, `process.execve`, `node:ffi`, `Bun.spawn`… | 20 |
| Script de instalação que baixa ou executa comandos ou pacotes (`curl`, `wget`, `sh`, `npx`, `git clone`, `python -c`…), direto ou por outro script do pacote (`npm run x`) | 20 |
| Script de instalação que é um programa escrito na própria linha (`node -e`) e executa comandos | 20 |
| Decodifica um conteúdo (base64, cifra ou lista de números) **e** executa, no mesmo arquivo | 20 |
| Apaga o arquivo que decodificou e executou | 20 |
| `eval` / `new Function` / `new module.constructor` | 15 |
| Manda instalar uma dependência direto de um repositório git, fora do npm | 15 |
| Publicada por uma conta que nunca tinha publicado o pacote (sem provenance) | 15 |
| Versão publicada há menos de 72 horas | 20 |
| Pacote com menos de 30 dias | 15 |
| Versão nova passou a usar `child_process` ou rede **só no executável** (`bin`) de um pacote que também é biblioteca (no lugar dos 30 pontos) | 10 |
| Script de instalação que esconde tudo o que mostraria na tela (`> /dev/null 2>&1`) | 10 |
| Módulos de rede | 10 |
| Compila código em tempo de execução (`vm`, `module._compile`) | 10 |
| Blobs codificados longos (tabelas de dados embutidas) | 10 |
| Decodifica base64 **e** usa `child_process`, no mesmo arquivo | 10 |
| Arquivo aninhado demais para a análise por AST (verificado só como texto) | 10 |
| Menos de 500 downloads semanais / sem repositório declarado | 10 cada |
| Versão marcada como _deprecated_ | 5 |

**Com uma versão anterior para comparar** (`--base`, `--diff` ou o diff automático do `scan`), só o comportamento **novo** pontua. Medido com `--diff`: uma atualização de rotina do `vite`, do `prisma` ou do `webpack` dá **0**, enquanto um pacote que passa a ler `~/.ssh` dá **ALTO**.

**Dependência nova de um pacote estabelecido** (mais de 100 mil downloads por semana e com mais de um ano quando a versão saiu) é comparada com uma versão do próprio pacote publicada **pelo menos 14 dias antes**, de preferência da mesma major. Assim, adicionar `vite` ou `next` a um projeto não dá ALTO pelo que essas ferramentas sempre fizeram, mas uma versão comprometida, com um script de instalação novo ou código que passou a roubar tokens, continua dando. Os 14 dias garantem que uma versão maliciosa nunca sirva de referência para outra da mesma leva (o nx publicou várias em poucas horas), e o comentário do PR mostra com qual versão comparou. Pacotes recém-criados, pouco baixados ou com a origem trocada no lockfile continuam analisados por inteiro. Se a API de downloads do npm não responder, vale a lista dos 5 mil mais baixados que vem no npm-guard, e o relatório avisa quantos pacotes ficaram sem esse dado.

Nesse caso, se a versão está **no ar há mais de 30 dias**, os comportamentos que ferramentas legítimas também passam a ter (rede, `child_process`, `eval`, ler o `.npmrc`) valem **metade**: das 1.416 versões comprometidas do acervo da Datadog com data conhecida, 1.412 foram descobertas em até um dia, e só uma passou de 14. O que quase só um ataque faz (script de instalação novo, domínio novo, código escondido, senhas, carteiras) continua valendo tudo. Numa **atualização** dentro de um PR não há esse desconto.

Nenhum sinal sozinho prova nada: o objetivo é combinar vários e **apontar onde vale a pena olhar**. Referências a `.env` não são sinalizadas de propósito, porque `dotenv`, `vite` e `next` as usam legitimamente.

## Segurança do próprio npm-guard

Uma ferramenta de segurança tem de ser mais confiável do que aquilo que ela analisa:

- **Nunca executa o código analisado.** Só lê. O tarball é descompactado em memória, nada é extraído para o disco (sem risco de _path traversal_) e há limite de tamanho contra _zip bombs_.
- **Só 3 dependências de runtime**: `commander`, `acorn` e `acorn-walk`. O leitor de `.tar` é próprio, para não depender de mais uma biblioteca.
- **Comentário de PR à prova de injeção.** O lockfile de um PR pode ser escrito por qualquer pessoa; links, imagens, menções (`@usuario`), referências (`#123`) e HTML vindos dele são neutralizados antes de entrar no comentário.
- **Actions fixadas por SHA de commit**, não por tag.
- **Gatilho `pull_request`**, nunca `pull_request_target`, que rodaria com permissão de escrita sobre código de terceiros.
- A Action **nunca instala** as dependências do PR: só lê o lockfile e baixa os tarballs para análise.
- **Um PR pode aprovar a si mesmo** editando o `.npm-guard.json`. A Action avisa no comentário quando isso acontece, mas o jeito de impedir é exigir revisão de quem cuida da segurança: um `CODEOWNERS` com `.npm-guard.json @sua-equipe` e a regra de branch "Require review from Code Owners".

### Por que o npm-guard alerta sobre ele mesmo

Se você o instalar no projeto, o `scan` vai apontar o próprio npm-guard, às vezes em **ALTO**. É esperado: ele passa pelas mesmas regras que os outros pacotes, sem exceção.

| Motivo | Pontos | Até quando |
|---|---|---|
| Executa comandos: o `npm-guard install` chama o npm | 20 | sempre |
| Usa a rede: consulta o registry e a base de malware conhecido (OSV) | 10 | sempre |
| Versão publicada há menos de 72 horas | 20 | 3 dias depois de cada versão |
| Pacote criado há menos de 30 dias | 15 | só no primeiro mês do projeto |
| Menos de 500 downloads por semana | 10 | até ser mais usado |

Uma ferramenta de segurança que se perdoa deixaria passar uma versão comprometida dela mesma. Confira o [código](https://github.com/lucasschiavo95/npm-guard) e aprove a versão que você instalou com `npm-guard allow @lucasschiavo95/npm-guard@<versão>`. Quem usa só por `npx` ou pela GitHub Action não vê esse alerta, porque o npm-guard não entra no lockfile.

## npm-guard e as alternativas

- **`npm audit`** cobre vulnerabilidades já conhecidas. O npm-guard cobre **comportamento suspeito**, que é o que aparece antes de qualquer catalogação. Use os dois.
- **Espera por versões novas** (`minimumReleaseAge` do pnpm e do Renovate, `cooldown` do Dependabot) segura **toda** versão recente, sem olhar o conteúdo, e funciona bem porque quase todo malware é removido em poucos dias. O npm-guard olha **o que a versão faz**, e alerta também sobre o que passou da espera ou entrou com urgência. Os dois se completam, e o `min-age` faz a mesma espera em qualquer gerenciador.
- **Provenance** mostra de onde a versão foi publicada, não se o código é seguro. O npm-guard alerta quando ela some e continua analisando quando ela existe.
- **Serviços como Socket e Snyk** oferecem análise parecida como produto, com bases de dados e equipes dedicadas, e são bem mais maduros do que este projeto. O npm-guard é uma alternativa **local, aberta e simples de auditar**, sem conta nem servidor próprio. Ele só fala com o npm (nome e versão dos pacotes) e com o OSV (nome e versão das dependências do registry do npm; `--no-osv` desliga).

## Testes

```bash
npm test          # compila e roda os testes
npm run coverage  # o mesmo, medindo a cobertura (Node 22.8+); o CI exige 90% das linhas
```

Usa o test runner nativo do Node, **sem dependências extras**, e roda **offline**: um registry falso em memória serve os pacotes de teste. São mais de 600 testes, cobrindo:

- **Ataques reais**: 9 reproduções de 7 incidentes conhecidos (o Shai-Hulud em três variantes), passando pelo mesmo fluxo de um PR (lockfile antes e depois do ataque). Todos dão **ALTO**:

  | Incidente | O que denuncia |
  |---|---|
  | event-stream / flatmap-stream (2018) | dependência nova, recém-criada, que monta um módulo em memória para executar código |
  | ua-parser-js (2021) | `preinstall` novo + passou a usar `child_process` |
  | coa / rc (2021) | `preinstall` novo + código ofuscado |
  | nx "s1ngularity" (2025) | `postinstall` novo + lê `~/.ssh`/`.npmrc` + envia `process.env` pela rede |
  | Shai-Hulud (2025) | `postinstall` executa um arquivo grande demais para analisar |
  | Shai-Hulud, a parte que se espalha (2025) | publica no npm e busca os pacotes do mantenedor + TruffleHog + workflow com `toJSON(secrets)` |
  | Shai-Hulud 2.0 (2025) | `preinstall` novo + registra a máquina como runner do GitHub + sem o provenance de antes |
  | chalk / debug (2025) | versão nova passou a ter código ofuscado |
  | axios / plain-crypto-js (2026) | axios sem o provenance das versões anteriores + dependência nova com dropper ofuscado |

- **Analisador**: fixtures com os padrões de ataque descritos em relatórios públicos (leitura de `~/.npmrc` e `~/.ssh`, `process.env` enviado por requisição, base64 + `eval`, ofuscação, `curl | sh`) e fixtures benignas, para garantir que não geram alarme.
- **Tarballs montados para enganar**: o leitor de tar segue as regras do tar que o npm usa para instalar (tipos de arquivo, blocos de zeros, tamanhos em base-256, cabeçalhos PAX, checksum inválido); código em arquivo sem extensão `.js` carregado por `main`, `bin`, `exports` ou `require` é analisado.
- **Scripts de instalação escondidos**: script que só existe no `package.json` de dentro do tarball, `binding.gyp` que executa comandos (o npm roda o `node-gyp` sozinho) e scripts de dependências embutidas (`bundleDependencies`).
- **Nomes disfarçados**: `require` com o nome do módulo numa constante, em pedaços (`join`, `reverse`, `concat`, `replace`), em base64, hexadecimal ou códigos de caractere, por `Module._load` ou por um `createRequire` renomeado; `fetch` e `process` por outro nome; caminhos como o `~/.npmrc` montados aos poucos; código em caracteres invisíveis.
- **Lockfile que mente**: uma dependência marcada à mão como embutida (`inBundle`) ou de binário por plataforma (`os`/`cpu`), que o npm instala do mesmo jeito, é analisada. Também uma segunda cópia da mesma versão com outro tarball, um `integrity` com dois hashes, um `npm-shrinkwrap.json` (que o npm usa no lugar do `package-lock.json`) e um lockfile limpo de outro gerenciador posto de isca.
- **Arquivos ilegíveis**: código escondido depois de milhares de parênteses aninhados (que estoura a pilha do parser) ou em sintaxe que o parser não lê (Flow, JSX) continua sendo analisado, como texto.
- **Roubo de dados e malware que se espalha**: senhas do navegador, carteiras de criptomoedas, troca de endereço na área de transferência, persistência, publicação no npm e runner do GitHub, cada regra com casos que devem alertar e casos legítimos medidos em projetos reais (axios, @sentry/node, dotenvx, nx, webpack, @octokit, puppeteer, playwright).
- **Pontuação, typosquatting, tarball e lockfile** (`package-lock.json` v1 a v4, `pnpm-lock.yaml`, `yarn.lock` clássico e Berry, `bun.lock`).
- **`scan` ponta a ponta**: diff entre versões, `--base`, allowlist, lockfile adulterado, cache e falha de um pacote sem derrubar o resto.
- **Entradas estranhas**: allowlist editada à mão, pacotes chamados `constructor` ou `toString`, `bun.lockb` binário, registry que não responde, PR com centenas de alertas e o script que comenta no PR.
- **Precisão e `baseline`**: prosa e URLs não viram "arquivo sensível", uma atualização que mantém o comportamento não alerta, uma que passa a ler `~/.ssh` alerta ALTO, e o `baseline` aceita ferramentas de build mas não pacotes com sinal forte.
- **Segurança do comentário de PR**: nada vindo do lockfile vira link, imagem, menção ou HTML.
- **Documentação e dependências**: cada sinal tem de estar explicado em [docs/ALERTAS.md](docs/ALERTAS.md) com os pontos certos, e nenhuma dependência pode exigir um Node mais novo do que o npm-guard promete.

O CI roda tudo em Linux, Windows e macOS, com Node 18 a 26, inclusive um scan real e a própria GitHub Action. Um workflow à parte mede os alarmes falsos em 563 pacotes legítimos reais, com versões fixas, e reprova se algum subir de nível (ver [Limitações](#limitações-leia-antes-de-confiar)). Depois de cada publicação, e uma vez por semana, outro workflow instala o pacote do npm nos três sistemas e nas quatro versões do Node e testa todos os comandos.

> As fixtures são **sintéticas e inertes**: nunca são executadas, só lidas pelo parser, e usam hosts `.invalid`. Não há malware real no repositório. Os incidentes acima são reproduções dos padrões descritos nos relatórios públicos, não os pacotes originais (que o npm já removeu).

## Limitações (leia antes de confiar)

O npm-guard é uma **heurística**: pontuação alta pede revisão manual; pontuação baixa **não prova** que o pacote é seguro.

- **Falsos positivos no primeiro scan.** Sem versão anterior no lockfile, um pacote estabelecido é comparado com uma versão dele de pelo menos 14 dias antes (ver [Como funciona](#como-funciona)); os outros são analisados por inteiro, e ferramentas de build pouco baixadas ou recém-criadas aparecem como risco. Rode `npm-guard baseline` depois de revisar: a partir daí só o que **mudar** volta a alertar.
- **Alarmes falsos medidos em pacotes legítimos.** Um workflow analisa 563 versões fixadas (os 500 pacotes mais baixados do npm e mais 63 ferramentas grandes, nativas ou de linha de comando) nos três cenários de um PR, e reprova se algum caso subir de nível (`scripts/benignos.mjs`, base em `bench/benignos.json`):
  - **atualização dentro da major**, o PR típico do Dependabot: **nenhum ALTO** e 2 MÉDIO em 481;
  - **atualização de major**: 13 ALTO (2,9%) e 14 MÉDIO em 452, quase sempre um script de instalação novo, ou rede e leitura de arquivos sensíveis que a versão nova passou a ter (pnpm 11 → 12, vite 7 → 8, @sentry/cli 3 → 4);
  - **dependência nova**: 2 ALTO (0,4%) e 5 MÉDIO em 563. Antes da comparação com uma versão estabelecida eram 32 ALTO (5,7%), quase todos ferramentas de build, CLIs de deploy e SDKs de observabilidade (vite, next, prisma, wrangler, dd-trace). Os 2 que sobram são um pacote sem versão de referência (`@sentry/cli`) e um pouco baixado (`@apminsight/native-stats`, com script de instalação que roda `npx`).
- **Numa dependência nova de pacote estabelecido, o que ele já fazia não conta.** Só pontua o que mudou desde uma versão de pelo menos 14 dias antes. Um pacote popular malicioso desde sempre, ou um ataque que passe mais de 14 dias sem ser descoberto, não alertaria por esse caminho. Nas 219 bibliotecas comprometidas do acervo da Datadog, tratando **todas** como estabelecidas (o pior caso), as em ALTO foram de 207 para 212 e 3 deixaram de ter alerta, porque o alerta delas vinha só do uso de rede, que o pacote sempre teve, e não do código malicioso. Com a quarentena de 3 dias, 217 em ALTO antes e depois. O desconto para versões no ar há mais de 30 dias foi medido do mesmo jeito, supondo que cada uma delas tivesse sobrevivido 31 dias: nenhuma mudou de nível. A data de descoberta é a do acervo, que pode ter menos dos ataques que demoram a ser vistos.
- **O `baseline` aceita o que já está no lockfile.** Um pacote já comprometido hoje, sem sinal forte, seria aceito. Por isso ele deixa de fora os pacotes com sinal forte, as versões publicadas há menos de 72 horas e as que perderam o selo de provenance.
- **Não distingue intenção.** Ele vê comportamentos. Uma versão comprometida de uma biblioteca legítima tem os mesmos sinais que a original; é o **diff** que ajuda.
- **Provenance não prova que a versão é legítima.** A falta dele numa versão que antes tinha (`provenance-lost`) é sinal de conta roubada, mas a presença não absolve: das 219 bibliotecas comprometidas do acervo da Datadog, **20, todas de 2026** (TanStack, Red Hat, OpenSearch e outras), saíram pelo GitHub Actions do próprio projeto, com provenance, porque o ataque tomou o CI e não só um token. Por isso o npm-guard não dá desconto a versões com provenance: medimos um desconto assim, e ele tiraria de ALTO 7 dessas versões.
- **O diff é por pacote, não por arquivo.** Numa versão nova, um comportamento que o pacote já tinha em algum arquivo (rede, `child_process`…) não pontua de novo quando aparece num arquivo novo. Isso evita alarme a cada atualização de ferramentas de build, mas uma biblioteca que já executa processos pode ganhar mais um sem alerta; os sinais combinados no mesmo arquivo (`env-exfil`, `decode-exec`) e os de publicação continuam valendo.
- **Só analisa JavaScript**: os `.js`, `.cjs` e `.mjs`, os arquivos que os scripts de instalação executam e os que o Node pode carregar como JavaScript (`main`, `bin`, `exports` e `require` com texto fixo, de qualquer extensão). Nomes de módulo e caminhos montados com constantes e operações simples de texto são resolvidos; os que dependem de algo que só existe em execução (uma função própria que decifra, um arquivo lido, a rede) não são. Arquivos acima de 5 MB (bundles como o do `plotly.js`) são verificados só como texto, até 50 MB; acima disso, não são lidos. Binários e WASM não são inspecionados, e pacotes só com um binário para uma plataforma (`@esbuild/*`: o nome cita a plataforma, mais de 1 MB, sem script de instalação nem ponto de entrada em JavaScript) só têm os metadados analisados.
- **No `yarn.lock` não dá para separar devDependencies**: o formato não registra isso, então `--prod` é ignorado (com aviso). Também não guarda o hash sha512 no yarn 2+, então lá a verificação de integridade do lockfile não se aplica.
- **Typosquatting só por distância de edição**: compara com os 5 mil pacotes mais baixados e ignora nomes populares com menos de 5 letras para não gerar falsos positivos. Imitações com prefixo ou sufixo (`plain-crypto-js` × `crypto-js`, `react-dom-builtin`, `express-v4`) não são pegas por essa regra, mas os outros sinais costumam pegar: dos 76 pacotes maliciosos do acervo da Datadog com o nome de um pacote popular mais um afixo que finge ser o mesmo pacote (`-js`, `-v4`, `-latest`, `plain-`, `node-`…), 74 dão ALTO contando a idade da versão (script de instalação, pacote recém-criado). Uma regra para esses nomes foi medida e descartada: acrescentaria 1 caso e marcaria nomes legítimos como `dedent-js` e `http-proxy-3`.
- **A regra de worm vê o jeito comum de publicar.** `worm-publish` pega `npm publish` (e equivalentes) junto com a busca de pacotes do mantenedor ou a troca do script de instalação. Um malware que publique chamando a API do registry direto (`PUT` no pacote), sem o CLI, não é pego por ela; os outros sinais (token, rede, script de instalação novo) continuam valendo.
- **A consulta ao OSV sai da sua máquina**: envia ao `api.osv.dev` o nome e a versão das dependências do registry npm (as de mirror e as sem URL no lockfile, que podem ser privadas, não vão). Desligue com `--no-osv` ou `osv: false`. Se o OSV não responder, a análise segue sem essa camada e o relatório avisa.
- **Patches não são analisados.** Um `patchedDependencies` (npm 12, pnpm e bun) ou o protocolo `patch:` do yarn muda o código do pacote depois do download, com um arquivo do seu repositório. O relatório avisa quando um PR cria ou troca um; o conteúdo do `.patch` é para você revisar.
- **Dependências fora do registry npm** (git, URL, tarball solto) não são analisadas. Num PR (`--base`), as que **passaram** a vir de fora do registry alertam como risco alto; as que já estavam na base são só listadas.
- **Mirror do registry** (Artifactory, Nexus, Verdaccio, npmmirror): o pacote é analisado a partir do npm, desde que o lockfile traga o hash sha512, e esse hash tem de ser o publicado no npm (senão é risco alto). O mesmo vale para o `package-lock.json` sem `resolved` (opção `omit-lockfile-registry-resolved` do npm). Pacote **privado** do mirror, que não está no npm, aparece na lista de não analisados. Se nada pôde ser analisado, o resultado avisa em vez de dizer que está tudo certo.
- **Testado contra malware real, com ressalvas.** Rodou em 721 amostras do [acervo público da Datadog](https://github.com/DataDog/malicious-software-packages-dataset) (2024 a 2026), lidas só como texto, numa máquina isolada:
  - **bibliotecas legítimas comprometidas**, comparadas com a versão anterior, como num PR: **180 de 206 em ALTO** e 201 (98%) com alerta. Contando a idade da versão no dia seguinte à descoberta (`recent-release`), **200** em ALTO; com a quarentena de 3 dias (`min-age: 3`), **204**;
  - **pacotes criados para atacar**, avaliados como no dia em que foram descobertos: **366 de 499 em ALTO** e 481 (96%) com alerta. Contando a idade da versão, **421** em ALTO; com a quarentena de 3 dias, **471**. Os que passam quase sempre não têm código que rode na instalação (só reservam o nome, são spam ou trazem só um binário) ou deixam o código malicioso numa dependência, que o `scan` do lockfile analisa à parte;
  - **nas amostras mais novas o resultado é pior.** Em 275 pacotes maliciosos de agosto a outubro de 2026 (um por nome, sorteados), **116 em ALTO** e 199 (72%) com alerta; contando a idade da versão, 144 e 232 (84%). Em outras 256 do mesmo período, que o projeto nunca tinha visto, foi pior ainda: **113 em ALTO** e 133 (52%) com alerta, sem contar a idade. A maior parte dos que passam não tem código malicioso no próprio pacote (famílias com nome de empresa e versão 100.0.0, spam sem JavaScript, só um binário), mas alguns têm: ofuscadores menos comuns e um código cifrado dividido entre vários pacotes;
  - **com as regras da 0.5.45**, em 317 pacotes de abril a junho de 2026 que o projeto nunca tinha visto (um por nome): **248 em ALTO** (antes, 238) e 270 (85%) com alerta, sem contar a idade da versão. Boa parte é de campanhas que o projeto já conhecia por outros pacotes, então espere menos numa campanha nova;
  - **um backdoor acrescentado a uma biblioteca que já usava rede só é pego se o endereço estiver escrito na chamada.** O `xrpl` e o `@solana/web3.js` passaram a mandar chaves privadas para um domínio novo com um `fetch("https://…")`, e o `new-endpoint` acusa (MÉDIO; ALTO contando a idade da versão). Um endereço montado em tempo de execução, ou um domínio que a biblioteca já chamava, passa;
  - o acervo foi montado principalmente com o GuardDog, outra ferramenta de detecção, então os números podem favorecer quem procura padrões parecidos. As 9 reproduções de ataques dos testes automáticos são reconstruídas a partir dos relatórios públicos.
- **Testado numa Action de verdade**, num repositório de teste no GitHub, com PRs reais: dependência comum, dependência com script de instalação (reprova e depois é aprovada no `.npm-guard.json`), PR do Dependabot, monorepo com pnpm e yarn em subpastas (um job por lockfile), lockfile adulterado (o `resolved` e a integridade trocados: ALTO 100, reprova e aparece no Code scanning) e PR com 1.295 dependências novas. Os problemas encontrados ali (a troca de origem no lockfile que passava sem análise, o alerta que não aparecia no Code scanning, o comentário de um lockfile sobrescrito pelo de outro e o cache que não era salvo num PR reprovado) foram corrigidos.
- **Testado em projetos reais.** Rodou em 24 projetos (Next.js, Vite, Expo, T3, Outline, Strapi, shadcn/ui, n8n, SvelteKit, NestJS, Excalidraw, Jest, Elysia, Astro, React, Prettier, Docusaurus, Ghost, Hono, Express, ESLint, opencode, npm/cli e o repositório do Vite), mais de 35 mil pacotes nos quatro formatos de lockfile, sem nenhum erro e com memória limitada a 1 GB, e em 5 PRs simulados (o lockfile atual comparado com o de meses antes, em React, Strapi, Prettier, opencode e npm/cli). Os falsos positivos encontrados nesses testes foram corrigidos; as regras de carteiras, worm, persistência, varredura de segredos e senhas do navegador não acusaram nenhum pacote legítimo, e as de serviço de coleta e código escondido não dispararam em nenhum de 3.000 pacotes legítimos.

## Roadmap

- [x] Suporte a `pnpm-lock.yaml` e `yarn.lock`
- [x] Suporte a `bun.lock` (o `bun.lockb` binário não: gere o texto com `bun install --save-text-lockfile`)
- [x] Lista de typosquatting com os ~5 mil pacotes mais baixados
- [x] Publicação no npm
- [x] Saída da ferramenta também em inglês
- [x] Regras para carteiras de criptomoedas, área de transferência e persistência

## Estrutura

```text
action.yml          GitHub Action (composite)
docs/ALERTAS.md     o que cada alerta significa, com exemplos (ALERTS.md em inglês)
examples/           workflow de exemplo para copiar
src/
  cli.ts            comandos e flags (commander)
  scan.ts           um pacote: metadados → tarball → análise → pontuação
  install.ts        o que a instalação executa: scripts, binding.gyp, dependências embutidas
  safe-install.ts   comando install: atualiza só o lockfile, analisa e então instala
  scan-lock.ts      lockfile inteiro: paralelismo, cache, diff, allowlist, baseline
  lockfile.ts       leitor de package-lock.json, pnpm-lock.yaml, yarn.lock e bun.lock
  lock-format.ts    leitor estrito do formato do pnpm-lock.yaml e do yarn.lock
  registry.ts       registry.npmjs.org e api.npmjs.org
  tarball.ts        download, verificação de hash e leitor de tar/gzip mínimo
  analyzer.ts       regras de detecção por AST
  analyzer-pool.ts  divide pacotes grandes entre os núcleos da máquina (analyzer-worker.ts)
  walk.ts           percorre a árvore de cada arquivo
  resolve.ts        o que um nome ou texto vale: constantes, pedaços, codificados e apelidos de require/fetch/process
  remote-deps.ts    dependências que vêm de um site ou do git, fora do npm
  native-file.ts    programa executável com nome de arquivo de dados
  osv.ts            consulta à base de malware conhecido
  pr-config.ts      o que o PR muda na instalação fora do lockfile
  typosquat.ts      distância de edição com troca de letras contra os nomes populares
  popular.ts        os 5 mil pacotes mais baixados (gerado por scripts/update-popular.mjs)
  score.ts          pesos e nível de risco
  sarif.ts          saída SARIF para a aba Security do GitHub
  report.ts         saída no terminal e em Markdown (comentário de PR)
  summary.ts        o que cada saída mostra e seus limites, calculado num lugar só
  i18n.ts           português e inglês
  cache.ts, config.ts, http.ts, pool.ts, types.ts
scripts/            executor dos testes, lista de populares, comentário de PR da Action e teste diferencial do tar
test/               testes (node --test) e utilitários (registry falso)
```

## Contribuindo

Issues e pull requests são bem-vindos. O que mais ajuda:

- **Falsos positivos**: abra uma issue com o pacote e a versão (principalmente depois do `baseline`, que é quando um alerta deveria significar algo).
- **Padrões de ataque** que o analisador não reconhece, descritos em relatórios públicos.
- **Lista de nomes populares**: para atualizar, rode `npm run build && node scripts/update-popular.mjs`.

Antes de abrir um PR, rode `npm test`. Detalhes e regras do projeto no [CONTRIBUTING.md](CONTRIBUTING.md).

## Licença

[MIT](LICENSE)
