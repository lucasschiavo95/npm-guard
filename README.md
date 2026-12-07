# npm-guard

Analisa pacotes npm em busca de sinais de malware **antes** de você instalar, e avisa nos pull requests quando uma dependência nova ou atualizada parece suspeita.

Baixa o tarball em memória (nada é escrito em disco nem executado), lê o código com um parser de AST e devolve uma pontuação de risco com os motivos.

> **É heurística, não garantia.** Pontuação alta pede revisão manual; pontuação baixa não prova que o pacote é seguro.

## Instalação

Requer Node.js 18 ou superior.

```bash
git clone https://github.com/seu-usuario-aqui/npm-guard.git
cd npm-guard
npm install
npm run build
npm link          # cria o comando `npm-guard` no sistema
```

Confira:

```bash
npm-guard --version
npm-guard check express
```

No Windows (Git Bash), se o comando não for encontrado depois do `npm link`, adicione a pasta global do npm ao PATH:

```bash
echo 'export PATH="$PATH:/c/Users/seu-usuario-aqui/AppData/Roaming/npm"' >> ~/.bashrc
source ~/.bashrc
```

Sem o `npm link`, rode direto: `node dist/cli.js check express`. Para desenvolver sem compilar: `npm run dev -- check express`.

## Uso

### Projeto inteiro (`package-lock.json`)

```bash
npm-guard scan                   # mostra só o que é MÉDIO ou ALTO
npm-guard scan --all             # mostra todos
npm-guard scan --prod            # ignora devDependencies
npm-guard scan --fail-on alto    # código de saída 1 se houver risco ALTO não aprovado
npm-guard scan --base outro-lock.json   # só o que é novo ou mudou em relação a outro lockfile
npm-guard scan --markdown        # saída em Markdown (usada pela GitHub Action)
npm-guard allow tsx@4.23.15      # aprova uma versão exata depois de revisar
```

- **Cache** em `~/.npm-guard/cache.json` (7 dias): a segunda execução é quase instantânea.
- **Diff automático**: guarda o que viu no último scan; pacote que mudou de versão é comparado com a versão anterior.
- **Allowlist** em `.npm-guard.json` (ao lado do lockfile): versões exatas já revisadas. Subiu a versão, o alerta volta. Versione esse arquivo no Git.
- **Integridade do lockfile**: compara o hash do `package-lock.json` com o publicado no registry. Divergência é risco ALTO e **não pode ser silenciada** pela allowlist.
- Dependências vindas de git, URL ou outro registry são listadas como **não analisadas**.
- Pacotes de binário por plataforma (`@esbuild/*`, `@swc/*`…) só têm os metadados analisados, para não baixar centenas de MB.

### Um pacote

```bash
npm-guard check lodash axios
npm-guard check express@4.18.2 -v      # -v mostra arquivo:linha de cada ocorrência
npm-guard check pkg --diff             # compara com a versão anterior
npm-guard check pkg --json --fail-on alto
```

## GitHub Action

Em cada pull request que altera o `package-lock.json`, a Action analisa **só as dependências novas ou alteradas** em relação à branch base e comenta o resultado no PR (o mesmo comentário é atualizado a cada push).

Crie `.github/workflows/npm-guard.yml` no seu projeto:

```yaml
name: npm-guard

on:
  pull_request:
    paths:
      - package-lock.json

permissions:
  contents: read
  pull-requests: write # para comentar no PR

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: seu-usuario-aqui/npm-guard@v0.3.1
        with:
          fail-on: alto # ou "medio"; "none" só comenta
```

Em um projeto real, prefira fixar as actions por SHA de commit (veja `examples/npm-guard.yml`).

| Entrada | Padrão | O que faz |
|---|---|---|
| `lockfile` | `package-lock.json` | Caminho do lockfile, relativo à raiz do repositório |
| `fail-on` | `none` | Reprova o job se houver dependência não aprovada com risco >= `medio` ou `alto` |
| `min-level` | `medio` | Nível mínimo mostrado no relatório |
| `comment` | `true` | Comenta no PR (o resumo do job é sempre gerado) |
| `node-version` | `22` | Versão do Node |

Notas de segurança:

- A Action **nunca instala nem executa** as dependências do PR: só lê o lockfile e baixa os tarballs para analisar.
- Use o gatilho `pull_request`, **não** `pull_request_target`: ele rodaria com permissões de escrita sobre código de terceiros.
- Em PRs de forks o token é somente leitura: o comentário falha sem derrubar o job, e o relatório continua no resumo do job.
- Tudo que vem do lockfile é sanitizado antes de entrar no comentário (links, imagens, menções e HTML são neutralizados).
- A Action precisa do checkout padrão (com credenciais) para buscar o lockfile da branch base. Sem ele, analisa todas as dependências.

## O que verifica

**Metadados:** idade do pacote, typosquatting (distância de edição com troca de letras, como `lodahs`), downloads semanais, repositório declarado, scripts `preinstall/install/postinstall` (e se baixam ou executam comandos), pacote deprecated, hash do tarball contra o `dist.integrity` do registry.

**Análise estática (AST com acorn):** `child_process`, módulos de rede, `eval`/`new Function`, leitura de `process.env` inteiro ou de variáveis tipo TOKEN/SECRET, caminhos sensíveis (`.ssh`, `.npmrc`, `.aws`…), base64 + execução, ofuscação (`_0x…`, blobs codificados, alta entropia).

**Diff entre versões:** avisa quando uma versão passa a usar `child_process`, rede ou caminhos sensíveis que a anterior não usava. É o sinal mais forte contra ataques de supply chain.

## Testes

```bash
npm test
```

Usa o test runner nativo do Node (sem dependências extras) e roda **offline**: um registry falso em memória serve os pacotes de teste. Cobre:

- **Analisador**: fixtures sintéticas com os padrões de ataque descritos em relatórios públicos de incidentes (leitura de `~/.npmrc` e `~/.ssh`, despejo de `process.env` em requisição, payload em base64 + `eval`, ofuscação, shell com `curl | sh`) e fixtures benignas para garantir que não geram alarme.
- **Pontuação, typosquatting, tarball e lockfile** (formatos v1, v2 e v3).
- **Ponta a ponta do `scan`**: diff entre versões, `--base`, allowlist, lockfile adulterado, cache, binários por plataforma e falha de um pacote sem derrubar o resto.
- **Segurança do comentário de PR**: nada vindo do lockfile vira link, imagem, menção ou HTML.

As fixtures são **inertes**: nunca são executadas, só lidas pelo parser, e usam hosts `.invalid`. Não há malware real no repositório.

## Estrutura

```
action.yml          GitHub Action (composite)
examples/           workflow de exemplo para copiar
src/
  cli.ts            comandos e flags (commander)
  scan.ts           um pacote: metadados → tarball → análise → pontuação
  scan-lock.ts      lockfile inteiro: paralelismo, cache, diff, allowlist
  lockfile.ts       leitor de package-lock.json (v1, v2 e v3)
  registry.ts       registry.npmjs.org e api.npmjs.org
  tarball.ts        download, verificação de hash e leitor de tar/gzip mínimo (sem dependência)
  analyzer.ts       regras de detecção por AST
  typosquat.ts      nomes populares + Levenshtein
  score.ts          pesos e nível de risco
  cache.ts, config.ts, http.ts, pool.ts, report.ts, types.ts
test/               testes (node --test) e utilitários (registry falso)
```

## Limitações conhecidas

- Na primeira execução, bibliotecas legítimas que leem o `process.env` inteiro e usam rede (axios, debug) ou executam processos (tsx, typescript, esbuild) aparecem como risco. Revise uma vez e aprove com `npm-guard allow`.
- Só analisa arquivos `.js/.cjs/.mjs`; binários e WASM não são inspecionados.
- Lê apenas `package-lock.json` (npm). `pnpm-lock.yaml` e `yarn.lock` ainda não são suportados.
- A lista de typosquatting tem ~50 nomes e ignora nomes populares com menos de 5 letras (vue, zod…) para não gerar falsos positivos; troque pelos ~5 mil mais baixados.
- A API de downloads (`api.npmjs.org`) é opcional: se falhar, o sinal é ignorado.

## Próximos passos

1. Suporte a `pnpm-lock.yaml` e `yarn.lock`
2. Lista de typosquatting completa
3. Suíte de testes com pacotes maliciosos documentados em relatórios públicos

## Licença

MIT
