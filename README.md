# npm-guard

CLI que analisa pacotes npm em busca de sinais de malware **antes** de você instalar.
Baixa o tarball em memória (nada é escrito em disco nem executado), lê o código com um parser de AST e devolve uma pontuação de risco com os motivos.

## Uso

```bash
npm install
npm run build
npm link                         # opcional: cria o comando `npm-guard` no sistema

# Projeto inteiro (package-lock.json)
npm-guard scan                   # mostra só o que é MÉDIO ou ALTO
npm-guard scan --all             # mostra todos
npm-guard scan --prod            # ignora devDependencies
npm-guard scan --fail-on alto    # para CI: código 1 se houver risco ALTO não aprovado
npm-guard allow tsx@4.23.15      # aprova uma versão exata depois de revisar

# Um pacote
node dist/cli.js check lodash
node dist/cli.js check express@4.18.2 axios -v      # -v mostra arquivo:linha de cada ocorrência
node dist/cli.js check meu-pacote --diff            # compara com a versão anterior
node dist/cli.js check pkg --json --fail-on alto    # para CI: sai com código 1 se risco >= ALTO
```

Em desenvolvimento: `npm run dev -- check lodash`.

## Como o `scan` funciona

- Lê `package-lock.json` (formatos v1, v2 e v3) e analisa tudo em paralelo (`-c 6` por padrão).
- **Cache** em `~/.npm-guard/cache.json` (7 dias): a segunda execução é quase instantânea.
- **Diff automático**: guarda o que viu no último scan; pacote que mudou de versão é comparado com a versão anterior.
- **Allowlist** em `.npm-guard.json` (ao lado do lockfile): versões exatas já revisadas. Subiu a versão, o alerta volta.
- **Integridade do lockfile**: compara o hash do `package-lock.json` com o publicado no registry. Divergência é risco ALTO e **não pode ser silenciada** pela allowlist.
- Dependências vindas de git, URL ou outro registry são listadas como **não analisadas**.
- Pacotes de binário por plataforma (`@esbuild/*`, `@swc/*`…) só têm os metadados analisados, para não baixar centenas de MB.

## O que verifica

**Metadados:** idade do pacote, typosquatting (distância de Levenshtein), downloads semanais,
repositório declarado, scripts `preinstall/install/postinstall` (e se baixam/executam comandos),
pacote deprecated, hash do tarball contra o `dist.integrity` do registry.

**Análise estática (AST com acorn):** `child_process`, módulos de rede, `eval`/`new Function`,
leitura de `process.env` inteiro ou de variáveis tipo TOKEN/SECRET, caminhos sensíveis
(`.ssh`, `.npmrc`, `.aws`…), base64 + execução, ofuscação (`_0x…`, blobs codificados, alta entropia).

**Diff entre versões (`--diff`):** avisa quando uma versão passa a usar `child_process`, rede ou
caminhos sensíveis que a anterior não usava. É o sinal mais forte contra ataques de supply chain.

## Estrutura

```
src/
  cli.ts        comandos e flags (commander)
  scan.ts       orquestra: metadados → tarball → análise → pontuação
  registry.ts   registry.npmjs.org e api.npmjs.org
  tarball.ts    download, verificação de hash e leitor de tar/gzip mínimo (sem dependência)
  analyzer.ts   regras de detecção por AST
  typosquat.ts  nomes populares + Levenshtein
  score.ts      pesos e nível de risco
  report.ts     saída no terminal
```

## Limitações conhecidas

- É heurística: pontuação alta pede revisão manual, pontuação baixa não prova que é seguro.
- Pacotes legítimos que baixam binários no `postinstall` (ex.: esbuild) tendem a pontuar alto.
- Só analisa arquivos `.js/.cjs/.mjs`; binários e WASM não são inspecionados.
- A lista de typosquatting tem ~50 nomes; troque pelos ~5 mil mais baixados.
- A API de downloads (`api.npmjs.org`) é opcional: se falhar, o sinal é ignorado.

- Na primeira execução, bibliotecas legítimas que leem o `process.env` inteiro e usam rede (axios, debug) ou executam processos (tsx, typescript) aparecem como risco. Revise uma vez e aprove com `npm-guard allow`.
- `scan` lê só `package-lock.json` (npm). `pnpm-lock.yaml` e `yarn.lock` ainda não são suportados.

## Próximos passos

1. GitHub Action que comenta no PR só com dependências novas/alteradas
2. Suporte a `pnpm-lock.yaml` e `yarn.lock`
3. Suíte de testes com pacotes maliciosos documentados em relatórios públicos
