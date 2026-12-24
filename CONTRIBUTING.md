# Contribuindo com o npm-guard

_[English below](#contributing-english)._

Obrigado pelo interesse! Issues e pull requests são bem-vindos.

## O que mais ajuda

- **Falsos positivos**: um pacote legítimo marcado como MÉDIO ou ALTO. Abra uma issue com o template "Falso positivo", informando o pacote e a versão.
- **Ataques não detectados**: um padrão de malware descrito em relatório público que o analisador não reconhece. Inclua o link do relatório.
- **Formatos de lockfile**: um `package-lock.json`, `pnpm-lock.yaml` ou `yarn.lock` que o npm-guard lê errado.

Vulnerabilidades **no próprio npm-guard** não vão em issue pública: veja o [SECURITY.md](SECURITY.md).

## Ambiente de desenvolvimento

Requer Node.js 18 ou superior.

```bash
git clone https://github.com/lucasschiavo95/npm-guard.git
cd npm-guard
npm install
npm test          # compila (tsc) e roda os testes
npm run coverage  # o mesmo, medindo a cobertura (Node 22.8+; o CI exige 90% das linhas)
node dist/cli.js scan package-lock.json
```

## Regras do projeto

- **Nunca executar código de pacote analisado.** O npm-guard só lê: o tarball é aberto em memória e o código passa pelo parser (acorn). Nada de `require`, `eval` ou `child_process` sobre o conteúdo analisado.
- **Poucas dependências.** Hoje são três em tempo de execução (`acorn`, `acorn-walk`, `commander`). Uma dependência nova precisa de um bom motivo: este é um projeto de segurança da cadeia de suprimentos.
- **Toda regra nova vem com teste**, do caso que deve alertar e de um caso parecido e legítimo que não deve.
- **Fixtures de malware são sintéticas e inertas**: imitam o padrão do ataque, usam hosts com o TLD reservado `.invalid` e nunca são executadas (veja `test/incidents.test.mjs`).
- **Mensagens nos dois idiomas**: todo texto para o usuário passa por `t("português", "english")` (`src/i18n.ts`).
- **Mudanças de comportamento entram no [CHANGELOG.md](CHANGELOG.md)**, na seção "Não publicado".
- **Pesos e motivos dos sinais ficam na tabela `SIGNALS` de `src/score.ts`**; `buildReport` só decide quando cada sinal entra. Mudou um peso? Atualize também a tabela de pontuação do README.
- **O leitor de tar (`src/tarball.ts`) tem de ler o que o npm instala.** Mexeu nele? Rode o teste diferencial contra o tar do npm: `npm run build && npm install --no-save tar@7 && node scripts/compare-tar.mjs lodash express` (deve terminar com 0 diferenças).
- Mudou uma regra de detecção ou um peso? Aumente `RULES_VERSION` em `src/cache.ts` para invalidar os resultados em cache.
- **Quanto cada saída mostra** (motivos por pacote, ocorrências, tamanho do comentário de PR…) fica em `LIMITS`, em `src/summary.ts`; o que terminal, Markdown e SARIF listam vem de `summarize()`, para as três concordarem.
- O compilador roda com verificações extras (`noUnusedLocals`, `noImplicitReturns`…): `npm test` falha se sobrar variável ou parâmetro sem uso.

## Pull requests

1. Crie uma branch a partir de `main`.
2. Rode `npm test` antes de abrir o PR. O CI do PR roda em Linux (Node 18, 20, 22, 24 e 26) e Windows; o macOS roda num workflow próprio (`macos.yml`), no push para a `main`, e depois de cada publicação (os runners macOS do GitHub às vezes ficam sem capacidade, e isso não deve reprovar o CI).
3. Descreva o que mudou e por quê; para regra de detecção, cite o ataque ou o falso positivo que motivou a mudança.

---

## Contributing (English)

Thanks for your interest! Issues and pull requests are welcome, in English or Portuguese.

- **False positives**: open an issue with the package name and version.
- **Missed attacks**: describe the pattern and link the public report.
- **Security issues in npm-guard itself**: do not open a public issue, see [SECURITY.md](SECURITY.md).

Development: Node.js 18+, then `npm install` and `npm test`.

Project rules: never execute analyzed code (read and parse only), keep runtime dependencies minimal, add a test for every rule (one case that should alert and one similar legitimate case that should not), keep malware fixtures synthetic and inert, write user-facing text with `t(pt, en)`, record behavior changes in the CHANGELOG, and after changing the tar reader run `node scripts/compare-tar.mjs` (it needs `npm install --no-save tar@7`) to check it still reads what npm installs.
