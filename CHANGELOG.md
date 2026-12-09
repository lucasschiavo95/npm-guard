# Changelog

## 0.4.2
- Publicado no npm: `npm install -g @lucasschiavo95/npm-guard` ou `npx @lucasschiavo95/npm-guard scan`.
- `--version` passa a ler a versão do `package.json`.
- README com a instalação via npm.

## 0.4.1
- README em inglês (`README.en.md`) e GIF de demonstração.
- Pacote pronto para publicação no npm (`files`, `repository`, `keywords`, `prepublishOnly`) e workflow de publicação com provenance.
- `SECURITY.md`, templates de issue (falso positivo e bug) e Dependabot.
- Sem mudança de comportamento.

## 0.4.0
- **Pontuação por diff**: numa atualização, só o comportamento novo pontua.
- **`npm-guard baseline`**: aceita o estado atual do lockfile (menos pacotes com sinal forte).
- Regras mais precisas: caminhos sensíveis só quando a string é um caminho; `.env` deixou de ser sinalizado; blobs codificados valem 10; `env-exfil` e `decode-exec` exigem o mesmo arquivo; nomes com escopo não disparam typosquatting por 2 edições.
- 79 testes.

## 0.3.1
- 56 testes automatizados, offline.
- Correção: typosquatting com troca de letras (`lodahs`, `axois`). Removida a dependência `fastest-levenshtein`.

## 0.3.0
- `scan --base` (só o que mudou em relação a outro lockfile) e `scan --markdown`.
- GitHub Action que comenta no PR.

## 0.2.0
- `scan` do `package-lock.json` inteiro, com cache, diff automático, allowlist (`allow`) e verificação de integridade do lockfile.

## 0.1.0
- `check` de um pacote: metadados do registry e análise estática do código.
