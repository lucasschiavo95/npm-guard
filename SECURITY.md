# Política de segurança

_[English below](#security-policy-english)._

O npm-guard é uma ferramenta de segurança, então vulnerabilidades nele são levadas a sério.

## Como reportar

**Não abra uma issue pública** para uma vulnerabilidade. Use o relato privado do GitHub:
na aba **Security** do repositório, clique em **Report a vulnerability**.

Inclua o que você fez, o que esperava e o que aconteceu, e, se possível, um exemplo mínimo que reproduza o problema.

## O que conta como vulnerabilidade

- Execução de código do pacote analisado (o npm-guard só deve **ler** o código, nunca executá-lo).
- Escrita de arquivos fora de `~/.npm-guard` e do `.npm-guard.json` do projeto.
- Injeção no comentário de PR gerado pela Action (links, imagens, menções ou HTML vindos do lockfile).
- Formas de burlar a verificação de integridade do lockfile (hash ou URL do tarball) ou de silenciá-la com a allowlist.
- Diferenças entre o que o npm instala e o que o npm-guard analisa: arquivos de um tarball que o npm instala e o npm-guard não lê, código que o Node carrega e o npm-guard não analisa, scripts que a instalação executa e o npm-guard não vê.
- Sequências de controle vindas de um pacote ou lockfile que chegam cruas ao terminal.
- Consumo desproporcional de memória ou de disco causado por um tarball ou lockfile malicioso.

## O que **não** conta

Um pacote malicioso que o npm-guard **analisa** mas não detecta, ou um pacote legítimo marcado como risco, **não** é uma vulnerabilidade: é uma limitação conhecida de uma heurística (veja a seção "Limitações" do README).
Para isso, abra uma issue pública.

## Versões com suporte

Apenas a versão mais recente recebe correções.

---

# Security policy (English)

npm-guard is a security tool, so vulnerabilities in it are taken seriously.

## How to report

**Do not open a public issue** for a vulnerability. Use GitHub's private reporting: in the repository's **Security** tab, click **Report a vulnerability**.

Include what you did, what you expected and what happened and, if possible, a minimal example that reproduces the problem.

## What counts as a vulnerability

- Running code from the analyzed package (npm-guard must only **read** the code, never execute it).
- Writing files outside `~/.npm-guard` and the project's `.npm-guard.json`.
- Injection into the PR comment the Action writes (links, images, mentions or HTML coming from the lockfile).
- Ways to bypass the lockfile integrity check (tarball hash or URL) or to silence it with the allowlist.
- Differences between what npm installs and what npm-guard analyzes: files in a tarball that npm installs and npm-guard does not read, code Node loads and npm-guard does not analyze, scripts the install runs and npm-guard does not see.
- Control sequences from a package or lockfile that reach the terminal raw.
- Disproportionate memory or disk use caused by a malicious tarball or lockfile.

## What does **not** count

A malicious package that npm-guard **analyzes** but does not detect, or a legitimate package flagged as risky, is **not** a vulnerability: it is a known limit of a heuristic (see "Limitations" in the [README](README.en.md#limitations-read-before-trusting-it)). Open a public issue for those.

## Supported versions

Only the latest version gets fixes.
