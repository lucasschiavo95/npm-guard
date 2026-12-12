# Política de segurança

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
