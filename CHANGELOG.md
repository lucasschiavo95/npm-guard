# Changelog

## 0.5.50

**Se você usa o `npm-guard install` em um monorepo (workspaces), atualize.**

- **Um pacote podia ser instalado sem ser analisado.** Com npm, pnpm ou bun, se a pasta de um pacote do monorepo tivesse um lockfile próprio, esquecido ali, o `install` analisava esse arquivo, mas o gerenciador usava o da raiz. O resultado dizia "0 novos… Analisado e instalado". Agora vale sempre o lockfile da raiz.
- **Duas proteções para isso não voltar de outro jeito:** qualquer lockfile que o gerenciador mude em outra pasta também é analisado, e nada é instalado se o pacote pedido não estiver no lockfile analisado.
- **Monorepo ainda sem lockfile:** dava erro e deixava um `package-lock.json` na raiz.
- **`package-lock=false` no `.npmrc`:** a instalação usa as versões analisadas; antes o npm as escolhia de novo. Com `save=false`, o `install` dava erro e agora funciona.
- **pnpm dentro de um pacote do monorepo:** o `install` pedia confirmação à toa, por não conseguir ler a configuração.
- **`allow` numa subpasta** grava o `.npm-guard.json` ao lado do lockfile. Antes criava um arquivo que nunca era lido.
- **O `scan`** avisa quando o lockfile da pasta não é o usado na instalação.

## 0.5.49

- **`npm-guard install` numa subpasta do projeto** (como `src/`), sem `package.json` próprio: o npm grava no projeto de cima, e o npm-guard não percebia. Dava erro e deixava o `package.json` e o lockfile alterados, até com `--dry-run`. Agora ele usa a mesma pasta que o npm, o pnpm, o yarn e o bun usam: analisa, instala e desfaz ali. A configuração dessa pasta que roda código também passa a ser mostrada antes.
- **O `check` avisa que só olhou o pacote pedido** e mostra o comando que analisa também as dependências, sem instalar nada (`npm-guard install <pacote> --dry-run`). Muito ataque põe o malware numa dependência.
- **Arquivo decodificado, gravado com nome sorteado e executado** conta como `drop-and-run`. O `crypto-reader-info` (2026) passava em BAIXO e agora dá ALTO. Em 2.619 pacotes legítimos, nenhum dispara.
- **Menos memória em pacotes hostis:** a análise dividida entre núcleos, da 0.5.48, usa um núcleo a cada 2 GB de memória, e não um por GB.

## 0.5.48

Análise mais rápida. Nenhuma regra mudou: em 1.513 pacotes populares, os 7.474 achados são os mesmos, na mesma linha.

- **Pacotes grandes são divididos entre os núcleos da máquina** (até 4, e um por GB de memória). Se não der para usar mais de um núcleo, a análise segue como antes.
- **Menos trabalho por arquivo**, o que ajuda também em máquinas de um núcleo só: cada trecho do código é visitado uma vez, a linha só é calculada para os achados e textos curtos repetidos são testados uma vez.
- Numa máquina de 4 núcleos, `check next` (82 MB de JavaScript por versão) caiu de 31 para 15 segundos, e o `scan` de um projeto com 573 pacotes, sem cache, de 111 para 48 segundos.

## 0.5.47

Com o npm 12 bloqueando scripts de instalação, o malware passou a rodar no uso normal do pacote. Estas regras pegam o que essas amostras (a família do `indexed-btree` e a campanha MALFEX, de 2026) têm em comum.

- **Processo escondido** (`hidden-process`, 25 pontos): inicia um processo solto do programa, sem janela e sem saída, ou uma janela oculta do PowerShell. Funciona também em código ofuscado.
- **Conteúdo decifrado com chave fixa** (`decrypt-drop`, 40 pontos): decifra com uma chave escrita no próprio código e grava o resultado em disco. O `baseline` nunca aceita.
- **Arquivos com centenas de milhares de variáveis** não travam mais a análise: um arquivo hostil de 5 MB podia levar mais de um minuto, e agora leva cerca de um segundo.
- Em 287 amostras de agosto a outubro de 2026, 6 que passavam ou ficavam em MÉDIO agora dão ALTO. Em 3.024 pacotes legítimos, nenhum mudou de nível.

## 0.5.46

Os worms de 2026 (Mini Shai-Hulud, TanStack, SAP) se escondem na configuração do editor e do assistente de IA, para rodar de novo quando alguém abre o projeto. O npm-guard não via isso.

- **Gatilho em editor ou assistente de IA** (`agent-hook`, 30 pontos; mais 30 quando surge numa versão nova): código que grava um comando automático no VS Code (`folderOpen`), Claude Code, Cursor, Gemini CLI ou Codex.
- **Na Action:** o comentário avisa quando o PR muda um desses arquivos, mesmo sem tocar em nenhuma dependência. Para receber o aviso, acrescente `.claude/**`, `.vscode/**` e `.cursor/**` aos `paths` do seu workflow.
- **Logins das ferramentas de IA e do GitHub CLI** (`.claude/.credentials.json`, `.codex/auth.json`, `gh/hosts.yml`…) contam como arquivos sensíveis.
- **Ganchos do git para a máquina toda** (`git config --global core.hooksPath`) contam como persistência.
- **Programa comprimido dentro do próprio arquivo** (`packed-code`, 40 pontos): descomprime e executa. Antes ficava em BAIXO.
- Textos usados como chave de objeto (`{".npmrc": …}`) agora passam por todas as regras, e caminhos montados a partir de uma variável (`join(pasta, "settings.json")`) são seguidos.

## 0.5.45

Mais malware recente em ALTO, com regras feitas a partir de 471 amostras de abril a outubro de 2026. Conferidas em outras 317 que não serviram para criá-las: de 238 para 248 em ALTO. Em 3.000 pacotes legítimos dos mais baixados, nenhum mudou de nível nem ganhou alerta.

- **Shell reverso** (`reverse-shell`, 50 pontos): `bash -i >& /dev/tcp/…`, `nc -e /bin/sh`, ou um shell ligado a uma conexão de rede. Antes ficava em MÉDIO.
- **O worm do `binding.gyp`** (autotel, awaitly, `@redhat-cloud-services`): o código guardado como uma lista enorme de números dentro de um `eval` agora conta como conteúdo decodificado. De MÉDIO para ALTO.
- **O worm de maio de 2026** (TanStack, `@antv`): dependência do git em `optionalDependencies` (`git-optional`, 25 pontos), que falha sem avisar.
- **Script de instalação:** programa escrito na própria linha (`node -e "…"`) que executa comandos (`install-inline-exec`, 20 pontos) e saída toda escondida (`install-silenced`, 10 pontos).
- **Dependência disfarçada** (`disguised-require`, 30 pontos): `module['require']("x")` ou `import()` de um nome montado em pedaços.
- **Programa em base64 num campo do `package.json`** (`manifest-payload`, 40 pontos).
- `Function` montado com letras embaralhadas conta como ofuscação e `eval`; `import()` de um código decifrado na hora conta como `eval`.

## 0.5.44

- **Segurança, `npm-guard install` num projeto que não é seu:** a configuração do próprio projeto podia rodar código **antes** da análise, mesmo com `--dry-run`: um `git=` no `.npmrc` com uma dependência git, `.pnpmfile.cjs`, `pnpmfile` no `.npmrc` (pnpm 9 e 10), `yarnPath` e plugins do yarn, `scanner` do bun. Afeta da 0.5.39 à 0.5.43. O `scan` e a Action só leem o lockfile e não eram afetados. Agora:
  - o `git=` do projeto é anulado na linha de comando, com `--git=git` (vale também para um `git=` da configuração pessoal: o git precisa estar no PATH);
  - para o resto, o npm-guard mostra o que rodaria e pergunta se você confia no projeto antes de chamar o gerenciador. A resposta vale até esses arquivos mudarem. Fora de um terminal, sem `--yes`, ele para;
  - um yarn guardado no repositório idêntico ao publicado no npm, como fazem o Babel e o Jest, não gera pergunta.
- `--yes` também aceita essa configuração: não use num projeto que não é seu.

## 0.5.43

Correções achadas usando o pacote publicado como um usuário novo.

- **Segurança, `npm-guard install` com o yarn:** num projeto do yarn 2+ numa máquina em que o `yarn` é o 1, o yarn ignorava a opção de só atualizar o lockfile: instalava e rodava os scripts dos pacotes **antes** da análise. Agora o npm-guard confere a versão do yarn e para sem instalar nada. Afeta da 0.5.39 à 0.5.42; quem usa npm, pnpm, bun ou o yarn 2+ de verdade não era afetado.
- **API de downloads do npm fora do ar, bloqueada ou limitando pedidos:** pacotes famosos (`vite`, `typescript`) eram analisados como desconhecidos e alertavam à toa, sem aviso, e o resultado ficava uma semana no cache. Agora os 5 mil mais baixados são reconhecidos por uma lista que vem no pacote, o relatório avisa quantos ficaram sem esse dado, e eles são analisados de novo quando a API volta.
- **Mais rápido nessa situação:** depois de três falhas seguidas, os outros pacotes não esperam pela API. Um projeto de 242 pacotes caiu de 2min10 para 28 segundos.
- Com tudo no cache, o `scan` não consulta mais a API de downloads.
- `npm-guard install` num projeto novo do yarn 2+ (com o `yarn.lock` ainda vazio) usa o yarn; antes, usava o npm e criava um `package-lock.json`.

## 0.5.42

Três truques achados relendo 516 amostras de malware publicadas de junho a outubro de 2026.

- **`global-require` (40 pontos):** o pacote guarda o `require` no escopo global com outro nome (`global['r'] = require`), para um código escondido usar arquivos, rede e comandos.
- **`silent-install` (30 pontos):** o pacote roda `npm install <outro>` ao ser carregado, sem mostrar nada na tela. O pacote instalado não aparece nas dependências.
- **`obfuscation`** reconhece também o js-confuser.

Sete das amostras subiram de nível: seis passaram a ALTO e uma, a MÉDIO. Em 2.279 pacotes populares, nenhuma das três regras disparou.

## 0.5.41

Revisão com o Node atual: o 26, que virou LTS em outubro de 2026, e o 27 alfa.

- **Comandos executados sem o `child_process`:** `process.execve` (Node 22+), `node:ffi` (ligado por padrão no Node 26), `Bun.spawn`, `` Bun.$ ``, `Deno.Command`, `bun:ffi` e `koffi` passavam sem sinal. Agora contam como `child_process`, também na comparação entre versões e nos scripts de instalação.
- **Texto executado pelo `node:inspector`** (`Runtime.evaluate`) conta como `eval`.
- **Rede:** `net/promises` (Node 27) e `new globalThis.WebSocket(…)`.
- **`import source` e `import defer`** são lidos por inteiro. Antes, uma linha dessas fazia o arquivo ser analisado só como texto.
- O CI e o teste do pacote publicado incluem o Node 26. A Action usa o Node 24 por padrão (antes, o 22, que sai de suporte em abril de 2027).

Medido em cerca de 2.400 pacotes populares, no caso mais rigoroso (sem comparar com a versão anterior): 13 tiveram a análise mudada, todos por usarem mesmo esses recursos, e 3 mudaram de nível. Com a comparação que o `scan` faz, nenhum desses 3 mudou de nível.

## 0.5.40

Melhorias para quem está chegando, achadas usando o pacote publicado como um usuário novo.

- **`npm-guard install` sem pacote:** analisa todas as dependências do projeto e só então instala, no lugar do `npm install`. Serve para um projeto recém-clonado. Mostra também os scripts que o próprio projeto roda na instalação.
- **Nome digitado errado:** `npm-guard install expresss` pergunta antes de instalar um pacote pouco baixado com o nome quase igual ao de um popular, mesmo antigo, e o `check` avisa. No `scan` nada muda.
- O `install` e o `baseline` mostram o progresso da análise, como o `scan`.
- Erros de uso e títulos da ajuda em português, e um comando quase certo é sugerido (`instal` → `install`). Erro de uso agora sai com código 2, para não se confundir com o 1, que é "há risco".
- O exemplo do README com o `vitest@4` falhava no npm 10 e anteriores, por um defeito do próprio npm. O exemplo mudou, e o `install` explica quando isso acontece.

## 0.5.39

Achados testando com os gerenciadores de pacotes mais novos e com malware recente. Atualização recomendada.

**Comando novo: `npm-guard install <pacote>`.** Atualiza só o lockfile, analisa o pacote e tudo o que ele traz, e só então instala, com o npm, pnpm, yarn 2+ ou bun do projeto. Com risco médio, pergunta; com risco alto, não instala e devolve o projeto ao que era. Com `--dry-run`, só analisa.

**Lockfiles:**

- **Lê o formato novo do `pnpm-lock.yaml` (v13)**, que o pnpm 12 grava com `lockfile.format: v13`. Antes dava erro, com uma mensagem confusa. Num projeto de 619 pacotes, o resultado é idêntico ao do formato v9, inclusive na separação entre produção e desenvolvimento.
- **Programas que o pnpm 12 instala de fora do npm** (`crate:`, `gh-release:`, `aqua:`, `runtime:`) aparecem com a origem de cada um, em vez de "fora do registry npm ()". Num PR, a mesma URL com outro hash também alerta: um arquivo de release do GitHub pode ser trocado depois de publicado.
- **yarn 2+**: a dependência declarada pela URL do tarball no registry do npm passa a ser analisada; era listada como vinda de fora.

**Malware que ficava com nota baixa**, achado em 256 amostras de agosto a outubro de 2026 que o projeto nunca tinha visto:

- **Sinal novo `disguised-binary` (40)**: programa executável com nome de arquivo de dados. O `hydration-dim-kit`, o `kit-map-vim` e outros traziam um em `calc.dat` e o executavam no primeiro `import`.
- **Sinal novo `machine-id` (25)**: lê o nome do usuário e o da máquina e usa a rede, no mesmo arquivo.
- **Sinal novo `cover-tracks` (20)**: o código apaga o arquivo que decodificou e executou, como o `get-power`.
- **`eval`** reconhece também código entregue ao `node` pela entrada padrão, e `decode-exec`, o que foi decifrado com `CryptoJS` (`exam-kit`).
- Das 256, as em ALTO foram de 104 para 113, e nenhuma desceu. Em 3 mil pacotes populares, nenhum recebeu os sinais novos.

## 0.5.38

Achados testando 360 amostras de malware que o projeto nunca tinha visto (julho de 2025 a julho de 2026). Atualização recomendada.

- **Sinal novo `url-dependency` (40)**: pacote que manda instalar uma dependência de um site, fora do npm (`"ui-styles-pkg": "http://…"`). É como a campanha PhantomRaven publica pacotes vazios que trazem o ataque de outro lugar; antes, só a idade do pacote pontuava. Numa atualização, só conta se o site for novo. Direto de um repositório no GitHub, GitLab ou Bitbucket, o sinal é `git-dependency` (15).
- **`package.json` começando com BOM** (um caractere invisível que o npm ignora) não era lido: os scripts de instalação que só estavam nele sumiam da análise. O `.npm-guard.json` com BOM, que alguns editores do Windows gravam, também passa a ser aceito.
- **`disguised-url`** reconhece também endereço em base64, em hexadecimal e com `String.fromCharCode`.
- **Variações que escapavam** de `eval`, `eval-require`, `drop-and-run` e `obfuscation`: `Reflect.construct(Function, …)`, `Function.apply`, `Object.constructor`, `.then(eval)`, `require` do arquivo gravado sem a extensão, `spawn("node", [arquivo])`, conteúdo em hexadecimal, a lista do obfuscator.io dentro de uma variável.
- **A Action avisa** também quando o PR muda um `yarnPath` sem `.js` ou com espaço no nome, ou põe um endereço no `packageManager`.
- Das 360 amostras, as em ALTO foram de 292 para 317, sem contar a idade da versão. Nos 563 pacotes legítimos medidos, nenhum subiu de nível.

## 0.5.37

Achados lendo malware publicado no npm entre agosto e outubro de 2026 e os ataques novos por pull request. Atualização recomendada.

**Malware que passava:**

- **`new (Function.constructor)("require", texto)` não contava como `eval`.** É o truque de uma campanha que imita bibliotecas conhecidas (`express-session-handler`, `express-route-engine`…): baixa um JSON e executa um campo dele.
- **Código ofuscado sem os nomes `_0x…`**: o obfuscator.io com outros nomes, ou minificado depois, agora é reconhecido pela estrutura (`date-fns-formatter`, `array-frames`, `jwt-logger`).
- **Sinais novos**: `disguised-url` (40, endereço ao contrário ou em rot13), `drop-and-run` (40, decodifica, grava num arquivo e executa esse arquivo) e `eval-require` (25, executa texto dando a ele o `require`).
- Em 275 amostras desse período, as em ALTO foram de 109 para 116, e outras 13 subiram de pontuação. Nos 563 pacotes legítimos medidos, nenhum subiu de nível. O README traz o resultado completo, que é pior que o das amostras mais antigas.

**Pull request que muda a instalação:**

- **Nome de pacote com `../` no lockfile é erro.** O pnpm anterior ao 10.34.5 e ao 11.11 gravava o pacote fora de `node_modules` (CVE-2026-82392 e GHSA-qrv3-253h-g69c), mesmo com `--ignore-scripts`, e o relatório saía limpo.
- **Patch de dependência** (`patchedDependencies` do npm 12, pnpm e bun): troca o código instalado, e o relatório não dizia nada. Agora avisa quando o PR cria ou muda um.
- **A Action avisa** também quando o PR troca o yarn guardado no repositório (`.yarn/releases/`, `yarnPath`), um plugin, o `.npm-extension` do npm 12, configurações do `pnpm-workspace.yaml` ou os scripts de instalação liberados (`allowScripts`, `trustedDependencies`, `onlyBuiltDependencies`). Acrescente esses caminhos ao `paths` do seu workflow, como no exemplo do README.
- **`package-lock.json` v4**, do npm 12, é lido por completo; uma versão que ainda não existe dá erro em vez de ser lida pela metade.

## 0.5.36

- **Segurança: um lockfile escrito de um jeito que o gerenciador entende e o npm-guard não via.** Por um PR que mexe no lockfile, dava para trocar um pacote com o relatório limpo ("Nenhum pacote pede atenção", saída 0). Conferimos cada caso instalando com o gerenciador de verdade:
  - **pnpm**: a seção `packages` com comentário, aspas ou outra indentação, o lockfile inteiro em JSON, o hash verdadeiro num comentário ao lado de um `tarball` de fora, a origem declarada em `snapshots`;
  - **yarn 1**: campo com escape (`"\u0072esolved"`) ou dois campos na mesma linha;
  - **yarn 2+**: entrada sem `version`, em outra indentação ou numa linha só;
  - **bun**: o hash verdadeiro numa posição em que o bun não o confere;
  - **npm**: entrada sem `version`, que o `npm ci` instala assim mesmo.
- O `pnpm-lock.yaml` e o `yarn.lock` passam por um **leitor estrito**: o que ele não entende é erro, com o número da linha, e nunca é ignorado. Em 142 lockfiles de projetos conhecidos, 137 dão o mesmo resultado de antes, quatro passam a ser lidos direito e um é o do pnpm 13 (abaixo). Contra os leitores oficiais, com 1,4 milhão de lockfiles alterados ao acaso, tudo o que os dois aceitam é lido igual.
- **O formato novo do pnpm 13 (em alpha) dá erro claro**: antes, só um pedaço do arquivo era lido, sem aviso (no repositório do próprio pnpm, 18 pacotes de cerca de 800).
- **`--prod` com pnpm** deixava de fora dependências de produção quando o lockfile tinha chaves muito longas (152 pacotes no lockfile do TanStack Table).
- Até o pnpm 8, dependência direta do GitHub não aparecia na lista das não analisadas. E no Node que o próprio pnpm baixa (`node@runtime:`), trocar a URL passa a alertar.
- `yarn.lock` com o conteúdo de um lockfile de outro gerenciador, e conflito de merge não resolvido, dão erro que explica o motivo.
- `allow ms@v2.1.3` é recusado (a versão é `2.1.3`, e o "Aprovado" não aprovava nada); `check express@` analisa a mais recente; `npm-guard -v --lang en` mostra a versão.

## 0.5.35

Correções achadas usando a ferramenta como quem acabou de conhecê-la, com o README na mão:

- **`scan package.json` dizia "Nenhum pacote pede atenção" sem analisar nada** (e passava no `--fail-on`). Agora explica que é preciso o lockfile e como gerá-lo sem instalar.
- **Sinal novo, `removed-package` (25)**: o npm removeu o pacote original, quase sempre por malware, e deixou um marcador vazio com o nome. `lodahs` e `crossenv`, os exemplos de typosquatting do README, davam BAIXO; agora alertam, e contam também como `typosquat` (a idade era a do pacote malicioso que estava ali). Nos 5.007 pacotes mais baixados, dispara em um: `solana-web3.js`, de fato removido.
- **`check` aceita tags** (`express@latest`) e, com uma versão que não existe, mostra a mais recente. Um nome que não existe no npm ganha um "Você quis dizer …?" (`@type/node` → `@types/node`), e `github:a/b` ou uma URL, uma explicação no lugar do "405".
- **`allow lodash@^4` dizia "Aprovado" e não aprovava nada**: a aprovação é por versão exata, e faixas e tags agora são recusadas.
- `scan` e `baseline` aceitam uma pasta (`npm-guard scan apps/web`; antes, "EISDIR"). Sem lockfile, dizem se há um numa pasta acima ou um `bun.lockb` binário.
- `npm-guard express` explica que o comando é `npm-guard check express`, e `npm-guard -v` mostra a versão.
- README: como analisar uma dependência nova, com tudo o que ela traz, **antes** de instalar.
- **Menos alarme falso em projeto novo**: um projeto Next.js ou NestJS recém-criado já começava com um ALTO, o `napi-postinstall`, que passou a ler o `.npmrc` para achar o registry. Numa dependência nova de pacote estabelecido, com a versão no ar há mais de 30 dias, os comportamentos que ferramentas legítimas também passam a ter valem metade, e o relatório avisa. Atualizações num PR não têm o desconto.
  - Por que 30 dias: das 1.416 versões comprometidas do acervo da Datadog com data conhecida, 1.412 foram descobertas em até um dia e só uma passou de 14.
  - No pior caso (as bibliotecas comprometidas do acervo supostas no ar há 31 dias), nenhuma muda de nível.
  - Em cinco projetos recém-criados (Next.js, NestJS, Vite, Astro e Express), os alertas foram de 4 ALTO e 9 MÉDIO para 2 ALTO e 8 MÉDIO; os 2 ALTO são de versões publicadas há 1 e 24 dias.
- Medido no CI, com downloads reais: nos 563 pacotes legítimos, nenhum subiu de nível e o `axios` desceu de MÉDIO para BAIXO nos três cenários (base e números do README atualizados).

## 0.5.34

- **Segurança: quatro formas de instalar outro pacote com o relatório limpo**, todas por um PR que mexe no lockfile. Nas três primeiras, conferimos com o `npm ci` que o pacote trocado era instalado:
  - **uma segunda cópia da mesma versão**: as entradas eram juntadas por nome e versão, e um `ms@2.1.3` aninhado que baixa outro tarball sumia atrás do `ms@2.1.3` verdadeiro. Agora, com outra integridade ou outra URL, é analisada como outra dependência (nos quatro gerenciadores);
  - **dois hashes no `integrity`**: o npm aceita o tarball que bater com qualquer um, e só o primeiro era comparado com o do registry;
  - **`npm-shrinkwrap.json`**: o npm o usa no lugar do `package-lock.json`, que era o arquivo analisado quando os dois existiam;
  - **lockfile de isca**: num projeto que usa yarn, pnpm ou bun, um PR podia acrescentar um `package-lock.json` limpo, e só ele era lido. Agora, sem um caminho informado, todos os lockfiles da pasta são analisados juntos, no `scan`, no `baseline` e na Action.
- **Quem já usa a Action deve incluir `npm-shrinkwrap.json` e `.npmrc` na lista `paths` do workflow** (exemplo atualizado): sem isso, um PR que só acrescenta um desses arquivos nem dispara a análise.
- `--base` aceita uma pasta: usa os lockfiles que houver nela.
- O aviso da Action sobre mudança na configuração do gerenciador inclui `bunfig.toml` e `.pnpmfile.cjs`/`.pnpmfile.mjs`.
- O alerta do Code scanning aponta para a linha da cópia alterada, mesmo com a mesma versão em outras entradas.
- Medido: em 36.111 dependências de 20 projetos reais, nenhuma passou a aparecer repetida.

## 0.5.33

- **Segurança: o lockfile não tira mais uma dependência da análise.** Um PR podia marcar a dependência com `"inBundle": true` (ela saía como "embutida no pacote pai") ou com `"os"`/`"cpu"` (só os metadados eram vistos), e o npm a baixava e instalava do mesmo jeito. Agora:
  - "embutida" só vale se um pacote acima dela declara `bundleDependencies` no lockfile. As dependências que o próprio projeto embute (como no npm/cli) também passam a ser analisadas;
  - "binário por plataforma" é decidido pelo que o registry publica: o nome cita a plataforma, o pacote tem mais de 1 MB e não há script de instalação nem ponto de entrada em JavaScript. Antes, bastava o pacote declarar `os`: `systeminformation`, `onnxruntime-node` e `fsevents`, que são JavaScript, nunca eram lidos.
- **Nomes disfarçados**: `require("child_process")` é reconhecido com o nome numa constante, em pedaços (`join`, `split`/`reverse`, `concat`, `replace`), em base64, hexadecimal ou códigos de caractere, num objeto ou numa lista, e por `Module._load`, `createRequire` renomeado, `getBuiltinModule` desestruturado e `import("data:…")`. Também `fetch` e `process` guardados com outro nome, e caminhos como o `~/.npmrc` montados aos poucos ou dentro de um comando (`curl -d @$HOME/.npmrc`).
- **Scripts de instalação**: o script chamado por outro (`"postinstall": "npm run setup"`) entra na análise; `python -c`, `perl -e`, `ruby -e`, `git clone`, `pip install`, `certutil` e `deno run https://…` contam como `install-script-dangerous`; o código de um `node -e` passa pelo analisador; um `curl … | sh` dentro do `.js` da instalação conta como `install-file-dangerous`. O motivo mostra o trecho perigoso, e não só o começo do script.
- **Trocar o arquivo que a instalação já executava alerta**: um binário ou um `.sh` com o mesmo nome e outro conteúdo passava como "já fazia isso antes".
- **Sinais novos**: `invisible-code` (40), código em caracteres invisíveis, como no GlassWorm; `bin-shadow` (30), um executável com o nome de `node`, `npm`, `git`… que roda no lugar do verdadeiro nos scripts do projeto. `exfil-endpoint` inclui bots do Telegram com o token no código, e `new-endpoint`, o `src` de imagens e scripts.
- Correção: com um `binding.gyp` que executa comandos e só um `preinstall`, o motivo saía com "undefined" no texto.
- Medido: nos 563 pacotes legítimos, nenhum subiu de nível; em outros 1.153 populares, nenhum sinal novo disparou. Nas 721 amostras de malware, nenhuma caiu de nível, e as que chegam a ALTO só pelo código foram de 450 para 456. A análise ficou de 7 a 12% mais lenta em pacotes grandes.
- Interno: a resolução de nomes e textos saiu do `analyzer.ts` para o `resolve.ts`; uma leitura só do `package.json` do tarball; a análise de um pacote sem rede virou uma função própria (`analyzePackage`).
- **Mensagem do primeiro scan atualizada**: ela ainda dizia que ferramentas de build (vite, prisma, esbuild…) aparecem por natureza. Desde a comparação com uma versão estabelecida, quem costuma aparecer são pacotes com script de instalação, pouco baixados ou recém-criados.
- **`new-publisher` continua valendo para quem já era mantenedor**: medimos deixar de alertar quando a conta já estava na lista de mantenedores havia pelo menos 14 dias, por causa do `typescript@7.0.2` (MÉDIO 45). Descartado: em 39 dos 52 ataques do acervo da Datadog com este sinal, a conta usada era assim. O motivo está em `docs/ALERTAS.md`.

## 0.5.32

- **Action em inglês para quem usa em inglês**: três mensagens do log (lockfile não encontrado, lockfile ausente na branch base e o motivo de o job reprovar) saíam sempre em português. Agora seguem a entrada `lang`, como o relatório.
- A descrição do pacote no npm e a da Action passam a ser em inglês.
- **README**: demonstração refeita (a antiga, da 0.4.9, mostrava alarmes falsos em `esbuild` e `tsx` que não existem mais) e agora também em inglês; tabela com os resultados medidos; comparação com `minimumReleaseAge` e provenance; correção: além do npm, o OSV também recebe nome e versão das dependências (a seção de alternativas não dizia).

## 0.5.31

- **`baseline` olha o arquivo que a instalação executa, não só o texto do script**: no primeiro uso, `"postinstall": "curl … | sh"` já ficava de fora, mas `"postinstall": "sh install.sh"` com o mesmo `curl … | sh` dentro do `install.sh` dava ALTO no `scan` e era aceito pelo `baseline`. Agora ficam de fora, e pedem revisão: o arquivo de instalação que baixa ou executa comandos (`install-file-dangerous`), o que não dá para ler (`opaque-install-file`) e a instalação que lê credenciais ou carteiras e usa rede, seguindo os `require` relativos (`setup.js` → `./lib/send.js`). A pontuação não muda. Medido nos 563 pacotes legítimos, analisados por inteiro (o pior caso): só o `nx` passaria a ficar de fora.

## 0.5.30

- **`baseline` depois de um `scan` não aceita mais comportamento novo**: o `scan` grava as versões do lockfile como ponto de partida do próximo scan. Uma atualização que ele acabou de apontar (por exemplo, uma 1.0.1 que passou a ter `postinstall` e a ler o `~/.npmrc`) virava "igual" no scan seguinte e era analisada sem o diff com a 1.0.0. Quando o pacote não tinha versão estabelecida para comparar (menos de 100 mil downloads por semana, menos de um ano de idade, ou nenhuma versão publicada ao menos 14 dias antes) e a nova tinha mais de 72 horas, o `baseline` rodado logo depois do `scan` aceitava o pacote, apesar do README dizer que comportamento novo nunca é aceito. Pelo mesmo motivo, a mesma atualização podia cair de ALTO para MÉDIO só por escanear o lockfile de novo. Agora o cache guarda de qual versão cada uma chegou, e ela continua sendo comparada com essa versão enquanto estiver no lockfile. Num clone novo, ou no CI sem `--base`, não há esse histórico: continua valendo a comparação com a versão aprovada ou com a estabelecida.

## 0.5.29

- **axios 1.22 não é mais "possível exfiltração"**: a 1.22 guarda o `process.env` numa constante para ler as variáveis de proxy uma por vez (`const env = process.env; … return env[name]`). Isso contava como ler o `process.env` inteiro e, junto com a rede, dava MÉDIO 35 no primeiro scan e MÉDIO 25 ao atualizar da 1.21. Agora uma constante que guarda o `process.env` e só é usada para ler variáveis (`env[nome]`, `env.X`, `nome in env`, `hasOwnProperty.call(env, nome)`, `Object.hasOwn`) conta como esse tipo de leitura: o axios 1.22 volta a BAIXO. A busca pelos usos fica na função que declara a constante. Copiar, serializar, percorrer, devolver, passar adiante ou reatribuir a constante continua sendo ler o objeto inteiro, e ler por ela uma variável com nome de segredo também conta.

## 0.5.28

- **Atualização de um pacote aprovado não volta a alertar no scan seguinte**: com `esbuild@0.24.2` aprovado (pelo `allow` ou pelo `baseline`), atualizar para a 0.25 passava no 1º scan, porque nada mudou em relação à versão anterior. No 2º scan do mesmo lockfile, a 0.25 já era "igual" e era analisada inteira: ALTO 80 de novo, e o `--fail-on alto` reprovava sem nada ter mudado. O mesmo acontecia num clone novo ou no CI sem `--base`, onde não há o estado do scan anterior. Agora uma versão que não está aprovada, mas tem uma versão anterior aprovada do mesmo pacote, é comparada com essa versão: só alerta o que trouxe de novo. Pacotes com mais de 100 mil downloads por semana já escapavam disso pela comparação com uma versão estabelecida; os menores, não.

## 0.5.27

- **Menos ALTO falso ao usar em projetos reais** (testado como usuário, com a v0.5.25, no NestJS, Vite, React, Babel e Elysia):
  - **Testes publicados junto com o pacote** (`new-test-behavior`, 5 pontos): o `@fastify/error` 4.2.0, dependência de produção do NestJS, dava ALTO 65 porque publicou `test/instanceof.test.js`, que usa `child_process`. Agora, `child_process` ou rede que aparecem só em `test/`, `__tests__/`, `__benchmarks__/`, `bench/`, `examples/`, `fixtures/`, `*.test.js` ou `*.spec.js` que nada do pacote carrega (nem `main`/`exports`/`bin`, nem a instalação) valem 5 pontos em vez de 30. O uso continua contando no sinal comum. Se o código do pacote carrega arquivos por um caminho montado em tempo de execução (`require(x)`, `import(\`…${x}\`)`, `new Worker`, `fork`, `createRequire`), nenhum teste é rebaixado: um pacote malicioso não pode esconder o código numa pasta `test/` e carregá-lo assim.
  - **Trocar uma biblioteca de comandos pelo `child_process`** não é passar a executar comandos: o `default-browser` 5.2 e o `run-applescript` 7 trocaram o `execa` pelo `node:child_process` e davam ALTO 50. Agora o `execa`, `cross-spawn`, `shelljs`, `tinyexec`, `nano-spawn`, `@npmcli/promise-spawn`, `spawndamnit` e `zx` contam como "já executava comandos" na comparação (sem pontuar sozinhos). O `default-browser-id` 5, que lia um arquivo e passou a executar um comando, continua ALTO.

## 0.5.26

- **Scan cerca de 27% mais rápido**: num PR real do `zod` (60 dependências alteradas, cache vazio), de 38–41 s para 29 s, com o resultado idêntico (o JSON inteiro). A análise do código era 78% do tempo de CPU. Os arquivos iguais na versão anterior e na nova eram lidos pelo parser duas vezes, e agora uma (a chave é o caminho mais o sha256 do conteúdo). A busca por apelidos (`const r = require`, `(function(){}).constructor`) percorria a árvore de 2 a 4 vezes por arquivo, e agora uma.
- **Cache com dois scans ao mesmo tempo**: num monorepo ou com dois terminais, o último scan a terminar sobrescrevia o cache e apagava os snapshots gravados pelo outro. O próximo scan desse projeto perdia a base do diff e analisava tudo como novo. Os dois ainda gravavam no mesmo `cache.json.tmp`, o que podia misturar o conteúdo. Agora cada scan junta o que está no disco antes de gravar, por um arquivo temporário próprio.
- **Cache não cresce para sempre**: o snapshot de um lockfile que não existe mais (projeto apagado, pasta temporária) sai do cache.

## 0.5.25

- **Dependência declarada pela URL do tarball do registry não é mais "de fora"**: o `zod` declara `"zod443": "https://registry.npmjs.org/zod/-/zod-4.4.3.tgz"` para comparar versões no benchmark. No `pnpm-lock.yaml` e no `bun.lock` essa entrada dava o alerta de dependência que passou a vir de fora do registry, e reprovava o PR com `--fail-on alto`. Agora, quando a URL é do registry (ou de um mirror, conferido pela integridade), o pacote é analisado pelo nome e versão reais (`zod@4.4.3`). O `package-lock.json` já tratava esse caso. Nas dependências que de fato vêm de fora, a origem mostrada passa a ser a URL ou o repositório, e não o trecho `{integrity: …, tarball: …}` cru do lockfile.

## 0.5.24

- **O npm-guard não se acusa mais**: instalado como dependência de um projeto, a v0.5.23 dava ALTO 100 a si mesma e reprovava o PR. O motivo de dois alertas citava `toJSON(secrets)` e `webhook.site`, que são o que as regras procuram, e a lista de extensões de carteira deixava um ID sozinho num pedaço do texto. Os textos mudaram (as regras, não), e um teste novo analisa o próprio pacote a cada build.
- **`check --diff` compara com a versão da mesma linha**: a versão anterior era a publicada logo antes, por data. Num pacote que mantém duas linhas, uma correção da linha antiga era comparada com a linha nova: `check debug@2.6.9 --diff` comparava com a 3.0.1, publicada um mês antes, e dava ALTO 65. Agora a comparação é com a maior versão menor que ela entre as publicadas antes (a 2.6.8), e a versão final é comparada com a última prévia dela (2.0.0 com 2.0.0-rc.2). O `scan` do lockfile não era afetado: ele compara com a versão que estava no lockfile.

## 0.5.23

- **Domínio novo numa biblioteca que já usava rede** (`new-endpoint`, 40 pontos): o backdoor do `xrpl` (2025) e do `@solana/web3.js` (2024) só acrescentou um `fetch("https://…")` para um domínio criado dias antes, levando a chave privada, e dava BAIXO. Agora o endereço escrito numa chamada de rede (`fetch`, `axios`, `https.request`, `WebSocket`…) entra no diff: um domínio que a versão anterior não chamava dá MÉDIO, e ALTO contando a idade da versão. Subdomínios do mesmo domínio, `localhost`, a rede local e `example.com` não contam.
  - Bibliotecas comprometidas da Datadog, comparadas com a versão anterior: com alerta de 195 para 201 de 206; em ALTO contando a idade, de 194 para 200. Tratando todas como dependência nova de pacote estabelecido (o pior caso), em ALTO de 206 para 212, e sem alerta de 8 para 3.
  - Pacotes legítimos: nenhum caso em 2.122 atualizações dentro da major (480 dos pacotes do workflow e mais 1.642 entre a 500ª e a 2.500ª posição em downloads) nem em 510 dependências novas; 1 em 451 atualizações de major (o `prisma` 7, que passou a chamar um serviço do próprio projeto), que fica em MÉDIO.
- **README: typosquatting com prefixo ou sufixo.** Dos 76 pacotes maliciosos do acervo da Datadog com o nome de um popular mais um afixo que finge ser o mesmo pacote (`plain-crypto-js`, `express-v4`, `react-dom-builtin`), 74 já dão ALTO contando a idade da versão. Uma regra para esses nomes foi medida e descartada: acrescentaria 1 caso e marcaria nomes legítimos (`dedent-js`, `http-proxy-3`).

## 0.5.22

- **Downloads que travam no meio são repetidos**: o limite de tempo valia também para a leitura do corpo da resposta, mas a leitura acontecia fora das novas tentativas, então um tarball ou packument grande que travava no meio do download falhava de vez (`nx`, `@prisma/client`). Agora o pedido inteiro, leitura incluída, é repetido, com até 3 minutos por tentativa para tarballs e packuments.
- **Workflow de pacotes legítimos mais estável**: antes de reprovar, o que subiu de nível é analisado mais uma vez. Uma falha de rede passageira não se repete; uma mudança de regra, sim.
- **README: provenance não prova legitimidade.** Das 219 bibliotecas comprometidas do acervo da Datadog, 20 (todas de 2026) saíram pelo CI do próprio projeto, com provenance. Um desconto para versões publicadas pelo mesmo repositório e workflow foi medido e descartado: tiraria de ALTO 7 dessas versões.

## 0.5.21

- **Dependência nova de pacote estabelecido**: adicionar `vite`, `next`, `prisma` ou `playwright` a um projeto dava ALTO pelo que essas ferramentas sempre fizeram (processos, rede, eval). Agora uma dependência nova (ou do primeiro scan) de um pacote com mais de 100 mil downloads por semana e mais de um ano é comparada com uma versão do próprio pacote publicada pelo menos 14 dias antes: só pontua o que esta versão trouxe, como numa atualização. Os 14 dias garantem que uma versão maliciosa nunca sirva de referência para outra da mesma leva. O comentário do PR e o terminal mostram com qual versão comparou; o `check` sem `--diff` faz o mesmo. Nos pacotes legítimos, dependência nova em ALTO caiu de 32 para 3 (de 563); nas bibliotecas comprometidas da Datadog, no pior caso (todas tratadas como estabelecidas), ALTO de 207 para 206, e 217 antes e depois com `min-age: 3`.
- **Downloads consultados em lote**: a API de downloads do npm limita o número de requisições, e uma resposta que falhava mudava o resultado. O scan agora pergunta por até 128 pacotes sem escopo de uma vez, e uma só vez por pacote em cada execução.
- **Alarmes falsos medidos e travados**: um workflow novo (`Pacotes legítimos`) analisa 563 versões fixadas de pacotes legítimos (os 500 mais baixados do npm e mais 63 ferramentas grandes, nativas ou de linha de comando) nos três cenários de um PR: dependência nova, atualização dentro da major e atualização de major. Reprova se algum caso subir de nível em relação a `bench/benignos.json`, roda nos PRs que mexem nas regras e toda semana. Hoje: atualização dentro da major, nenhum ALTO em 481; de major, 13 ALTO em 452 (2,9%); dependência nova, 3 ALTO em 562 (eram 32 antes da comparação com uma versão estabelecida, acima). Rode `node scripts/benignos.mjs` (depois do build, com acesso ao registry e à API de downloads do npm) para conferir, `--rebase` para gravar uma mudança de regra intencional e `--update` para trocar as versões.
- **README: quarentena com Dependabot e Renovate**: com `min-age`, os PRs do Dependabot e do Renovate reprovam, porque eles abrem o PR no dia em que a versão sai. O README mostra como dar a eles a mesma espera (`cooldown` e `minimumReleaseAge`).
- A descrição do pacote no npm cita a consulta ao OSV e a quarentena.

## 0.5.20

- **Quarentena para versões recém-publicadas**: quase toda versão maliciosa é descoberta e removida do npm em horas ou poucos dias (chalk/debug, nx, Shai-Hulud). Agora a idade da versão conta:
  - `recent-release` (20 pontos): versão publicada há menos de 72 horas. Sozinho fica em BAIXO; somado a outro sinal (script de instalação, publicação sem provenance), sobe o nível.
  - `release-quarantine` (50 pontos, ALTO): com `min-age` na Action (ou `--min-age` no terminal), versão publicada há menos dias que o configurado. Aprova-se com `npm-guard allow` ou esperando o prazo.
  - A idade é calculada a cada scan, fora do cache: o resultado guardado de uma versão não envelhece errado.
  - Nas amostras de malware da Datadog, avaliadas no dia seguinte à descoberta: pacotes criados para atacar em ALTO de 364 para 422 (de 499), e com `min-age: 3` para 472; bibliotecas comprometidas de 180 para 194 (de 206), e 204 com a quarentena.
- **Malware conhecido (OSV)**: o scan consulta a base de pacotes maliciosos da OpenSSF pela API do [OSV](https://osv.dev) (avisos `MAL-…`) com **todas** as dependências do lockfile, não só as que o PR mudou. Uma versão listada é ALTO 100 (`known-malware`), que a allowlist não silencia e o `baseline` não aceita; a que já estava no lockfile aparece como "já estava no lockfile". Também no `check`. Pega o que a análise do código não pega, inclusive versões já removidas do npm. As dependências de mirror (que podem ser privadas) não são enviadas; desligue tudo com `osv: false` ou `--no-osv`. Se o OSV não responder, a análise segue e o relatório avisa. O CI consulta o OSV de verdade e confere que o `ansi-regex@6.2.1` (comprometido em setembro de 2025) aparece.
- **CLI dentro de uma biblioteca vale menos**: quando uma versão nova passa a usar `child_process` ou rede **só no executável de linha de comando** (`bin`) de um pacote que também é biblioteca, o sinal é `new-bin-behavior` (10 pontos) no lugar de `new-child_process`/`new-network` (30). Foi o caso real do `dotenv` 17 → 18, que ganhou o `dotenv run` e dava ALTO 50 num PR do Dependabot; agora dá MÉDIO 30, aparece no comentário e não reprova o `fail-on: alto` sozinho. Continua valendo 30 se o arquivo também for carregado pelo que o projeto importa (`main`, `exports`, `module`, `browser`, direto ou por `require` relativo), se rodar na instalação ou se o pacote for só de linha de comando. Nas 721 amostras de malware, nenhum resultado mudou.
- **`baseline` mais cauteloso**: não aceita mais versões publicadas há menos de 72 horas nem versões que perderam o selo de provenance. Em 7 lockfiles de projetos reais, nenhum pacote que antes era aceito ficou de fora.

## 0.5.19

- **Falso "lockfile adulterado" em `package-lock.json` antigo**: lockfiles do npm 5/6 guardam a integridade em sha1 (o `shasum`), e o registry publica sha512 até para as versões antigas. A comparação dava **ALTO 50** que a allowlist não silencia (ex.: `minimist@0.0.8` com o sha1 legítimo). Agora, como já era no yarn, no pnpm e no bun, só a sha512 do lockfile é comparada. A URL do lockfile continua sendo conferida com a publicada.

## 0.5.18

- **Comentário do PR em monorepo**: com um job por lockfile (`matrix` com a entrada `lockfile`), todos os jobs usavam o mesmo comentário, e o último a terminar sobrescrevia os outros. No teste de ponta a ponta, o PR ficou com "✅ Nenhuma dependência pede atenção" do `apps/web` enquanto o job do `apps/api` reprovava com ALTO. Agora cada lockfile de subpasta tem o seu comentário, com o caminho no título; o da raiz continua no comentário de sempre. O README mostra como configurar um monorepo.
- **Cache da Action num PR com alerta**: o `actions/cache` só salva no fim de um job que passou. Num PR que reprova, cada novo push (como o commit do `npm-guard allow`) analisava tudo de novo: no teste com um PR de 1.295 dependências, 109 s a cada push. Agora o cache é salvo logo depois da análise, passe o job ou não.
- **README**: PRs de fork (o relatório fica no resumo do job), o cache da Action e o teste de ponta a ponta numa Action real.

## 0.5.17

- **Lockfile adulterado em PR sem mudar a versão**: no modo PR (`--base`, usado pela Action), uma dependência com a mesma versão da base era considerada igual e não era analisada, mesmo que o PR trocasse o `resolved` dela pelo tarball de outro pacote do registry ou trocasse a integridade. Agora ela é analisada e aparece como "origem alterada no lockfile" (ALTO, `fail-on` reprova). Tirar o `resolved` ou a integridade, como o npm faz com `omit-lockfile-registry-resolved`, não conta. Em 5 atualizações reais de lockfile (npm/cli, Docusaurus, Vite, Prettier e React), nenhuma dependência a mais foi analisada.
- **SARIF da troca de origem no lockfile**: o alerta apontava para a linha do nome do pacote, que o PR não muda, e o Code scanning só mostra no PR os alertas nas linhas do diff: a troca do `resolved` reprovava o job, mas não aparecia no check do Code scanning. Agora aponta para a linha que o PR mudou (a do `resolved` ou a da integridade). Também no pnpm (a entrada da seção `packages`, e não uma menção na seção `importers`) e no yarn berry (`nome@npm:versão`) a linha apontada é a certa.

## 0.5.16

- **`typosquat` em pacote com escopo**: o nome sem o escopo era comparado com os pacotes populares aceitando uma letra a mais ou a menos, e isso pegava outras palavras: `@rspack/resolver` × `resolve` (ALTO no Docusaurus), `@storybook/preact` × `react`, `@prettier/sync` × `async`. Agora, com escopo, só conta troca ou inversão de letras (`@meu-time/lodahs` × `lodash` continua pego); a imitação de escopo (`@type/node` × `@types/node`) não muda. Em 1.560 nomes com escopo de 6 projetos reais, de 10 acusados (todos legítimos) para nenhum. O cache local de análises é refeito.

## 0.5.15

- **`package-lock.json` sem `resolved`** (npm com `omit-lockfile-registry-resolved`, como no repositório do próprio npm): essas dependências eram puladas como "sem URL de origem". O npm as instala do registry configurado, então agora são analisadas a partir do npm; fora do npm, aparecem como pacote privado. No lockfile do npm/cli, de 252 para 782 pacotes analisados.

## 0.5.14

- **Versão de referência do diff**: quando o lockfile anterior tinha mais de uma versão do mesmo pacote (comum em monorepos), a atualização era comparada com a maior delas, mesmo de outra linha principal. Num PR real do Vite, `tailwindcss` 3.4.18 → 3.4.19 aparecia como ALTO 100 por ser comparado com a 4.1.17; e uma 3.x comprometida que passasse a usar rede não alertaria contra uma 4.x que já usa. Agora a comparação é com a versão anterior mais próxima da mesma linha.

## 0.5.13

O cache local de análises é refeito; as versões vistas em cada lockfile (base do diff) são mantidas.

- **Arquivos JS grandes**: acima de 5 MB, o arquivo não era lido, e um código malicioso no fim de um bundle enorme recebia só um alerta BAIXO. Agora, até 50 MB, ele é verificado como texto, com as mesmas regras (cerca de 0,2 s para 25 MB). Medido em 36 pacotes populares com arquivos assim: nenhuma mudança comparando com a versão anterior (como num PR); no primeiro scan, 8 sobem de nível por comportamentos que eles têm de fato (rede, `eval`, processos) e podem ser aceitos pelo `baseline`.
- Na análise por texto, `obfuscation` exige um identificador `_0x…` inteiro, e `hidden-code` ignora espaços em linhas de comentário e em tabelas de documentação.

## 0.5.12

- **Mirror do registry** (Artifactory, Nexus, Verdaccio, npmmirror): um lockfile gerado com mirror fazia o npm-guard pular todas as dependências e dizer que estava tudo certo. Agora, com o hash sha512 no lockfile, o pacote é analisado a partir do npm e o hash tem de ser o publicado lá (`package-lock.json`, `yarn.lock` v1 e `bun.lock`; o `pnpm-lock.yaml` e o yarn 2+ já funcionavam). Pacote privado do mirror aparece entre os não analisados, sem erro.
- Quando nenhuma dependência pôde ser analisada, o resultado avisa (⚠️) em vez de mostrar ✅.
- **`baseline`**: deixava de fora pacotes cujo único sinal extra era ser novo (`new-package`) ou ter outro publicador (`new-publisher`), então o `scan --fail-on` logo depois do `baseline` ainda falhava. Agora só o comportamento novo (`new-<regra>`, `new-install-script`) fica de fora.
- Atualizar o npm-guard não apaga mais as versões vistas em cada lockfile: o scan seguinte continua comparando com elas.
- README em inglês com o exemplo de saída no terminal; na ajuda em inglês, o padrão do `--min` aparece como `medium`.
- O progresso (`analisando 12/198`) só aparece num terminal. Com a saída redirecionada (`npm-guard scan | tee log`, `> arquivo`) ele virava uma linha enorme no log.

## 0.5.11
Regras novas tiradas de 721 amostras reais de malware do npm ([acervo público da Datadog](https://github.com/DataDog/malicious-software-packages-dataset), 2024 a 2026), analisadas só como texto. O cache local de análises é refeito.

- **`exfil-endpoint`** (40 pontos): o código ou o script de instalação cita um serviço de coleta de dados (oastify, Burp Collaborator, interactsh, `oast.*`, webhook.site, requestbin, pipedream, canarytokens, webhook do Discord com id). Estava em 131 das amostras e em nenhum de 3.000 pacotes legítimos.
- **`hidden-code`** (40 pontos): uma instrução que começa depois de 150 espaços na mesma linha, fora da tela no editor e no diff, como no ataque ao `@react-native-aria` (2025). Espaços dentro de textos não contam.
- **`new-install-script`** (30 pontos): numa atualização, a versão nova tem script de instalação e a anterior não tinha nenhum (Toptal, `is`, `vant`, Shai-Hulud). Somado ao `install-script`, sai como ALTO.
- Resultado nas amostras: bibliotecas comprometidas comparadas com a versão anterior passaram de 137 para 180 de 206 em ALTO; pacotes criados para atacar, no dia da descoberta, de 350 para 363 de 499 em ALTO (481 com alerta).

## 0.5.10
Correções achadas ao rodar em mais projetos reais e no pacote publicado em Windows, macOS e Linux. O cache local de análises é refeito.

- **Documentação dos alertas:** [docs/ALERTAS.md](docs/ALERTAS.md) e, em inglês, [docs/ALERTS.md](docs/ALERTS.md). Explicam os 36 sinais e os de comportamento novo: o que dispara, um exemplo, quando costuma ser legítimo e o que fazer. Um teste falha se um sinal ficar sem documentação ou com os pontos errados.
- O comentário do PR ganhou um link para essa página, logo abaixo da instrução de aprovação.
- **Node 18 e 20 voltam a instalar sem aviso:** o `commander` 15 exigia Node 22.12 ou mais novo, embora o pacote prometa Node 18. Voltou para o `commander` 13, e um teste novo falha se uma dependência exigir um Node mais novo que o prometido em `engines`.
- **Menos falsos positivos**, achados ao rodar em mais 9 projetos reais:
  - `persistence`: a palavra `crontab` como nome de parâmetro (no `@sentry/node`) não conta mais; conta só o comando (`crontab -`, `/etc/cron`, `schtasks`, `launchctl`). Escrever em `.bashrc`/`.zshrc` (scripts de autocompletar de CLIs como `nx`) só alerta quando surge numa versão nova (`new-shell-rc`).
  - `secret-scanner` só pontua se o mesmo arquivo também usa a rede (o `@dotenvx/dotenvx` cita o Gitleaks e não envia nada).
  - `env-exfil`: ler `process.env[nome]` com nome montado em tempo de execução (o `getEnv` do axios para proxy) só conta como leitura em massa se o arquivo também tiver nomes de segredo (`..._TOKEN`, `..._SECRET`).
- **Menos memória:** os metadados do registry são reduzidos aos campos usados logo ao chegar e saem da memória depois da última versão daquele pacote. Um lockfile com 2.895 pacotes (Strapi) chegava a 2,5 GB; agora roda com o Node limitado a 512 MB, com o mesmo resultado.
- **CI:** o pacote publicado no npm é testado em Linux, Windows e macOS com Node 18, 20, 22 e 24 depois de cada publicação e toda semana (`npx`, instalação global, `scan`, `baseline`, `allow`, pnpm). Node 24 entrou na matriz de compatibilidade.

## 0.5.9
Regra para roubo de senhas, cookies e cartões salvos no navegador. Antes, só o `Login Data` do Chrome era detectado, como caminho sensível. O cache local de análises é refeito.

- **`browser-credentials`** (30 pontos; 30 a mais quando surge numa versão nova):
  - **Chromium (Chrome, Edge, Brave, Opera, Vivaldi):** `Login Data`, `Web Data` (cartões e autofill), `Cookies` e o `Local State`, que guarda a chave cifrada.
  - **Firefox:** `logins.json`, `key4.db`/`key3.db`, `cookies.sqlite`.
  - **Safari e macOS:** `Cookies.binarycookies` e o Keychain do macOS.
  - **A chave que decifra tudo isso:** `security find-generic-password` e "Chrome Safe Storage" no macOS, DPAPI no Windows (`CryptUnprotectData`, `ProtectedData::Unprotect`, módulos como `win-dpapi`), `secret-tool lookup` no Linux.
  - **O que não conta:** abrir o navegador com um perfil (puppeteer, playwright, selenium, webdriverio, chrome-launcher e lighthouse foram verificados), prosa, rótulos de interface e links.

## 0.5.8
Regras para malware que se espalha sozinho, no padrão do Shai-Hulud (2025): com o token do npm da vítima, ele busca os pacotes que ela mantém, injeta um script de instalação em cada um e republica. O cache local de análises é refeito.

- **`worm-publish`** (50 pontos, ALTO sozinho): o mesmo arquivo publica no npm (`npm publish`, `pnpm publish`, `yarn npm publish`, ou `spawn`/`execa` do gerenciador com `publish`) **e** busca os pacotes de um mantenedor no registry (`/-/v1/search?text=maintainer:`) ou reescreve o script de instalação de um `package.json` (`pkg.scripts.postinstall = …`). Ferramentas de release (semantic-release, release-it, lerna, changesets, np) publicam, mas não fazem nenhuma das duas coisas, e não pontuam.
- **`new-npm-publish`** (30 pontos): versão nova que passa a publicar pacotes, o que a anterior não fazia.
- **`github-backdoor`** (40 pontos): registra a máquina como runner auto-hospedado do GitHub Actions (`/actions/runners/registration-token`, `config.sh --url`/`--token`), como no Shai-Hulud 2.0, ou monta um workflow com `toJSON(secrets)`, que imprime todos os segredos do repositório. A lista de rotas de um cliente da API (`POST /repos/{owner}/{repo}/…`, do `@octokit`) não conta.
- **`secret-scanner`** (25 pontos): usa o TruffleHog ou o Gitleaks, ferramentas que vasculham o disco atrás de segredos.
- Script de instalação que roda `npm publish`, `trufflehog` ou `gitleaks` conta como perigoso.

## 0.5.7
Regras novas para três comportamentos comuns em malware de npm: roubo de carteiras de criptomoedas, troca de endereço na área de transferência e persistência no sistema. O cache local de análises é refeito.

- **Carteiras de criptomoedas** (`wallet-path`, 30 pontos; 30 a mais quando surge numa versão nova): caminhos dos dados de extensões de carteira do navegador (MetaMask, Phantom, Coinbase Wallet, Trust, Binance, TronLink, Ronin, Rabby), da pasta `Local Extension Settings` e de carteiras de desktop (Exodus, Electrum, Atomic, Jaxx, Coinomi, Guarda, keystore do Ethereum, chave do Solana). Um link para a loja de extensões não conta.
- **Persistência** (`persistence`, 25 pontos; 30 a mais quando surge numa versão nova): `crontab`, `schtasks /create`, `launchctl load`, `systemctl enable`, pastas LaunchAgents/LaunchDaemons, systemd e autostart, chave Run do registro do Windows, pasta Startup e os arquivos de inicialização do shell (`.bashrc`, `.zshrc`, `.profile`…). Script de instalação que roda `crontab`, `schtasks` ou `launchctl` também conta como perigoso.
- **Troca de endereço de pagamento** (`clipboard-hijack`, 35 pontos): o mesmo arquivo lê a área de transferência (`navigator.clipboard.readText`, `pbpaste`, `xclip -o`, `Get-Clipboard`, `clipboardy`) e tem um endereço de carteira embutido.
- **Endereços de várias criptomoedas** (`wallet-addresses`, 25 pontos): o mesmo arquivo tem endereços embutidos de mais de uma rede (BTC, ETH, TRON, LTC, DOGE), como o código que trocou destinos de pagamento no `chalk`/`debug` em 2025. Endereços em Base58 só contam com checksum válido. Bibliotecas de web3, com endereços de contrato de uma rede só, não pontuam.
- As partes fixas de um template literal agora são verificadas como as outras strings: `` `${os.homedir()}/.ssh/id_rsa` `` não escapava da regra de caminhos sensíveis.

## 0.5.6
Suporte ao `bun.lock`. A 0.5.5 não chegou ao npm: a release foi criada antes da troca de versão no `package.json`. A partir desta versão, a publicação usa a versão da tag, e isso não acontece mais.

- **`bun.lock`** (Bun 1.2+): lido como os outros lockfiles, no `scan`, no `--base` e na Action, que também o encontra sozinha na raiz. Pacotes do registry são analisados com o hash sha512 do lockfile. `devDependencies` são separadas pelo que as dependências de produção alcançam, então `--prod` funciona. Alias (`npm:lodash@…`) vale pelo pacote real, e versões aninhadas (`debug/ms`) contam à parte. Workspaces e pastas locais são ignorados; tarball por URL e git aparecem como "fora do registry". O `bun.lockb` binário continua sem suporte, com uma mensagem que explica como gerar o `bun.lock` em texto.
- Publicação: a versão publicada no npm é a da tag da release (`v1.2.3` → `1.2.3`). Uma tag fora do formato `vX.Y.Z` (como `v.1.2.3`) é recusada com uma mensagem clara.
- `Reflect.get(process, "env")` conta como leitura de todas as variáveis de ambiente, como `process.env`.
- Typosquat: o nome popular seguido de um número de versão (`http-proxy-3`, `express5`, `react-v18`) não é mais acusado. É o jeito comum de nomear um fork ou um adaptador, não um erro de digitação.
- O comando de aprovação sugerido usa o caminho absoluto quando o lockfile está fora da pasta atual, em vez de uma escada de `../../..`.
- O comentário do PR só atualiza o comentário escrito pelo bot do GitHub Actions: outro bot que cite o marcador do npm-guard não tem o comentário sobrescrito.

## 0.5.4
Mesmo conteúdo planejado para a 0.5.3, que não chegou ao npm: a tag `v0.5.3` foi criada num commit anterior à troca de versão, e a publicação parou na conferência da versão.

Correções de segurança: o `pnpm-lock.yaml` do pnpm 10+ (com mais de um documento YAML) era lido só em parte, e deixava de fora as dependências do projeto. Também detecta o construtor de funções, as bibliotecas de HTTP e o `npx` na instalação. Quem usa a 0.5.2 ou anterior deve atualizar.

- **Segurança:** `pnpm-lock.yaml` com mais de um documento YAML (o pnpm 10+ grava o próprio pnpm e as `configDependencies` num primeiro documento, separado por `---`) só tinha o primeiro documento lido. No lockfile do Vite, eram 17 de 1.217 pacotes: as dependências do projeto não eram analisadas, nem as que um PR adicionasse. Agora todos os documentos são lidos.
- Dependência do pnpm que é uma pasta do próprio repositório (`file:./pacote`, `{directory: …}`) não aparece mais como "fora do registry": é código que está no PR, como o `link` do npm.
- No modo `--base` (PR), a lista de dependências não analisadas mostra só as que o PR trouxe; as que já estavam na base (um patch do yarn, por exemplo) apareciam em todo PR.
- Uma versão estável não compara mais o selo de provenance com uma canary/alpha anterior. Projetos que publicam as canary pelo CI e as estáveis de outro jeito (o `@typescript-eslint` 5.62.0) recebiam um `provenance-lost` falso.

- **Segurança:** o construtor de funções alcançado sem escrever `Function` não contava como `eval`: `(function(){}).constructor("…")()`, `[].constructor.constructor("…")` e o `AsyncFunction` de `Object.getPrototypeOf(async function(){}).constructor`. Agora conta, também quando guardado num nome.
- **Segurança:** bibliotecas de HTTP (`axios`, `node-fetch`, `got`, `request`, `superagent`, `needle`, `cross-fetch`, `isomorphic-fetch`, `phin`, `ky`, `socket.io-client`) não contavam como rede, e `axios.post(url, process.env)` não dava `env-exfil`. Agora contam como os módulos de rede do Node.
- **Segurança:** script de instalação que roda `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec` ou `npm install` baixa e executa pacotes que não estão no lockfile e não foram analisados. Agora conta como script perigoso.

## 0.5.2
Correções de segurança: fecha formas de carregar `child_process` e módulos de rede sem que o analisador visse, compara o provenance da primeira versão de uma major nova e avisa quando um PR troca o registry. Quem usa a 0.5.1 deve atualizar.

- **Segurança:** `child_process` e módulos de rede carregados sem escrever `require("…")` passavam sem alerta: `process.getBuiltinModule("child_process")` (Node 22.3+), `createRequire(import.meta.url)("child_process")`, `require` guardado com outro nome (`const r = require`), `require.call`/`require.apply`, template com texto fixo (`` `child_${"process"}` ``) e `process.binding("spawn_sync")`. Agora contam como `require`.
- `new Worker(código, { eval: true })` conta como `eval`, e `globalThis.process.env` como `process.env`.
- **Segurança:** a primeira versão de uma major nova não era comparada com nenhuma anterior para o selo de provenance: bastava publicar uma `2.0.0` com a conta roubada para não haver alerta. Agora ela compara com a versão anterior, de qualquer linha.
- Um relatório comparado com outra versão (num PR que atualizou o pacote) era reaproveitado do cache quando a mesma versão aparecia como dependência nova noutro projeto, sem os comportamentos que as duas versões tinham em comum.
- `npm-guard allow --lockfile <arquivo>` grava o `.npm-guard.json` ao lado do lockfile, onde o `scan` o lê. Antes, rodado da raiz com o lockfile numa subpasta, gravava na pasta atual e a aprovação não valia. Os comandos sugeridos nos relatórios já trazem o `--lockfile` quando preciso.
- Action: avisa no relatório quando o PR altera `.npmrc`, `.yarnrc` ou `.yarnrc.yml`, que podem trocar o registry de onde os pacotes são baixados.

## 0.5.1
Versão de correções de segurança: quem usa a 0.5.0 deve atualizar. Corrige formas de esconder código da análise (tarball montado à mão, arquivos sem extensão `.js`, `binding.gyp`, dependências embutidas, URL trocada no lockfile) e a injeção de sequências de controle no terminal.

- **Segurança:** o `binding.gyp` podia executar comandos na instalação sem que o pacote declarasse script nenhum. Com um `binding.gyp` e sem script de instalação, o npm roda `node-gyp rebuild` sozinho, e expansões como `<!(curl … | sh)` rodam. O npm-guard dava BAIXO 0. Agora esse `install` implícito é considerado, e os comandos do `binding.gyp` (expansões `<!( )` e listas `action`) passam pela mesma verificação dos scripts.
- **Segurança:** os scripts de instalação das dependências embutidas (`bundleDependencies`) não eram analisados. O npm os executa, e um `postinstall` dentro de `node_modules/` do tarball rodava sem alerta. Agora os scripts, o `binding.gyp` e os pontos de entrada de cada pacote embutido contam para o pacote pai.
- Os scripts de instalação do `package.json` de dentro do tarball são somados aos dos metadados do registry. O npm usa os do registry, mas o yarn e o pnpm leem os do tarball: publicados diferentes, um escondia o outro.
- **Segurança:** o leitor de tar seguia regras diferentes das do tar que o npm usa para instalar, e um tarball montado à mão escondia arquivos da análise, que o npm instalava normalmente: arquivo do tipo `7`, um bloco de zeros no meio do arquivo, tamanho em base-256, tamanho vindo de cabeçalho PAX, cabeçalho com checksum inválido escondendo outro cabeçalho, tarball sem compressão. Agora o leitor segue as mesmas regras do node-tar. Num teste diferencial com 20 mil tarballs corrompidos ao acaso, o leitor antigo divergia do npm em 13.338 e o novo em nenhum.
- **Segurança:** o `require` do Node executa como JavaScript um arquivo de qualquer extensão. Por isso, código malicioso num `payload.dat`, carregado por `"main"`, por um `bin` sem extensão ou por `require("./payload.dat")`, não era analisado. Agora são lidos também os arquivos que o `package.json` do tarball aponta em `main`, `bin` e `exports` e os que os `require`/`import` relativos carregam. Os que não são JavaScript válido (fontes `.ts`, scripts de shell) são descartados, porque o Node não consegue executá-los.
- **Segurança:** a URL do tarball no lockfile (`resolved`) não era conferida. Um PR podia apontar `lodash` para o tarball de outro pacote do registry e apagar o `integrity` (que o npm não exige): o npm-guard analisava o lodash verdadeiro e o npm instalava o outro. Agora a URL é comparada com a publicada para aquela versão (sinal `lock-url-mismatch`, 50 pontos, que a allowlist não silencia e o baseline não aceita), no package-lock e no yarn.lock.
- **Segurança:** textos vindos de fora (script de instalação, nome de quem publicou, código analisado, lockfile) eram impressos crus no terminal. Um pacote podia usar sequências de controle para apagar a linha do próprio alerta ou escrever na área de transferência. Agora os caracteres de controle aparecem como texto (`\x1b`).
- Falso positivo: `rsync`, `npm run sync` e `func` num script de instalação contavam como `nc` (netcat), e o pacote ficava marcado como "script de instalação que baixa e executa", um sinal que o baseline nunca aceita.
- As cores do terminal respeitam `NO_COLOR` e `FORCE_COLOR` e se desligam quando a saída vai para um arquivo.
- **Segurança:** um arquivo que o parser não consegue ler deixava de ser analisado. Bastava pôr o código malicioso depois de uma expressão com centenas de parênteses aninhados para o parser estourar a pilha e o arquivo passar sem nenhum alerta. Agora, quando a árvore sintática não sai (aninhamento fundo demais, ou sintaxe que o acorn não lê, como Flow e JSX), o arquivo é analisado como texto, com os mesmos comportamentos (`child_process`, rede, `eval`, `process.env`, caminhos sensíveis, base64). O aninhamento fundo demais ganha o sinal `too-deep` (10 pontos: código gerado também chega lá) e, se for o arquivo que o script de instalação executa, `opaque-install-file`.
- O motivo "poucos downloads semanais" e alguns detalhes do `--verbose` saíam em português mesmo com a saída em inglês.
- Pré-releases eram comparadas como texto (`1.0.0-beta.10` antes de `1.0.0-beta.9`), o que podia escolher a versão errada como "anterior" no diff; agora seguem a ordem do semver.
- Organização interna, sem mudança de comportamento: pesos e motivos dos sinais numa tabela única (`SIGNALS`, em `src/score.ts`); nível de risco, sua ordem e a lista de scripts de instalação definidos uma vez (`src/types.ts`); o leitor de `package-lock.json` usa o mesmo coletor dos leitores de yarn e pnpm.
- **Segurança:** a allowlist aceitava, sem avisar, uma versão escrita como texto em vez de lista (`"lodash": "4.17.21"`) e aí aprovava também qualquer versão contida nesse texto, como `4.17.2` ou `7.2`. Agora o texto vira a lista daquela versão exata, e qualquer outro formato é recusado com uma mensagem que diz qual pacote está errado. O `npm-guard allow` mantém as outras chaves do arquivo.
- Um lockfile com o pacote `constructor` (ou `toString`, que também existem no npm) derrubava o scan inteiro com "snap[name].push is not a function": o nome caía numa propriedade do objeto JavaScript. Os snapshots e a allowlist agora usam `Map`.
- Cada pedido ao registry tem limite de 60 s (repetido até 3 vezes). Antes, um registry que parava de responder no meio do download segurava o job até o timeout do próprio CI.
- O comentário de PR para antes do limite de 65.536 caracteres do GitHub: num PR com centenas de alertas, a tabela termina com "… e mais N" e aponta para o log do job e para a aba Security. Antes o comentário era recusado e o PR ficava sem relatório.
- `bun.lock` e `bun.lockb` dão uma mensagem dizendo que o formato ainda não é suportado e como gerar um `package-lock.json`, em vez de um erro de JSON. Um `package-lock.json` quebrado diz que o JSON é inválido.
- Nos arquivos analisados como texto, as ocorrências trazem a linha (`check -v`).
- Organização interna, sem mudança de comportamento: o que cada saída mostra (terminal, Markdown, SARIF) e seus limites são calculados num lugar só (`src/summary.ts`); o `scanLockfile` foi dividido em `classify` e na análise de cada pacote; os sinais de adulteração (`TAMPER_SIGNALS`) são uma lista, e não um teste de texto no nome; o analisador e o leitor de `package-lock.json` usam tipos em vez de `any`; o script que comenta no PR saiu do `action.yml` para `scripts/pr-comment.cjs`, com testes.
- Qualidade: o compilador roda com verificações extras (variável ou parâmetro sem uso, caminho sem retorno…) e o CI mede a cobertura dos testes, exigindo no mínimo 90% das linhas (`npm run coverage`).

## 0.5.0
- `npm test` no Node 18 virava recursão infinita (o `node --test` do Node 18 trata qualquer `test.mjs` como teste, inclusive o script que roda a suíte): o script agora se chama `scripts/run-tests.mjs` e passa a lista exata de arquivos. O CI passou a testar também Node 18 e 20, Windows e macOS.
- **Segurança:** no modo `--base` (PR), uma dependência que passa a vir de fora do registry npm (`resolved` trocado por outra URL, git…) deixa de ser só "não analisada": alerta como risco alto no terminal, no comentário e no SARIF, e reprova o `--fail-on`. Pode ser aprovada com `npm-guard allow`.
- Com `--fail-on`, um pacote que não pôde ser analisado (erro de rede, versão inexistente) faz o comando sair com código 2, em vez de passar em silêncio.
- `--min` e `--fail-on` recusam valores desconhecidos (antes `--fail-on hgih` virava "médio" sem aviso).
- Tarballs cuja pasta raiz não é `package/` (os `@types/*` usam o nome do pacote) agora têm os arquivos dos scripts de instalação reconhecidos.
- Saída SARIF (`scan --sarif arquivo` e entrada `sarif` da Action): cada dependência com risco médio ou alto vira um alerta na aba Security → Code scanning, apontando a linha no lockfile, com severidade e fingerprint estável por `nome@versão`.
- Typosquatting: a lista de nomes populares passou de ~50 para os 5 mil pacotes mais baixados do npm (dados do `npm-high-impact`, MIT), gerada por `scripts/update-popular.mjs`. Pacotes com escopo só são comparados com escopos diferentes (`@type/node` × `@types/node`). A distância de edição para de calcular depois de 2 edições e não aloca memória: 2 mil nomes em menos de 1 s.
- Saída em inglês ou português: segue o idioma do sistema, ou `--lang pt|en` / `NPM_GUARD_LANG`. A Action ganhou a entrada `lang` (padrão: o do runner, inglês no GitHub). `--min` e `--fail-on` aceitam também `low`, `medium` e `high`. Os valores do JSON (`BAIXO`/`MÉDIO`/`ALTO`) não mudam.
- Suporte a `pnpm-lock.yaml` (v5, v6 e v9) e `yarn.lock` (yarn 1 e yarn 2+), sem dependência nova. O formato é reconhecido pelo conteúdo; sem argumento, o `scan` e a Action usam o primeiro lockfile que existir na pasta.
- A Action passa a localizar o lockfile sozinha (a entrada `lockfile` ficou opcional).
- Testes com reproduções de 7 ataques reais (event-stream, ua-parser-js, coa/rc, nx s1ngularity, Shai-Hulud, chalk/debug, axios/plain-crypto-js), pelo mesmo fluxo de um PR: todos dão ALTO.
- `new module.constructor()` conta como `eval` (o truque do event-stream); `vm.runInThisContext`, `new vm.Script` e `module._compile` viram o sinal mais fraco `code-load`, porque carregadores legítimos (jiti, pirates) também usam.
- `crypto.createDecipher(iv)` conta como decodificação: decifrar e executar no mesmo arquivo é dropper.
- O script de instalação que executa um arquivo grande demais para analisar recebe `opaque-install-file` (o `bundle.js` do Shai-Hulud).
- Código que passa a ser ofuscado numa versão nova pontua no diff (`new-obfuscation`), como no ataque ao chalk/debug.
- Novos sinais de publicação: `provenance-lost` (a versão saiu sem o selo de provenance que a anterior da mesma linha tinha, padrão de conta roubada) e `new-publisher` (publicada por uma conta que nunca tinha publicado o pacote, sem provenance). Não pedem download do tarball: funcionam também nos pacotes analisados só por metadados.
- `node -e` em script de instalação só conta como comando perigoso se o código inline baixar, decodificar ou executar algo (rede, `child_process`, `eval`, base64…). Corrige o falso positivo do core-js (`node -e "try{require('./postinstall')}catch(e){}"`), que dava ALTO e não podia ir para o baseline.

## 0.4.9
- Sem mudança de comportamento na ferramenta: apenas a versão publicada depois do ajuste no fluxo de publicação.

## 0.4.8
- O workflow de publicação passa a aceitar publicar uma tag já existente à mão (Actions → Publish to npm → Run workflow) e mostra o log detalhado do npm, para diagnosticar recusas do Trusted Publishing.
- Sem mudança de comportamento na ferramenta.

## 0.4.7
- Publicação no npm por Trusted Publishing (OIDC), sem token: o pacote passa a sair com o selo de provenance que liga cada versão ao build no GitHub.
- Sem mudança de comportamento.

## 0.4.6
- Arquivo JS grande demais para analisar (acima de 5 MB) volta a pontuar no diff quando o conteúdo mudou desde a versão anterior (comparação por sha256). Antes, um pacote que já publicava um arquivo grande podia esconder código novo nele sem alerta.
- Script de shell executado na instalação (`sh install.sh`, ou arquivo com shebang de shell) deixa de receber o sinal `opaque-install-file`: é analisado como shell e só pontua (`install-file-dangerous`) se baixar, decodificar ou executar comandos. Um `install.sh` benigno caía em risco ALTO.

## 0.4.5
- Script de instalação que executa um arquivo **sem extensão** (`node payload`) agora tem o arquivo analisado; e um script de shell executado na instalação (`sh install.sh`) que baixa, decodifica ou executa comandos gera o sinal `install-file-dangerous`.
- `base64` + `child_process` no mesmo arquivo vale menos (`decode-spawn`, 10) que `base64` + `eval` ou `base64` passado direto a `exec`/`spawn` (`decode-exec`, 20). O `typescript` deixa de aparecer como risco ALTO.
- O aviso da Action sobre `.npm-guard.json` confere o arquivo ao lado do lockfile, também em monorepos.
- 109 testes.

## 0.4.4
- **Detecção mais difícil de burlar** (achados de uma revisão externa): `fetch`, `WebSocket` e `XMLHttpRequest` contam como rede; `import("child_process")`, `export … from`, `require` com template ou concatenação, `module.require`, `process.mainModule.require`; `process["env"]` e `const { env } = process`; `Function()`, `(0, eval)()` e `globalThis.eval()`; módulos `node:http2`, `undici` e `ws`.
- **Arquivos que antes eram pulados sem aviso**: o limite de análise subiu para 5 MB e, acima disso, aparece o sinal `skipped-file`. Arquivos executados por scripts de instalação (ex.: `node setup.dat`) agora são lidos mesmo sem extensão `.js`; se não forem JavaScript legível, aparece `opaque-install-file`.
- **Typosquat**: pacote com mais de 2 anos ou 50 mil downloads/semana não é mais marcado, e há uma lista de nomes legítimos conhecidos (`color`, `colord`, `preact`, `tslint`…).
- Com `--diff`, a saída informa a versão usada na comparação.
- A Action avisa no comentário quando o PR altera o `.npm-guard.json`.
- Exemplo `examples/npm-guard.yml` corrigido.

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
