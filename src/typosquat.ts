import { POPULAR as TOP } from "./popular.js";

/** Alvos clássicos de typosquatting que ficaram fora do top 5000 por downloads. */
const EXTRA = ["babel-core", "sequelize", "discord.js", "electron", "ethers", "web3", "solana-web3.js", "@solana/web3.js"];

/** Os 5 mil pacotes mais baixados do npm (src/popular.ts) mais alguns alvos conhecidos. */
export const POPULAR: readonly string[] = [...new Set([...TOP, ...EXTRA])];
const POPULAR_SET = new Set(POPULAR);
const TOP_SET = new Set(TOP);
/** Está entre os 5 mil mais baixados do npm (sem os alvos acrescentados à mão). */
export const isPopular = (name: string): boolean => TOP_SET.has(name);

/** Pacotes legítimos conhecidos cujo nome é parecido com um popular (não são typosquats). */
export const KNOWN_LEGIT = new Set(["color", "colord", "preact", "tslint", "colorette", "chalk-template", "yargs-parser", "ora", "execa", "arktype"]);

/**
 * Distância de edição com transposição (Damerau/OSA): trocar duas letras vizinhas ("lodahs")
 * vale 1 edição, como na digitação errada, e não 2 como no Levenshtein puro.
 * Com `max`, para assim que a distância passa desse valor (devolve max + 1): com milhares de
 * nomes populares, quase todas as comparações terminam nas primeiras letras.
 */
// Linhas da tabela reaproveitadas entre chamadas: a comparação com milhares de nomes não aloca memória.
let rows = [new Int32Array(64), new Int32Array(64), new Int32Array(64)];

export function distance(a: string, b: string, max = Infinity): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  if (rows[0].length <= b.length) rows = [0, 1, 2].map(() => new Int32Array(b.length * 2 + 1));
  let [prev2, prev, cur] = rows;
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    cur[0] = i;
    let rowMin = i;
    const ai = a.charCodeAt(i - 1);
    for (let j = 1; j <= b.length; j++) {
      const bj = b.charCodeAt(j - 1);
      let v = prev[j - 1] + (ai === bj ? 0 : 1);
      if (prev[j] + 1 < v) v = prev[j] + 1;
      if (cur[j - 1] + 1 < v) v = cur[j - 1] + 1;
      if (i > 1 && j > 1 && ai === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === bj && prev2[j - 2] + 1 < v) v = prev2[j - 2] + 1;
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    [prev2, prev, cur] = [prev, cur, prev2];
  }
  return prev[b.length];
}

/** Nomes sem escopo mais baixados: um pacote com escopo só é comparado pelo nome curto com estes. */
const TOP_FOR_SCOPED = 1000;

/**
 * O nome popular com um número de versão no fim ("http-proxy-3", "express5", "react-v18"): é o jeito comum de
 * nomear um fork ou um adaptador para uma versão, não um erro de digitação. Só vale com o nome popular inteiro.
 */
const versionedFork = (name: string, popular: string) =>
  name.startsWith(popular) && /^[-.]?v?\d+$/.test(name.slice(popular.length));

export function findLookalike(name: string): string | null {
  if (POPULAR_SET.has(name) || KNOWN_LEGIT.has(name)) return null;
  const scope = name.startsWith("@") ? name.slice(0, name.indexOf("/")) : null;
  const bare = name.replace(/^@[^/]+\//, "");
  if (scope) {
    // Imitação de um pacote popular com escopo, vinda de OUTRO escopo ("@type/node" × "@types/node");
    // dentro do mesmo escopo, quem publica é a própria organização.
    for (const p of POPULAR) {
      if (p.startsWith("@") && !p.startsWith(scope + "/") && distance(name, p, 1) === 1) return p;
    }
  }
  for (let i = 0; i < POPULAR.length; i++) {
    const p = POPULAR[i];
    if (p.startsWith("@")) continue;
    if (scope && i >= TOP_FOR_SCOPED) break; // "@acme/parser" × "parse5" seria só coincidência
    const d = distance(bare, p, 2);
    // Com escopo, só troca ou inversão de letras ("@meu-time/lodahs"): uma letra a mais ou a menos quase sempre
    // é outra palavra ("@rspack/resolver" × "resolve", "@storybook/preact" × "react", "@prettier/sync" × "async").
    // O número no fim do popular trocado por uma letra também é outra palavra ("@simple-dom/parser" × "parse5").
    const oneEdit = d === 1 && (!scope || (bare.length === p.length && !(/\d$/.test(p) && bare.slice(0, -1) === p.slice(0, -1))));
    if (((p.length >= 5 && oneEdit) || (!scope && p.length >= 7 && d === 2)) && !versionedFork(bare, p)) return p;
  }
  return null;
}
