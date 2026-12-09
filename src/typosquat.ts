// Lista inicial pequena. Para produção, troque por os ~5 mil pacotes mais baixados.
export const POPULAR = [
  "react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug", "moment",
  "request", "async", "underscore", "webpack", "typescript", "vue", "next", "jquery", "uuid",
  "dotenv", "mongoose", "eslint", "prettier", "jest", "mocha", "babel-core", "body-parser",
  "cors", "colors", "yargs", "minimist", "semver", "glob", "rimraf", "mkdirp", "fs-extra",
  "node-fetch", "socket.io", "redux", "rxjs", "tslib", "zod", "prisma", "nodemon", "bcrypt",
  "jsonwebtoken", "passport", "sequelize", "cheerio", "puppeteer",
];

/** Pacotes legítimos conhecidos cujo nome é parecido com um popular (não são typosquats). */
export const KNOWN_LEGIT = new Set(["color", "colord", "preact", "tslint", "colorette", "chalk-template", "yargs-parser", "ora", "execa"]);

/**
 * Distância de edição com transposição (Damerau/OSA): trocar duas letras vizinhas ("lodahs")
 * vale 1 edição, como na digitação errada, e não 2 como no Levenshtein puro.
 */
export function distance(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, (_, i) => {
    const row = new Array<number>(b.length + 1).fill(0);
    row[0] = i;
    return row;
  });
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[a.length][b.length];
}

/**
 * Nomes curtos (vue, zod, next…) ficam de fora da regra de 1 edição: seriam
 * falsos positivos constantes (vuex, zed, nest). 2 edições só para nomes de 7+ letras.
 */
export function findLookalike(name: string): string | null {
  if (POPULAR.includes(name) || KNOWN_LEGIT.has(name)) return null;
  const scoped = name.startsWith("@"); // o escopo identifica a organização: 2 edições num nome com escopo é só coincidência
  const bare = name.replace(/^@[^/]+\//, "");
  for (const p of POPULAR) {
    const d = distance(bare, p);
    if ((p.length >= 5 && d === 1) || (!scoped && p.length >= 7 && d === 2)) return p;
  }
  return null;
}
