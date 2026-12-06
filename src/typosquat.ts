import { distance } from "fastest-levenshtein";

// Lista inicial pequena. Para produção, troque por os ~5 mil pacotes mais baixados.
export const POPULAR = [
  "react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug", "moment",
  "request", "async", "underscore", "webpack", "typescript", "vue", "next", "jquery", "uuid",
  "dotenv", "mongoose", "eslint", "prettier", "jest", "mocha", "babel-core", "body-parser",
  "cors", "colors", "yargs", "minimist", "semver", "glob", "rimraf", "mkdirp", "fs-extra",
  "node-fetch", "socket.io", "redux", "rxjs", "tslib", "zod", "prisma", "nodemon", "bcrypt",
  "jsonwebtoken", "passport", "sequelize", "cheerio", "puppeteer",
];

export function findLookalike(name: string): string | null {
  if (POPULAR.includes(name)) return null;
  const bare = name.replace(/^@[^/]+\//, "");
  for (const p of POPULAR) {
    const d = distance(bare, p);
    if (d === 1 || (p.length >= 7 && d === 2)) return p;
  }
  return null;
}
