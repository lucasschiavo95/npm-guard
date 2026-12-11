import { createHash } from "node:crypto";
import { fetchRetry } from "./http.js";
import { gunzipSync } from "node:zlib";
import { t } from "./i18n.js";

export interface SourceFile {
  path: string;
  content: string;
}

/** Arquivos JavaScript: os únicos lidos por padrão (além dos que os scripts de instalação executam). */
export const JS_FILE = /\.(c|m)?js$/i;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_UNPACKED_BYTES = 400 * 1024 * 1024;

export async function downloadTarball(url: string): Promise<Buffer> {
  const res = await fetchRetry(url);
  if (!res.ok) throw new Error(t(`Falha ao baixar tarball (${res.status})`, `Failed to download tarball (${res.status})`));
  return Buffer.from(await res.arrayBuffer());
}

/** Confere o hash sha512 contra o `dist.integrity` publicado no registry. */
export function verifyIntegrity(buf: Buffer, integrity?: string): boolean | null {
  if (!integrity?.startsWith("sha512-")) return null;
  const actual = createHash("sha512").update(buf).digest("base64");
  return `sha512-${actual}` === integrity;
}

const str = (b: Buffer, start: number, end: number) =>
  b.toString("utf8", start, end).replace(/\0.*$/s, "");

/**
 * Leitor de tar mínimo (formato ustar + extensões PAX/GNU de nome longo).
 * Feito à mão de propósito: uma ferramenta de segurança deve ter poucas
 * dependências, e nada é extraído para o disco (evita path traversal).
 */
export interface Extracted {
  files: SourceFile[];
  /** Arquivos .js que não foram analisados por passarem do limite de tamanho. */
  skipped: { path: string; size: number; hash: string }[];
}

export function extractJsFiles(tgz: Buffer): SourceFile[] {
  return extractFiles(tgz).files;
}

/**
 * Palavras dos scripts de instalação que podem ser nomes de arquivo (ex.: "node setup.dat" → "setup.dat";
 * "node payload" → "payload"). Só viram arquivo lido se existirem de verdade no tarball.
 */
export function filesInScripts(scripts: string[]): Set<string> {
  const out = new Set<string>();
  for (const body of scripts) {
    for (const raw of body.split(/[\s"'=;&|()<>]+/)) {
      const tok = raw.replace(/^\.\//, "");
      if (tok && !tok.startsWith("-") && !tok.startsWith("$") && /^[\w@.\/-]+$/.test(tok)) out.add(tok);
    }
  }
  return out;
}

/**
 * Além dos .js/.cjs/.mjs, lê também qualquer arquivo listado em `extra` (os que os scripts de
 * instalação executam): um "postinstall": "node setup.dat" roda mesmo sem extensão .js.
 */
export function extractFiles(tgz: Buffer, extra: Set<string> = new Set()): Extracted {
  const tar = gunzipSync(tgz, { maxOutputLength: MAX_UNPACKED_BYTES }); // limite contra zip bombs
  const files: SourceFile[] = [];
  const skipped: Extracted["skipped"] = [];
  let offset = 0;
  let longName: string | null = null;
  let paxPath: string | null = null;

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break; // fim do arquivo

    const size = parseInt(str(header, 124, 136).trim() || "0", 8);
    const type = String.fromCharCode(header[156] || 48);
    const prefix = str(header, 345, 500);
    let name = str(header, 0, 100);
    if (prefix) name = `${prefix}/${name}`;

    const dataStart = offset + 512;
    const data = tar.subarray(dataStart, dataStart + size);
    offset = dataStart + Math.ceil(size / 512) * 512;

    if (type === "L") { longName = str(data, 0, data.length); continue; }
    if (type === "x") {
      const m = /\d+ path=([^\n]+)\n/.exec(data.toString("utf8"));
      if (m) paxPath = m[1];
      continue;
    }

    // O npm sempre empacota tudo numa pasta raiz, quase sempre "package/", mas nem sempre: os @types/* usam
    // o nome do pacote ("node/"). Sem tirar essa pasta, o arquivo que o postinstall executa não seria reconhecido.
    const path = (paxPath ?? longName ?? name).replace(/^[^/]+\//, "");
    longName = paxPath = null;

    if (type === "0" || type === "\0") {
      if (JS_FILE.test(path) || extra.has(path)) {
        if (size <= MAX_FILE_BYTES) files.push({ path, content: data.toString("utf8") });
        else skipped.push({ path, size, hash: createHash("sha256").update(data).digest("hex") });
      }
    }
  }
  return { files, skipped };
}
