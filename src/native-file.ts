// Programa executável com nome de arquivo de dados (`calc-eng.dat`, `logo.png`): o código do pacote o lança por
// fora do JavaScript, e quem olha a lista de arquivos não vê binário nenhum.

/** Extensões que nenhum programa ou biblioteca nativa usa. As próprias (.node, .so, .exe, .bin, sem extensão…) não contam. */
const DATA_FILE = /\.(dat|data|db|sqlite|txt|log|md|json5?|jsonl|map|ya?ml|xml|csv|tsv|toml|ini|conf|cfg|lock|env|[cm]?[jt]sx?|css|scss|less|html?|svg|png|jpe?g|gif|ico|webp|avif|bmp|tiff?|woff2?|ttf|otf|eot|pdf|mp[34]|wav|ogg|webm|cache|tmp|bak|key|pem|crt|sig)$/i;

/** Cabeçalho de programa do Linux (ELF), do macOS (Mach-O) ou do Windows (PE). */
export function isNativeProgram(b: Buffer): boolean {
  if (b.length < 64) return false;
  const magic = b.readUInt32BE(0);
  if (magic === 0x7f454c46 || [0xcffaedfe, 0xcefaedfe, 0xfeedfacf, 0xfeedface].includes(magic)) return true;
  if (magic === 0xcafebabe) return b.readUInt32BE(4) < 20; // o .class do Java começa igual, com um número maior aqui
  if (b.toString("latin1", 0, 2) !== "MZ") return false;
  const pe = b.readUInt32LE(0x3c);
  return pe + 4 <= b.length && b.toString("latin1", pe, pe + 4) === "PE\0\0";
}

export const disguisedBinaries = (all: Map<string, Buffer>): string[] => [...all].filter(([path, b]) => DATA_FILE.test(path) && isNativeProgram(b)).map(([path]) => path);
