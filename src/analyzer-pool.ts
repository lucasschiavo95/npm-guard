import { availableParallelism, cpus, totalmem } from "node:os";
import { Worker } from "node:worker_threads";
import { analyzeAllWith, analyzeFile } from "./analyzer.js";
import { lang } from "./i18n.js";
import type { SourceFile } from "./tarball.js";
import type { Finding } from "./types.js";

/**
 * Pacotes grandes (o Next.js tem 82 MB de JavaScript) divididos entre os núcleos da máquina. Cada worker roda o mesmo
 * `analyzeFile`, então o resultado é o mesmo; se não der para usar workers (`node --permission` sem --allow-worker, falta
 * de memória…), a análise segue neste processo.
 */

/** Abaixo disso, ligar os workers custa mais do que analisar aqui; com eles já ligados, vale a partir de bem menos. */
const START_AT = 1_500_000, USE_AT = 100_000;
const MAX_WORKERS = 4;
/** Lotes pequenos: um worker que pega arquivos lentos não segura os outros. */
const BATCH_CHARS = 400_000, BATCH_FILES = 60;

interface Batch { files: SourceFile[]; done: (found: Finding[][]) => void }
interface Slot { worker: Worker; batch?: Batch }

/** Um worker a cada 2 GB de memória da máquina, ou do limite do container (Node 20+; 0 ou um número enorme quando não há). */
const memory = Math.min(totalmem(), process.constrainedMemory?.() || Infinity);
const size = Math.min(MAX_WORKERS, availableParallelism?.() ?? cpus().length, Math.round(memory / 2 ** 31));
const queue: Batch[] = [];
const slots = new Set<Slot>();
let broken = size < 2;

const here = (files: SourceFile[]) => files.map((f) => analyzeFile(f));

/** Dá um lote a cada worker livre, abrindo os que faltam. Sem nenhum worker, os lotes são analisados neste processo. */
function dispatch(): void {
  for (const slot of slots) if (!slot.batch) give(slot);
  while (queue.length && !broken && slots.size < size) open();
  if (!slots.size) for (const b of queue.splice(0)) b.done(here(b.files));
}

function give(slot: Slot): void {
  slot.batch = queue.shift();
  // Parado, o worker não impede o programa de terminar.
  if (!slot.batch) return slot.worker.unref();
  slot.worker.ref();
  slot.worker.postMessage(slot.batch.files);
}

function open(): void {
  let worker: Worker;
  try {
    worker = new Worker(new URL("./analyzer-worker.js", import.meta.url), {
      workerData: { lang: lang() }, execArgv: [],
      // A pilha do processo principal: com a de 4 MB dos workers, `too-deep` dependeria do tamanho do pacote.
      // Um arquivo hostil de 5 MB leva um worker a cerca de 1 GB no total. Se passar do limite, o worker cai e o lote dele é analisado neste processo.
      resourceLimits: { stackSizeMb: 1.15, maxOldGenerationSizeMb: 1024 },
    });
  } catch {
    broken = true;
    return;
  }
  const slot: Slot = { worker };
  slots.add(slot);
  worker.on("message", (found: Finding[][]) => { const { batch } = slot; give(slot); batch!.done(found); });
  // Se um worker cair, o lote dele é analisado aqui e não se abre outro.
  const lost = () => {
    if (!slots.delete(slot)) return;
    broken = true;
    slot.batch?.done(here(slot.batch.files));
    dispatch();
  };
  worker.on("error", lost);
  worker.on("exit", lost);
  give(slot);
}

function inWorkers(files: SourceFile[]): Promise<Finding[][]> {
  const out = new Array<Finding[]>(files.length);
  // Os maiores primeiro, para não sobrar um grande sozinho no fim.
  const order = files.map((_, i) => i).sort((a, b) => files[b].content.length - files[a].content.length);
  const batches: number[][] = [];
  let chars = Infinity;
  for (const i of order) {
    if (chars + files[i].content.length > BATCH_CHARS || batches[batches.length - 1].length >= BATCH_FILES) { batches.push([]); chars = 0; }
    batches[batches.length - 1].push(i);
    chars += files[i].content.length;
  }
  const all = batches.map((list) => new Promise<void>((resolve) => {
    queue.push({ files: list.map((i) => files[i]), done: (found) => { list.forEach((i, n) => { out[i] = found[n]; }); resolve(); } });
  }));
  dispatch();
  return Promise.all(all).then(() => out);
}

export const analyzeAllFast = (files: SourceFile[]): Promise<Finding[]> => analyzeAllWith(files, async (missing) => {
  const chars = missing.reduce((n, f) => n + f.content.length, 0);
  return broken || missing.length < 2 || chars < (slots.size ? USE_AT : START_AT) ? here(missing) : inWorkers(missing);
});
