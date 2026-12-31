import { parentPort, workerData } from "node:worker_threads";
import { analyzeFile } from "./analyzer.js";
import { setLang } from "./i18n.js";
import type { SourceFile } from "./tarball.js";

/** Um dos processos leves de analyzer-pool.ts: recebe um lote de arquivos e devolve os achados de cada um. */
setLang((workerData as { lang: string }).lang);
parentPort!.on("message", (files: SourceFile[]) => parentPort!.postMessage(files.map((f) => analyzeFile(f))));
