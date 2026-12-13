/** Tempo máximo de cada tentativa, do pedido ao fim do download (o padrão do Node é 5 minutos sem resposta). */
export const REQUEST_TIMEOUT_MS = 60_000;
/** Tarballs e packuments grandes (typescript, next, @prisma/client) passam de 60 s em conexões lentas ou disputadas. */
export const DOWNLOAD_TIMEOUT_MS = 180_000;

/**
 * fetch com repetição e espera crescente para erros de rede, timeout, 429 e 5xx. O limite de tempo vale
 * também para a leitura do corpo: uma conexão que trava no meio do download não segura o CI.
 */
export async function fetchRetry(url: string, tries = 3, timeoutMs = REQUEST_TIMEOUT_MS, init: RequestInit = {}): Promise<Response> {
  let last: unknown;
  for (let i = 0; i < tries; i++) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (res.status === 429 || res.status >= 500) throw new Error(`HTTP ${res.status}`);
      return res;
    } catch (e) {
      last = (e as Error)?.name === "TimeoutError" ? new Error(`timeout (${timeoutMs / 1000} s): ${url}`) : e;
      if (i < tries - 1) await new Promise((r) => setTimeout(r, 400 * 2 ** i));
    }
  }
  throw last instanceof Error ? last : new Error(String(last));
}

/** Erro que não adianta repetir (404, resposta inválida): fetchBody o repassa na hora. */
export class FinalError extends Error {}

/**
 * Como o fetchRetry, mas repete o pedido INTEIRO, inclusive a leitura do corpo, dentro do mesmo limite de tempo. No
 * fetchRetry a leitura acontece depois, fora das tentativas: um download que travava no meio falhava de vez. `read`
 * recebe a resposta (inclusive as de erro, menos 429 e 5xx) e lança FinalError para o que não adianta repetir.
 */
export async function fetchBody<T>(url: string, read: (res: Response) => Promise<T>, tries = 3, timeoutMs = DOWNLOAD_TIMEOUT_MS): Promise<T> {
  let last: unknown;
  for (let i = 0; i < tries; i++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (res.status === 429 || res.status >= 500) throw new Error(`HTTP ${res.status}`);
      return await read(res);
    } catch (e) {
      if (e instanceof FinalError) throw e;
      last = (e as Error)?.name === "TimeoutError" ? new Error(`timeout (${timeoutMs / 1000} s): ${url}`) : e;
      if (i < tries - 1) await new Promise((r) => setTimeout(r, 400 * 2 ** i));
    }
  }
  throw last instanceof Error ? last : new Error(String(last));
}
