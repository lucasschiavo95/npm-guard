import { fetchRetry, REQUEST_TIMEOUT_MS } from "./http.js";
import { t } from "./i18n.js";

const OSV_BATCH = "https://api.osv.dev/v1/querybatch";
/** Limite de consultas por pedido da API do OSV. */
const BATCH = 1000;

/**
 * Versões que o OSV lista como maliciosas (avisos `MAL-…`, da base de pacotes maliciosos da OpenSSF, que junta
 * o que npm, GitHub, Socket, Phylum e outros já confirmaram). Pega o que a análise do código não pega: o pacote
 * que já foi descoberto como malicioso, inclusive depois de entrar no lockfile.
 * Devolve `nome@versão` → ids. Lança erro se o OSV não responder (quem chama decide o que fazer).
 */
export async function knownMalicious(deps: readonly { name: string; version: string }[]): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  const unique = [...new Map(deps.map((d) => [`${d.name}@${d.version}`, d])).values()];
  for (let i = 0; i < unique.length; i += BATCH) {
    const chunk = unique.slice(i, i + BATCH);
    const res = await fetchRetry(OSV_BATCH, 3, REQUEST_TIMEOUT_MS, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: "npm" }, version: d.version })) }),
    });
    if (!res.ok) throw new Error(t(`OSV respondeu ${res.status}`, `OSV answered ${res.status}`));
    const data = (await res.json()) as { results?: { vulns?: { id?: unknown }[] }[] };
    if (!Array.isArray(data?.results) || data.results.length !== chunk.length) throw new Error(t("resposta inesperada do OSV", "unexpected OSV response"));
    chunk.forEach((d, j) => {
      const ids = (data.results![j]?.vulns ?? []).map((v) => v?.id).filter((id): id is string => typeof id === "string" && id.startsWith("MAL-"));
      if (ids.length) out.set(`${d.name}@${d.version}`, ids);
    });
  }
  return out;
}
