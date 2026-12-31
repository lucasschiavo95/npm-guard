// Utilitários de teste: tarball em memória e um "registry" falso (nenhum teste usa a rede de verdade).
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";

function tarEntry(name, content) {
  const data = Buffer.from(content);
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write("0000644\0", 100);
  h.write("0000000\0", 108);
  h.write("0000000\0", 116);
  h.write(data.length.toString(8).padStart(11, "0") + "\0", 124);
  h.write("00000000000\0", 136);
  h.write("        ", 148);
  h.write("0", 156);
  h.write("ustar\0", 257);
  h.write("00", 263);
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return Buffer.concat([h, data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
}

/** Monta um .tgz no formato do npm (tudo sob "package/"). */
export function makeTgz(files) {
  const parts = Object.entries(files).map(([n, c]) => tarEntry(`package/${n}`, c));
  parts.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(parts));
}

export const integrityOf = (buf) => "sha512-" + createHash("sha512").update(buf).digest("base64");

/**
 * packages: { nome: { "1.0.0": { files: {...}, scripts?: {...} }, ... } }
 * Por versão, opcionais: `scripts`, `npmUser` (conta que publicou), `provenance: true`, `time` (ISO da publicação)
 * e `malicious: ["MAL-…"]` (o OSV falso lista a versão como malware conhecido).
 * Chaves opcionais por pacote: `_created` (ISO), `_downloads` (por semana; padrão: 2020 e 500 mil) e `_malicious`
 * (versões já removidas do npm que o OSV lista como malware: { "2.0.0": ["MAL-…"] }).
 * Substitui globalThis.fetch por um registry em memória, e também a API do OSV (`osv: "fora"` faz ela falhar).
 * Devolve { integrity(nome, versao), osvQueries (o que foi perguntado ao OSV), downloadsBulk (as consultas de
 * downloads em lote, cada uma uma lista de nomes), restore() }.
 */
export function installFakeRegistry(packages, { osv = "ok" } = {}) {
  // Como a API de downloads responde: "ok", "sem-rede" (a conexão falha) ou um status HTTP. Os testes podem trocar no meio.
  const downloadsApi = { mode: "ok", calls: 0 };
  const malicious = new Map();
  const osvQueries = [];
  const tarballs = new Map();
  const packuments = new Map();
  const integrity = new Map();
  const downloads = new Map();
  const downloadsBulk = [];

  for (const [name, versions] of Object.entries(packages)) {
    const pk = { name, "dist-tags": {}, versions: {}, time: { created: versions._created ?? "2020-01-01T00:00:00.000Z" }, maintainers: [{ name: "m1" }, { name: "m2" }] };
    let day = 1;
    downloads.set(name, versions._downloads ?? 500000);
    // Versões já removidas do npm que o OSV lista como maliciosas: { "2.0.0": ["MAL-…"] }.
    for (const [v, ids] of Object.entries(versions._malicious ?? {})) malicious.set(`${name}@${v}`, ids);
    for (const [version, spec] of Object.entries(versions).filter(([k]) => !k.startsWith("_"))) {
      const tgz = makeTgz(spec.files);
      const url = `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz`;
      const sri = integrityOf(tgz);
      tarballs.set(url, tgz);
      integrity.set(`${name}@${version}`, sri);
      pk.versions[version] = {
        version,
        scripts: spec.scripts,
        ...Object.fromEntries(["os", "cpu", "main", "exports", "dependencies", "optionalDependencies", "peerDependencies"].filter((k) => spec[k] !== undefined).map((k) => [k, spec[k]])),
        repository: { url: spec.repository ?? "git+https://example.invalid/repo.git" },
        description: spec.description,
        dist: { tarball: url, integrity: sri, unpackedSize: spec.unpackedSize ?? tgz.length, ...(spec.provenance ? { attestations: { provenance: {} } } : {}) },
        ...(spec.npmUser ? { _npmUser: { name: spec.npmUser } } : {}),
      };
      pk.time[version] = spec.time ?? `2021-01-${String(day).padStart(2, "0")}T00:00:00.000Z`;
      day++;
      pk["dist-tags"].latest = version;
      if (spec.malicious) malicious.set(`${name}@${version}`, spec.malicious);
    }
    packuments.set(name, pk);
  }

  const original = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    if (url === "https://api.osv.dev/v1/querybatch") {
      if (osv === "fora") return new Response("fora do ar", { status: 503 });
      const { queries } = JSON.parse(init.body);
      osvQueries.push(...queries);
      return Response.json({ results: queries.map((q) => {
        const ids = malicious.get(`${q.package.name}@${q.version}`);
        return ids ? { vulns: ids.map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })) } : {};
      }) });
    }
    if (url.startsWith("https://api.npmjs.org/downloads/")) {
      downloadsApi.calls++;
      if (downloadsApi.mode === "sem-rede") throw new TypeError("fetch failed");
      if (downloadsApi.mode !== "ok") return new Response("", { status: downloadsApi.mode });
      const n = decodeURIComponent(url.replace(/^.*\/last-week\//, ""));
      // Consulta em lote ("a,b,c"): um objeto por nome, como na API do npm.
      if (n.includes(",")) {
        downloadsBulk.push(n.split(","));
        return Response.json(Object.fromEntries(n.split(",").map((x) => [x, { downloads: downloads.get(x) ?? 500000, package: x }])));
      }
      return Response.json({ downloads: downloads.get(n) ?? 500000 });
    }
    if (tarballs.has(url)) return new Response(tarballs.get(url));
    const m = url.match(/^https:\/\/registry\.npmjs\.org\/(.+)$/);
    if (m) {
      const pk = packuments.get(decodeURIComponent(m[1]));
      return pk ? Response.json(pk) : new Response("{}", { status: 404 });
    }
    throw new Error(`fetch inesperado nos testes: ${url}`);
  };
  return { integrity: (n, v) => integrity.get(`${n}@${v}`), osvQueries, downloadsBulk, downloadsApi, restore: () => (globalThis.fetch = original) };
}

/** Escreve um package-lock.json (v3) mínimo e devolve o caminho. */
export function lockEntry(name, version, extra = {}) {
  return {
    [`node_modules/${name}`]: {
      version,
      resolved: `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz`,
      ...extra,
    },
  };
}
