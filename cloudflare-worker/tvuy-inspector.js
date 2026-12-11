const ALLOWED_HOSTS = new Set(["xplaychile.com", "45.43.17.41"]);
const ALLOWED_PORT = "8080";
const ALLOWED_PATHS = ["/lunoxtvcarlos/", "/admin/"];
const MAX_BODY = 65536;
const MAX_REDIRECTS = 5;
const ALLOWED_ORIGIN = "https://manu2030suarez-hub.github.io";

function cors(origin) {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };
}
function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors(origin), "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}
function allowedTarget(u) {
  return u.protocol === "http:" &&
    ALLOWED_HOSTS.has(u.hostname.toLowerCase()) &&
    u.port === ALLOWED_PORT &&
    ALLOWED_PATHS.some(prefix => u.pathname.startsWith(prefix)) &&
    !u.username && !u.password;
}
function safeUrl(value) {
  try {
    const u = new URL(value);
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch { return String(value).split("?")[0]; }
}

export default {
  async fetch(request) {
    const origin = request.headers.get("Origin") || "";
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(origin) });
    if (request.method !== "POST") return json({ error: "Usá POST con JSON { url }." }, 405, origin);
    if (origin && origin !== ALLOWED_ORIGIN) return json({ error: "Origen no autorizado." }, 403, origin);

    let input;
    try { input = await request.json(); } catch { return json({ error: "JSON inválido." }, 400, origin); }
    let current;
    try { current = new URL(input.url); } catch { return json({ error: "URL inválida." }, 400, origin); }
    if (!allowedTarget(current)) {
      return json({ error: "Solo se permiten URLs HTTP de los servidores autorizados de TVUY en las rutas de canales conocidas." }, 400, origin);
    }

    const requested = safeUrl(current.toString());
    const chain = [];
    try {
      let response;
      for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        response = await fetch(current.toString(), {
          method: "GET",
          redirect: "manual",
          headers: { "Range": "bytes=0-65535", "Accept": "*/*", "User-Agent": "TVUY-Source-Inspector/1.1" },
          signal: AbortSignal.timeout(12000)
        });
        const location = response.headers.get("Location");
        if (![301, 302, 303, 307, 308].includes(response.status) || !location) break;
        const next = new URL(location, current);
        chain.push({ status: response.status, from: safeUrl(current.toString()), to: safeUrl(next.toString()) });
        if (!allowedTarget(next)) {
          return json({
            requested, status: response.status, redirectChain: chain,
            stoppedAtExternalDestination: true,
            externalDestination: safeUrl(next.toString()),
            note: "La redirección sale de los servidores permitidos. Se muestra el destino sin consultar otro host."
          }, 200, origin);
        }
        if (hop === MAX_REDIRECTS) {
          return json({ requested, status: response.status, redirectChain: chain, error: "Se alcanzó el límite de redirecciones." }, 200, origin);
        }
        current = next;
      }

      const contentType = response.headers.get("Content-Type") || "";
      let body = "";
      let found = [];
      if (response.body && response.status >= 200 && response.status < 300) {
        body = (await response.text()).slice(0, MAX_BODY);
        const matches = body.match(/https?:\/\/[^\s"'<>]+/gi) || [];
        found = [...new Set(matches.map(s => s.replace(/[),;]+$/, "")).map(safeUrl))].slice(0, 30);
      }
      return json({
        requested, finalUrl: safeUrl(current.toString()), status: response.status,
        statusText: response.statusText, contentType, redirectChain: chain,
        externalUrlsInBody: found, bodyLooksLikeM3U: body.trimStart().startsWith("#EXTM3U"),
        note: chain.length
          ? "Se siguieron las redirecciones permitidas. Los parámetros de consulta, incluidos tokens, se ocultaron en el resultado."
          : "No hubo redirecciones visibles. Solo se muestran URLs publicadas explícitamente en la respuesta."
      }, 200, origin);
    } catch (error) {
      return json({
        requested, redirectChain: chain,
        error: "No se pudo completar la consulta desde Cloudflare Worker.",
        detail: String(error && error.message || error),
        note: "El destino usa el puerto 8080; puede estar bloqueado o no responder."
      }, 502, origin);
    }
  }
};