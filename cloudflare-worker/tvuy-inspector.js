const ALLOWED_ORIGIN = "https://manu2030suarez-hub.github.io";
const ALLOWED_MOVIE_ID = "250847.mkv";
const MAX_REDIRECTS = 5;

function cors() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin"
  };
}
function json(data, status) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors(), "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
  });
}
function inspectTarget(u) {
  const p = u.pathname.split("/").filter(Boolean);
  const queryKeys = [...new Set([...u.searchParams.keys()])];
  const queryAllowed = queryKeys.length === 0 ||
    (queryKeys.length === 1 && queryKeys[0] === "token" && (u.searchParams.get("token") || "").length > 0);
  const host = u.hostname.toLowerCase();
  const hostAllowed = (host === "xplaychile.com" && u.port === "8080") ||
    (host === "169.197.85.114" && u.port === "25461");
  let reason = "allowed";
  if (u.protocol !== "http:") reason = "protocol_not_allowed";
  else if (u.username || u.password) reason = "userinfo_not_allowed";
  else if (u.hash) reason = "fragment_not_allowed";
  else if (!hostAllowed) reason = "host_or_port_not_allowed";
  else if (!queryAllowed) reason = "query_parameters_not_allowed";
  else if (p.length !== 4 || p[0] !== "movie" || p[3] !== ALLOWED_MOVIE_ID || !p[1] || !p[2]) reason = "path_not_allowed";
  return {
    allowed: reason === "allowed",
    reason,
    protocol: u.protocol,
    hostname: host,
    port: u.port || "(predeterminado)",
    pathPatternMatches: p.length === 4 && p[0] === "movie" && p[3] === ALLOWED_MOVIE_ID && !!p[1] && !!p[2],
    queryParameterNames: queryKeys
  };
}
function allowedTarget(u) { return inspectTarget(u).allowed; }
function safeUrl(value) {
  try {
    const u = new URL(value);
    const p = u.pathname.split("/");
    if (p.length >= 5 && p[1] === "movie") {
      p[2] = "[usuario]";
      p[3] = "[clave]";
      u.pathname = p.join("/");
    }
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch { return "[URL ocultada]"; }
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors() });
    if (request.method !== "POST") return json({ error: "Usá POST con JSON { url }." }, 405);
    const origin = request.headers.get("Origin") || "";
    if (origin && origin !== ALLOWED_ORIGIN) return json({ error: "Origen no autorizado." }, 403);

    let input;
    try { input = await request.json(); } catch { return json({ error: "JSON inválido." }, 400); }
    let current;
    try { current = new URL(input.url); } catch { return json({ error: "URL inválida." }, 400); }
    if (!allowedTarget(current)) {
      return json({ error: "Esta comprobación está limitada exclusivamente a la película 250847.mkv y a los dos servidores ya identificados." }, 400);
    }

    const requested = safeUrl(current.toString());
    const chain = [];
    try {
      let response;
      for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        response = await fetch(current.toString(), {
          method: "GET",
          redirect: "manual",
          headers: { "Range": "bytes=0-0", "Accept": "*/*", "User-Agent": "TVUY-Source-Inspector/1.2" },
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
            destinationCheck: inspectTarget(next),
            note: "Se muestran únicamente host, puerto, patrón de ruta y nombres de parámetros; no se consultó el destino rechazado ni se revelaron credenciales o valores de token."
          }, 200);
        }
        if (hop === MAX_REDIRECTS) return json({ requested, status: response.status, redirectChain: chain, error: "Se alcanzó el límite de redirecciones." }, 200);
        current = next;
      }

      const headers = {};
      for (const name of ["Content-Type", "Content-Length", "Content-Range", "Accept-Ranges", "Server", "Location"]) {
        const value = response.headers.get(name);
        if (value) headers[name.toLowerCase()] = name === "Location" ? safeUrl(new URL(value, current).toString()) : value;
      }
      // Do not read or return video bytes or response bodies.
      try { await response.body?.cancel(); } catch {}
      return json({
        requested,
        finalUrl: safeUrl(current.toString()),
        status: response.status,
        statusText: response.statusText,
        headers,
        redirectChain: chain,
        note: "Solo se consultaron cabeceras y un byte mediante Range. No se leyó ni descargó el vídeo. Los segmentos de cuenta se ocultaron."
      }, 200);
    } catch (error) {
      return json({
        requested, redirectChain: chain,
        error: "No se pudo completar la consulta desde Cloudflare Worker.",
        detail: String(error && error.message || error)
      }, 502);
    }
  }
};