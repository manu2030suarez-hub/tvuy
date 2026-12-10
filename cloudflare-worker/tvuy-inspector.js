const ALLOWED_HOST = "xplaychile.com";
const ALLOWED_PORT = "8080";
const ALLOWED_PATHS = ["/lunoxtvcarlos/", "/admin/"];
const MAX_BODY = 65536;
const ALLOWED_ORIGIN = "https://manu2030suarez-hub.github.io";

function cors(origin) {
  const allowed = origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN;
  return {
    "Access-Control-Allow-Origin": allowed,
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

export default {
  async fetch(request) {
    const origin = request.headers.get("Origin") || "";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors(origin) });
    }
    if (request.method !== "POST") {
      return json({ error: "Usá POST con JSON { url }." }, 405, origin);
    }
    if (origin && origin !== ALLOWED_ORIGIN) {
      return json({ error: "Origen no autorizado." }, 403, origin);
    }

    let input;
    try { input = await request.json(); }
    catch { return json({ error: "JSON inválido." }, 400, origin); }

    let target;
    try { target = new URL(input.url); }
    catch { return json({ error: "URL inválida." }, 400, origin); }

    const pathAllowed = ALLOWED_PATHS.some(prefix => target.pathname.startsWith(prefix));
    if (target.protocol !== "http:" ||
        target.hostname.toLowerCase() !== ALLOWED_HOST ||
        target.port !== ALLOWED_PORT ||
        !pathAllowed ||
        target.username || target.password) {
      return json({ error: "Solo se permiten URLs HTTP del host xplaychile.com:8080 en las rutas de canales permitidas." }, 400, origin);
    }

    try {
      const upstream = await fetch(target.toString(), {
        method: "GET",
        redirect: "manual",
        headers: { "Range": "bytes=0-65535", "Accept": "*/*", "User-Agent": "TVUY-Source-Inspector/1.0" },
        signal: AbortSignal.timeout(12000)
      });

      const location = upstream.headers.get("Location");
      const contentType = upstream.headers.get("Content-Type") || "";
      let body = "";
      let found = [];

      if (!location && upstream.body && upstream.status >= 200 && upstream.status < 300) {
        body = (await upstream.text()).slice(0, MAX_BODY);
        const matches = body.match(/https?:\/\/[^\s"'<>]+/gi) || [];
        found = [...new Set(matches.map(s => s.replace(/[),;]+$/, "")))].slice(0, 30);
      }

      return json({
        requested: target.toString(),
        status: upstream.status,
        statusText: upstream.statusText,
        contentType,
        location,
        externalUrlsInBody: found,
        bodyLooksLikeM3U: body.trimStart().startsWith("#EXTM3U"),
        note: location
          ? "El servidor informó una redirección. Se muestra el destino sin seguirlo."
          : "Solo se muestran URLs que el servidor publicó explícitamente en la respuesta."
      }, 200, origin);
    } catch (error) {
      return json({
        requested: target.toString(),
        error: "No se pudo conectar desde Cloudflare Worker.",
        detail: String(error && error.message || error),
        note: "El destino usa el puerto 8080. Puede estar bloqueado por la configuración de red o por el proxy del dominio."
      }, 502, origin);
    }
  }
};