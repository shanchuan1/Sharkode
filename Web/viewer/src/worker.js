// Sharkode Web Viewer Worker.
//
// Serves the static viewer page (Workers Static Assets, see wrangler.toml)
// and reverse-proxies gateway API calls so the page can talk to a Cloud
// gateway that sends no CORS headers:
//
//   POST /gw/<host>:<port>/v1/...  ->  POST https://<host>:<port>/v1/...
//
// <host>:<port> comes from the pairing link. To avoid becoming an open
// proxy this only forwards POST requests under /v1/, only to public
// hostnames / public IPv4 addresses, and strips cookies and hop-by-hop
// headers. It is still a relay to whatever gateway the pairing link names:
// deploy it on your own domain, not as a public service for strangers.
"use strict";

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

function isPrivateIPv4(host) {
  const parts = host.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254) || a >= 224;
}

function validGatewayHost(host) {
  if (!host || host.length > 253) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return !isPrivateIPv4(host);
  const labels = host.split(".");
  if (labels.length < 2) return false; // no bare intranet names / localhost
  if (["local", "internal", "lan", "home", "invalid", "test"].includes(labels.at(-1).toLowerCase())) return false;
  return labels.every((label) => HOST_LABEL.test(label));
}

// Parses /gw/<host>:<port>/v1/... ; returns null when the target is not an
// allowed gateway endpoint.
function parseGatewayTarget(pathname) {
  const match = pathname.match(/^\/gw\/([^/:]+):(\d{1,5})(\/v1\/.*)$/);
  if (!match) return null;
  const [, host, portText, path] = match;
  const port = Number(portText);
  if (!validGatewayHost(host) || port < 1 || port > 65535) return null;
  if (path.includes("..") || path.includes("\\")) return null;
  return { host, port, path };
}

async function proxyGateway(request, url) {
  if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
  const target = parseGatewayTarget(url.pathname);
  if (!target) return new Response("invalid gateway target", { status: 400 });

  const headers = new Headers();
  for (const name of ["content-type", "authorization", "accept"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const upstream = `https://${target.host}:${target.port}${target.path}${url.search}`;
  let response;
  try {
    response = await fetch(upstream, {
      method: "POST",
      headers,
      body: await request.arrayBuffer(),
      redirect: "manual",
    });
  } catch {
    return new Response("gateway unreachable", { status: 502 });
  }
  const outHeaders = new Headers();
  const contentType = response.headers.get("content-type");
  if (contentType) outHeaders.set("content-type", contentType);
  return new Response(response.body, { status: response.status, headers: outHeaders });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/gw" || url.pathname.startsWith("/gw/")) return proxyGateway(request, url);
    return env.ASSETS.fetch(request);
  },
};

export { parseGatewayTarget, validGatewayHost };
