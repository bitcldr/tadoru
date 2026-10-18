// Serves the static export in out/ with the content security policy of the
// Tadoru server, so a person can read each violation in the browser console.
// Run `pnpm build` first, then `pnpm serve:csp`, and open the address it
// prints. If TADORU_API_URL is set, it forwards /api to that address, so the
// pages read a live Tadoru. Without it, /api answers 404, and the pages show
// only what loads without the server. The hashes of out/csp-hashes.json go
// into script-src and style-src. Without that file, the build is broken, and
// the script stops.
import { existsSync, readFileSync, statSync } from "node:fs"
import { createServer, type IncomingMessage, request, type RequestListener, type ServerResponse } from "node:http"
import { extname, join, normalize, resolve, sep } from "node:path"
import { pipeline } from "node:stream"

import { type CspHashes, HASHES_FILE } from "./csp-hashes.ts"

const ROOT = resolve(import.meta.dirname, "..", "out")
const PORT = Number(process.env.PORT ?? 3100)

// The policy of 01-architecture.md.
const BASE_POLICY = "default-src 'self'; frame-ancestors 'none'"

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".png": "image/png",
  ".woff2": "font/woff2",
}

// The policy with the hashes that `pnpm build` wrote. A missing file throws.
export function policy(root: string = ROOT): string {
  const hashes = JSON.parse(readFileSync(join(root, HASHES_FILE), "utf8")) as CspHashes
  const scripts = ["'self'", ...hashes["script-src"]].join(" ")
  const styles = ["'self'", ...hashes["style-src"]].join(" ")
  return `${BASE_POLICY}; script-src ${scripts}; style-src ${styles}`
}

// Finds the file for a path of the URL. The export uses trailingSlash, so a
// page is a folder with index.html. A path outside the folder, and a path
// with a broken escape such as %E0%A4%A, find nothing.
export function fileFor(pathname: string, root: string = ROOT): string | null {
  let decoded: string
  try {
    decoded = decodeURIComponent(pathname)
  } catch {
    return null
  }
  const path = normalize(join(root, decoded))
  if (path !== root && !path.startsWith(root + sep)) return null
  if (existsSync(path) && statSync(path).isDirectory()) {
    const index = join(path, "index.html")
    return existsSync(index) ? index : null
  }
  return existsSync(path) ? path : null
}

// The path of the request target, or null when it is not a URL. A target
// such as //[ makes new URL throw, and the server answers 400 for it.
export function pathOf(target: string | undefined): string | null {
  try {
    return new URL(target ?? "/", "http://localhost").pathname
  } catch {
    return null
  }
}

// The address of the Tadoru API from TADORU_API_URL, or null when it is not
// set. The API of the server is on a Unix socket, so this is an HTTP address
// in front of it. An address that is not http throws.
export function apiBase(env: Record<string, string | undefined> = process.env): URL | null {
  const value = env.TADORU_API_URL
  if (!value) return null
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new Error(`TADORU_API_URL is not a URL: ${value}`)
  }
  if (url.protocol !== "http:") throw new Error(`TADORU_API_URL must start with http: ${value}`)
  return url
}

// The path to send to the API: the path of TADORU_API_URL, then the path and
// the query of the request. A target in absolute form names a host, and only
// its path and query go on, so the request goes upstream in origin form.
export function upstreamPath(api: URL, target: string): string {
  const url = new URL(target, "http://localhost")
  const prefix = api.pathname.endsWith("/") ? api.pathname.slice(0, -1) : api.pathname
  return `${prefix}${url.pathname}${url.search}`
}

// Sends the request to the API with request of node:http, and pipes both
// bodies. The headers of the answer go back as they are, set-cookie too. A
// server that does not answer gives 502. A browser that goes away stops the
// request to the API too.
function forward(incoming: IncomingMessage, outgoing: ServerResponse, api: URL, target: string): void {
  const upstream = request(
    {
      hostname: api.hostname,
      port: api.port,
      path: upstreamPath(api, target),
      method: incoming.method,
      headers: { ...incoming.headers, host: api.host },
    },
    (answer) => {
      outgoing.writeHead(answer.statusCode ?? 502, answer.headers)
      // An API that fails in the middle of its body cuts the answer to the
      // browser too, so the browser does not wait for the rest.
      pipeline(answer, outgoing, (error) => {
        if (error) outgoing.destroy()
      })
    },
  )
  upstream.on("error", (error) => {
    if (outgoing.headersSent) {
      outgoing.destroy()
      return
    }
    outgoing.statusCode = 502
    outgoing.setHeader("Content-Type", TYPES[".txt"] ?? "text/plain")
    outgoing.end(`Bad gateway: ${error.message}`)
  })
  outgoing.on("close", () => upstream.destroy())
  incoming.pipe(upstream)
}

// The handler of each request: /api goes to the API when there is one, and
// every other path is a file of the folder with the policy.
export function handler(root: string, header: string, api: URL | null): RequestListener {
  return (incoming, outgoing) => {
    outgoing.setHeader("Content-Security-Policy", header)
    const pathname = pathOf(incoming.url)
    if (pathname === null) {
      outgoing.statusCode = 400
      outgoing.setHeader("Content-Type", TYPES[".txt"] ?? "text/plain")
      outgoing.end("Bad request")
      return
    }
    if (api && (pathname === "/api" || pathname.startsWith("/api/"))) {
      forward(incoming, outgoing, api, incoming.url ?? pathname)
      return
    }
    const file = fileFor(pathname, root)
    const notFound = join(root, "404.html")
    const body = file ?? (existsSync(notFound) ? notFound : null)

    outgoing.statusCode = file ? 200 : 404
    outgoing.setHeader("Content-Type", TYPES[extname(body ?? ".txt")] ?? "application/octet-stream")
    outgoing.end(body ? readFileSync(body) : "Not found")
  }
}

function serve(): void {
  if (!existsSync(ROOT)) {
    console.error("out/ does not exist. Run pnpm build first.")
    process.exit(1)
  }

  const header = policy()
  const api = apiBase()

  createServer(handler(ROOT, header, api)).listen(PORT, "127.0.0.1", () => {
    console.log(`Serving out/ at http://127.0.0.1:${PORT}/`)
    console.log(`Content-Security-Policy: ${header}`)
    console.log(api ? `Forwarding /api to ${api.origin}` : "No TADORU_API_URL: /api answers 404")
  })
}

if (import.meta.main) serve()
