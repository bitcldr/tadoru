// Serves the build in out/ with the content security policy of the Tadoru
// server, so a person can read each violation in the browser console.
// Run `pnpm build` first, then `pnpm serve:csp`, and open the address it
// prints. If TADORU_API_URL is set, it forwards /api to that address, so the
// pages read a live Tadoru. Without it, /api answers 404, and the pages show
// only what loads without the server. The hashes of out/csp-hashes.json go
// into script-src and style-src. Without that file, the build is broken, and
// the script stops.
import { existsSync, readFileSync } from "node:fs"
import { createServer, type IncomingMessage, request, type RequestListener, type ServerResponse } from "node:http"
import { extname, join, relative, resolve, sep } from "node:path"
import { pipeline } from "node:stream"

import { type CspHashes, HASHES_FILE } from "./csp-hashes.ts"
import { filesUnder } from "./files.ts"

const ROOT = resolve(import.meta.dirname, "..", "out")
const PORT = Number(process.env.PORT ?? 3100)

// The types of the files that the server serves (crates/console-files/src/check.rs).
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".png": "image/png",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".webmanifest": "application/manifest+json",
}

// The policy that the server writes, with the hashes that `pnpm build` wrote
// (Policy::write of crates/console-files/src/check.rs). A missing file throws.
export function policy(root: string = ROOT): string {
  const hashes = JSON.parse(readFileSync(join(root, HASHES_FILE), "utf8")) as CspHashes
  const scripts = ["'self'", ...hashes["script-src"]].join(" ")
  const styles = ["'self'", ...hashes["style-src"]].join(" ")
  return (
    `default-src 'self'; script-src ${scripts}; style-src ${styles}; ` +
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
  )
}

// A control character, or one that no name of the build holds.
function refusedCharacter(character: string): boolean {
  const code = character.codePointAt(0) ?? 0
  return code < 0x20 || (code >= 0x7f && code <= 0x9f) || "\\%?#".includes(character)
}

export type Found = { status: 200 | 404; file: string }

// The path of each file under the folder, relative to it and with "/", as the
// server keeps its table. A lookup in it matches the case of each letter, also
// on a disk that does not.
export function fileTable(root: string): Set<string> {
  return new Set(filesUnder(root).map((file) => relative(root, file).split(sep).join("/")))
}

// The lookup of the server (lookup of crates/console-files/src/files.rs), so
// a deep link loads the router here too:
// - "/" and a path that names a file give that file. A path that ends in "/"
//   gives the index.html of its folder, if there is one.
// - A path with a "." in its last part, no last "/" and no file gives
//   404.html, with the status 404.
// - Any other path gives index.html, also one that ends in "/" and has a
//   ".", such as /x.js/.
// It gives null, for a 400, where the server refuses the path: a broken
// escape, an escape of "/", a "\", "%", "?", "#" or control character, an
// empty segment before the last "/", or a "." or ".." segment.
export function fileFor(pathname: string, root: string = ROOT, files: Set<string> = fileTable(root)): Found | null {
  if (!pathname.startsWith("/") || /%2f/i.test(pathname)) return null
  let rest: string
  try {
    rest = decodeURIComponent(pathname.slice(1))
  } catch {
    return null
  }
  if ([...rest].some(refusedCharacter)) return null
  const index = { status: 200 as const, file: join(root, "index.html") }
  if (rest === "") return index
  const slash = rest.endsWith("/")
  const stem = slash ? rest.slice(0, -1) : rest
  const segments = stem.split("/")
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) return null
  if (!slash && files.has(stem)) return { status: 200, file: join(root, stem) }
  if (slash && files.has(`${stem}/index.html`)) return { status: 200, file: join(root, stem, "index.html") }
  if (!slash && segments.at(-1)?.includes(".")) return { status: 404, file: join(root, "404.html") }
  return index
}

// The path and the query of the request target as the client sent them, with
// no normalization, as the server reads them. A target in absolute form gives
// the part after its host. Any other target, such as *, is null.
export function splitTarget(target: string = "/"): { path: string; query: string } | null {
  const absolute = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i.exec(target)
  let rest = absolute ? target.slice(absolute[0].length) : target
  if (absolute && !rest.startsWith("/")) rest = `/${rest}`
  if (!rest.startsWith("/")) return null
  const end = rest.search(/[?#]/)
  const path = end === -1 ? rest : rest.slice(0, end)
  const query = end === -1 || rest[end] === "#" ? "" : (rest.slice(end).split("#")[0] ?? "")
  return { path, query }
}

// The raw path of the request target, or null for a target with no path.
export function pathOf(target: string | undefined): string | null {
  return splitTarget(target)?.path ?? null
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
  const { path, query } = splitTarget(target) ?? { path: "/", query: "" }
  const prefix = api.pathname.endsWith("/") ? api.pathname.slice(0, -1) : api.pathname
  return `${prefix}${path}${query}`
}

// Sends the request to the API with request of node:http, and pipes both
// bodies. The headers of the request go on as the browser sent them, Host
// too: the server takes the word of its socket only for a Host of the
// loopback, so a Host of 127.0.0.1 in place of the name of a page that makes
// its own name resolve to 127.0.0.1 hides that page. The headers of the answer
// go back as they are, set-cookie too. A server that does not answer gives
// 502. A browser that goes away stops the request to the API too.
function forward(incoming: IncomingMessage, outgoing: ServerResponse, api: URL, target: string): void {
  const upstream = request(
    {
      hostname: api.hostname,
      port: api.port,
      path: upstreamPath(api, target),
      method: incoming.method,
      headers: incoming.headers,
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
    plain(outgoing, 502, `Bad gateway: ${error.message}`)
  })
  outgoing.on("close", () => upstream.destroy())
  incoming.pipe(upstream)
}

function plain(outgoing: ServerResponse, status: number, text: string): void {
  outgoing.statusCode = status
  outgoing.setHeader("Content-Type", TYPES[".txt"] ?? "text/plain")
  outgoing.end(text)
}

// The handler of each request: /api goes to the API when there is one, and
// every other path gets a file of the folder by the lookup of the server.
// Each answer has the policy.
export function handler(root: string, header: string, api: URL | null): RequestListener {
  const files = fileTable(root)
  return (incoming, outgoing) => {
    outgoing.setHeader("Content-Security-Policy", header)
    const pathname = pathOf(incoming.url)
    if (pathname === null) return plain(outgoing, 400, "Bad request")
    if (pathname === "/api" || pathname.startsWith("/api/")) {
      if (api) forward(incoming, outgoing, api, incoming.url ?? pathname)
      else plain(outgoing, 404, "Not found: no TADORU_API_URL")
      return
    }
    const found = fileFor(pathname, root, files)
    if (found === null) return plain(outgoing, 400, "Bad request")
    if (!existsSync(found.file)) return plain(outgoing, 404, "Not found")
    outgoing.statusCode = found.status
    outgoing.setHeader("Content-Type", TYPES[extname(found.file)] ?? "application/octet-stream")
    outgoing.end(readFileSync(found.file))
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
