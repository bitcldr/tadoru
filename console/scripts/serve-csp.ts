// Serves the static export in out/ with the content security policy of the
// Tadoru server, so a person can read each violation in the browser console.
// Run `pnpm build` first, then `pnpm serve:csp`, and open the address it
// prints. It has no /api routes: the pages show only what loads without the
// server. If out/csp-hashes.json exists, its hashes go into script-src and
// style-src.
import { existsSync, readFileSync, statSync } from "node:fs"
import { createServer } from "node:http"
import { extname, join, normalize, resolve, sep } from "node:path"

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

function policy(): string {
  const file = join(ROOT, "csp-hashes.json")
  if (!existsSync(file)) return BASE_POLICY
  const hashes = JSON.parse(readFileSync(file, "utf8")) as { "script-src"?: string[]; "style-src"?: string[] }
  const scripts = ["'self'", ...(hashes["script-src"] ?? [])].join(" ")
  const styles = ["'self'", ...(hashes["style-src"] ?? [])].join(" ")
  return `${BASE_POLICY}; script-src ${scripts}; style-src ${styles}`
}

// Finds the file for a path of the URL. The export uses trailingSlash, so a
// page is a folder with index.html. A path outside out/ finds nothing.
function fileFor(pathname: string): string | null {
  const path = normalize(join(ROOT, decodeURIComponent(pathname)))
  if (path !== ROOT && !path.startsWith(ROOT + sep)) return null
  if (existsSync(path) && statSync(path).isDirectory()) {
    const index = join(path, "index.html")
    return existsSync(index) ? index : null
  }
  return existsSync(path) ? path : null
}

if (!existsSync(ROOT)) {
  console.error("out/ does not exist. Run pnpm build first.")
  process.exit(1)
}

const header = policy()

createServer((request, response) => {
  const url = new URL(request.url ?? "/", "http://localhost")
  const file = fileFor(url.pathname)
  const notFound = join(ROOT, "404.html")
  const status = file ? 200 : 404
  const body = file ?? (existsSync(notFound) ? notFound : null)

  response.statusCode = status
  response.setHeader("Content-Security-Policy", header)
  response.setHeader("Content-Type", TYPES[extname(body ?? ".txt")] ?? "application/octet-stream")
  response.end(body ? readFileSync(body) : "Not found")
}).listen(PORT, "127.0.0.1", () => {
  console.log(`Serving out/ at http://127.0.0.1:${PORT}/`)
  console.log(`Content-Security-Policy: ${header}`)
})
