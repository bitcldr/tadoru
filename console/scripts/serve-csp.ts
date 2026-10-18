// Serves the static export in out/ with the content security policy of the
// Tadoru server, so a person can read each violation in the browser console.
// Run `pnpm build` first, then `pnpm serve:csp`, and open the address it
// prints. It has no /api routes: the pages show only what loads without the
// server. The hashes of out/csp-hashes.json go into script-src and
// style-src. Without that file, the build is broken, and the script stops.
import { existsSync, readFileSync, statSync } from "node:fs"
import { createServer } from "node:http"
import { extname, join, normalize, resolve, sep } from "node:path"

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

function serve(): void {
  if (!existsSync(ROOT)) {
    console.error("out/ does not exist. Run pnpm build first.")
    process.exit(1)
  }

  const header = policy()

  createServer((request, response) => {
    response.setHeader("Content-Security-Policy", header)
    const pathname = pathOf(request.url)
    if (pathname === null) {
      response.statusCode = 400
      response.setHeader("Content-Type", TYPES[".txt"] ?? "text/plain")
      response.end("Bad request")
      return
    }
    const file = fileFor(pathname)
    const notFound = join(ROOT, "404.html")
    const status = file ? 200 : 404
    const body = file ?? (existsSync(notFound) ? notFound : null)

    response.statusCode = status
    response.setHeader("Content-Type", TYPES[extname(body ?? ".txt")] ?? "application/octet-stream")
    response.end(body ? readFileSync(body) : "Not found")
  }).listen(PORT, "127.0.0.1", () => {
    console.log(`Serving out/ at http://127.0.0.1:${PORT}/`)
    console.log(`Content-Security-Policy: ${header}`)
  })
}

if (import.meta.main) serve()
