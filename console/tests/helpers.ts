// Helpers that more than one test file uses.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"

import type { Probe } from "../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../lib/api/openapi.ts"

export type Call = { url: string; init: RequestInit }

// A stub of fetch that keeps each call and gives back one answer.
export function stubFetch(answer: () => Response): { calls: Call[]; send: typeof fetch } {
  const calls: Call[] = []
  const send = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    calls.push({ url: String(input), init })
    return answer()
  }
  return { calls, send: send as typeof fetch }
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  })
}

// A problem document of the server with its status, such as a 422 with
// its type and detail.
export function problem(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify({ status, ...body }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

// The entity tag that a server of contract 2 gives a read of a revision:
// "<revision>.<record>", with 32 hexadecimal digits of the record. Tests play
// the server with it. The console itself never builds a tag (ADR-029).
export function serverTag(revision: number): string {
  return `"${revision}.${revision.toString(16).padStart(32, "0")}"`
}

// The headers of a call of the stub of fetch.
export function headersOf(call: Call | undefined): Headers {
  assert.ok(call, "fetch was not called")
  return new Headers(call.init.headers)
}

// The folder of the repository.
export const ROOT = join(import.meta.dirname, "..")

// Folders that hold no source code of the console. .next is a leftover of the
// Next.js build, in a checkout that once ran it.
const SKIPPED = new Set(["node_modules", ".git", ".next", "out", "dist", "tests", "docs", "manual", "public"])

// Every source file of the console under the folder, for the tests that scan
// the code for a hard rule.
export function sourceFiles(folder: string = ROOT): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) return SKIPPED.has(entry.name) ? [] : sourceFiles(path)
    return /\.(ts|tsx|mts|js|mjs)$/.test(entry.name) ? [path] : []
  })
}

// The one file that may use web storage, and its one use: the key "theme" of
// localStorage (ADR-045.6). The file also names the type of the stand-in of
// localStorage, which a test passes. The words can stand in a comment, so the
// check skips comment lines and looks for code that reads them as names.
const THEME_FILE = join("lib", "theme.ts")
const THEME_KEY_USE = /\blocalStorage\.(getItem|setItem)\("theme"[,)]/g
const THEME_STORAGE_TYPE = 'localStorage: Pick<Storage, "getItem" | "setItem">'

// Whether the file at path, relative to the repository, uses
// localStorage, sessionStorage or indexedDB against ADR-003.
export function usesWebStorage(path: string, source: string): boolean {
  let code = source
    .split("\n")
    .filter((line) => !line.trim().startsWith("//"))
    .join("\n")
  if (path === THEME_FILE) code = code.replace(THEME_KEY_USE, "").replace(THEME_STORAGE_TYPE, "")
  return /\b(localStorage|sessionStorage|indexedDB)\b/.test(code)
}

// A stub of fetch that answers only when the test calls answer. It keeps the
// options of each call, so a test can read the abort signal.
export function heldFetch(): { calls: Call[]; send: typeof fetch; answer: (response: Response) => void } {
  const calls: Call[] = []
  let answer: (response: Response) => void = () => {}
  const held = new Promise<Response>((resolve) => {
    answer = resolve
  })
  const send = async (input: RequestInfo | URL, init: RequestInit = {}) => {
    calls.push({ url: String(input), init })
    return held
  }
  return { calls, send: send as typeof fetch, answer }
}

// The OpenAPI document of the server that the tests read. Each call gives a
// new copy, so a test can change it.
export function readFixture(): OpenApiDocument {
  return JSON.parse(readFileSync(join(ROOT, "tests/fixtures/openapi.json"), "utf8")) as OpenApiDocument
}

// A copy of the document with the route, field or parameter of the probe
// added. It stands for a later server that has what the probe looks for.
export function withProbe(spec: OpenApiDocument, probe: Probe): OpenApiDocument {
  const copy = structuredClone(spec)
  if (probe.kind === "field") {
    const schemas = ((copy.components ??= {}).schemas ??= {})
    const schema = (schemas[probe.schema] ??= {})
    schema.properties = { ...schema.properties, [probe.field]: { type: "integer" } }
    return copy
  }
  const paths = (copy.paths ??= {})
  const item = (paths[probe.path] ??= {})
  const method = probe.method.toLowerCase()
  const operation = (item[method] ?? {}) as { parameters?: unknown[] }
  if (probe.kind === "parameter") {
    operation.parameters = [...(operation.parameters ?? []), { name: probe.name, in: "query" }]
  }
  item[method] = operation
  return copy
}

// Runs fn with the zone of the machine set to zone, and puts the old zone
// back after. A test that reads a time of day sets its zone itself, so it
// passes when a person runs it alone, outside `pnpm test:run`.
export function withZone<T>(zone: string, fn: () => T): T {
  const old = process.env.TZ
  process.env.TZ = zone
  try {
    return fn()
  } finally {
    if (old === undefined) delete process.env.TZ
    else process.env.TZ = old
  }
}

// The rows of the table "Words on the screen" of a feature file, as pairs of
// a key and its English text. The path is from the folder of the repository.
export function wordsTable(docPath: string): [string, string][] {
  const text = readFileSync(join(ROOT, docPath), "utf8")
  const section = text.split("### Words on the screen")[1]?.split("\n## ")[0] ?? ""
  return section
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .slice(2)
    .map((line) => {
      const [key = "", text = ""] = line
        .split("|")
        .slice(1, 3)
        .map((cell) => cell.trim().replaceAll("`", ""))
      return [key, text]
    })
}

// The text of a key of common.json, such as "blocklists.stateOf.ok". A key
// that holds other keys gives an object, and a missing key gives undefined.
export function english(key: string): unknown {
  const messages: unknown = JSON.parse(readFileSync(join(ROOT, "i18n/locales/en/common.json"), "utf8"))
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}
