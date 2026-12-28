// Helpers that more than one test file uses.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { setFlagsFromString } from "node:v8"
import { runInNewContext } from "node:vm"

import type { OpenApiDocument } from "../lib/api/openapi.ts"

import type { Rights, Role, Session } from "../lib/session/store.ts"
import { zoneRights } from "../lib/zone-rights.ts"

export type Call = { url: string; init: RequestInit }

// A word that a later server can send, outside the closed set of the
// schema, such as a new origin of a revision, or a null where the schema has
// none. The console shows such a word as it is, so a test gives it through
// the type of the schema. A known word needs no helper: it has the type.
export function laterWord<T extends string | null | undefined>(word: string | null): T {
  return word as T
}

type Recorder = {
  calls: Call[]
  record: (input: RequestInfo | URL) => Promise<void>
  nextCall: () => Promise<Call>
}

// Keeps each call of a stub of fetch in one shape. The client of Hey API
// calls fetch(request), so a call is the path and the query of the request,
// with no origin, and its method, headers, body and signal. nextCall gives
// each call once, in order, and waits for a call that is not there yet.
function recorder(): Recorder {
  const calls: Call[] = []
  const waiting = new Map<number, (call: Call) => void>()
  let given = 0
  const keep = (call: Call) => {
    calls.push(call)
    waiting.get(calls.length - 1)?.(call)
    waiting.delete(calls.length - 1)
  }
  // The signal of a Request follows the signal of the call only while the
  // Request lives, so the recorder keeps each Request as long as its calls.
  const requests: Request[] = []
  // The body of each Request is read in turn, so the calls keep the order in
  // which fetch got them. A body that fails rejects its own call only: the
  // queue never rejects.
  let queue: Promise<void> = Promise.resolve()
  const record = (input: RequestInfo | URL) => {
    assert.ok(input instanceof Request, "the client calls fetch with one Request")
    requests.push(input)
    const kept = Promise.all([queue, callOf(input)]).then(([, next]) => keep(next))
    queue = kept.then(
      () => {},
      () => {},
    )
    return kept
  }
  const nextCall = () => {
    const index = given++
    const call = calls[index]
    if (call) return Promise.resolve(call)
    return new Promise<Call>((resolve) => waiting.set(index, resolve))
  }
  return { calls, record, nextCall }
}

// The call as a test reads it. The body of a Request is a stream, so this
// reads it as text from a clone. A Request with no body gives an undefined
// body.
async function callOf(input: Request): Promise<Call> {
  const { pathname, search } = new URL(input.url)
  const { method, headers, signal } = input
  const body = input.body === null ? undefined : await input.clone().text()
  return { url: pathname + search, init: { method, headers, body, signal } }
}

// A stub of fetch that keeps each call and gives back one answer.
export function stubFetch(answer: () => Response): {
  calls: Call[]
  send: typeof fetch
  nextCall: () => Promise<Call>
} {
  const { calls, record, nextCall } = recorder()
  const send = async (input: RequestInfo | URL) => {
    await record(input)
    return answer()
  }
  return { calls, send: send as typeof fetch, nextCall }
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
// the server with it. The console itself never builds a tag.
export function serverTag(revision: number): string {
  return `"${revision}.${revision.toString(16).padStart(32, "0")}"`
}

// The headers of a call of the stub of fetch.
export function headersOf(call: Call | undefined): Headers {
  assert.ok(call, "fetch was not called")
  return new Headers(call.init.headers)
}

// A session of an account: of an older server, which sends no rights, or with the rights that the test
// gives, where each part that it leaves out gives nothing.
export function sessionOf(role: Role, rights?: Partial<Rights>): Session {
  return {
    identity: { id: "1", user: "ada", role },
    ...(rights === undefined ? {} : { rights: { admin: false, sections: [], zones: [], ...rights } }),
  }
}

// The folder of the repository.
export const ROOT = join(import.meta.dirname, "..")

// Folders that hold no source code of the console. .next is a leftover of the
// Next.js build, in a checkout that once ran it.
const SKIPPED = new Set(["node_modules", ".git", ".next", "out", "dist", "tests", "docs", "public"])

// Every source file of the console under the folder, for the tests that scan
// the code for a hard rule.
export function sourceFiles(folder: string = ROOT): string[] {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name)
    if (entry.isDirectory()) return SKIPPED.has(entry.name) ? [] : sourceFiles(path)
    return /\.(ts|tsx|mts|js|mjs)$/.test(entry.name) ? [path] : []
  })
}

// The three files that may use web storage, each with its one use. lib/theme.ts keeps the key
// "theme" of localStorage, and names the type of the stand-in of localStorage, which a test passes.
// lib/release-seen.ts reads and writes the keys "releaseToast:<version>" of sessionStorage, with
// the value "1", and names the type of the stand-in of sessionStorage. lib/session/wrong-codes.ts keeps
// the key "wrongCodes" of sessionStorage, with the ID of an account and a count. The words can stand in a
// comment, so the check skips comment lines and looks for code that reads them as names.
const THEME_FILE = join("lib", "theme.ts")
const THEME_KEY_USE = /\blocalStorage\.(getItem|setItem)\("theme"[,)]/g
const THEME_STORAGE_TYPE = 'localStorage: Pick<Storage, "getItem" | "setItem">'
const RELEASE_FILE = join("lib", "release-seen.ts")
const RELEASE_KEY_USE =
  /\bwin\.sessionStorage\.(getItem\(`releaseToast:\$\{latest\}`\)|setItem\(`releaseToast:\$\{latest\}`, "1"\))/g
const RELEASE_STORAGE_TYPE = 'sessionStorage: Pick<Storage, "getItem" | "setItem">'
const WRONG_CODES_FILE = join("lib", "session", "wrong-codes.ts")
const WRONG_CODES_KEY_USE =
  /\bwin\?\.sessionStorage\.((getItem|removeItem)\("wrongCodes"\)|setItem\("wrongCodes", JSON\.stringify\(\{ id, count \}\)\))/g
const WRONG_CODES_STORAGE_TYPE = 'sessionStorage: Pick<Storage, "getItem" | "setItem" | "removeItem">'

// Whether the file at path, relative to the repository, uses localStorage,
// sessionStorage or indexedDB, which nothing secret may use.
export function usesWebStorage(path: string, source: string): boolean {
  let code = source
    .split("\n")
    .filter((line) => !line.trim().startsWith("//"))
    .join("\n")
  if (path === THEME_FILE) code = code.replace(THEME_KEY_USE, "").replace(THEME_STORAGE_TYPE, "")
  if (path === RELEASE_FILE) code = code.replace(RELEASE_KEY_USE, "").replace(RELEASE_STORAGE_TYPE, "")
  if (path === WRONG_CODES_FILE) code = code.replace(WRONG_CODES_KEY_USE, "").replace(WRONG_CODES_STORAGE_TYPE, "")
  return /\b(localStorage|sessionStorage|indexedDB)\b/.test(code)
}

// A stub of fetch that answers only when the test calls answer. It keeps the
// options of each call, so a test can read the abort signal.
export function heldFetch(): {
  calls: Call[]
  send: typeof fetch
  nextCall: () => Promise<Call>
  answer: (response: Response) => void
} {
  const { calls, record, nextCall } = recorder()
  let answer: (response: Response) => void = () => {}
  const held = new Promise<Response>((resolve) => {
    answer = resolve
  })
  const send = async (input: RequestInfo | URL) => {
    await record(input)
    return held
  }
  return { calls, send: send as typeof fetch, nextCall, answer }
}

// The Requests that stalledFetch holds until their signal aborts, as fetch holds each Request
// while it runs. The signal of a Request follows the signal of the call only while the Request
// lives. When a test waits for a deadline, nothing else holds the Request, the stub or the test.
// So without this set, a collection of garbage in that wait drops the Request, the abort never
// comes, and the test waits forever with no output.
const stalled = new Set<Request>()

// A stub of fetch whose server never answers. As fetch does, it rejects with the reason of the
// signal of the call when that signal aborts, or at once when it was aborted before.
export function stalledFetch(): { calls: Call[]; send: typeof fetch; nextCall: () => Promise<Call> } {
  const { calls, record, nextCall } = recorder()
  const send = async (input: RequestInfo | URL) => {
    const kept = record(input)
    const request = input as Request
    return new Promise<Response>((_resolve, reject) => {
      const stop = (reason: unknown) => {
        stalled.delete(request)
        reject(reason)
      }
      kept.catch(stop)
      if (request.signal.aborted) return stop(request.signal.reason)
      stalled.add(request)
      request.signal.addEventListener("abort", () => stop(request.signal.reason), { once: true })
    })
  }
  return { calls, send: send as typeof fetch, nextCall }
}

// Runs a full collection of garbage. A busy machine can run one in any wait of a test, so a test
// that waits for a timer runs one on purpose, and so fails the same way each time.
export function collectGarbage(): void {
  setFlagsFromString("--expose-gc")
  ;(runInNewContext("gc") as () => void)()
}

// Whether the call stops when the controller aborts. The signal of a Request
// is a new object that follows the signal of the call, so a test cannot
// compare the two signals. This aborts the controller and reads the signal
// of the call. A signal that was aborted before does not count.
export function followsSignal(call: Call | undefined, controller: AbortController): boolean {
  const signal = call?.init.signal
  if (!signal || signal.aborted) return false
  controller.abort()
  return signal.aborted
}

// The OpenAPI document of the server that the tests read. Each call gives a
// new copy, so a test can change it.
export function readFixture(): OpenApiDocument {
  return JSON.parse(readFileSync(join(ROOT, "tests/fixtures/openapi.json"), "utf8")) as OpenApiDocument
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

// The text of a key of common.json, such as "blocklists.stateOf.ok". A key
// that holds other keys gives an object, and a missing key gives undefined.
export function english(key: string): unknown {
  const messages: unknown = JSON.parse(readFileSync(join(ROOT, "i18n/locales/en/common.json"), "utf8"))
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

// What each kind of account can do with a zone: the roles, and an account with a right on the one zone.
export const ADMIN = zoneRights(sessionOf("admin"), "home.arpa.")
export const OPERATOR = zoneRights(sessionOf("operator"), "home.arpa.")
export const VIEWER = zoneRights(sessionOf("viewer"), "home.arpa.")
export const NONE = zoneRights(null, "home.arpa.")
export const ZONE_WRITER = zoneRights(
  sessionOf("limited", { zones: [{ zone: "home.arpa.", level: "modify" }] }),
  "home.arpa.",
)
export const ZONE_OWNER = zoneRights(
  sessionOf("limited", { zones: [{ zone: "home.arpa.", level: "delete" }] }),
  "home.arpa.",
)
