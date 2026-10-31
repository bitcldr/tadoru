// The client of the server. It configures the one client that the generator
// makes, and keeps request for the routes that have not moved to the SDK yet.
// Only lib/api/ calls fetch.
import * as session from "../session/store.ts"
import { client } from "./gen/client.gen.ts"
import type { ClientMeta } from "./gen/core/types.gen.ts"
import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  endsSession,
  NETWORK_PROBLEM_TYPE,
  type Problem,
  problemOf,
  toProblem,
} from "./problem.ts"

// The options of the console for one call of the SDK. A call gives them in
// meta, such as meta: { ignoreUnauthorized: true }.
declare module "./gen/core/types.gen.ts" {
  interface ClientMeta {
    // A 401 to this call means wrong credentials, not an ended session. So
    // the 401 handler does not run. The login and setup routes set it.
    ignoreUnauthorized?: boolean
  }
}

export type Method = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"

// What a request carries: a JSON body, or the text of a file, never both.
type Payload = { body?: unknown; text?: undefined } | { text: string; body?: undefined }

export type RequestOptions = Payload & {
  ifMatch?: string
  idempotencyKey?: string
  accept?: string
  // A 401 to this request means wrong credentials, not an ended session. So
  // the 401 handler does not run. The login and setup routes set it.
  ignoreUnauthorized?: boolean
  // Stops the request. If the answer has not come yet, the browser drops it,
  // with its cookie.
  signal?: AbortSignal
}

export type Result<T> = { ok: true; data: T; etag: string | undefined } | { ok: false; problem: Problem }

// Gets the generation of the session store at the time the request went out.
// It runs on a 401, and on a 403 that refuses the forgery token.
type UnauthorizedHandler = (generation: number) => void

let onUnauthorized: UnauthorizedHandler | null = null

// The session context registers the handler, because lib/api/ cannot import
// the router. Give null to remove it.
export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  onUnauthorized = handler
}

// The calls go to the origin of the page, and never to another origin. Node
// has no page, and a Request in Node needs a whole URL, so the tests use an
// address that cannot resolve.
const BASE_URL = typeof location === "undefined" ? "http://console.invalid" : location.origin

// The generation of the session store when each call went out, keyed by the
// options of the call. The client gives the same options object to both
// interceptors, so the generation holds even where an interceptor gives a
// new Request.
const generations = new WeakMap<object, number>()

client.setConfig({ baseUrl: BASE_URL, throwOnError: false })

// Every call asks for JSON, unless it asks for another type. A change to the
// origin of the console sends the forgery token of the store, which lives in
// memory only (ADR-003). A call can name another base URL or a whole URL, and
// the token never goes there.
client.interceptors.request.use((request, options) => {
  generations.set(options, session.generation())
  if (!request.headers.has("accept")) request.headers.set("accept", "application/json")
  const own = new URL(request.url).origin === new URL(BASE_URL).origin
  if (own && request.method !== "GET" && request.method !== "HEAD") {
    const csrf = session.get()?.csrf
    if (csrf) request.headers.set("x-csrf-token", csrf)
  }
  return request
})

// A 401, or a 403 that refuses the forgery token, runs the handler with the
// generation of the call. So a late answer never ends a newer session. A
// call with no generation runs no handler, so it fails safe. The type of a
// 403 comes from a clone, so the client still reads the body.
client.interceptors.response.use(async (response, _request, options) => {
  const meta: ClientMeta | undefined = (options as { meta?: ClientMeta }).meta
  const generation = generations.get(options)
  if (meta?.ignoreUnauthorized || generation === undefined) return response
  if (response.status === 401 || (response.status === 403 && endsSession(await toProblem(response.clone())))) {
    onUnauthorized?.(generation)
  }
  return response
})

// What a call of the SDK gives when throwOnError is false.
type Answer<T> = { data?: T; error?: unknown; response?: Response }

// Turns the promise of a call of the SDK into a Result. It never throws.
// - A body of a success that does not parse throws a SyntaxError in the
//   client: a bad body.
// - Any other throw, such as no answer, or an abort or a break in the middle
//   of the body: a network problem (ADR-023). This holds for the body of an
//   answer that is not 2xx too, so a 503 cut by a deadline stays unknown.
// - An answer that is not 2xx: the problem of its body. The client gives the
//   body as a JSON value or a string, never as an Error.
// - A 204, or a length of 0: no data. The client gives {} there.
export async function call<T>(answer: Promise<Answer<T>>): Promise<Result<T>> {
  let result: Answer<T>
  try {
    result = await answer
  } catch (error) {
    return { ok: false, problem: thrown(error) }
  }
  const { data, error, response } = result
  if (response && error === undefined) {
    const empty = response.status === 204 || response.headers.get("content-length") === "0"
    // An empty ETag is no tag, so a change never sends it as an empty If-Match.
    return { ok: true, data: (empty ? undefined : data) as T, etag: response.headers.get("etag") || undefined }
  }
  if (response && !response.ok && !(error instanceof Error || error instanceof DOMException)) {
    return { ok: false, problem: problemOf(error, response) }
  }
  return { ok: false, problem: thrown(error) }
}

// The data of a Result, for a query function. A failed Result throws its Problem, so query.error
// is that Problem.
export function unwrap<T>(result: Result<T>): T {
  if (!result.ok) throw result.problem
  return result.data
}

function thrown(error: unknown): Problem {
  const detail = error instanceof Error ? error.message : String(error)
  return consoleProblem(error instanceof SyntaxError ? BAD_BODY_PROBLEM_TYPE : NETWORK_PROBLEM_TYPE, detail)
}

// Sends one request and gives back the data or one Problem. Tests give
// their own fetch as the last parameter.
export async function request<T = unknown>(
  method: Method,
  path: string,
  options: RequestOptions = {},
  send: typeof fetch = globalThis.fetch,
): Promise<Result<T>> {
  const generation = session.generation()
  const headers = new Headers({ accept: options.accept ?? "application/json" })
  if (method !== "GET" && method !== "HEAD") {
    const csrf = session.get()?.csrf
    if (csrf) headers.set("x-csrf-token", csrf)
    if (options.ifMatch) headers.set("if-match", options.ifMatch)
    if (options.idempotencyKey) headers.set("idempotency-key", options.idempotencyKey)
  }
  let body: string | undefined
  if (options.text !== undefined) {
    // The text of a file, such as a zone file, goes as it is, in UTF-8.
    headers.set("content-type", "text/plain; charset=utf-8")
    body = options.text
  } else if (options.body !== undefined) {
    headers.set("content-type", "application/json")
    body = JSON.stringify(options.body)
  }

  let response: Response
  try {
    response = await send(path, { method, headers, body, credentials: "same-origin", signal: options.signal })
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return { ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, detail) }
  }

  if (!response.ok) {
    const problem = await toProblem(response)
    if (endsSession(problem) && !options.ignoreUnauthorized) onUnauthorized?.(generation)
    return { ok: false, problem }
  }
  let data: T
  try {
    data = (await readBody(response)) as T
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, detail) }
  }
  // An empty ETag is no tag, so a change never sends it as an empty If-Match.
  return { ok: true, data, etag: response.headers.get("etag") || undefined }
}

// An empty body gives undefined, a JSON body gives its value, and any other
// body gives its text. Broken JSON and a body that stops early throw.
async function readBody(response: Response): Promise<unknown> {
  const text = await response.text()
  if (text === "") return undefined
  const contentType = response.headers.get("content-type") ?? ""
  return /[/+]json\b/i.test(contentType) ? JSON.parse(text) : text
}
