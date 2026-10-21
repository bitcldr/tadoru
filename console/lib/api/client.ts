// The one function that calls the server. Only lib/api/ calls fetch.
import * as session from "../session/store.ts"
import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  endsSession,
  NETWORK_PROBLEM_TYPE,
  type Problem,
  toProblem,
} from "./problem.ts"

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
// next/navigation. Give null to remove it.
export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  onUnauthorized = handler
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
