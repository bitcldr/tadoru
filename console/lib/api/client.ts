// The one function that calls the server. Only lib/api/ calls fetch.
import * as session from "../session/store.ts"
import { type Problem, toProblem } from "./problem.ts"

export type Method = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE"

export type RequestOptions = {
  body?: unknown
  ifMatch?: string
  idempotencyKey?: string
  accept?: string
}

export type Result<T> = { ok: true; data: T; etag: string | undefined } | { ok: false; problem: Problem }

// The type of the problem when the console cannot reach the server. The
// server never sends this type, so the feedback helpers can name the cause.
export const NETWORK_PROBLEM_TYPE = "console/network"

type UnauthorizedHandler = () => void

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
  const headers = new Headers({ accept: options.accept ?? "application/json" })
  if (method !== "GET" && method !== "HEAD") {
    const csrf = session.get()?.csrf
    if (csrf) headers.set("x-csrf-token", csrf)
    if (options.ifMatch) headers.set("if-match", options.ifMatch)
    if (options.idempotencyKey) headers.set("idempotency-key", options.idempotencyKey)
  }
  let body: string | undefined
  if (options.body !== undefined) {
    headers.set("content-type", "application/json")
    body = JSON.stringify(options.body)
  }

  let response: Response
  try {
    response = await send(path, { method, headers, body, credentials: "same-origin" })
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return { ok: false, problem: { type: NETWORK_PROBLEM_TYPE, title: "Network failure", status: 0, detail } }
  }

  if (!response.ok) {
    const problem = await toProblem(response)
    if (response.status === 401) onUnauthorized?.()
    return { ok: false, problem }
  }
  const data = (await readBody(response)) as T
  return { ok: true, data, etag: response.headers.get("etag") ?? undefined }
}

// An empty body gives undefined, a JSON body gives its value, and any other
// body gives its text.
async function readBody(response: Response): Promise<unknown> {
  const text = await response.text()
  if (text === "") return undefined
  const contentType = response.headers.get("content-type") ?? ""
  return /[/+]json\b/i.test(contentType) ? JSON.parse(text) : text
}
