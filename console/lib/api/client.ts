// The client of the server. It configures the one client that the generator
// makes, and turns each answer of the SDK into a Result. Only lib/api/ calls
// fetch.
import * as session from "../session/store.ts"
import { client } from "./gen/client.gen.ts"
import type { ClientMeta } from "./gen/core/types.gen.ts"
import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  endsSession,
  lacksRight,
  needsEnrollment,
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
    // A 401 to this call whose problem names this setting refuses a password
    // of the body, not the session, so the 401 handler does not run for it.
    // Every other 401 runs the handler. A call that carries a proof sets it (proof.ts).
    refusedSetting?: string
  }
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

// The request that gives this session a new cookie, while it runs.
let renewal: Promise<unknown> | null = null

// Runs a request whose answer gives this session a new cookie and a new forgery token. Another request
// can still carry the old ones, and the server refuses it before the console has the new ones. So the
// handler of an ended session waits for this answer. If the answer renewed the session, the refusal is one
// of an older generation and ends nothing. If it did not, the session ends then.
export async function whileRenewing<T>(run: () => Promise<T>): Promise<T> {
  const mine = run()
  renewal = mine
  try {
    return await mine
  } finally {
    if (renewal === mine) renewal = null
  }
}

// Resolves once no request renews the session. A logout waits for it, because the cookie that it sends must
// be the one that holds. Each such request has a deadline, so the wait has an end.
export async function renewed(): Promise<void> {
  while (renewal !== null) await renewal.catch(() => undefined)
}

export function isRenewing(): boolean {
  return renewal !== null
}

function refuseSession(generation: number): void {
  const end = () => onUnauthorized?.(generation)
  if (renewal === null) end()
  else void renewal.then(end, end)
}

// Gets the generation as UnauthorizedHandler does, and the request that the server refused because the
// account has no right to it: its method, its path and the type of the problem. It is null where the session
// has to turn a second factor on first.
type ForbiddenHandler = (generation: number, refusal: string | null) => void

let onForbidden: ForbiddenHandler | null = null

// The session context registers the handler. Give null to remove it.
export function setForbiddenHandler(handler: ForbiddenHandler | null): void {
  onForbidden = handler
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
// memory only. A call can name another base URL or a whole URL, and
// the token never goes there.
client.interceptors.request.use((request, options) => {
  generations.set(options, session.generation())
  if (!request.headers.has("accept")) request.headers.set("accept", "application/json")
  const own = new URL(request.url).origin === new URL(BASE_URL).origin
  // A call that has a token of its own keeps it: the logout reads the one of the cookie where the store has none.
  if (own && request.method !== "GET" && request.method !== "HEAD" && !request.headers.has("x-csrf-token")) {
    const csrf = session.get()?.csrf
    if (csrf) request.headers.set("x-csrf-token", csrf)
  }
  return request
})

// A 401, or a 403 that refuses the forgery token, runs the handler with the
// generation of the call. So a late answer never ends a newer session. A
// call with no generation runs no handler, so it fails safe. The problem of
// a 403, and of a 401 to a call with refusedSetting, comes from a clone, so
// the client still reads the body. A 403 for a right that the account does not
// have runs the handler of a refusal, because the rights can have changed. So does one
// for a second factor that the server asks for.
client.interceptors.response.use(async (response, request, options) => {
  const meta: ClientMeta | undefined = (options as { meta?: ClientMeta }).meta
  const generation = generations.get(options)
  if (meta?.ignoreUnauthorized || generation === undefined) return response
  if (response.status === 401 && meta?.refusedSetting !== undefined) {
    if ((await toProblem(response.clone())).setting === meta.refusedSetting) return response
  }
  if (response.status === 401) refuseSession(generation)
  if (response.status === 403) {
    const refused = await toProblem(response.clone())
    if (endsSession(refused)) refuseSession(generation)
    if (needsEnrollment(refused)) onForbidden?.(generation, null)
    if (lacksRight(refused)) {
      onForbidden?.(generation, `${request.method} ${new URL(request.url).pathname} ${refused.type}`)
    }
  }
  return response
})

// What a call of the SDK gives when throwOnError is false.
type Answer<T> = { data?: T; error?: unknown; response?: Response }

// Turns the promise of a call of the SDK into a Result. It never throws.
// - A body of a success that does not parse throws a SyntaxError in the
//   client: a bad body.
// - Any other throw, such as no answer, or an abort or a break in the middle
//   of the body: a network problem. This holds for the body of an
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
