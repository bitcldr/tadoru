// The three session routes: log in, set up the first administrator, and
// log out. Tests give their own fetch as the last parameter.
import { latest } from "../latest.ts"
import * as session from "../session/store.ts"
import type { Identity, Role } from "../session/store.ts"
import { type Result, request } from "./client.ts"
import {
  BAD_BODY_PROBLEM_TYPE,
  consoleProblem,
  endsSession,
  SUPERSEDED_PROBLEM_TYPE,
  UNKNOWN_ROLE_PROBLEM_TYPE,
} from "./problem.ts"
import type { components } from "./schema.d.ts"

type Schemas = components["schemas"]

const ROLES: readonly string[] = ["admin", "operator", "viewer"] satisfies Role[]

function isRole(role: string): role is Role {
  return ROLES.includes(role)
}

// Login and setup share one series. The user can send a login, go to setup
// and back, and send another. Only the answer to the newest request counts.
// An older answer gives a superseded problem and does not touch the store.
const sessionCalls = latest()

// At most one login or setup runs. The browser applies the cookie of any
// answer that it gets, and a check after the answer cannot undo that. So a
// newer login or setup stops the older request before its answer comes.
let running: AbortController | null = null

// The logout that runs, so a second click gets the same answer.
let leaving: { promise: Promise<Result<undefined>>; controller: AbortController } | null = null

const SUPERSEDED: Result<never> = {
  ok: false,
  problem: consoleProblem(SUPERSEDED_PROBLEM_TYPE, "a newer login or setup started"),
}

// Starts a login or setup. It stops the older one, and also a logout that
// still runs: the answer to a logout removes the cookie, and it must not
// remove the cookie of the new login. It also ends the session in the store,
// with the reason "start". The user can go Back to the login page while
// logged in. The answer to the new login replaces the cookie, even when the
// login fails later or stops. So the old forgery token is of no use after
// that, and the store must not keep it.
function startSessionCall(): { isNewest: () => boolean; signal: AbortSignal } {
  running?.abort()
  leaving?.controller.abort()
  session.clear(undefined, "start")
  running = new AbortController()
  return { isNewest: sessionCalls.start(), signal: running.signal }
}

// Stops the running login or setup. The form calls it when its page closes.
export function stopSessionCalls(): void {
  running?.abort()
  running = null
  sessionCalls.stop()
}

// POST /api/session. The server sets the cookie, and the console keeps the
// identity and the forgery token in the store.
export async function logIn(login: Schemas["Login"], send?: typeof fetch): Promise<Result<Identity>> {
  const { isNewest, signal } = startSessionCall()
  const answer = await request<unknown>("POST", "/api/session", { body: login, ignoreUnauthorized: true, signal }, send)
  if (!isNewest()) return SUPERSEDED
  if (!answer.ok) return answer
  const identity = toIdentity(answer.data)
  if (!identity.ok) return identity
  const { csrf } = answer.data as { csrf?: unknown }
  session.set({ identity: identity.data, csrf: typeof csrf === "string" ? csrf : undefined })
  return identity
}

// POST /api/setup. The server answers the identity of the new administrator,
// but sets no cookie and sends no forgery token. So the store stays empty,
// and the user logs in next.
export async function setUp(setup: Schemas["Setup"], send?: typeof fetch): Promise<Result<Identity>> {
  const { isNewest, signal } = startSessionCall()
  const answer = await request<unknown>("POST", "/api/setup", { body: setup, ignoreUnauthorized: true, signal }, send)
  if (!isNewest()) return SUPERSEDED
  if (!answer.ok) return answer
  return toIdentity(answer.data)
}

// DELETE /api/session. Only one logout runs: a second call while one runs
// gets the same answer and sends no request.
export function logOut(send?: typeof fetch): Promise<Result<undefined>> {
  if (leaving) return leaving.promise
  const controller = new AbortController()
  const entry = {
    controller,
    promise: endSession(controller.signal, send).finally(() => {
      if (leaving === entry) leaving = null
    }),
  }
  leaving = entry
  return entry.promise
}

// The request function sends the forgery token. The store is cleared when
// the server ends the session, or answers 401 because the session ended
// before. A 403 that refuses the forgery token also clears it: a login in
// another tab replaced the cookie, so this session is over. On any other
// refusal, the store stays. While the request runs, the
// store marks the logout. So a clear in that time ends the session with the
// reason "logout", and the dashboard opens the login page with no next. The
// answer acts only on the session that sent the request. A newer login stops
// the request, and the answer gives a superseded problem.
async function endSession(signal: AbortSignal, send?: typeof fetch): Promise<Result<undefined>> {
  const generation = session.generation()
  session.beginLogout()
  const answer = await request<undefined>("DELETE", "/api/session", { signal }, send)
  if (answer.ok || endsSession(answer.problem)) {
    session.clear(generation)
    return { ok: true, data: undefined, etag: undefined }
  }
  if (signal.aborted) return SUPERSEDED
  if (session.generation() === generation) session.cancelLogout()
  return answer
}

// Checks the shape of the answer. The body can be empty or null, or have no
// id, user or role. Each of those is a problem, and never reaches the store.
function toIdentity(answer: unknown): Result<Identity> {
  if (typeof answer !== "object" || answer === null) {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer has no identity") }
  }
  const { id, user, role } = answer as Record<string, unknown>
  if (typeof id !== "string" || typeof user !== "string" || typeof role !== "string") {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the identity needs an id, a user and a role") }
  }
  if (!isRole(role)) {
    return { ok: false, problem: consoleProblem(UNKNOWN_ROLE_PROBLEM_TYPE, `the server named the role "${role}"`) }
  }
  return { ok: true, data: { id, user, role }, etag: undefined }
}
