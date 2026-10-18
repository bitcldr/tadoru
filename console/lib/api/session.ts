// The three session routes: log in, set up the first administrator, and
// log out. Tests give their own fetch as the last parameter.
import { latest } from "../latest.ts"
import * as session from "../session/store.ts"
import type { Identity, Role } from "../session/store.ts"
import { type Result, request } from "./client.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, SUPERSEDED_PROBLEM_TYPE, UNKNOWN_ROLE_PROBLEM_TYPE } from "./problem.ts"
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

const SUPERSEDED: Result<never> = {
  ok: false,
  problem: consoleProblem(SUPERSEDED_PROBLEM_TYPE, "a newer login or setup started"),
}

// POST /api/session. The server sets the cookie, and the console keeps the
// identity and the forgery token in the store.
export async function logIn(login: Schemas["Login"], send?: typeof fetch): Promise<Result<Identity>> {
  const isNewest = sessionCalls.start()
  const answer = await request<unknown>("POST", "/api/session", { body: login, ignoreUnauthorized: true }, send)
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
  const isNewest = sessionCalls.start()
  const answer = await request<unknown>("POST", "/api/setup", { body: setup, ignoreUnauthorized: true }, send)
  if (!isNewest()) return SUPERSEDED
  if (!answer.ok) return answer
  return toIdentity(answer.data)
}

// DELETE /api/session. The request function sends the forgery token. The
// store is cleared when the server ends the session, or answers 401 because
// the session ended before. On any other refusal, the store stays. While the
// request runs, the store marks the logout. So a clear in that time ends the
// session with the reason "logout", and the dashboard opens the login page
// with no next.
export async function logOut(send?: typeof fetch): Promise<Result<undefined>> {
  session.beginLogout()
  const answer = await request<undefined>("DELETE", "/api/session", {}, send)
  if (answer.ok || answer.problem.status === 401) {
    session.clear()
    return { ok: true, data: undefined, etag: undefined }
  }
  session.cancelLogout()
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
