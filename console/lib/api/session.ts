// The three session routes: log in, set up the first administrator, and
// log out. Tests give their own fetch as the last parameter.
import * as session from "../session/store.ts"
import type { Identity, Role } from "../session/store.ts"
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

type Schemas = components["schemas"]

// The type of the problem when the server names a role that the console
// does not know. The server never sends this type. The problem has the
// status 0, so no caller takes it for a success.
export const UNKNOWN_ROLE_PROBLEM_TYPE = "console/unknown-role"

const ROLES: readonly string[] = ["admin", "operator", "viewer"] satisfies Role[]

function isRole(role: string): role is Role {
  return ROLES.includes(role)
}

// POST /api/session. The server sets the cookie, and the console keeps the
// identity and the forgery token in the store.
export async function logIn(login: Schemas["Login"], send?: typeof fetch): Promise<Result<Identity>> {
  const answer = await request<Schemas["Identity"]>("POST", "/api/session", { body: login }, send)
  if (!answer.ok) return answer
  const identity = toIdentity(answer.data)
  if (!identity.ok) return identity
  session.set({ identity: identity.data, csrf: answer.data.csrf ?? undefined })
  return identity
}

// POST /api/setup. The server answers the identity of the new administrator,
// but sets no cookie and sends no forgery token. So the store stays empty,
// and the user logs in next.
export async function setUp(setup: Schemas["Setup"], send?: typeof fetch): Promise<Result<Identity>> {
  const answer = await request<Schemas["Identity"]>("POST", "/api/setup", { body: setup }, send)
  if (!answer.ok) return answer
  return toIdentity(answer.data)
}

// DELETE /api/session. The request function sends the forgery token. The
// store is cleared when the server ends the session, or answers 401 because
// the session ended before. On any other refusal, the store stays. While the
// request runs, the store says that the user logs out, so the dashboard
// opens the login page with no next.
export async function logOut(send?: typeof fetch): Promise<Result<undefined>> {
  session.setLoggingOut(true)
  const answer = await request<undefined>("DELETE", "/api/session", {}, send)
  if (answer.ok || answer.problem.status === 401) {
    session.clear()
    return { ok: true, data: undefined, etag: undefined }
  }
  session.setLoggingOut(false)
  return answer
}

function toIdentity(answer: Schemas["Identity"]): Result<Identity> {
  const { id, user, role } = answer
  if (!isRole(role)) {
    return {
      ok: false,
      problem: {
        type: UNKNOWN_ROLE_PROBLEM_TYPE,
        title: "Unknown role",
        status: 0,
        detail: `the server named the role "${role}"`,
      },
    }
  }
  return { ok: true, data: { id, user, role }, etag: undefined }
}
