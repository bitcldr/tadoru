// The session routes of an account: list the sessions, end one, and end all of an account. Any role
// uses them for its own account, and an admin for each account. The session that this page itself
// logs in with is in session.ts. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { endAccountSessions, endSession as deleteSession, readSessions as listSessions } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type SessionRow = Gen.SessionRow

// The sessions of the user, newest first, or those of every account for an admin.
export async function readSessions(
  of: "own" | "all",
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<SessionRow[]>> {
  const query = of === "all" ? { account: "all" } : undefined
  const answer = await call(listSessions({ query, signal, fetch: send }))
  return answer.ok ? { ...answer, data: answer.data.sessions } : answer
}

// The server answers 204, and 404 for a session that ended already.
export function endSession(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteSession({ path: { id }, fetch: send }))
}

// Ends each session of the account. keepThis leaves the session of this page, and works for the
// account of the user only.
export function endSessions(account: string, keepThis: boolean, send?: typeof fetch): Promise<Result<void>> {
  const query = keepThis ? { keep: "current" } : undefined
  return call(endAccountSessions({ path: { account }, query, fetch: send }))
}
