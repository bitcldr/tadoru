// GET /api/setup: whether the server still needs its first administrator.
// The route is open, so the login and setup pages read it with no session.
// Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { setupState } from "./gen/sdk.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"
import type * as Gen from "./gen/types.gen.ts"

export type SetupState = Gen.SetupState

// How long the read waits. A server that never answers then gives a
// network problem, and the pages show what they showed before the route,
// so setup stays in reach.
const READ_DEADLINE_MS = 10_000

// A body without a boolean needed gives a problem. A token_usable that is
// not a boolean counts as absent.
export async function readSetup(
  signal?: AbortSignal,
  send?: typeof fetch,
  deadline = READ_DEADLINE_MS,
): Promise<Result<SetupState>> {
  const timeout = AbortSignal.timeout(deadline)
  const answer = await call(
    setupState({
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      fetch: send,
      meta: { ignoreUnauthorized: true },
    }),
  )
  if (!answer.ok) return answer
  const { needed, token_usable: tokenUsable } = (answer.data ?? {}) as Record<string, unknown>
  if (typeof needed !== "boolean") {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the setup state needs a boolean needed") }
  }
  return {
    ok: true,
    data: typeof tokenUsable === "boolean" ? { needed, token_usable: tokenUsable } : { needed },
    etag: undefined,
  }
}
