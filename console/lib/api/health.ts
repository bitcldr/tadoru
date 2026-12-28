// GET /api/health. The route is open, so it needs no session. Tests give
// their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { health } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, NO_HEALTH_PROBLEM_TYPE } from "./problem.ts"

export type Health = Gen.Health

// A secret of the health answer whose file is in secrets/shared/.
export type SharedSecretName = Gen.SharedSecretName

// The server gives Liveness alone to an account that cannot read this node, such as a limited one.
// That says nothing about its health, so it is a problem here, and never a report with no problems.
// A report always has the list of the addresses that the server listens on.
export async function readHealth(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Health>> {
  const answer = (await call(health({ signal, fetch: send }))) as Result<Health | Gen.Liveness>
  if (answer.ok && (typeof answer.data !== "object" || answer.data === null)) {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the health is not a JSON object") }
  }
  if (answer.ok && !("listen" in answer.data)) {
    return { ok: false, problem: consoleProblem(NO_HEALTH_PROBLEM_TYPE, "the server gave no report of its health") }
  }
  return answer as Result<Health>
}

export function healthQuery(send?: typeof fetch) {
  return {
    queryKey: keys.health,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readHealth(signal, send)),
  }
}
