// Reads the OpenAPI document of the server. The contract check and the
// rules of the forms (rulesOf of lib/drafts/rules.ts) both use this one read.
import type { QueryClient } from "@tanstack/query-core"

import * as session from "../session/store.ts"
import { call, type Result, unwrap } from "./client.ts"
import { openapi } from "./gen/sdk.gen.ts"
import { keys } from "./keys.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, type Problem } from "./problem.ts"

// Only the parts of the document that the console reads. The generated
// types in gen/types.gen.ts describe the routes, not the document itself.
export type OpenApiDocument = {
  info?: { version?: string }
  paths?: Record<string, Record<string, unknown> | undefined>
  components?: {
    schemas?: Record<string, { properties?: Record<string, unknown> } | undefined>
  }
}

// The read of the document, as the API context gives it to the components.
export type ApiState =
  { kind: "loading" } | { kind: "error"; problem: Problem } | { kind: "ready"; spec: OpenApiDocument }

// GET /api/openapi.json is open, so it needs no session. A body that is not
// a JSON object gives a problem, so the contract check never reads a string
// or null. Tests give their own fetch.
export async function readOpenApi(send?: typeof fetch): Promise<Result<OpenApiDocument>> {
  const answer = await call(openapi({ fetch: send }))
  if (!answer.ok) return answer
  if (typeof answer.data !== "object" || answer.data === null || Array.isArray(answer.data)) {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the OpenAPI document is not a JSON object") }
  }
  return { ok: true, data: answer.data as OpenApiDocument, etag: answer.etag }
}

// The read of the document as a query. The document changes only with the server, so it never goes
// stale. The end of a session reads it again (end-session.ts).
export function openApiQuery() {
  return {
    queryKey: keys.openapi,
    queryFn: async () => unwrap(await readOpenApi()),
    staleTime: Infinity,
  }
}

// Reads the document again when a session becomes active, by any path: a login, a reload, or "Try
// again" after a read of the session that did not reach the server. It reads only a document that
// failed or never came, so a server that was down at load gets its contract checked. The answer is
// a function that stops it.
export function followSession(client: QueryClient): () => void {
  let active = session.state().kind === "active"
  return session.subscribe(() => {
    const was = active
    active = session.state().kind === "active"
    const document = client.getQueryState(keys.openapi)
    if (!active || was || (document?.data !== undefined && document.status !== "error")) return
    void client.refetchQueries({ queryKey: keys.openapi, exact: true })
  })
}
