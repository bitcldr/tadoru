// Reads the OpenAPI document of the server. The contract check and the
// capability helper both use this one read.
import { BAD_BODY_PROBLEM_TYPE, type Result, request } from "./client.ts"

// Only the parts of the document that the console reads. The generated
// types in schema.d.ts describe the routes, not the document itself.
export type OpenApiDocument = {
  info?: { version?: string }
  paths?: Record<string, Record<string, unknown> | undefined>
  components?: {
    schemas?: Record<string, { properties?: Record<string, unknown> } | undefined>
  }
}

// GET /api/openapi.json is open, so it needs no session. A body that is not
// a JSON object gives a problem, so the contract check never reads a string
// or null. Tests give their own fetch.
export async function readOpenApi(send?: typeof fetch): Promise<Result<OpenApiDocument>> {
  const answer = await request<unknown>("GET", "/api/openapi.json", {}, send)
  if (!answer.ok) return answer
  if (typeof answer.data !== "object" || answer.data === null || Array.isArray(answer.data)) {
    return {
      ok: false,
      problem: {
        type: BAD_BODY_PROBLEM_TYPE,
        title: "Unreadable answer",
        status: 0,
        detail: "the OpenAPI document is not a JSON object",
      },
    }
  }
  return { ok: true, data: answer.data as OpenApiDocument, etag: answer.etag }
}
