// Reads the OpenAPI document of the server. The contract check and the
// capability helper both use this one read.
import { type Result, request } from "./client.ts"

// Only the parts of the document that the console reads. The generated
// types in schema.d.ts describe the routes, not the document itself.
export type OpenApiDocument = {
  info?: { version?: string }
  paths?: Record<string, Record<string, unknown> | undefined>
  components?: {
    schemas?: Record<string, { properties?: Record<string, unknown> } | undefined>
  }
}

// GET /api/openapi.json is open, so it needs no session. Tests give their
// own fetch.
export function readOpenApi(send?: typeof fetch): Promise<Result<OpenApiDocument>> {
  return request<OpenApiDocument>("GET", "/api/openapi.json", {}, send)
}
