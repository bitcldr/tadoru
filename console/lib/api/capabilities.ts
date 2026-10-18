// Says whether the running server has a route or a field. A page uses this
// to show a panel that waits for the server (ADR-013, ADR-015).
import type { OpenApiDocument } from "./openapi.ts"

// The path is the template of the schema, such as /api/accounts/{account}.
export function hasRoute(spec: OpenApiDocument, method: string, path: string): boolean {
  const item = own(spec.paths, path)
  return own(item, method.toLowerCase()) !== undefined
}

export function hasField(spec: OpenApiDocument, schemaName: string, field: string): boolean {
  const schema = own(spec.components?.schemas, schemaName)
  return own(schema?.properties, field) !== undefined
}

// Reads a key of the object itself, so a name such as "toString" is not
// found on the prototype.
function own<T>(record: Record<string, T> | undefined, key: string): T | undefined {
  if (!record || !Object.hasOwn(record, key)) return undefined
  return record[key]
}
