// Says whether the running server has a route or a field. A page uses this
// to show a panel that waits for the server (ADR-013, ADR-015).
import type { ApiState, OpenApiDocument } from "./openapi.ts"

// The path is the template of the schema, such as /api/accounts/{account}.
export function hasRoute(spec: OpenApiDocument, method: string, path: string): boolean {
  const item = own(spec.paths, path)
  return own(item, method.toLowerCase()) !== undefined
}

export function hasField(spec: OpenApiDocument, schemaName: string, field: string): boolean {
  const schema = own(spec.components?.schemas, schemaName)
  return own(schema?.properties, field) !== undefined
}

// Looks at the parameters of the operation and at the parameters of the path,
// which every operation of the path shares. The operation must be there.
export function hasParameter(spec: OpenApiDocument, method: string, path: string, name: string): boolean {
  const item = own(spec.paths, path)
  const operation = own(item, method.toLowerCase())
  if (operation === undefined) return false
  return [...parametersOf(operation), ...parametersOf(item)].includes(name)
}

// What a waiting panel or a waiting filter looks for in the schema. The
// probes are data, so a test can add each one to a copy of the fixture.
export type Probe =
  | { kind: "route"; method: string; path: string }
  | { kind: "field"; schema: string; field: string }
  | { kind: "parameter"; method: string; path: string; name: string }

export type ProbeState = "waiting" | "ready"

export function probeState(spec: OpenApiDocument, probe: Probe): ProbeState {
  return found(spec, probe) ? "ready" : "waiting"
}

// What a waiting panel or filter shows: gray bars while the OpenAPI document
// loads, or the state of its probe. A document that cannot be read keeps it
// waiting, as a server without the probe does.
export function probeView(api: ApiState, probe: Probe): "loading" | ProbeState {
  if (api.kind === "loading") return "loading"
  if (api.kind === "error") return "waiting"
  return probeState(api.spec, probe)
}

function found(spec: OpenApiDocument, probe: Probe): boolean {
  switch (probe.kind) {
    case "route":
      return hasRoute(spec, probe.method, probe.path)
    case "field":
      return hasField(spec, probe.schema, probe.field)
    case "parameter":
      return hasParameter(spec, probe.method, probe.path, probe.name)
  }
}

// The names in the parameters list of a path or an operation. An entry
// without a name, such as a reference, is skipped.
function parametersOf(value: unknown): string[] {
  if (typeof value !== "object" || value === null || !Object.hasOwn(value, "parameters")) return []
  const list: unknown = (value as { parameters: unknown }).parameters
  if (!Array.isArray(list)) return []
  return list.flatMap((entry: unknown) => {
    if (typeof entry !== "object" || entry === null) return []
    const parameterName: unknown = (entry as { name?: unknown }).name
    return typeof parameterName === "string" ? [parameterName] : []
  })
}

// Reads a key of the object itself, so a name such as "toString" is not
// found on the prototype.
function own<T>(record: Record<string, T> | undefined, key: string): T | undefined {
  if (!record || !Object.hasOwn(record, key)) return undefined
  return record[key]
}
