// The contract is the number in info.version of the OpenAPI document. The
// server sends it as a string.
import type { OpenApiDocument } from "./openapi.ts"

export const SUPPORTED_CONTRACT = "1"

export type ContractCheck = { match: true } | { match: false; supported: string; server: string | undefined }

// A missing info.version is a mismatch too, so the user sees both values.
export function readContract(spec: OpenApiDocument): ContractCheck {
  const server = spec.info?.version
  if (server === SUPPORTED_CONTRACT) return { match: true }
  return { match: false, supported: SUPPORTED_CONTRACT, server }
}
