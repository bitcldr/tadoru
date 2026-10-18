// The token routes: list the tokens, make one for the caller, and revoke one.
// Any role uses them. An admin sees the tokens of every account. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type TokenRow = components["schemas"]["TokenRow"]
export type Created = components["schemas"]["Created"]

export function readTokens(signal?: AbortSignal, send?: typeof fetch): Promise<Result<TokenRow[]>> {
  return request<TokenRow[]>("GET", "/api/tokens", { signal }, send)
}

// A token with no label, or an empty one, sends no body. The answer holds the
// token, and the server shows it this once only. Keep it out of every log
// and every storage.
export function createToken(label: string | undefined, send?: typeof fetch): Promise<Result<Created>> {
  return request<Created>("POST", "/api/tokens", { body: label ? { label } : undefined }, send)
}

// The server answers 204.
export function revokeToken(id: string, send?: typeof fetch): Promise<Result<undefined>> {
  return request<undefined>("DELETE", `/api/tokens/${encodeURIComponent(id)}`, {}, send)
}
