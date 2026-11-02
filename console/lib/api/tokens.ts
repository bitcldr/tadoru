// The token routes: list the tokens, make one for the caller, and revoke one.
// Any role uses them. An admin sees the tokens of every account. Tests give
// their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { createToken as postToken, listTokens, revokeToken as deleteToken } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type TokenRow = Gen.TokenRow
export type Created = Gen.Created

export function readTokens(signal?: AbortSignal, send?: typeof fetch): Promise<Result<TokenRow[]>> {
  return call(listTokens({ signal, fetch: send }))
}

// A token with no label, or an empty one, sends no body. The answer holds the
// token, and the server shows it this once only. Keep it out of every log
// and every storage.
export function createToken(label: string | undefined, send?: typeof fetch): Promise<Result<Created>> {
  return call(postToken({ body: label ? { label } : undefined, fetch: send }))
}

// The server answers 204.
export function revokeToken(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteToken({ path: { token: id }, fetch: send }))
}
