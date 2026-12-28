// The token routes: list the tokens, make one for the caller, and revoke one.
// Any role uses them. An admin sees the tokens of every account. Tests give
// their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { createToken as postToken, listTokens, revokeToken as deleteToken } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { PROOF_META } from "./proof.ts"

export type TokenRow = Gen.TokenRow
export type Created = Gen.Created

export function readTokens(signal?: AbortSignal, send?: typeof fetch): Promise<Result<TokenRow[]>> {
  return call(listTokens({ signal, fetch: send }))
}

// The interceptor of client.ts sets the forgery token, so this sets none.
const SET_ELSEWHERE = {} as { "x-csrf-token": string }

// The body holds the current password of the account of the user as the proof (proof.ts), and the
// label where it is not empty. The answer holds the token, and the server shows it this once only.
// Keep the password and the token out of every log and every storage.
export function createToken(
  label: string | undefined,
  password: string,
  send?: typeof fetch,
): Promise<Result<Created>> {
  const proof = { password }
  const body = label ? { label, proof } : { proof }
  return call(postToken({ headers: SET_ELSEWHERE, body, meta: PROOF_META, fetch: send }))
}

// The server answers 204.
export function revokeToken(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteToken({ path: { token: id }, fetch: send }))
}
