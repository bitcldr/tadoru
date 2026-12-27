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

// The setting that the server names in a refusal of the password of a new
// token.
export const PASSWORD_SETTING = "password"

// The interceptor of client.ts sets the forgery token, so this sets none.
const SET_ELSEWHERE = {} as { "x-csrf-token": string }

// The body holds the current password of the account of the user, and the
// label where it is not empty. The answer holds the token, and the server
// shows it this once only. Keep the password and the token out of every log
// and every storage. A wrong password, or none, answers a problem whose
// setting is "password". Such a 401 is no ended session, so the 401 handler
// does not run for it. Any other 401 ends the session, as on every route.
export function createToken(
  label: string | undefined,
  password: string,
  send?: typeof fetch,
): Promise<Result<Created>> {
  const body = label ? { label, password } : { password }
  return call(postToken({ headers: SET_ELSEWHERE, body, meta: { refusedSetting: PASSWORD_SETTING }, fetch: send }))
}

// The server answers 204.
export function revokeToken(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteToken({ path: { token: id }, fetch: send }))
}
