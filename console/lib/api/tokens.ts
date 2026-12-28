// The token routes: list the tokens, make one for the caller or for another account, and revoke one.
// Any role uses them, but only an admin makes one for another account. An admin sees the tokens of every account. Tests give
// their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import {
  createAccountToken as postAccountToken,
  createToken as postToken,
  listTokens,
  revokeToken as deleteToken,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { PROOF_META, type ProofPart } from "./proof.ts"

export type TokenRow = Gen.TokenRow
export type Created = Gen.Created

export function readTokens(signal?: AbortSignal, send?: typeof fetch): Promise<Result<TokenRow[]>> {
  return call(listTokens({ signal, fetch: send }))
}

// The interceptor of client.ts sets the forgery token, so this sets none.
const SET_ELSEWHERE = {} as { "x-csrf-token": string }

// A new token as the form gives it. `days` is null for a token with no end, and the proof is the one of
// the user (proof.ts).
export type TokenInput = { label?: string; days: number | null } & ProofPart

// The body holds the label and the days only where they are there.
function tokenBody({ label, days, proof }: TokenInput): Gen.NewToken {
  return {
    ...(label ? { label } : {}),
    ...(days === null ? {} : { expires_in_days: days }),
    // Each new token needs a proof, so an empty password goes too, and the server refuses it.
    proof: proof ?? { password: "" },
  }
}

// The answer holds the token, and the server shows it this once only. Keep the proof and the token out of
// every log and every storage.
export function createToken(token: TokenInput, send?: typeof fetch): Promise<Result<Created>> {
  return call(postToken({ headers: SET_ELSEWHERE, body: tokenBody(token), meta: PROOF_META, fetch: send }))
}

// A token that acts as `account`. The proof is the one of the user, not of that account.
export function createAccountToken(account: string, token: TokenInput, send?: typeof fetch): Promise<Result<Created>> {
  return call(
    postAccountToken({
      path: { account },
      headers: SET_ELSEWHERE,
      body: tokenBody(token),
      meta: PROOF_META,
      fetch: send,
    }),
  )
}

// The server answers 204.
export function revokeToken(id: string, send?: typeof fetch): Promise<Result<void>> {
  return call(deleteToken({ path: { token: id }, fetch: send }))
}
