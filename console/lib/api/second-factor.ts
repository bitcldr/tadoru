// The second factor of the own account: a secret for the app on the phone, and its first code, which turns
// the factor on. Both routes take a session alone. Their answers hold a secret that the server shows once,
// so keep them out of every log, every storage, every address and the cache of queries. Tests give their
// own fetch as the last parameter.
import * as session from "../session/store.ts"
import { call, type Result, whileRenewing } from "./client.ts"
import { beginFactor as postFactor, confirmFactor } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { PROOF_META, type ProofPart } from "./proof.ts"

export type Enrollment = Gen.Enrollment
export type FirstCode = Gen.FirstCode
export type FactorTurnedOn = Gen.FactorTurnedOn

// The seed that `enrollment` names does not wait any more: a newer one took its place, or its 10 minutes
// are over.
export const ENROLLMENT_REPLACED_PROBLEM_TYPE = "/problems/enrollment-replaced"
// A second factor is on already.
export const FACTOR_ON_PROBLEM_TYPE = "/problems/factor-on"
// The server has no key that opens the seed.
export const NO_SEAL_KEY_PROBLEM_TYPE = "/problems/no-seal-key"

// The interceptor of client.ts sets the forgery token, so this sets none.
const SET_ELSEWHERE = {} as { "x-csrf-token": string }

// A new secret, which waits 10 minutes for its first code. The login does not change until then. A second
// call puts a new secret in the place of the one that waits.
export function beginFactor(account: string, { proof }: ProofPart, send?: typeof fetch): Promise<Result<Enrollment>> {
  return call(
    postFactor({
      path: { account },
      headers: SET_ELSEWHERE,
      // The route needs a proof, so an empty password goes too, and the server refuses it.
      body: { proof: proof ?? { password: "" } },
      meta: PROOF_META,
      fetch: send,
    }),
  )
}

// Turns the factor on. The server ends the other sessions of the account and gives this one a new cookie and
// a new forgery token, which go into the store before the answer goes to the caller. A 401 that names `code`
// is a wrong code, and the session goes on.
export function turnFactorOn(account: string, first: FirstCode, send?: typeof fetch): Promise<Result<FactorTurnedOn>> {
  return whileRenewing(async () => {
    const sentUnder = session.generation()
    const answer = await call(
      confirmFactor({
        path: { account },
        headers: SET_ELSEWHERE,
        body: first,
        meta: { refusedSetting: "code" },
        fetch: send,
      }),
    )
    const held = session.get()
    if (answer.ok && held !== null) {
      session.renew(sentUnder, {
        ...held,
        csrf: answer.data.csrf,
        // The next read of the session has the time of the server.
        secondFactorSince: Math.floor(Date.now() / 1000),
        recoveryCodesLeft: answer.data.recovery_codes.length,
      })
    }
    return answer
  })
}
