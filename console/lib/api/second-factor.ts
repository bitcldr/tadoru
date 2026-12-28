// The second factor of an account: a secret for the app on the phone, its first code, which turns the factor
// on, and its removal. The routes take a session alone. The answers of the first two hold a secret that the
// server shows once, so keep them out of every log, every storage, every address and the cache of queries.
// Tests give their own fetch as the last parameter.
import * as session from "../session/store.ts"
import { call, type Result, whileRenewing } from "./client.ts"
import { beginFactor as postFactor, confirmFactor, takeFactor as deleteFactor } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, isUnknown, type Problem } from "./problem.ts"
import { codeRefusal } from "./code.ts"
import { PROOF_META, type ProofPart } from "./proof.ts"
import { LOGIN_DEADLINE_MS, readOwnRights } from "./session.ts"

export type Enrollment = Gen.Enrollment
export type FirstCode = Gen.FirstCode
export type FactorTurnedOn = Gen.FactorTurnedOn
export type FactorOff = Gen.FactorOff

// The seed that `enrollment` names does not wait any more: a newer one took its place, or its 10 minutes
// are over.
export const ENROLLMENT_REPLACED_PROBLEM_TYPE = "/problems/enrollment-replaced"
// A second factor is on already.
export const FACTOR_ON_PROBLEM_TYPE = "/problems/factor-on"
// No second factor of the account is on.
export const FACTOR_OFF_PROBLEM_TYPE = "/problems/factor-off"
// The server has no key for the seed now. Nothing changed, the code did not count, and the seed still waits.
export const NO_SEAL_KEY_PROBLEM_TYPE = "/problems/no-seal-key"

// What a read of the session says of the factor after an answer that left it open.
// - off: no factor is on now. The server can still write one, so this is not final.
// - failed: nobody knows.
// - ended: the cookie of the browser opens no session.
export type FactorFound = "on" | "off" | "failed" | "ended"
// `found` is there only where the answer left it open.
export type FirstCodeAnswer = Result<FactorTurnedOn> | { ok: false; problem: Problem; found: FactorFound }

function leavesOpen(problem: Problem): boolean {
  if (codeRefusal(problem) !== null || problem.type === NO_SEAL_KEY_PROBLEM_TYPE) return false
  return problem.type === FACTOR_ON_PROBLEM_TYPE || isUnknown(problem)
}

async function findFactor(send?: typeof fetch): Promise<FactorFound> {
  const read = await readOwnRights(send)
  if (read !== "read") return read
  return session.get()?.secondFactorSince === undefined ? "off" : "on"
}

// Asks the server whether the factor is on. The answer can bring the forgery token of a new cookie, so it
// counts as a renewal.
export function askFactor(send?: typeof fetch): Promise<FactorFound> {
  return whileRenewing(() => findFactor(send))
}

// The interceptor of client.ts sets the forgery token, so this sets none.
const SET_ELSEWHERE = {} as { "x-csrf-token": string }

// An answer without the parts that this console needs is a lost answer. Its problem has fixed words, because
// the error of the parser can hold a part of the body.
function bodyOf<T>(answer: Result<T>, isWhole: (body: Partial<Record<keyof T, unknown>>) => boolean): Result<T> {
  const isBad = answer.ok
    ? typeof answer.data !== "object" || answer.data === null || !isWhole(answer.data)
    : answer.problem.type === BAD_BODY_PROBLEM_TYPE
  return isBad ? BAD_BODY : answer
}
const BAD_BODY: Result<never> = {
  ok: false,
  problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer does not have each part"),
}
const isText = (value: unknown) => typeof value === "string" && value !== ""

// A new secret, which waits 10 minutes for its first code. The login does not change until then. A second
// call puts a new secret in the place of the one that waits.
export async function beginFactor(
  account: string,
  { proof }: ProofPart,
  send?: typeof fetch,
  deadline = LOGIN_DEADLINE_MS,
): Promise<Result<Enrollment>> {
  const answer = await call(
    postFactor({
      path: { account },
      headers: SET_ELSEWHERE,
      // The route needs a proof, so an empty password goes too, and the server refuses it.
      body: { proof: proof ?? { password: "" } },
      meta: PROOF_META,
      signal: AbortSignal.timeout(deadline),
      fetch: send,
    }),
  )
  return bodyOf(answer, ({ enrollment, link, secret }) => [enrollment, link, secret].every(isText))
}

// Turns the factor on. The server ends the other sessions of the account and gives this one a new cookie and
// a new forgery token, which go into the store before the answer goes to the caller. A 401 that names `code`
// is a wrong code, and the session goes on. If the answer leaves open whether the factor is on, the session
// is read before the renewal ends, so a late refusal of the old cookie does not end the new session.
export function turnFactorOn(
  account: string,
  first: FirstCode,
  send?: typeof fetch,
  deadline = LOGIN_DEADLINE_MS,
): Promise<FirstCodeAnswer> {
  return whileRenewing(async () => {
    const sentUnder = session.generation()
    const raw = await call(
      confirmFactor({
        path: { account },
        headers: SET_ELSEWHERE,
        body: first,
        meta: { refusedSetting: "code" },
        signal: AbortSignal.timeout(deadline),
        fetch: send,
      }),
    )
    const answer = bodyOf(
      raw,
      ({ csrf, recovery_codes: codes, sessions_ended: ended }) =>
        isText(csrf) && Array.isArray(codes) && codes.length > 0 && codes.every(isText) && typeof ended === "number",
    )
    if (!answer.ok) return leavesOpen(answer.problem) ? { ...answer, found: await findFactor(send) } : answer
    const held = session.get()
    if (held !== null) {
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

// Takes the second factor of an account away, with its recovery codes: the own one, or with the role admin the
// one of another account. The proof is always the one of the user. The own session goes on. This changes no
// store, so a caller that took the own factor away changes the session itself.
export async function takeFactor(
  account: string,
  { proof }: ProofPart,
  send?: typeof fetch,
  deadline = LOGIN_DEADLINE_MS,
): Promise<Result<FactorOff>> {
  const answer = await call(
    deleteFactor({
      path: { account },
      headers: SET_ELSEWHERE,
      // The route needs a proof, so an empty password goes too, and the server refuses it.
      body: { proof: proof ?? { password: "" } },
      meta: PROOF_META,
      signal: AbortSignal.timeout(deadline),
      fetch: send,
    }),
  )
  return bodyOf(answer, ({ sessions_ended: ended }) => typeof ended === "number")
}
