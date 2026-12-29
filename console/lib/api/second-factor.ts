// The second factor of an account: a secret for the app on the phone, its first code, which turns the factor
// on, and its removal. The routes take a session alone. The answers of the first two hold a secret that the
// server shows once, so keep them out of every log, every storage, every address and the cache of queries.
// Tests give their own fetch as the last parameter.
import * as session from "../session/store.ts"
import { askSelf } from "../session/tabs.ts"
import { startWork, type Work } from "../session/work.ts"
import { call, type Result, whileRenewing } from "./client.ts"
import {
  beginFactor as postFactor,
  confirmFactor,
  renewRecoveryCodes,
  takeFactor as deleteFactor,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, isUnknown, NETWORK_PROBLEM_TYPE, type Problem } from "./problem.ts"
import { codeRefusal } from "./code.ts"
import { PROOF_META, type ProofPart } from "./proof.ts"
import { LOGIN_DEADLINE_MS, readOwnRights } from "./session.ts"

export type Enrollment = Gen.Enrollment
export type FirstCode = Gen.FirstCode
export type FactorTurnedOn = Gen.FactorTurnedOn
export type FactorOff = Gen.FactorOff
export type NewRecoveryCodes = Gen.NewRecoveryCodes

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
type OpenEnd = { ok: false; problem: Problem; found: FactorFound }
export type FirstCodeAnswer = Result<FactorTurnedOn> | OpenEnd
export type FactorOffAnswer = Result<FactorOff> | OpenEnd

// No answer came, or one that the console cannot read.
export const isLost = (problem: Problem) =>
  problem.type === NETWORK_PROBLEM_TYPE || problem.type === BAD_BODY_PROBLEM_TYPE

// A removal of a factor, or new recovery codes, can be in place now or later: the server did not wait for its own
// write, or a proxy answered in place of the server. Each other problem of the server says that nothing changed.
export const isOpenEnd = (problem: Problem) =>
  isLost(problem) || problem.type === STILL_WRITING || (problem.status >= 500 && problem.type === "about:blank")
const STILL_WRITING = "/problems/still-writing"

// True where a first code can have turned the factor on all the same.
function leavesOpen(problem: Problem): boolean {
  if (codeRefusal(problem) !== null || problem.type === NO_SEAL_KEY_PROBLEM_TYPE) return false
  return problem.type === FACTOR_ON_PROBLEM_TYPE || isUnknown(problem)
}

// The factor of the person who started the work. The session of another one says nothing of it.
async function findFactor(work: Work, send?: typeof fetch): Promise<FactorFound> {
  const isLeft = () => session.state().kind !== "none" && !work.isHere()
  if (isLeft()) return "failed"
  const read = await readOwnRights(send)
  if (isLeft()) return "failed"
  if (read !== "read") return read
  return session.get()?.secondFactorSince === undefined ? "off" : "on"
}

// Asks the server whether the factor is on. The answer can bring the forgery token of a new cookie, so it
// counts as a renewal. A change with an uncertain end comes before it, so the other tabs learn of that too: each secret
// that they show can be one of the old factor.
export function askFactor(send?: typeof fetch, work: Work = startWork()): Promise<FactorFound> {
  return whileRenewing(async () => {
    const found = await findFactor(work, send)
    if (found !== "ended") work.tell("factor")
    return found
  })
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
const areCodes = (value: unknown) => Array.isArray(value) && value.length > 0 && value.every(isText)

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
    const work = startWork()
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
        isText(csrf) && areCodes(codes) && typeof ended === "number",
    )
    if (!answer.ok) {
      if (!leavesOpen(answer.problem)) return answer
      const found = await findFactor(work, send)
      // A factor that was on before is no change of this tab, and the tab that made it can show its codes.
      if (answer.problem.type !== FACTOR_ON_PROBLEM_TYPE) work.tell("factor")
      return { ...answer, found }
    }
    const isCurrent = session.generation() === sentUnder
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
    work.tell("factor")
    // The answer set the cookie of this session, also where another tab logged in since. So the browser can have
    // another session than this tab.
    if (!isCurrent) void session.known().then(askSelf)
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

// Ten new recovery codes for the own account. The old ones stop working. The proof needs a code of the phone,
// because the server takes no recovery code here. The session goes on, with the new count. An answer that got
// lost can have made the codes.
export async function renewCodes(
  account: string,
  { proof }: ProofPart,
  send?: typeof fetch,
  deadline = LOGIN_DEADLINE_MS,
): Promise<Result<NewRecoveryCodes>> {
  const work = startWork()
  const sentUnder = session.generation()
  const raw = await call(
    renewRecoveryCodes({
      path: { account },
      headers: SET_ELSEWHERE,
      // The route needs a proof, so an empty password goes too, and the server refuses it.
      body: { proof: proof ?? { password: "" } },
      meta: PROOF_META,
      signal: AbortSignal.timeout(deadline),
      fetch: send,
    }),
  )
  const answer = bodyOf(raw, ({ recovery_codes: codes }) => areCodes(codes))
  if (!answer.ok && answer.problem.type === FACTOR_OFF_PROBLEM_TYPE) forgetFactor(sentUnder)
  const held = session.get()
  if (answer.ok && held !== null) {
    session.refresh(sentUnder, { ...held, recoveryCodesLeft: answer.data.recovery_codes.length })
  }
  if (answer.ok || isOpenEnd(answer.problem)) work.tell("factor")
  return answer
}

// Takes the own second factor away. The session goes on and forgets the factor, so no form asks for a code.
// The same where the server says that no factor is on. If the answer leaves open whether the factor is off, the
// session is read once, but never the one of another account that logged in meanwhile.
export async function takeOwnFactor(account: string, mine: ProofPart, send?: typeof fetch): Promise<FactorOffAnswer> {
  const work = startWork()
  const sentUnder = session.generation()
  const answer = await takeFactor(account, mine, send)
  if (answer.ok) work.tell("factor")
  if (answer.ok || answer.problem.type === FACTOR_OFF_PROBLEM_TYPE) forgetFactor(sentUnder)
  else if (isOpenEnd(answer.problem)) {
    return { ...answer, found: await askFactor(send, work) }
  }
  return answer
}

function forgetFactor(sentUnder: number): void {
  const held = session.get()
  if (held === null) return
  const next = { ...held }
  delete next.secondFactorSince
  delete next.recoveryCodesLeft
  session.refresh(sentUnder, next)
}
