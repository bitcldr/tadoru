// The route of the signing of one zone. The answer has the public part of each key alone.
// The client sends the forgery token. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import {
  cancelRollover,
  checkSigningOverride,
  confirmRollover,
  decideSigningOverride,
  finishRollover,
  show,
  startRollover,
  turnSigningOn as turnOn,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import type { Problem } from "./problem.ts"
import type { KeyGuard } from "./settings.ts"

export type ZoneSigning = Gen.ZoneSigning
export type ZoneKeyRow = Gen.ZoneKeyRow
export type DsRow = Gen.DsRow
export type DsWaitCode = Gen.DsWaitCode
export type LastLookRow = Gen.LastLookRow
export type ServerDoubtCode = Gen.ServerDoubtCode
export type ServerOriginCode = Gen.ServerOriginCode
export type ParentSeenCode = Gen.ParentSeenCode
export type StopWaitCode = Gen.StopWaitCode
export type SigningState = Gen.SigningState
export type SigningStopCode = Gen.SigningStopCode
export type SigningWarningCode = Gen.SigningWarningCode
export type SigningWarningRow = Gen.SigningWarningRow
export type RenewalFaultCode = Gen.RenewalFaultCode
export type KeyFaultCode = Gen.KeyFaultCode

export type SigningAsked = Gen.SigningAsked
export type OverrideAction = Gen.OverrideAction
export type OverrideAsked = Gen.OverrideAsked
export type OverrideDone = Gen.OverrideDone
export type OverrideShown = Gen.OverrideShown
export type OverrideWayShown = Gen.OverrideWayShown
export type SigningTurnedOn = Gen.SigningTurnedOn
export type SigningKeyOutcome = Gen.SigningKeyOutcome
export type RolloverStartAsked = Gen.RolloverStartAsked
export type RolloverStartedRow = Gen.RolloverStartedRow
export type RolloverChoiceAsked = Gen.RolloverChoiceAsked
export type RolloverSaidRow = Gen.RolloverSaidRow
export type RolloverConfirmAsked = Gen.RolloverConfirmAsked

// The state of the signing of a zone, its public keys and its DS records.
export function readZoneSigning(id: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<ZoneSigning>> {
  return call(show({ path: { id }, signal, fetch: send }))
}

// Turns the signing of a zone on. The route takes no If-Match, because the server judges what stands when it
// makes the change. The same key and body again get the first answer. A 200 is no success by itself: the
// answer says what came (features/zones/signing/sign.ts).
export function turnSigningOn(
  id: string,
  body: SigningAsked,
  { idempotencyKey, signal }: KeyGuard,
  send?: typeof fetch,
): Promise<Result<SigningTurnedOn>> {
  return call(turnOn({ path: { id }, body, headers: { "idempotency-key": idempotencyKey }, signal, fetch: send }))
}

// Starts the change of a key of a signed zone: the server makes a new key beside the old one. The mark `key_file` of
// the body is the one that the person saw, so the route takes no If-Match and a repeat never makes a second key. A
// 200 with `problem` is a change that runs, with no first version yet.
export function startKeyChange(
  id: string,
  body: RolloverStartAsked,
  { idempotencyKey, signal }: KeyGuard,
  send?: typeof fetch,
): Promise<Result<RolloverStartedRow>> {
  return call(
    startRollover({ path: { id }, body, headers: { "idempotency-key": idempotencyKey }, signal, fetch: send }),
  )
}

// Chooses the key that stays in a key change: the new one with `finish`, the old one with `cancel`. The mark `seen` of
// the body is the step that the person saw, so the route takes no If-Match. With `again`, the goal of now stays and
// each wait of the step starts again.
export function chooseKey(
  id: string,
  goal: "finish" | "cancel",
  body: RolloverChoiceAsked,
  { idempotencyKey, signal }: KeyGuard,
  send?: typeof fetch,
): Promise<Result<RolloverSaidRow>> {
  const choose = goal === "finish" ? finishRollover : cancelRollover
  return call(choose({ path: { id }, body, headers: { "idempotency-key": idempotencyKey }, signal, fetch: send }))
}

// States what the last look could not see: that a silent server has the zone, or what the parent zone has. The body
// has the fact as the read gives it, the mark `seen` of that read, and the name that the person typed. A 200 says that
// the statement is kept, and not that it counts.
export function stateFact(
  id: string,
  body: RolloverConfirmAsked,
  { idempotencyKey, signal }: KeyGuard,
  send?: typeof fetch,
): Promise<Result<RolloverSaidRow>> {
  return call(
    confirmRollover({ path: { id }, body, headers: { "idempotency-key": idempotencyKey }, signal, fetch: send }),
  )
}

// What stands at a held or signed name, and each way that an administrator can take. It changes nothing. Each
// open way has an `ask`, which is good for one request of the same account.
export function checkOverride(apex: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<OverrideShown>> {
  return call(checkSigningOverride({ body: { apex }, signal, fetch: send }))
}

// Takes one way of the preview. The `ask` names the command, so the request has no Idempotency-Key: the same
// request again gets the first answer and acts once.
export function takeOverride(
  body: OverrideAsked,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<OverrideDone>> {
  return call(decideSigningOverride({ body, signal, fetch: send }))
}

// The server gives this answer while a change holds the zones, with the seconds to wait in Retry-After.
const SIGNING_BUSY = "/problems/signing-busy"
const LONGEST_WAIT_SECONDS = 10

// How long a page waits before it reads the signing once more, or null where it shows the problem. The
// first signing-busy of a read alone gets a second read.
export function signingRetryMs(problem: Problem, tries: number): number | null {
  if (tries > 0 || problem.status !== 503 || problem.type !== SIGNING_BUSY) return null
  return Math.min(problem.retry_after ?? 1, LONGEST_WAIT_SECONDS) * 1000
}
