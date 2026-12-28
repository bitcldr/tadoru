// The route of the signing of one zone. The answer has the public part of each key alone.
// The client sends the forgery token. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { show, turnSigningOn as turnOn } from "./gen/sdk.gen.ts"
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
export type SigningTurnedOn = Gen.SigningTurnedOn
export type SigningKeyOutcome = Gen.SigningKeyOutcome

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

// The server gives this answer while a change holds the zones, with the seconds to wait in Retry-After.
const SIGNING_BUSY = "/problems/signing-busy"
const LONGEST_WAIT_SECONDS = 10

// How long a page waits before it reads the signing once more, or null where it shows the problem. The
// first signing-busy of a read alone gets a second read.
export function signingRetryMs(problem: Problem, tries: number): number | null {
  if (tries > 0 || problem.status !== 503 || problem.type !== SIGNING_BUSY) return null
  return Math.min(problem.retry_after ?? 1, LONGEST_WAIT_SECONDS) * 1000
}
