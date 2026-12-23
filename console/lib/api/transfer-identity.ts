// The client identity of zone transfers of this node: the key and the certificate that it shows to a
// primary that asks for a client certificate. No route returns the key: the read gives its pin, the
// fingerprint and the dates of its certificate, and the certificate. The read takes an operator or
// an admin, and the make an admin. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import {
  makeTransferIdentity as makeTransferIdentityRoute,
  readTransferIdentity as readTransferIdentityRoute,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"

export type TransferIdentity = Gen.TransferIdentity
export type TransferIdentityMade = Gen.TransferIdentityMade
export type TransferIdentityHealth = Gen.TransferIdentityHealth

// The identity in force. A 404 `transfer-identity-absent` says that the node made none yet. The
// route has no ETag. A 200 without the pin, the fingerprint and the dates is a bad body.
export async function readTransferIdentity(
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<TransferIdentity>> {
  const result = await call(readTransferIdentityRoute({ signal, fetch: send }))
  if (!result.ok || isIdentity(result.data)) return result
  return badBody("the transfer identity needs a string pin, fingerprint and certificate, and two dates")
}

// A make, or a replace of the identity that the caller saw: its pin, the `public_key_sha256` of the
// read, or null where the read showed no identity that reads.
export type IdentityAsk = { replace: false } | { replace: true; pin: string | null }

// Makes the identity where none is in force, or with `replace` a new one in the place of the one in
// force, with a new pin. The body is `{}`, or `{"replace": true, "pin": ...}`: a replace always names
// the pin that the caller saw, also as null, so the server replaces nothing that the caller did not
// see, and answers 409 `transfer-identity-moved` where another identity is in force. A 201 without
// the fields of the read and `replaced` is a bad body, so the page takes it as a change whose outcome
// is not known.
export async function makeTransferIdentity(
  ask: IdentityAsk,
  send?: typeof fetch,
): Promise<Result<TransferIdentityMade>> {
  const body = ask.replace ? { replace: true, pin: ask.pin } : {}
  const result = await call(makeTransferIdentityRoute({ body, fetch: send }))
  if (!result.ok) return result
  if (isIdentity(result.data) && typeof (result.data as { replaced?: unknown }).replaced === "boolean") return result
  return badBody("the made transfer identity needs the fields of the read and a boolean replaced")
}

function isIdentity(data: unknown): boolean {
  if (typeof data !== "object" || data === null) return false
  const entry = data as Record<string, unknown>
  return (
    typeof entry.public_key_sha256 === "string" &&
    typeof entry.certificate_sha256 === "string" &&
    typeof entry.certificate === "string" &&
    typeof entry.not_before === "number" &&
    typeof entry.not_after === "number"
  )
}

function badBody(detail: string): { ok: false; problem: ReturnType<typeof consoleProblem> } {
  return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, detail) }
}
