// The shared keys of TSIG: the list, an add and a remove. The list takes an operator or an admin,
// and the add and the remove an admin. No answer holds a secret, except the 201 of an add whose
// secret the server made. Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import {
  addTsigKey as postTsigKey,
  readTsigKeys as getTsigKeys,
  removeTsigKey as deleteTsigKey,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, type Problem } from "./problem.ts"

export type TsigKeys = Gen.TsigKeyList
export type TsigKey = Gen.TsigKeyEntry
export type AddedTsigKey = Gen.TsigKeyAdded
export type RemovedTsigKey = Gen.TsigKeyRemoved
export type NewTsigKey = Gen.NewTsigKey
export type TsigAlgorithm = Gen.TsigAlgorithmName
export type TsigFault = Gen.TsigKeysReason
export type TsigKeyUse = Gen.TsigKeyUse

// The algorithms of the server, in the order of its enum. A test holds the list to the schema.
export const TSIG_ALGORITHMS = [
  "hmac-sha1",
  "hmac-sha1-96",
  "hmac-sha224",
  "hmac-sha256",
  "hmac-sha256-128",
  "hmac-sha384",
  "hmac-sha384-192",
  "hmac-sha512",
  "hmac-sha512-256",
] as const satisfies readonly TsigAlgorithm[]

// The algorithm that the server takes where the body names none.
export const DEFAULT_TSIG_ALGORITHM: TsigAlgorithm = "hmac-sha256"

// Every key with no secret, in the order of the names, and the word of a key file that does not
// read. A 200 with no list of keys, or with a key that has no name, is a bad body.
export async function readTsigKeys(signal?: AbortSignal, send?: typeof fetch): Promise<Result<TsigKeys>> {
  const result = await call(getTsigKeys({ signal, fetch: send }))
  if (!result.ok) return result
  const { keys, fault } = (result.data ?? {}) as Record<string, unknown>
  if (!Array.isArray(keys) || !keys.every(isKey) || !(fault === null || typeof fault === "string")) {
    return badBody("the list of the keys needs an array keys of keys with a name, and a fault that is a word or null")
  }
  return result
}

// The keys and the word of a key file that does not read, for the Shared keys page and for a field
// that picks a key. A page reads on open, after each change and on "Read again". It does not poll,
// because a key changes only by a write or by the command line.
export function tsigKeysQuery(send?: typeof fetch) {
  return {
    queryKey: keys.tsigKeys,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readTsigKeys(signal, send)),
  }
}

// The body goes as it is: the form leaves out the secret of a choice that it does not send. The
// route takes no Idempotency-Key, so the console never sends it again by itself, except after a
// 429 that the server gives before the change starts.
export async function addTsigKey(body: NewTsigKey, send?: typeof fetch): Promise<Result<AddedTsigKey>> {
  const result = await call(postTsigKey({ body, fetch: send }))
  if (!result.ok) return result
  const made = body.secret_base64 === undefined && body.secret_text === undefined
  return isAdded(result.data, made)
    ? result
    : badBody(
        "the answer of an add needs a name, an algorithm, the length, the time, made and durable, and the secret only where the server made it",
      )
}

// The client percent-encodes the name in the path, so a name with an escape reaches the server.
export function removeTsigKey(name: string, send?: typeof fetch): Promise<Result<RemovedTsigKey>> {
  return call(deleteTsigKey({ path: { name }, fetch: send }))
}

function isKey(entry: unknown): boolean {
  if (typeof entry !== "object" || entry === null) return false
  const { name, used_by: usedBy } = entry as Record<string, unknown>
  return typeof name === "string" && Array.isArray(usedBy)
}

// The 201 of an add: each member of its type, and the secret where the server made it, and only
// there. A secret in the answer to a given secret, or none where the server made it, is a bad body.
function isAdded(data: unknown, made: boolean): data is AddedTsigKey {
  if (typeof data !== "object" || data === null) return false
  const key = data as Record<string, unknown>
  return (
    typeof key.name === "string" &&
    typeof key.algorithm === "string" &&
    typeof key.secret_octets === "number" &&
    typeof key.created_at === "number" &&
    typeof key.made === "boolean" &&
    typeof key.durable === "boolean" &&
    (made ? typeof key.secret_base64 === "string" : key.secret_base64 === undefined)
  )
}

function badBody(detail: string): { ok: false; problem: Problem } {
  return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, detail) }
}
