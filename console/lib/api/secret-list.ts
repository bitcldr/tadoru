// Every kind of secret of the server that no account holds, set or not. The read takes an administrator, and
// no answer holds a value. secrets.ts has the secrets of the node, with their write.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { readSecrets } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"

export type ListedEntry = Gen.ListedEntry
export type ListedSecret = Gen.ListedSecret
export type ListedReason = Gen.ListedReason
export type SecretScope = Gen.SecretScope

// The entries in the order of the server. One entry that does not read makes the whole answer a bad body: a
// list with a hole can make somebody set a secret again that is there.
export async function readSecretList(signal?: AbortSignal, send?: typeof fetch): Promise<Result<ListedEntry[]>> {
  const result = await call(readSecrets({ signal, fetch: send }))
  if (!result.ok) return result
  const { secrets } = (result.data ?? {}) as Record<string, unknown>
  if (!Array.isArray(secrets) || !secrets.every(isEntry)) {
    const detail = "the list of the secrets needs an array secrets of entries with a name, a scope, set and readable"
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, detail) }
  }
  return { ok: true, data: secrets as ListedEntry[], etag: result.etag }
}

// The page reads on open and on "Read again". It does not poll, because the server takes one look at its files
// at a time.
export function secretListQuery(send?: typeof fetch) {
  return {
    queryKey: keys.secretList,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readSecretList(signal, send)),
  }
}

function isEntry(entry: unknown): boolean {
  if (typeof entry !== "object" || entry === null) return false
  const { name, scope, set, readable, changed_at: changedAt, reason, command } = entry as Record<string, unknown>
  return (
    typeof name === "string" &&
    typeof scope === "string" &&
    typeof set === "boolean" &&
    typeof readable === "boolean" &&
    absentOr(changedAt, "number") &&
    absentOr(reason, "string") &&
    absentOr(command, "string")
  )
}

function absentOr(value: unknown, type: "string" | "number"): boolean {
  return value === undefined || value === null || typeof value === type
}
