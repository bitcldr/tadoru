// The secrets of the node: which are set, and the write and the clear of one. A secret is a
// password in a file of the node, not a setting of node.toml, and no route returns its value
// (docs/07-parity/01-new-settings.md, "The secret"). The read takes an operator or an admin, and the
// write and the clear an admin. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { clearNodeSecret, readNodeSecrets as readNodeSecretsRoute, writeNodeSecret } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"

export type SecretName = Gen.SecretName
export type NodeSecret = Gen.NodeSecretEntry
export type SecretChanged = Gen.SecretChanged

// Every secret of the closed set, set or not, in the order of the server. The route has no ETag.
// A 200 with no list of secrets, or with an entry that is not one secret, is a bad body.
export async function readNodeSecrets(signal?: AbortSignal, send?: typeof fetch): Promise<Result<NodeSecret[]>> {
  const result = await call(readNodeSecretsRoute({ signal, fetch: send }))
  if (!result.ok) return result
  const { secrets } = (result.data ?? {}) as Record<string, unknown>
  if (!Array.isArray(secrets) || !secrets.every(isSecret)) {
    return badBody("the list of secrets needs an array secrets of entries with a name, set and readable")
  }
  return { ok: true, data: secrets as NodeSecret[], etag: result.etag }
}

// The same value again ends in the same state, so a write whose answer did not come can go again
// with no key. The value goes in the body alone, never in the address or a header.
export async function writeSecret(
  name: SecretName,
  value: string,
  send?: typeof fetch,
): Promise<Result<SecretChanged>> {
  return changed(await call(writeNodeSecret({ path: { name }, body: { value }, fetch: send })))
}

// A clear of a secret that is not set answers `reload: none`, so a clear can go again too.
export async function clearSecret(name: SecretName, send?: typeof fetch): Promise<Result<SecretChanged>> {
  return changed(await call(clearNodeSecret({ path: { name }, fetch: send })))
}

// A 200 of a change with no word of its reload, or with a reason that is no word, is a bad body. The
// page then takes the change as one whose outcome is not known.
function changed(result: Result<SecretChanged>): Result<SecretChanged> {
  if (!result.ok) return result
  const { reload, reason } = (result.data ?? {}) as Record<string, unknown>
  if (typeof reload === "string" && absentOr(reason, "string")) return result
  return badBody("the answer of a change of a secret needs a string reload, and a reason that is a string")
}

// One entry of the list: an object with a string name, set and readable as booleans, and changed_at
// and reason absent or of their type. The schema allows a null for both.
function isSecret(entry: unknown): boolean {
  if (typeof entry !== "object" || entry === null) return false
  const { name, set, readable, changed_at: changedAt, reason } = entry as Record<string, unknown>
  return (
    typeof name === "string" &&
    typeof set === "boolean" &&
    typeof readable === "boolean" &&
    absentOr(changedAt, "number") &&
    absentOr(reason, "string")
  )
}

function absentOr(value: unknown, type: "string" | "number"): boolean {
  return value === undefined || value === null || typeof value === type
}

function badBody(detail: string): { ok: false; problem: ReturnType<typeof consoleProblem> } {
  return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, detail) }
}
