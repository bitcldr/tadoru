// The words of the contract line. The line shows them when the server sends
// another contract number than the console supports, or when the console
// cannot read the schema. On a match, or while the schema loads, there are
// none.
import { readContract, SUPPORTED_CONTRACT } from "../api/contract.ts"
import type { ApiState } from "../api/openapi.ts"
import type { Translate } from "./problem-message.ts"

export function contractMessage(api: ApiState, t: Translate): string | null {
  if (api.kind === "loading") return null
  if (api.kind === "error") return t("contract.unreadable")
  const check = readContract(api.spec)
  if (check.match) return null
  if (check.server === undefined) return t("contract.missing", { supported: SUPPORTED_CONTRACT })
  return t("contract.mismatch", { supported: SUPPORTED_CONTRACT, actual: check.server })
}
