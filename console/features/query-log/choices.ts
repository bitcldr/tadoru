// The choices of the filter bar of the query log: the words of each result
// and each policy, the plain description of a code, and the groups that the
// group choice offers. The page calls `t`, so this file gives keys of
// common.json and no English.
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { QueryPolicy } from "../../lib/api/queries.ts"
import type { LogResult } from "../../lib/polling/log-filters.ts"
import { rcodeName, RESPONSE_CODES } from "../../lib/query-rows.ts"
import { rcodeInfoKey } from "./path.ts"

// The words of the results. The table says "Failed: SERVFAIL", and the
// choice "Failed", for any code.
export const RESULT_KEYS: Readonly<Record<LogResult, string>> = {
  answered: "queries.result.answered",
  cached: "queries.result.cached",
  local: "queries.result.local",
  blocked: "queries.result.blocked",
  failed: "queries.resultFailed",
  stale: "queries.result.stale",
}

// The words of the policies, as the path of one answer says them.
export const POLICY_KEYS: Readonly<Record<QueryPolicy, string>> = {
  applied: "queries.policy.applied",
  bypassed: "queries.policy.bypassed",
  disabled: "queries.policy.disabled",
  "group-off": "queries.policy.group-off",
}

// The key of the plain description of a response code by its name, such as
// "The name does not exist." for NXDOMAIN, or null for a code with none.
export function codeInfoKey(name: string): string | null {
  const code = RESPONSE_CODES.find((each) => rcodeName(each) === name)
  return code === undefined ? null : rcodeInfoKey(code)
}

// The groups of clients.toml, `default` first, as GET /api/clients gives
// them. The group of the query string stays in the list, also where the
// file no longer has it or the read failed, so the choice can show it. `policy` is
// null while the read is in flight or after it failed.
export function groupNames(policy: DevicePolicy | null, current: string | null): string[] {
  const names = (policy?.groups ?? []).map((group) => group.name)
  return current === null || names.includes(current) ? names : [...names, current]
}
