// The choices of the filters of the query log: the words of each result and
// each policy, the meaning of a result, the plain description of a code, the
// groups that the group choice offers, the search of a header filter, its
// dot, and whether a pick moves the page. The page calls `t`, so this file
// gives keys of common.json and no English.
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { QueryPolicy } from "../../lib/api/queries.ts"
import { type LogFilters, type LogResult, logHref, parseFilters } from "../../lib/polling/log-filters.ts"
import type { Phrase } from "../../lib/phrase.ts"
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

// The meaning of each result, in the list of the header Result.
// Local says that it holds the dynamic updates too, because the server has no
// filter by the kind of a row.
export const RESULT_INFO_KEYS: Readonly<Record<LogResult, string>> = {
  answered: "queries.resultInfo.answered",
  cached: "queries.resultInfo.cached",
  local: "queries.resultLocalFilter",
  blocked: "queries.resultInfo.blocked",
  failed: "queries.resultInfo.failed",
  stale: "queries.resultInfo.stale",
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

// One item of the list of a header filter: the value that a pick applies, or
// null for any, its words, and its plain description where it has one.
export type HeadItem = { value: string | null; text: string; info: string | null }

// The search of a header filter: the text, trimmed and in any case, is part of
// the words or of the description of the item. So "mail" finds MX.
export function itemMatches(item: HeadItem, query: string): boolean {
  const wanted = query.trim().toLowerCase()
  if (wanted === "") return true
  return item.text.toLowerCase().includes(wanted) || (item.info?.toLowerCase().includes(wanted) ?? false)
}

// The filters that sit in a header of the table. Response code shares the
// header Result, because the column Result names the code of a failure.
export type FilterHead = "device" | "type" | "result" | "code"

// Whether a change of a head gives new filters. The page keys its panel by
// the filters that it reads from the address, so only new filters mount a new
// panel, whose head then takes the focus.
export function movesFilters(filters: LogFilters, next: Partial<LogFilters>): boolean {
  const target = parseFilters(logHref({ ...filters, ...next }).search)
  return JSON.stringify(target) !== JSON.stringify(filters)
}

// A filter that is on: its key, the key of its name, and its value, a text or words of the console.
// The words of a policy say what they are about, such as "Blocking was off", so they have no name.
export type ActiveFilter = {
  key: "device" | "type" | "result" | "code" | "policy" | "group"
  label: string | null
  value: string | Phrase
}

// The filters that are on, in the order of the columns, then the two that have no column. The part of
// a name is not one, because its field shows it. `deviceName` is the name of the device at the
// address of the filter, or null.
export function activeFilters(filters: LogFilters, deviceName: string | null): ActiveFilter[] {
  const { device, type, result, code, policy, group } = filters
  const words = (key: string): Phrase => ({ key, values: {} })
  const on: ActiveFilter[] = []
  if (device !== null) on.push({ key: "device", label: "queries.device", value: deviceName ?? device })
  if (type !== null) on.push({ key: "type", label: "queries.type", value: type })
  if (result !== null) on.push({ key: "result", label: "queries.resultLabel", value: words(RESULT_KEYS[result]) })
  if (code !== null) on.push({ key: "code", label: "queries.code", value: code })
  if (policy !== null) on.push({ key: "policy", label: null, value: words(POLICY_KEYS[policy]) })
  if (group !== null) on.push({ key: "group", label: "queries.group", value: group })
  return on
}

// The filters of the page with none on. The time range, the sort and the size stay.
export function withoutFilters(filters: LogFilters): LogFilters {
  return { ...filters, device: null, name: null, type: null, result: null, code: null, policy: null, group: null }
}

export function anyFilter(filters: LogFilters): boolean {
  return filters.name !== null || activeFilters(filters, null).length > 0
}

// Whether the filter of a header holds a value, so its header has the dot.
export function headFiltered(head: FilterHead, filters: LogFilters): boolean {
  return filters[head] !== null
}
