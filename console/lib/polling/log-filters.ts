// The filters of the query log and their place in the query string. The
// server filters the rows, never the browser (ADR-015).
import { DAY_MS, floorToUtcHour, HOUR_MS } from "../hours.ts"
import type { QueryPolicy } from "../api/queries.ts"
import { QUERY_TYPES, rcodeName, RESPONSE_CODES } from "../query-rows.ts"

export type LogRange = "1h" | "24h" | "7d" | "30d" | "all"

export const LOG_RANGES: readonly LogRange[] = ["1h", "24h", "7d", "30d", "all"]

// The length of each range in milliseconds. "all" has no start.
export const RANGE_MS: Readonly<Record<LogRange, number | null>> = {
  "1h": HOUR_MS,
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  "30d": 30 * DAY_MS,
  all: null,
}

// What the server sorts the rows by: the time of the query, or the time that
// its answer took. `desc` gives the newest or the slowest first.
export type LogSort = "time" | "duration"
export type LogOrder = "desc" | "asc"

const LOG_SORTS: readonly LogSort[] = ["time", "duration"]
const LOG_ORDERS: readonly LogOrder[] = ["desc", "asc"]

// The counts of rows on one page that the user can pick, and the default
// (ADR-053).
export const PAGE_SIZES = [50, 100, 250] as const
export type PageSize = (typeof PAGE_SIZES)[number]
const DEFAULT_SIZE: PageSize = 100

// The result words of the result filter, as the table names its rows
// (resultOf in ../query-rows.ts). Update is not one, because the server has
// no filter by the kind of a row.
export const LOG_RESULTS = ["answered", "cached", "local", "blocked", "failed", "stale"] as const
export type LogResult = (typeof LOG_RESULTS)[number]

// The policies of the blocking filter, as the server names them: blocking
// ran, the device skips it, it was off, or the group blocks nothing.
export const LOG_POLICIES: readonly QueryPolicy[] = ["applied", "bypassed", "disabled", "group-off"]

// The names of the response codes that the code filter offers, such as
// NXDOMAIN.
export const LOG_CODES: readonly string[] = RESPONSE_CODES.map(rcodeName)

// The filters of the page. `device` is the text of `?device=`, or `null` for
// any device. The page checks it with `isAddress` of lib/address-form.ts
// before a read. `name` is the text of `?name=`, or `null` for any name, and
// the page checks it with `isLogName`. `subtree` adds the names under it.
// `type` is a name of QUERY_TYPES, `result` a word of LOG_RESULTS, `code` a
// name of LOG_CODES and `policy` one of LOG_POLICIES, or `null` for any.
// `group` is one group of clients.toml, or `null` for any. `size` is the
// count of rows on one page.
export type LogFilters = {
  range: LogRange
  device: string | null
  name: string | null
  subtree: boolean
  type: string | null
  result: LogResult | null
  code: string | null
  policy: QueryPolicy | null
  group: string | null
  sort: LogSort
  order: LogOrder
  size: PageSize
}

// The search of the query log, for its route: `?range=`, `?device=`,
// `?name=`, `?subtree=`, `?type=`, `?result=`, `?code=`, `?policy=`,
// `?group=`, `?sort=`, `?order=` and `?size=`. A key that the address does not hold, a value that the page does
// not know and an empty text stay out, so the page applies its default. The
// router keeps each value as text, so the size is text too.
export type LogSearch = {
  range?: LogRange
  device?: string
  name?: string
  subtree?: "true"
  type?: string
  result?: LogResult
  code?: string
  policy?: QueryPolicy
  group?: string
  sort?: LogSort
  order?: LogOrder
  size?: `${PageSize}`
}

export function logSearch(search: Record<string, unknown>): LogSearch {
  const kept: LogSearch = {}
  const range = LOG_RANGES.find((each) => each === search.range)
  if (range !== undefined) kept.range = range
  if (typeof search.device === "string" && search.device !== "") kept.device = search.device
  if (typeof search.name === "string" && search.name !== "") kept.name = search.name
  if (search.subtree === "true") kept.subtree = "true"
  const type = QUERY_TYPES.find((each) => each === search.type)
  if (type !== undefined) kept.type = type
  const result = LOG_RESULTS.find((each) => each === search.result)
  if (result !== undefined) kept.result = result
  const code = LOG_CODES.find((each) => each === search.code)
  if (code !== undefined) kept.code = code
  const policy = LOG_POLICIES.find((each) => each === search.policy)
  if (policy !== undefined) kept.policy = policy
  if (typeof search.group === "string" && search.group !== "") kept.group = search.group
  const sort = LOG_SORTS.find((each) => each === search.sort)
  if (sort !== undefined) kept.sort = sort
  const order = LOG_ORDERS.find((each) => each === search.order)
  if (order !== undefined) kept.order = order
  const size = PAGE_SIZES.map((each) => `${each}` as const).find((each) => each === search.size)
  if (size !== undefined) kept.size = size
  return kept
}

// The filters of the page. No range gives the last hour, no other filter
// gives any, the rows come newest first, and a page holds 100 rows. `subtree`
// holds only with a name.
export function parseFilters(search: LogSearch): LogFilters {
  const { range, device, name, subtree, type, result, code, policy, group, sort, order, size } = search
  return {
    range: range ?? "1h",
    device: device ?? null,
    name: name ?? null,
    subtree: name !== undefined && subtree === "true",
    type: type ?? null,
    result: result ?? null,
    code: code ?? null,
    policy: policy ?? null,
    group: group ?? null,
    sort: sort ?? "time",
    order: order ?? "desc",
    size: PAGE_SIZES.find((each) => `${each}` === size) ?? DEFAULT_SIZE,
  }
}

// The name that the name field applies: its text without the spaces around
// it, or null for any name when the field is empty.
export function nameOf(text: string): string | null {
  const name = text.trim()
  return name === "" ? null : name
}

// Whether the text can be the name of a name filter: letters, digits and
// signs of ASCII, with no space. The server takes only ASCII, so a name in
// other letters goes in its `xn--` form. The server checks the rest, such as
// the length of a label.
export function isLogName(text: string): boolean {
  return /^[\x21-\x7e]+$/.test(text)
}

// Whether the rows come newest first, the default. Only that order takes new
// rows into the newest page (ADR-053). Any other order only counts them.
export function newestFirst({ sort, order }: Pick<LogFilters, "sort" | "order">): boolean {
  return sort === "time" && order === "desc"
}

// The sort after a click on the head of the column `sort`. The column that
// sorts turns its order round. Another column sorts from the top: the newest
// or the slowest first.
export function nextSort(
  filters: Pick<LogFilters, "sort" | "order">,
  sort: LogSort,
): Pick<LogFilters, "sort" | "order"> {
  if (filters.sort !== sort) return { sort, order: "desc" }
  return { sort, order: filters.order === "desc" ? "asc" : "desc" }
}

// The span of a range up to `now`, for a read of the counts of the server,
// such as the top devices that the device field offers. The server counts
// whole hours, from the first bucket that starts at or after `from`. So
// `from` goes down to the start of its UTC hour, and the counts hold the
// whole range. "all" starts at 0.
export function logSpan(range: LogRange, now: number): { from: number; to: number } {
  const length = RANGE_MS[range]
  if (length === null) return { from: 0, to: now }
  return { from: floorToUtcHour(now - length), to: now }
}

// The link target of the query log with these filters. The defaults, the
// last hour, any device and any filter, newest first and 100 rows a page,
// stay out of the query string. A link that names no sort gives newest
// first.
export function logHref({
  range,
  device,
  name,
  subtree,
  type,
  result,
  code,
  policy,
  group,
  sort,
  order,
  size,
}: Pick<LogFilters, "range" | "device"> & Partial<LogFilters>) {
  const search: LogSearch = {}
  if (range !== "1h") search.range = range
  if (device !== null) search.device = device
  if (name !== undefined && name !== null) {
    search.name = name
    if (subtree === true) search.subtree = "true"
  }
  if (type !== undefined && type !== null) search.type = type
  if (result !== undefined && result !== null) search.result = result
  if (code !== undefined && code !== null) search.code = code
  if (policy !== undefined && policy !== null) search.policy = policy
  if (group !== undefined && group !== null) search.group = group
  if (sort !== undefined && sort !== "time") search.sort = sort
  if (order !== undefined && order !== "desc") search.order = order
  if (size !== undefined && size !== DEFAULT_SIZE) search.size = `${size}`
  return { to: "/queries/", search } as const
}
