// The address of the Server log page: `?level=`, `?range=` and `?size=`
// (docs/07-parity/05-server-log.md, "The address"). The rules are in the
// core, beside those of the query log, because the range control of the core
// links to each range (ADR-048).
import type { LogLevel } from "../api/logs.ts"

export type ServerLogLevel = LogLevel
export type ServerLogRange = "15m" | "1h" | "24h" | "all"

// The levels from the most serious to the quietest, as the choice box lists them.
export const SERVER_LOG_LEVELS: readonly ServerLogLevel[] = ["error", "warn", "info", "debug", "trace"]

export const SERVER_LOG_RANGES: readonly ServerLogRange[] = ["15m", "1h", "24h", "all"]

// The length of each range in milliseconds. "all" has no start.
export const SERVER_LOG_RANGE_MS: Readonly<Record<ServerLogRange, number | null>> = {
  "15m": 15 * 60_000,
  "1h": 3_600_000,
  "24h": 86_400_000,
  all: null,
}

// The counts of lines on one page that the user can pick (ADR-073.1). The
// server gives 200 by default.
export const SERVER_LOG_SIZES = [100, 200, 500] as const
export type ServerLogSize = (typeof SERVER_LOG_SIZES)[number]

const DEFAULT_LEVEL: ServerLogLevel = "info"
const DEFAULT_RANGE: ServerLogRange = "all"
const DEFAULT_SIZE: ServerLogSize = 200

export type ServerLogFilters = { level: ServerLogLevel; range: ServerLogRange; size: ServerLogSize }

// The search of the page, for its route. A key that the address does not
// hold, and a value that the page does not know, stay out, so the page
// applies its default. The router keeps each value as text, so the size is
// text too.
export type ServerLogSearch = {
  level?: ServerLogLevel
  range?: ServerLogRange
  size?: `${ServerLogSize}`
}

export function serverLogSearch(search: Record<string, unknown>): ServerLogSearch {
  const level = SERVER_LOG_LEVELS.find((each) => each === search.level)
  const range = SERVER_LOG_RANGES.find((each) => each === search.range)
  const size = SERVER_LOG_SIZES.map((each) => `${each}` as const).find((each) => each === search.size)
  return {
    ...(level === undefined ? {} : { level }),
    ...(range === undefined ? {} : { range }),
    ...(size === undefined ? {} : { size }),
  }
}

// The filters of the page: Info, Everything and 200 lines a page by default.
export function parseServerLog({ level, range, size }: ServerLogSearch): ServerLogFilters {
  return {
    level: level ?? DEFAULT_LEVEL,
    range: range ?? DEFAULT_RANGE,
    size: SERVER_LOG_SIZES.find((each) => `${each}` === size) ?? DEFAULT_SIZE,
  }
}

// The link target of the page with these filters. The defaults stay out of
// the query string.
export function serverLogHref({ level, range, size }: ServerLogFilters) {
  const search: ServerLogSearch = {}
  if (level !== DEFAULT_LEVEL) search.level = level
  if (range !== DEFAULT_RANGE) search.range = range
  if (size !== DEFAULT_SIZE) search.size = `${size}`
  return { to: "/logs/", search } as const
}
