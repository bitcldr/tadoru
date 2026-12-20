// The address of the Server log page: `?level=`, `?range=`, `?size=`, `?text=` and `?source=`.
// The rules are in the
// core, beside those of the query log, because the range control of the core
// links to each range.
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

// The counts of lines on one page that the user can pick. The server
// gives 200 by default.
export const SERVER_LOG_SIZES = [100, 200, 500] as const
export type ServerLogSize = (typeof SERVER_LOG_SIZES)[number]

const DEFAULT_LEVEL: ServerLogLevel = "info"
const DEFAULT_RANGE: ServerLogRange = "all"
const DEFAULT_SIZE: ServerLogSize = 200

// `text` and `source` are absent where the page filters by neither. An empty value is no filter
// on the server either, so the page never keeps one.
export type ServerLogFilters = {
  level: ServerLogLevel
  range: ServerLogRange
  size: ServerLogSize
  text?: string
  source?: string
}

// The search of the page, for its route. A key that the address does not
// hold, and a value that the page does not know, stay out, so the page
// applies its default. The router keeps each value as text, so the size is
// text too.
export type ServerLogSearch = {
  level?: ServerLogLevel
  range?: ServerLogRange
  size?: `${ServerLogSize}`
  text?: string
  source?: string
}

export function serverLogSearch(search: Record<string, unknown>): ServerLogSearch {
  const level = SERVER_LOG_LEVELS.find((each) => each === search.level)
  const range = SERVER_LOG_RANGES.find((each) => each === search.range)
  const size = SERVER_LOG_SIZES.map((each) => `${each}` as const).find((each) => each === search.size)
  const text = filterText(search.text)
  const source = filterText(search.source)
  return {
    ...(level === undefined ? {} : { level }),
    ...(range === undefined ? {} : { range }),
    ...(size === undefined ? {} : { size }),
    ...(text === null ? {} : { text }),
    ...(source === null ? {} : { source }),
  }
}

// A text filter of the address: any text but the empty one, as it is. The server matches the
// text as given, so the page keeps its spaces.
function filterText(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null
}

// The source as the field gives it. A target of the log holds no space, so the spaces around
// the source go. The text of a line can hold spaces, so the text stays as typed. An empty value
// is no filter.
export function filterInputs(text: string, source: string): { text?: string; source?: string } {
  const kept = source.trim()
  return { ...(text === "" ? {} : { text }), ...(kept === "" ? {} : { source: kept }) }
}

// The filters of the page: Info, Everything and 200 lines a page by default, with no text and no
// source.
export function parseServerLog({ level, range, size, text, source }: ServerLogSearch): ServerLogFilters {
  return {
    level: level ?? DEFAULT_LEVEL,
    range: range ?? DEFAULT_RANGE,
    size: SERVER_LOG_SIZES.find((each) => `${each}` === size) ?? DEFAULT_SIZE,
    ...(text === undefined ? {} : { text }),
    ...(source === undefined ? {} : { source }),
  }
}

// Which of the text and the source the page filters by.
export function textFilters({ text, source }: ServerLogFilters): { text: boolean; source: boolean } {
  return { text: text !== undefined && text !== "", source: source !== undefined && source !== "" }
}

// True where the page filters by a text or a source.
export function filtersText(filters: ServerLogFilters): boolean {
  const { text, source } = textFilters(filters)
  return text || source
}

// The link target of the page with these filters. The defaults stay out of
// the query string.
export function serverLogHref({ level, range, size, text, source }: ServerLogFilters) {
  const search: ServerLogSearch = {}
  if (level !== DEFAULT_LEVEL) search.level = level
  if (range !== DEFAULT_RANGE) search.range = range
  if (size !== DEFAULT_SIZE) search.size = `${size}`
  if (text !== undefined && text !== "") search.text = text
  if (source !== undefined && source !== "") search.source = source
  return { to: "/logs/", search } as const
}
