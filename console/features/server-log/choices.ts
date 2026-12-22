// The filters of the server log that are on, as the page lists them over the lines. The page calls
// `t`, so this file gives keys of common.json and no English.
import type { Phrase } from "../../lib/phrase.ts"
import { parseServerLog, type ServerLogFilters } from "../../lib/polling/server-log-filters.ts"

const { level: DEFAULT_LEVEL } = parseServerLog({})

// A filter that is on: the key of its name, its value, a text or words of the console, and the
// filters of the page without it.
export type ActiveFilter = {
  key: "level" | "source"
  label: string
  value: string | Phrase
  without: ServerLogFilters
}

// The filters that are on, in the order of the columns. The text is not one, because its field shows
// it, and the range has its own buttons.
export function activeFilters(filters: ServerLogFilters): ActiveFilter[] {
  const { source, ...rest } = filters
  const on: ActiveFilter[] = []
  if (filters.level !== DEFAULT_LEVEL)
    on.push({
      key: "level",
      label: "serverLog.level.label",
      value: { key: `serverLog.gives.${filters.level}`, values: {} },
      without: { ...filters, level: DEFAULT_LEVEL },
    })
  if (source !== undefined && source !== "")
    on.push({ key: "source", label: "serverLog.source", value: source, without: rest })
  return on
}

// The filters of the page with none on. The time range and the size stay.
export function withoutFilters({ range, size }: ServerLogFilters): ServerLogFilters {
  return { level: DEFAULT_LEVEL, range, size }
}

export function anyFilter(filters: ServerLogFilters): boolean {
  return (filters.text !== undefined && filters.text !== "") || activeFilters(filters).length > 0
}
