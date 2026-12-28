import { format } from "date-fns"

// Number and time forms for the screen. Each number helper takes the language
// of the console, so the forms follow `Intl`. For English, that is "48,210"
// and "18.0%".

export function formatCount(n: number, lang: string): string {
  return new Intl.NumberFormat(lang).format(n)
}

// The share of `part` in `whole`, with one decimal. A whole of 0 has no share,
// and gives "0%".
export function formatShare(part: number, whole: number, lang: string): string {
  if (whole === 0) {
    return new Intl.NumberFormat(lang, { style: "percent" }).format(0)
  }
  return new Intl.NumberFormat(lang, {
    style: "percent",
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  }).format(part / whole)
}

// From the smallest unit to the largest.
const BYTE_UNITS = [
  { unit: "kilobyte", size: 1e3 },
  { unit: "megabyte", size: 1e6 },
  { unit: "gigabyte", size: 1e9 },
] as const

// A size in bytes, in kB, MB or GB with one decimal at most: "3.2 MB". A size
// below 1 MB is in kB, so a small size gives "0 kB" and never a long count of
// bytes. The unit is the smallest one in which the value, rounded to one
// decimal, stays below 1,000. So 999,950 bytes gives "1 MB" and not
// "1,000 kB". GB, the last unit, takes any size.
export function formatBytes(bytes: number, lang: string): string {
  const { unit, size } = BYTE_UNITS.find((each) => Math.round((bytes / each.size) * 10) < 10_000) ?? BYTE_UNITS[2]
  return new Intl.NumberFormat(lang, { style: "unit", unit, maximumFractionDigits: 1 }).format(bytes / size)
}

// A time in microseconds: "0.1 ms" below 1 ms, "14 ms" below 1 second, and
// "1.2 s" from 1 second. The choice follows the rounded value, so 999.6 ms
// gives "1.0 s" and not "1,000 ms". A time that rounds to 0.0 ms, 0 included,
// gives "<0.1 ms", because "0.0 ms" says that the answer took no time.
export function formatDuration(microseconds: number, lang: string): string {
  const { value, unit } = durationParts(microseconds, lang)
  return `${value} ${unit}`
}

// The number and the unit of formatDuration apart, so a card can draw the
// unit smaller than the number.
export function durationParts(microseconds: number, lang: string): { value: string; unit: "ms" | "s" } {
  const oneDecimal = new Intl.NumberFormat(lang, { minimumFractionDigits: 1, maximumFractionDigits: 1 })
  const ms = microseconds / 1000
  if (Math.round(ms * 10) < 1) {
    return { value: `<${oneDecimal.format(0.1)}`, unit: "ms" }
  }
  if (Math.round(ms * 10) < 10) {
    return { value: oneDecimal.format(ms), unit: "ms" }
  }
  if (Math.round(ms) < 1000) {
    return { value: new Intl.NumberFormat(lang, { maximumFractionDigits: 0 }).format(ms), unit: "ms" }
  }
  return { value: oneDecimal.format(ms / 1000), unit: "s" }
}

// The time of day of epoch milliseconds, in the zone of the browser.
export function formatClock(ms: number): string {
  return format(ms, "HH:mm:ss")
}

// The date and the time of day of epoch milliseconds, in the zone of the
// browser.
export function formatDateTime(ms: number): string {
  return format(ms, "yyyy-MM-dd HH:mm:ss")
}

// The hour and the minute of epoch milliseconds, "21:00", for the time axis
// of a short range.
export function formatHour(ms: number): string {
  return format(ms, "HH:mm")
}

// The month and the day of epoch milliseconds, "Oct 18" in English, for the
// time axis of a long range.
export function formatDay(ms: number, lang: string): string {
  return new Intl.DateTimeFormat(lang, { month: "short", day: "numeric" }).format(ms)
}

// The date, the hour and the minute of epoch milliseconds,
// "2026-10-18 21:00", for the tip of one bar of a chart.
export function formatHourOfDate(ms: number): string {
  return format(ms, "yyyy-MM-dd HH:mm")
}

// The month, the day and the time of day of epoch milliseconds,
// "10-18 21:40:12", for a list of rows of more than one day.
export function formatDayClock(ms: number): string {
  return format(ms, "MM-dd HH:mm:ss")
}

export type SpanUnit = "day" | "hour" | "minute" | "second"

// From the largest unit to the smallest, with the count of seconds in one.
const SPAN_UNITS = [
  { unit: "day", seconds: 24 * 60 * 60 },
  { unit: "hour", seconds: 60 * 60 },
  { unit: "minute", seconds: 60 },
  { unit: "second", seconds: 1 },
] as const satisfies readonly { unit: SpanUnit; seconds: number }[]

// A time in seconds, such as the time left of a cache entry, in its two
// largest units: 86,200 seconds gives 23 hours and 56 minutes. The second
// part is the next smaller unit, and a second part of 0 is left out, so
// 3,605 seconds gives 1 hour. Each part rounds down, so the time never says
// more than is left. A time under one second, or below 0, gives 0 seconds.
// The page gives the words of each unit.
export function spanParts(seconds: number): { unit: SpanUnit; count: number }[] {
  const whole = Math.max(0, Math.floor(seconds))
  const first = SPAN_UNITS.findIndex((each) => whole >= each.seconds)
  if (first < 0) return [{ unit: "second", count: 0 }]
  const big = SPAN_UNITS[first] ?? SPAN_UNITS[3]
  const parts = [{ unit: big.unit, count: Math.floor(whole / big.seconds) }]
  const small = SPAN_UNITS[first + 1]
  if (small) {
    const count = Math.floor((whole % big.seconds) / small.seconds)
    if (count > 0) parts.push({ unit: small.unit, count })
  }
  return parts
}

// From the smallest unit to the largest, with the count of seconds in one.
const AGO_UNITS = [
  { unit: "second", seconds: 1, below: 60 },
  { unit: "minute", seconds: 60, below: 60 * 60 },
  { unit: "hour", seconds: 60 * 60, below: 24 * 60 * 60 },
  { unit: "day", seconds: 24 * 60 * 60, below: Infinity },
] as const

// How long ago epoch milliseconds `ms` were, as `Intl` words it: "now",
// "12 seconds ago", "2 minutes ago", "1 day ago". The unit is the largest
// that the time fills once. Days are always a number, because "yesterday"
// would be false for a time 25 hours ago at one in the morning. A time after
// `now`, from a clock of the server that runs ahead of the browser, gives
// "now".
export function formatAgo(ms: number, now: number, lang: string): string {
  const seconds = Math.max(0, Math.floor((now - ms) / 1000))
  const { unit, seconds: size } = AGO_UNITS.find((each) => seconds < each.below) ?? AGO_UNITS[3]
  const numeric = unit === "day" ? "always" : "auto"
  return new Intl.RelativeTimeFormat(lang, { numeric }).format(-Math.floor(seconds / size), unit)
}

const DAY_MS = 24 * 60 * 60 * 1000

// How long ago epoch milliseconds `ms` were, for a time that can be years old: "12 days ago", then "8 months
// ago" from two months on, then "3 years ago" from two years on. The count rounds down, so an age never says
// more than it is. A month is the 12th part of a year here.
export function formatAge(ms: number, now: number, lang: string): string {
  const days = Math.floor((now - ms) / DAY_MS)
  const months = Math.floor(days / (365.25 / 12))
  if (months < 2) return formatAgo(ms, now, lang)
  const age = new Intl.RelativeTimeFormat(lang, { numeric: "always" })
  return months < 24 ? age.format(-months, "month") : age.format(-Math.floor(months / 12), "year")
}
