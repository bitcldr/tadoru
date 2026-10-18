import { format } from "date-fns"

// Number and time forms for the screen. Each number helper takes the language
// of the console, so the forms follow `Intl`. For English, that is "48,210"
// and "18.0%" (see docs/02-monitor/02-overview.md).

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
// gives "1.0 s" and not "1,000 ms".
export function formatDuration(microseconds: number, lang: string): string {
  const oneDecimal = new Intl.NumberFormat(lang, { minimumFractionDigits: 1, maximumFractionDigits: 1 })
  const ms = microseconds / 1000
  if (Math.round(ms * 10) < 10) {
    return `${oneDecimal.format(ms)} ms`
  }
  if (Math.round(ms) < 1000) {
    return `${new Intl.NumberFormat(lang, { maximumFractionDigits: 0 }).format(ms)} ms`
  }
  return `${oneDecimal.format(ms / 1000)} s`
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
