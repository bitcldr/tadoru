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

// The hour of epoch milliseconds, "21:00", for the time axis of a short
// range.
export function formatHour(ms: number): string {
  return format(ms, "HH:mm")
}

// The month and the day of epoch milliseconds, "Oct 18" in English, for the
// time axis of a long range.
export function formatDay(ms: number, lang: string): string {
  return new Intl.DateTimeFormat(lang, { month: "short", day: "numeric" }).format(ms)
}

// The date and the hour of epoch milliseconds, "2026-10-18 21:00", for the
// tip of one bar of a chart.
export function formatHourOfDate(ms: number): string {
  return format(ms, "yyyy-MM-dd HH:mm")
}
