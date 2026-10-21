// The hour and the day in epoch milliseconds, and the start of a UTC hour.
// Each `hour` of the server is the start of a UTC hour in epoch
// milliseconds, so the console floors in epoch milliseconds too. The local
// `startOfHour` of date-fns is not used: in a zone such as UTC+5:30, it misses
// every bucket.

export const SECOND_MS = 1000

export const MINUTE_MS = 60_000

export const HOUR_MS = 3_600_000

export const DAY_MS = 24 * HOUR_MS

// The start of the UTC hour that holds `ms`.
export function floorToUtcHour(ms: number): number {
  return Math.floor(ms / HOUR_MS) * HOUR_MS
}

const HOUR_MINUTES = 60

// A span of time in the unit that its words use: whole hours give hours, and
// another span gives minutes. A part of a minute rounds up.
export function hoursOrMinutes(minutes: number): { unit: "hours" | "minutes"; count: number } {
  if (minutes % HOUR_MINUTES === 0) return { unit: "hours", count: minutes / HOUR_MINUTES }
  return { unit: "minutes", count: Math.ceil(minutes) }
}
