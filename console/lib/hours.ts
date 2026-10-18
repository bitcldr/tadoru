// The hour and the day in epoch milliseconds, and the start of a UTC hour.
// Each `hour` of the server is the start of a UTC hour in epoch
// milliseconds, so the console floors in epoch milliseconds too. The local
// `startOfHour` of date-fns is not used: in a zone such as UTC+5:30, it misses
// every bucket.

export const HOUR_MS = 3_600_000

export const DAY_MS = 24 * HOUR_MS

// The start of the UTC hour that holds `ms`.
export function floorToUtcHour(ms: number): number {
  return Math.floor(ms / HOUR_MS) * HOUR_MS
}
