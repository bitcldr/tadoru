// The end of a session for the user menu. A session lasts eight hours, so it
// can end on the next day. Then the time comes with its date, and "04:30"
// never reads as a time that already passed.
import { isSameDay } from "date-fns"

import { formatHour, formatHourOfDate } from "../format.ts"

// expiresAt is in seconds since the Unix epoch, as the server gives it. now
// is in milliseconds.
export function sessionEnd(expiresAt: number, now: number): string {
  const end = expiresAt * 1000
  return isSameDay(end, now) ? formatHour(end) : formatHourOfDate(end)
}
