// The one more read after a 429 of a route that runs one task at a time. The
// cache page and the search of the lists use it.
import type { Problem } from "./api/problem.ts"

// The server refuses a second browse, flush or search while one runs, with a
// 429.
export function isBusy(problem: Problem): boolean {
  return problem.status === 429
}

// How long a page waits after the first 429 of a read.
const BUSY_RETRY_MS = 1000

// A read that the page stopped still runs on the server, so the next read can
// get a 429. After the first 429 of a read, the page waits BUSY_RETRY_MS and
// reads once more. A second 429 shows.
export function busyRetryMs(problem: Problem, tries: number): number | null {
  return isBusy(problem) && tries === 0 ? BUSY_RETRY_MS : null
}
