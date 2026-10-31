// Clearing names or devices from the rows of the query log (POST
// /api/queries/redact). The server calls the device column `client`.
import type { Problem } from "../../lib/api/problem.ts"
import type { Cleared, ClearColumn } from "../../lib/api/queries.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The keys of the menu item, the question, its description, the purge box
// and the button, for one column.
export type ClearWords = { item: string; question: string; description: string; purge: string; button: string }

const WORD: Readonly<Record<ClearColumn, string>> = { name: "names", client: "devices" }

export function clearWords(column: ClearColumn): ClearWords {
  const word = WORD[column]
  return {
    item: `queries.clear.${word}`,
    question: `queries.clear.${word}Question`,
    description: `queries.clear.${word}Description`,
    purge: `queries.clear.${word}Purge`,
    button: `queries.clear.${word}Button`,
  }
}

// The toast after a clear: how many rows changed, and a second line when
// rows that the server wrote during the clear still hold the value.
export function clearedPhrases(cleared: Cleared): { message: Phrase; still: Phrase | null } {
  const word = cleared.column === "client" ? "devices" : "names"
  return {
    message: { key: `queries.clear.${word}Done`, values: { count: cleared.rows } },
    still:
      cleared.still_carried > 0
        ? { key: `queries.clear.${word}Still`, values: { count: cleared.still_carried } }
        : null,
  }
}

// The server gave up the wait after 20 seconds, and the clear goes on.
export const STILL_CLEARING_TYPE = "/problems/still-clearing"

export function isStillClearing(problem: Problem): boolean {
  return problem.type === STILL_CLEARING_TYPE
}

// After a clear, the rows on the page are old, so the page reads them again.
// After a failure of the server or of the network, the rows can differ too.
// A refusal (4xx) changed nothing. While the clear goes on, a read now gives
// the old rows, and the poll never reads them again, so the page waits for
// the user.
export function readsAgain(problem: Problem | null): boolean {
  if (problem === null) return true
  if (isStillClearing(problem)) return false
  return problem.status < 400 || problem.status >= 500
}
