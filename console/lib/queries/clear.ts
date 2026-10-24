// Clearing names or devices from the rows of the query log (POST
// /api/queries/redact). The server calls the device column `client`.
import type { Problem } from "../api/problem.ts"
import type { Cleared, ClearColumn } from "../api/queries.ts"
import type { Phrase } from "../phrase.ts"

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

// After a clear, the rows on the page are old, so the page reads them again.
// After a failure of the server or of the network, the rows can differ too:
// a 503 of type `still-clearing` says that the clear goes on. A refusal
// (4xx) changed nothing.
export function readsAgain(problem: Problem | null): boolean {
  return problem === null || problem.status < 400 || problem.status >= 500
}
