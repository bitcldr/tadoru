// The pages of the history of the Accounts page. The first page holds the
// newest changes, and "Load older changes" adds the page below the smallest
// `seq` loaded. The rules are those of the list of the revisions, in
// lib/older-pages.ts.
import type { AccountChangeRow, AccountHistoryPage } from "../../lib/api/accounts.ts"

// The most changes that the page asks for at a time. It is the default of
// the server too.
export const HISTORY_PAGE = 200

// The first page asks for the newest changes.
export const FIRST_HISTORY_PAGE: AccountHistoryPage = { limit: HISTORY_PAGE }

// True when the rows carry `seq`. An older server sends no `seq`, and gives
// the newest 200 changes with no pages.
export function pagesHistory(changes: readonly AccountChangeRow[]): boolean {
  return changes.some((change) => typeof (change.seq as unknown) === "number")
}
