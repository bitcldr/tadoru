// The pages of the history of the Accounts page. The first page holds the
// newest changes, and "Load older changes" adds the page below the smallest
// `seq` loaded. The rules are those of the History page, in
// lib/older-pages.ts. The design is in docs/04-server/05-accounts.md.
import type { AccountChangeRow, AccountHistoryPage } from "../../lib/api/accounts.ts"
import type { Result } from "../../lib/api/client.ts"
import { afterOlderPage, type Loaded, loadedPages, type Older, smallest } from "../../lib/older-pages.ts"

// The most changes that the page asks for at a time. It is the default of
// the server too.
export const HISTORY_PAGE = 200

// The first page asks for the newest changes.
export const FIRST_HISTORY_PAGE: AccountHistoryPage = { limit: HISTORY_PAGE }

const number = (change: AccountChangeRow) => change.seq

// True when the rows carry `seq`. An older server sends no `seq`, and gives
// the newest 200 changes with no pages.
export function pagesHistory(changes: readonly AccountChangeRow[]): boolean {
  return changes.some((change) => typeof (change.seq as unknown) === "number")
}

// The changes of the first page, with the older pages when they belong to
// it. A server with no `seq` gets no "Load older changes".
export function loadedChanges(
  first: readonly AccountChangeRow[],
  older: Older<AccountChangeRow> | null,
): Loaded<AccountChangeRow> {
  return loadedPages(first, older, pagesHistory(first))
}

// The page below the changes loaded: the changes with a smaller `seq` than
// the smallest one loaded. With no changes, there is no page below.
export function olderChangesPage(changes: readonly AccountChangeRow[]): AccountHistoryPage | null {
  const before = smallest(changes, number)
  return before === null ? null : { before, limit: HISTORY_PAGE }
}

// Adds the changes of an older page under the changes loaded
// (afterOlderPage).
export function afterOlderChanges(
  first: readonly AccountChangeRow[],
  before: Loaded<AccountChangeRow>,
  result: Result<AccountChangeRow[]>,
): Older<AccountChangeRow> {
  return afterOlderPage(first, before, result, number)
}
