// The reads of the list of everything, on the cache of queries. Each page is a query under
// ["audit", "page", { ...filters, before, from }]. Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { readAccounts } from "../../lib/api/accounts.ts"
import { type AuditAsk, type AuditRow, readAudit, readAuditEntry } from "../../lib/api/audit.ts"
import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { AUDIT_RANGE_MS, type AuditFilters } from "../../lib/audit-filters.ts"
import { SECOND_MS } from "../../lib/hours.ts"

// Where a page starts: the cursor of the server, with the start of the range that the first page of the
// walk had. The cursor holds the filters, so a page with another start is refused.
export type Cursor = { before: string; from: number | null }

// One page of the list. `older` is the place of the next page, or null at the end of the audit. A page
// with no row can still have one.
export type AuditPage = { rows: AuditRow[]; older: Cursor | null }

// The server looks through a bounded count of rows for one request. A page with no row goes on from its
// cursor this many times, then it shows with its `older`.
export const MOST_ASKS = 5

function askOf(filters: AuditFilters, before: string | undefined, from: number | null): AuditAsk {
  const { ledger, action, who, object, machines, size } = filters
  return {
    limit: size,
    ...(before === undefined ? {} : { before }),
    ...(from === null ? {} : { from }),
    ...(ledger === null ? {} : { ledger }),
    ...(action === null ? {} : { action }),
    ...(who === null ? {} : { actor: who }),
    ...(object === null ? {} : { object }),
    ...(machines ? { machines: true } : {}),
  }
}

export function pageKey(filters: AuditFilters, cursor: Cursor | null) {
  return keys.auditPage({ ...filters, before: cursor?.before ?? null, from: cursor?.from ?? null })
}

// The query of one page. The page changes with "Read again" alone, so no other read moves its rows.
export function pageQuery(filters: AuditFilters, cursor: Cursor | null, send?: typeof fetch) {
  return {
    queryKey: pageKey(filters, cursor),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<AuditPage> => {
      const length = AUDIT_RANGE_MS[filters.range]
      const start = length === null ? null : Math.floor((Date.now() - length) / SECOND_MS)
      const from = cursor === null ? start : cursor.from
      let before = cursor?.before
      for (let asks = 1; ; asks++) {
        const { rows, next } = unwrap(await readAudit(askOf(filters, before, from), signal, send))
        if (rows.length > 0 || next === undefined || asks === MOST_ASKS) {
          return { rows, older: next === undefined ? null : { before: next, from } }
        }
        before = next
      }
    },
    staleTime: Infinity,
  }
}

const LOST_CURSORS: ReadonlySet<string> = new Set(["/problems/cursor-old", "/problems/cursor-other"])

// Whether the server cannot go on from the cursor: it started again, or the rights of the account changed.
export function lostCursor(problem: Problem | null | undefined): boolean {
  return problem !== null && problem !== undefined && problem.status === 400 && LOST_CURSORS.has(problem.type)
}

// Whether the server says that the account can no longer read the audit, or that its session ended.
export function refused(problem: Problem | null | undefined): boolean {
  return problem?.status === 401 || problem?.status === 403
}

// One row in full, with the values of its change.
export function entryQuery({ ledger, row }: Pick<AuditRow, "ledger" | "row">, send?: typeof fetch) {
  return {
    queryKey: keys.auditEntry(ledger, row),
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAuditEntry(ledger, row, signal, send)),
  }
}

// The accounts, for the name of one that a row gives by its identifier alone.
export function namesQuery(send?: typeof fetch) {
  return {
    queryKey: keys.accounts,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readAccounts(signal, send)),
  }
}
