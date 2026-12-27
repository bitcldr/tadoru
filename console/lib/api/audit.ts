// GET /api/audit and GET /api/audit/{ledger}/{row}: who did what, when, from where and how it ended.
// Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { audit, entry } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type AuditRow = Gen.AuditRow
export type AuditLedger = Gen.AuditLedger
export type AuditOutcome = Gen.AuditOutcome
// One row with the values that its change had before and after.
export type AuditEntry = Gen.AuditEntry
// The values that the audit kept of one change of the configuration.
export type KeptChanges = Gen.KeptChanges
export type KeptPath = Gen.KeptPath
export type KeptSetting = Gen.KeptSetting

// One page: `before` is the `next` of the page before, with the same filters.
export type AuditAsk = NonNullable<Gen.AuditData["query"]>
export type AuditList = Gen.AuditList

export function readAudit(ask: AuditAsk, signal?: AbortSignal, send?: typeof fetch): Promise<Result<AuditList>> {
  return call(audit({ query: ask, signal, fetch: send }))
}

export function readAuditEntry(
  ledger: AuditLedger,
  row: string,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<AuditEntry>> {
  return call(entry({ path: { ledger, row }, signal, fetch: send }))
}
