// A row of the audit for the tests, and `t` with the English words for a test that runs in Node.
import type { AuditRow } from "../../../lib/api/audit.ts"
import type { Translate } from "../../../lib/feedback/problem-message.ts"
import { english } from "../../helpers.ts"

export function auditRow(parts: Partial<AuditRow>): AuditRow {
  return {
    ledger: "acts",
    row: "7",
    at: Date.UTC(2026, 10, 20, 12) / 1000,
    action: "cache-flush",
    actor: "a1",
    actor_name: "ada",
    how: "session",
    outcome: "done",
    ...parts,
  }
}

export const enT = ((key: string, values: Record<string, unknown> = {}) => {
  const one = values.count === 1 ? english(`${key}_one`) : undefined
  const text = one ?? english(key)
  if (typeof text !== "string") throw new Error(`${key} has no text`)
  return text.replaceAll(/\{\{(\w+)(?:, number)?\}\}/g, (_, name: string) => String(values[name]))
}) as unknown as Translate
