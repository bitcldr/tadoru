// The filters of the audit that are on, and the choices of its two boxes. The component calls `t`.
import type { AuditLedger, AuditRow } from "../../lib/api/audit.ts"
import { AUDIT_LEDGERS, type AuditFilters } from "../../lib/audit-filters.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { ACTIONS, actionWords, isShared, type Names } from "./rows.ts"

// The ledgers that an administrator alone reads.
const OF_ADMINS: ReadonlySet<AuditLedger> = new Set(["accounts", "sessions"])

export function ledgersFor(admin: boolean): readonly AuditLedger[] {
  return admin ? AUDIT_LEDGERS : AUDIT_LEDGERS.filter((ledger) => !OF_ADMINS.has(ledger))
}

// Whether the filters ask for a ledger that the account cannot read. The server refuses such a request.
export function closedTo(admin: boolean, { ledger }: AuditFilters): boolean {
  return ledger !== null && !ledgersFor(admin).includes(ledger)
}

// The actions of the box: those of the ledger that is on, or of each one that the account can read. A word
// that two ledgers have stands in the box once.
export function actionsFor(admin: boolean, ledger: AuditLedger | null): readonly string[] {
  return ledger === null ? [...new Set(ledgersFor(admin).flatMap((each) => ACTIONS[each]))] : ACTIONS[ledger]
}

// The filters with another ledger. An action of a ledger that is no longer on would leave no row.
export function withLedger(filters: AuditFilters, ledger: AuditLedger | null): AuditFilters {
  const { action } = filters
  const stays = action === null || ledger === null || ACTIONS[ledger].includes(action)
  return { ...filters, ledger, action: stays ? action : null }
}

// The filters for what the row was done to. The same text can name another thing in another ledger, so its
// ledger goes with it, and so does the action for a word that several actions share.
export function withObjectOf(filters: AuditFilters, { ledger, action, object }: AuditRow): AuditFilters {
  const shared = isShared({ action, object })
  return { ...withLedger(filters, ledger), object: object ?? null, ...(shared ? { action } : {}) }
}

// A filter that is on, with the filters of the page without it. The name of who did it is not one, because
// its field shows it, and neither is the button of the machines, which stays pressed.
export type ActiveFilter = { key: "ledger" | "action" | "object"; text: string; without: AuditFilters }

export function activeFilters(filters: AuditFilters, names: Names, t: Translate): ActiveFilter[] {
  const { ledger, action, object } = filters
  const on: ActiveFilter[] = []
  const add = (key: ActiveFilter["key"], name: string, value: string) =>
    on.push({ key, text: t("audit.filter.on", { name, value }), without: { ...filters, [key]: null } })
  if (ledger !== null) add("ledger", t("audit.filter.ledger"), t(`audit.ledger.${ledger}`))
  if (action !== null) add("action", t("audit.filter.action"), actionWords(action, t, ledger))
  if (object !== null) add("object", t("audit.column.on"), names.get(object) ?? object)
  return on
}

// The filters with none on. The time range and the size stay.
export function withoutFilters({ range, size }: AuditFilters): AuditFilters {
  return { range, size, ledger: null, action: null, who: null, object: null, machines: false }
}

// Whether a filter leaves rows out. The machines only add rows.
export function anyFilter({ ledger, action, who, object }: AuditFilters): boolean {
  return ledger !== null || action !== null || who !== null || object !== null
}
