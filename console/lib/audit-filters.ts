// The address of the Audit page: `?tab=`, the filters of the list of everything, and `?revision=` of the
// tab "Revisions". The rules are in the core, because the range control of the core links to each range.
import type { AuditLedger } from "./api/audit.ts"
import { DAY_MS } from "./hours.ts"
import { textKeys } from "./nav-target.ts"

export type AuditRange = "24h" | "7d" | "30d" | "all"

export const AUDIT_RANGES: readonly AuditRange[] = ["24h", "7d", "30d", "all"]

// The length of each range in milliseconds. "all" has no start.
export const AUDIT_RANGE_MS: Readonly<Record<AuditRange, number | null>> = {
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  "30d": 30 * DAY_MS,
  all: null,
}

// The ledgers of the server, in the order of the choice box.
export const AUDIT_LEDGERS: readonly AuditLedger[] = ["configuration", "accounts", "sessions", "acts", "overrides"]

// The counts of rows on one page that the user can pick.
export const AUDIT_SIZES = [50, 100, 200] as const
export type AuditSize = (typeof AUDIT_SIZES)[number]

const DEFAULT_SIZE: AuditSize = 100

// The filters of the list. `who`, `action` and `object` are whole texts, because the server compares each
// one as a whole. null is no filter. `machines` adds the changes of records that the server made for a
// machine or for itself.
export type AuditFilters = {
  range: AuditRange
  ledger: AuditLedger | null
  action: string | null
  who: string | null
  object: string | null
  machines: boolean
  size: AuditSize
}

export type AuditSearch = {
  tab?: string
  revision?: string
  range?: AuditRange
  ledger?: AuditLedger
  action?: string
  who?: string
  object?: string
  machines?: "true"
  size?: `${AuditSize}`
}

// The search of the page, for its route. A key that the address does not hold, a value that the page does
// not know and an empty text stay out.
export function auditSearch(search: Record<string, unknown>): AuditSearch {
  const range = AUDIT_RANGES.find((each) => each === search.range)
  const ledger = AUDIT_LEDGERS.find((each) => each === search.ledger)
  const size = AUDIT_SIZES.map((each) => `${each}` as const).find((each) => each === search.size)
  const { action, who: name, object, ...view } = textKeys(search, ["tab", "revision", "action", "who", "object"])
  // No name starts or ends with a space, and the field of the page sends none.
  const who = name?.trim()
  return {
    ...view,
    ...(range === undefined ? {} : { range }),
    ...(ledger === undefined ? {} : { ledger }),
    ...(action ? { action } : {}),
    ...(who ? { who } : {}),
    ...(object ? { object } : {}),
    ...(search.machines === "true" ? { machines: "true" } : {}),
    ...(size === undefined ? {} : { size }),
  }
}

export function parseAudit(search: AuditSearch): AuditFilters {
  return {
    range: search.range ?? "all",
    ledger: search.ledger ?? null,
    action: search.action ?? null,
    who: search.who ?? null,
    object: search.object ?? null,
    machines: search.machines === "true",
    size: AUDIT_SIZES.find((each) => `${each}` === search.size) ?? DEFAULT_SIZE,
  }
}

// The link target of the list with these filters. The defaults stay out of the query string.
export function auditHref({ range, ledger, action, who, object, machines, size }: AuditFilters) {
  const search: AuditSearch = {}
  if (range !== "all") search.range = range
  if (ledger !== null) search.ledger = ledger
  if (action !== null) search.action = action
  if (who !== null) search.who = who
  if (object !== null) search.object = object
  if (machines) search.machines = "true"
  if (size !== DEFAULT_SIZE) search.size = `${size}`
  return { to: "/settings/audit/", search } as const
}

// The redirect of the old address of the revisions, /settings/history/, with its marked revision. It takes
// the place of the old address, so Back does not return to it.
export function oldHistoryRedirect({ revision }: { revision?: string }) {
  const search: AuditSearch = { tab: "revisions", ...(revision === undefined ? {} : { revision }) }
  return { to: "/settings/audit/", search, replace: true } as const
}
