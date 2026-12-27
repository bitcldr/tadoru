// The tabs of the Audit page, and the tab that its address opens.

export type AuditTabId = "everything" | "revisions"

export const AUDIT_TABS: readonly { id: AuditTabId; label: string }[] = [
  { id: "everything", label: "audit.tab.everything" },
  { id: "revisions", label: "audit.tab.revisions" },
]

// The tab of ?tab=. No parameter, and an id that no tab has, give the first tab.
export function auditTab(value: string | null): AuditTabId {
  return AUDIT_TABS.find((tab) => tab.id === value)?.id ?? "everything"
}
