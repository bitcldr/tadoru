import { useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { PanelSection, ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import type { MemberChange, ZoneRow } from "@/lib/api/zones"
import { withoutFinalDot } from "@/lib/record-line"
import { canWrite } from "@/lib/session/store"
import { AddMemberDrawer } from "@/features/zones/catalog/add-member-drawer"
import {
  leaveBody,
  type LeaveStep,
  memberRows,
  type MemberStep,
  leaveStep,
  memberStep,
} from "@/features/zones/catalog/catalog"
import { MembersTable } from "@/features/zones/catalog/members-table"
import { RemoveMember } from "@/features/zones/catalog/remove-member"
import { useOtherCatalogs } from "@/features/zones/catalog/use-other-catalogs"
import { useDraftTag } from "@/features/zones/use-draft-tag"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"

// The panel "Members" of a catalog zone: the zones that it lists, in the
// order of the read, which is the order of their labels. The members come
// with the read of the zone, so the table has no load of its own. A catalog
// that is off or stopped keeps its list, and a line says that no secondary
// can read it. A writing role gets "Add member", and "Remove from catalog"
// on each row that the console can change. Both need the reads of the other
// catalog zones, which a viewer does not make. `tag` is the tag of the read
// of the catalog zone: it names the revision, so each save of a member sends
// it in If-Match.
export function MembersPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  const { t } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const writer = role !== null && canWrite(role)
  const reads = useOtherCatalogs(zone, writer)
  const rows = memberRows(zone, reads.state, role)
  const catalogName = withoutFinalDot(zone.name)
  const headingId = useId()
  const addButton = useRef<HTMLButtonElement>(null)

  // "Add member": the drawer, and the save of the zone that its review
  // shows. Each save names its zone, so the two can never differ.
  const [adding, setAdding] = useState(false)
  const add = useZoneSettingsSave<MemberChange, MemberStep>({
    id: zone.id,
    name: catalogName,
    open: adding,
    step: (outcome, name) => memberStep(outcome, name, catalogName),
  })
  const addMember = (member: ZoneRow, body: MemberChange, stands: string | undefined) =>
    add.save(body, stands, {
      target: member.id,
      name: withoutFinalDot(member.name),
      change: { kind: "catalog-member", catalog: zone.id, member: member.id },
    })

  // "Remove from catalog": the question, and the save of its member.
  const [leaving, setLeaving] = useState<{ zone: string; name: string } | null>(null)
  const [lastLeaving, setLastLeaving] = useState(leaving)
  if (leaving !== null && leaving !== lastLeaving) setLastLeaving(leaving)
  const leaveTarget = (leaving ?? lastLeaving)?.zone ?? zone.id
  const leave = useZoneSettingsSave<MemberChange, LeaveStep>({
    id: zone.id,
    name: (leaving ?? lastLeaving)?.name ?? "",
    open: leaving !== null,
    step: (outcome, name) => leaveStep(outcome, name, catalogName),
    target: leaveTarget,
    change: { kind: "catalog-member", catalog: zone.id, member: leaveTarget },
  })
  // The question stands on the read that it opened on, until a 409 names another change.
  const draft = useDraftTag({ read: zone, tag, open: leaving !== null, clashes: () => true })
  // A removal that landed, or a member that is gone, takes the row away, so
  // the focus goes to the heading. Else it goes back to the menu of the row.
  const rowGoes = useRef(false)
  const leaveFocus = () => {
    const menu = rowGoes.current
      ? null
      : document.querySelector<HTMLElement>(`[data-member-menu="${CSS.escape(leaveTarget)}"]`)
    return menu ?? document.getElementById(headingId) ?? true
  }

  const state = servingLine(zone)
  return (
    <PanelSection
      title={
        <span id={headingId} tabIndex={-1} className="outline-none">
          {t("zones.catalog.members")}{" "}
          <span className="text-muted-foreground font-normal tabular-nums">{rows.length}</span>
        </span>
      }
      aside={
        writer ? (
          <Button ref={addButton} size="sm" variant="outline" onClick={() => setAdding(true)}>
            {t("zones.catalog.add")}
          </Button>
        ) : null
      }
      className="gap-3 text-sm"
    >
      {state ? <p className="text-muted-foreground">{t(state)}</p> : null}
      {reads.state.kind === "failed" ? (
        <div className="flex flex-col items-start gap-2">
          <p className="text-crimson">{t("zones.catalog.othersFailed")}</p>
          <ProblemLines problem={reads.state.problem} live={false} />
          <Button size="sm" variant="outline" disabled={reads.retrying} onClick={reads.retry}>
            {t("feedback.tryAgain")}
          </Button>
        </div>
      ) : null}
      {rows.length === 0 ? (
        <p className="text-muted-foreground">{t("zones.catalog.empty")}</p>
      ) : (
        <MembersTable
          rows={rows}
          onAsk={
            writer
              ? (row) => {
                  rowGoes.current = false
                  setLeaving({ zone: row.zone, name: row.name })
                }
              : undefined
          }
        />
      )}
      {writer ? (
        <AddMemberDrawer
          open={adding}
          onClose={() => setAdding(false)}
          catalog={zone}
          tag={tag}
          list={reads.list}
          others={reads.state}
          onRetry={reads.retry}
          retrying={reads.retrying}
          saving={add.saving}
          onSave={addMember}
        />
      ) : null}
      {writer ? (
        <RemoveMember
          member={leaving}
          catalogName={catalogName}
          sending={leave.saving}
          onClose={() => setLeaving(null)}
          onSend={async () => {
            const step = await leave.save(leaveBody(), draft.tag)
            if (step?.kind === "stay" && step.line === "moved") draft.onConflict(step.revision ?? null)
            if (step?.kind === "close") rowGoes.current = step.notice.kind !== "failedPhrase"
            return step
          }}
          finalFocus={leaveFocus}
        />
      ) : null}
    </PanelSection>
  )
}

// The line of a catalog zone that no secondary can read now.
function servingLine(zone: Pick<ZoneRow, "serving">): string | null {
  if (zone.serving === "off") return "zones.catalog.off"
  if (zone.serving === "stopped") return "zones.catalog.stopped"
  return null
}
