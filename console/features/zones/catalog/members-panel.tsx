import { RiMoreLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useId, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, ProblemLines } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { useSession } from "@/contexts/session"
import type { MemberChange, ZoneRow } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import { canWrite } from "@/lib/session/store"
import { AddMemberDrawer } from "@/features/zones/catalog/add-member-drawer"
import {
  leaveBody,
  type LeaveStep,
  type MemberRow,
  memberRows,
  membersOf,
  type MemberStep,
  leaveStep,
  memberStep,
} from "@/features/zones/catalog/catalog"
import { RemoveMember } from "@/features/zones/catalog/remove-member"
import { useOtherCatalogs } from "@/features/zones/catalog/use-other-catalogs"
import { useForgetLanded, useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import { zoneHref } from "@/features/zones/view"

type ColumnId = "zone" | "groups" | "label" | "actions"

// The class of the header and of the cells of each column. On a phone the header goes, and each
// row stacks: the zone with its marks and the menu, then the groups and the label, each on its
// own line with its label.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  zone: { cell: "min-w-0 max-md:order-1 max-md:flex-1" },
  groups: { cell: "max-md:order-3 max-md:basis-full" },
  label: { cell: "font-mono break-all max-md:order-4 max-md:basis-full" },
  // On a phone the menu keeps its own width, so it stays inside the row.
  actions: { head: "w-px", cell: "text-right whitespace-nowrap max-md:order-2 md:w-px" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, MemberRow>()

const DASH = "–"

// What a row takes from the panel: the panel makes a new function at each
// render, so the cell reads it here, and the columns stay the same.
const AskOf = createContext<((row: MemberRow) => void) | null>(null)

function MenuCell({ row }: { row: MemberRow }) {
  const { t } = useTranslation()
  const ask = useContext(AskOf)
  if (ask === null || !row.menu) return null
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <Button
            variant="ghost"
            size="icon-sm"
            data-member-menu={row.zone}
            aria-label={t("zones.rowActions", { name: row.name })}
          />
        }
      >
        <RiMoreLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        <DropdownMenuItem variant="destructive" onClick={() => ask(row)}>
          {t("zones.catalog.leave")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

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
    tag,
    step: (outcome, name) => memberStep(outcome, name, catalogName),
  })
  const addMember = (member: ZoneRow, body: MemberChange) =>
    add.save(body, {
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
    tag,
    step: (outcome, name) => leaveStep(outcome, name, catalogName),
    target: leaveTarget,
    change: { kind: "catalog-member", catalog: zone.id, member: leaveTarget },
  })
  // The zone can become a member again, and its next removal then needs a new key.
  const isMember = membersOf(zone).some((member) => member.zone === leaveTarget)
  useForgetLanded(leave.forget, leaving !== null, !isMember)
  // A removal that landed, or a member that is gone, takes the row away, so
  // the focus goes to the heading. Else it goes back to the menu of the row.
  const rowGoes = useRef(false)
  const leaveFocus = () => {
    const menu = rowGoes.current
      ? null
      : document.querySelector<HTMLElement>(`[data-member-menu="${CSS.escape(leaveTarget)}"]`)
    return menu ?? document.getElementById(headingId) ?? true
  }

  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "zone" satisfies ColumnId,
          header: t("zones.catalog.zone"),
          cell: ({ row }) => <ZoneCell row={row.original} />,
        }),
        helper.display({
          id: "groups" satisfies ColumnId,
          header: t("zones.catalog.groups"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.catalog.groups")} />
              {row.original.groups.length === 0 ? (
                DASH
              ) : (
                <ul className="inline-flex flex-col">
                  {row.original.groups.map((group) => (
                    <li key={group} className="font-mono break-all">
                      {group}
                    </li>
                  ))}
                </ul>
              )}
            </>
          ),
        }),
        helper.display({
          id: "label" satisfies ColumnId,
          header: () => <CodeTip info={t("zones.catalog.labelInfo")}>{t("zones.catalog.label")}</CodeTip>,
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.catalog.label")} info={t("zones.catalog.labelInfo")} />
              {row.original.label}
            </>
          ),
        }),
        ...(writer
          ? [
              helper.display({
                id: "actions" satisfies ColumnId,
                header: () => <span className="sr-only">{t("zones.actions")}</span>,
                cell: ({ row }) => <MenuCell row={row.original} />,
              }),
            ]
          : []),
      ]),
    [t, writer],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.zone })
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
        <AskOf
          value={(row) => {
            rowGoes.current = false
            setLeaving({ zone: row.zone, name: row.name })
          }}
        >
          <DataTable
            table={table}
            label={t("zones.catalog.members")}
            phone="stack"
            size="wrap"
            columns={COLUMN_CLASS}
            rowClass="max-md:flex-wrap max-md:items-start max-md:gap-x-3 max-md:gap-y-1"
          />
        </AskOf>
      )}
      {writer ? (
        <AddMemberDrawer
          open={adding}
          onClose={() => setAdding(false)}
          catalog={zone}
          list={reads.list}
          others={reads.state}
          onRetry={reads.retry}
          retrying={reads.retrying}
          pinned={add.pinned}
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
            const step = await leave.save(leaveBody())
            if (step?.kind === "close") rowGoes.current = step.notice.kind !== "failedPhrase"
            return step
          }}
          finalFocus={leaveFocus}
        />
      ) : null}
    </PanelSection>
  )
}

// The name, a link to the page of the member, with the id under it where the
// name does not give it, then the marks of a salt and of a move. Each mark
// has its words, never a color alone.
function ZoneCell({ row }: { row: MemberRow }) {
  const { t } = useTranslation()
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <NavLink
        {...zoneHref(row.zone)}
        className="focus-visible:ring-ring self-start rounded-sm font-mono break-all underline-offset-4 outline-none hover:underline focus-visible:ring-2"
      >
        {row.name}
      </NavLink>
      {row.id !== null ? <span className="text-muted-foreground font-mono break-all">{row.id}</span> : null}
      {row.salt !== null ? (
        <span className="text-ochre">
          <CodeTip info={t("zones.catalog.saltInfo")} className="text-left">
            {textOf(row.salt, t)}
          </CodeTip>
        </span>
      ) : null}
      {row.moving !== null ? (
        <span className="text-muted-foreground">{t("zones.catalog.moving", { name: row.moving })}</span>
      ) : null}
      {row.movingHere !== null ? (
        <span className="text-muted-foreground">{t("zones.catalog.movingHere", { name: row.movingHere })}</span>
      ) : null}
    </div>
  )
}

// The line of a catalog zone that no secondary can read now.
function servingLine(zone: Pick<ZoneRow, "serving">): string | null {
  if (zone.serving === "off") return "zones.catalog.off"
  if (zone.serving === "stopped") return "zones.catalog.stopped"
  return null
}
