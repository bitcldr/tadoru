import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import type { ZoneRow } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { type MemberRow, memberRows, type OtherCatalogs } from "@/features/zones/catalog/catalog"
import { zoneHref } from "@/features/zones/view"

type ColumnId = "zone" | "groups" | "label"

// The class of the header and of the cells of each column. On a phone the header goes, and each
// row stacks: the zone with its marks, then the groups and the label, each with its label.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  zone: { cell: "min-w-0 max-md:order-1" },
  groups: { cell: "max-md:order-3" },
  label: { cell: "font-mono break-all max-md:order-4" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, MemberRow>()

const DASH = "–"

// The reads of the other catalog zones do not run yet, so no row has a menu.
const NO_READS: OtherCatalogs = { kind: "loading" }

// The panel "Members" of a catalog zone: the zones that it lists, in the
// order of the read, which is the order of their labels. The members come
// with the read of the zone, so the panel has no load of its own. A catalog
// that is off or stopped keeps its list, and a line says that no secondary
// can read it.
export function MembersPanel({ zone }: { zone: ZoneRow }) {
  const { t } = useTranslation()
  const rows = memberRows(zone, NO_READS, null)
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
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.zone })
  const state = servingLine(zone)
  return (
    <PanelSection
      title={
        <>
          {t("zones.catalog.members")}{" "}
          <span className="text-muted-foreground font-normal tabular-nums">{rows.length}</span>
        </>
      }
      className="gap-3 text-sm"
    >
      {state ? <p className="text-muted-foreground">{t(state)}</p> : null}
      {rows.length === 0 ? (
        <p className="text-muted-foreground">{t("zones.catalog.empty")}</p>
      ) : (
        <DataTable
          table={table}
          label={t("zones.catalog.members")}
          phone="stack"
          size="wrap"
          columns={COLUMN_CLASS}
          rowClass="max-md:flex max-md:flex-col max-md:gap-1"
        />
      )}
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
          <CodeTip info={t("zones.catalog.saltInfo")}>{textOf(row.salt, t)}</CodeTip>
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
