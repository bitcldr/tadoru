import { createColumnHelper, FlexRender, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { SortButton } from "@/components/tables/sort-button"
import { Badge } from "@/components/ui/badge"
import { type SortOrder, ZONE_SORTS, type ZoneSort } from "@/features/zones/list-find"
import { ZoneRowMenu } from "@/features/zones/records/row-menu"
import { STATE_CLASS } from "@/features/zones/state-class"
import { textOf } from "@/lib/phrase"
import { canSomeZone } from "@/lib/session/rights"
import type { Session } from "@/lib/session/store"
import { menuRights } from "@/features/zones/remove"
import { rowMenu, type ZoneListRow, zoneHref } from "@/features/zones/view"

type ColumnId = "name" | "kind" | "state" | "records" | "serial" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks: the first line holds the name and the menu,
// the second the state, and the lines after it the kind, the records and the
// serial, which wrap where the row is narrow. The state fills its line and
// wraps there, so a long state never squeezes the name, and the menu cell
// takes the width of its button, so the menu stays inside the row.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  name: { head: "", cell: "font-mono break-all max-md:order-1 max-md:min-w-0 max-md:flex-1" },
  kind: { head: "", cell: "whitespace-nowrap max-md:order-3" },
  state: { head: "", cell: "max-md:order-2 max-md:basis-full md:whitespace-nowrap" },
  records: { head: "text-right", cell: "text-right font-mono whitespace-nowrap tabular-nums max-md:order-4" },
  serial: { head: "text-right", cell: "text-right font-mono whitespace-nowrap tabular-nums max-md:order-5" },
  actions: { head: "w-px", cell: "py-1 text-right whitespace-nowrap max-md:order-1 md:w-px" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, ZoneListRow>()

const DASH = "–"

// What the menu of a row takes from the page. The page makes a new onRemove at each render, so
// the cells read it here, and the columns stay the same. Each cell then stays mounted, with an
// open menu.
type RowParts = { session: Session | null; onRemove: (row: ZoneListRow) => void }
const RowPartsOf = createContext<RowParts | null>(null)

function MenuCell({ zone }: { zone: ZoneListRow }) {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A cell of the zones table needs its ZoneTable.")
  const menu = rowMenu(
    { kind: zone.rawKind, state: zone.rawState, made_by: zone.madeBy },
    menuRights(parts.session, { kind: zone.rawKind, name: zone.name }),
  )
  if (menu === "none") return null
  return <ZoneRowMenu menu={menu} name={zone.name} onRemove={() => parts.onRemove(zone)} />
}

// The zones in the order of the page. A click on a head sorts by its column. A zone that is not served as usual shows the
// words of the server under it, and a forgotten freeze shows its line.
// A cell of its own holds the menu, where the account can remove a zone.
export function ZoneTable({
  rows,
  session,
  onRemove,
  sort,
  order,
  onSort,
}: {
  rows: ZoneListRow[]
  session: Session | null
  onRemove: (row: ZoneListRow) => void
  sort: ZoneSort
  order: SortOrder
  onSort: (sort: ZoneSort) => void
}) {
  const { t } = useTranslation()
  const removes = canSomeZone(session, "delete")
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("name", {
          id: "name" satisfies ColumnId,
          header: t("zones.name"),
          cell: ({ row }) => (
            <NavLink
              {...zoneHref(row.original.id)}
              className="focus-visible:ring-ring rounded-sm underline-offset-4 outline-none hover:underline focus-visible:ring-2"
            >
              {row.original.name}
            </NavLink>
          ),
        }),
        helper.display({
          id: "kind" satisfies ColumnId,
          header: t("zones.kind"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.kind")} />
              {textOf(row.original.kind, t)}
            </>
          ),
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("zones.state"),
          cell: ({ row }) => {
            const { word, color } = row.original.state
            return (
              <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
                <span className={color === null ? "text-muted-foreground" : STATE_CLASS[color]}>{textOf(word, t)}</span>
                {row.original.signed ? (
                  <Badge variant="secondary" className="shrink-0">
                    {t("zones.signed")}
                  </Badge>
                ) : null}
              </span>
            )
          },
        }),
        helper.display({
          id: "records" satisfies ColumnId,
          header: t("zones.records"),
          cell: ({ row }) => {
            const { records } = row.original
            return (
              <>
                <PhoneLabel text={t("zones.records")} />
                {records === null ? DASH : typeof records === "number" ? records : textOf(records, t)}
              </>
            )
          },
        }),
        helper.display({
          id: "serial" satisfies ColumnId,
          header: t("zones.serial"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.serial")} />
              {row.original.serial === null ? DASH : row.original.serial}
            </>
          ),
        }),
        ...(removes
          ? [
              helper.display({
                id: "actions" satisfies ColumnId,
                header: () => <span className="sr-only">{t("zones.actions")}</span>,
                cell: ({ row }) => <MenuCell zone={row.original} />,
              }),
            ]
          : []),
      ]),
    [t, removes],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <RowPartsOf value={{ session, onRemove }}>
      <DataTable
        table={table}
        label={t("zones.title")}
        phone="stack"
        sortOf={(id) => (id === sort ? (order === "asc" ? "ascending" : "descending") : undefined)}
        heading={(header) => {
          const by = ZONE_SORTS.find((each) => each === header.column.id)
          if (by === undefined) return <FlexRender header={header} />
          return (
            <SortButton
              label={String(header.column.columnDef.header)}
              active={by === sort}
              order={order}
              end={by === "records" || by === "serial"}
              onClick={() => onSort(by)}
            />
          )
        }}
        columns={COLUMN_CLASS}
        rowClass="max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-0.5"
        group={(row) => {
          const zone = row.original
          return {
            under:
              zone.reason !== null || zone.forgottenFreeze !== null ? (
                <div className="text-muted-foreground flex max-w-prose flex-col gap-1 text-sm break-words">
                  {zone.reason !== null ? <p>{zone.reason}</p> : null}
                  {zone.forgottenFreeze !== null ? <p>{textOf(zone.forgottenFreeze, t)}</p> : null}
                </div>
              ) : null,
          }
        }}
      />
    </RowPartsOf>
  )
}
