import { RiMoreLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { FoundRows } from "@/components/tables/found-rows"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import type { MemberRow } from "@/features/zones/catalog/catalog"
import { zoneHref } from "@/features/zones/view"
import { textOf } from "@/lib/phrase"

type ColumnId = "zone" | "groups" | "profile" | "label" | "actions"

// The class of the header and of the cells of each column. On a phone the header goes, and each
// row stacks: the zone with its marks and the menu, then the groups and the label, each on its
// own line with its label.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  zone: { cell: "min-w-0 max-md:order-1 max-md:flex-1" },
  groups: { cell: "max-md:order-3 max-md:basis-full" },
  profile: { cell: "break-all max-md:order-4 max-md:basis-full" },
  label: { cell: "font-mono break-all max-md:order-5 max-md:basis-full" },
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

type MembersTableProps = {
  rows: readonly MemberRow[]
  // Opens the question of "Remove from catalog". A table with no such action has no menu.
  onAsk?: (row: MemberRow) => void
  // True for the members that a secondary catalog made: the table names the group whose settings
  // each member takes, and the tip of the label speaks of this server.
  profiles?: boolean
}

// The members of a catalog zone, or those that a secondary catalog made, in the order of the read,
// which is the order of their labels, with their search and their pages.
export function MembersTable({ rows, onAsk, profiles = false }: MembersTableProps) {
  const { t } = useTranslation()
  return (
    <AskOf value={onAsk ?? null}>
      <FoundRows
        rows={rows}
        texts={(row) => [row.name, row.zone, ...row.groups]}
        words={{
          find: t("zones.catalog.find"),
          pages: t("zones.catalog.pages"),
          found: (count) => t("zones.list.found", { count }),
        }}
        mono
      >
        {(shown) => <Rows rows={shown} asks={onAsk !== undefined} profiles={profiles} />}
      </FoundRows>
    </AskOf>
  )
}

function Rows({ rows, asks, profiles }: { rows: readonly MemberRow[]; asks: boolean; profiles: boolean }) {
  const { t } = useTranslation()
  const labelInfo = profiles ? "zones.made.labelInfo" : "zones.catalog.labelInfo"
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
        ...(profiles
          ? [
              helper.display({
                id: "profile" satisfies ColumnId,
                header: () => <CodeTip info={t("zones.made.profileInfo")}>{t("zones.made.profile")}</CodeTip>,
                cell: ({ row }) => (
                  <>
                    <PhoneLabel text={t("zones.made.profile")} info={t("zones.made.profileInfo")} />
                    {row.original.profile === null ? DASH : <span className="font-mono">{row.original.profile}</span>}
                  </>
                ),
              }),
            ]
          : []),
        helper.display({
          id: "label" satisfies ColumnId,
          header: () => <CodeTip info={t(labelInfo)}>{t("zones.catalog.label")}</CodeTip>,
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.catalog.label")} info={t(labelInfo)} />
              {row.original.label}
            </>
          ),
        }),
        ...(asks
          ? [
              helper.display({
                id: "actions" satisfies ColumnId,
                header: () => <span className="sr-only">{t("zones.actions")}</span>,
                cell: ({ row }) => <MenuCell row={row.original} />,
              }),
            ]
          : []),
      ]),
    [t, asks, profiles, labelInfo],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.zone })
  return (
    <DataTable
      table={table}
      label={t("zones.catalog.members")}
      phone="stack"
      size="wrap"
      columns={COLUMN_CLASS}
      rowClass="max-md:flex-wrap max-md:items-start max-md:gap-x-3 max-md:gap-y-1"
    />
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
