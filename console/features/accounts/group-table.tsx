import { RiMoreLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import type { GroupViewRow } from "@/features/accounts/group-view"
import type { Translate } from "@/lib/feedback/problem-message"
import { formatCount } from "@/lib/format"
import { textOf } from "@/lib/phrase"

type ColumnId = "name" | "role" | "members" | "rights" | "actions"

// The class of each column. From 768 px, the widths are fixed, so the table is never wider than the page:
// the name and the rights share what the rest leaves, and a long text is cut. In a narrow window, the
// rights go, and the panel has them. On a phone, the header goes, and each row holds two cells: the name,
// with the other parts on more lines under it, and the menu at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  name: { cell: "min-w-0 max-md:flex-1" },
  role: { head: "w-32", cell: "truncate max-md:hidden" },
  members: { head: "w-24", cell: "whitespace-nowrap tabular-nums max-md:hidden" },
  rights: { head: "max-lg:hidden", cell: "truncate max-md:hidden md:max-lg:hidden" },
  actions: { head: "w-14", cell: "text-right whitespace-nowrap" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, GroupViewRow>()

export type GroupActions = {
  onOpen: (id: string) => void
  onEdit: (id: string) => void
  onDelete: (id: string) => void
  // A read or a change runs, so the menus wait for it.
  waiting: boolean
}

// The actions of the rows, which change with each read, so the columns stay the same and an open menu
// stays open.
const GroupActionsOf = createContext<GroupActions | null>(null)

function useGroupActions(): GroupActions {
  const actions = useContext(GroupActionsOf)
  if (actions === null) throw new Error("A row of the groups needs its GroupTable.")
  return actions
}

// The sum of the rights in one line, or "None".
function rightsText(rights: GroupViewRow["rights"], t: Translate): string {
  return rights.length === 0 ? t("groups.none") : rights.map((part) => textOf(part, t)).join(", ")
}

// The groups by name. A click on a row opens the group in its panel.
export function GroupTable({ rows, actions }: { rows: readonly GroupViewRow[]; actions: GroupActions }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "name" satisfies ColumnId,
          header: t("groups.name"),
          cell: ({ row }) => <NameCell group={row.original} />,
        }),
        helper.display({
          id: "role" satisfies ColumnId,
          header: t("groups.role"),
          cell: ({ row }) => textOf(row.original.role, t),
        }),
        helper.display({
          id: "members" satisfies ColumnId,
          header: t("groups.members"),
          cell: ({ row }) => formatCount(row.original.members, lang),
        }),
        helper.display({
          id: "rights" satisfies ColumnId,
          header: t("groups.rights"),
          cell: ({ row }) => rightsText(row.original.rights, t),
        }),
        helper.display({
          id: "actions" satisfies ColumnId,
          header: "",
          cell: ({ row }) => <RowMenu id={row.original.id} name={row.original.name} />,
        }),
      ]),
    [t, lang],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <GroupActionsOf value={actions}>
      <DataTable
        table={table}
        label={t("groups.title")}
        phone="stack"
        size="line"
        tableClass="md:table-fixed"
        columns={COLUMN_CLASS}
        opens={() => true}
        rowClass="align-middle md:h-10 max-md:items-start max-md:gap-x-3"
      />
    </GroupActionsOf>
  )
}

function NameCell({ group }: { group: GroupViewRow }) {
  const { t, i18n } = useTranslation()
  const { onOpen } = useGroupActions()
  return (
    <div className="flex min-w-0 flex-col">
      <OpenRow
        label={t("groups.open", { name: group.name })}
        onClick={() => onOpen(group.id)}
        className="max-w-full self-start font-mono max-md:break-all md:truncate"
      >
        {group.name}
      </OpenRow>
      {/* On a phone, the other columns follow under the name. */}
      <span className="text-muted-foreground flex min-w-0 flex-wrap gap-x-3 text-sm md:hidden">
        <span>
          <PhoneLabel text={t("groups.role")} />
          {textOf(group.role, t)}
        </span>
        <span className="tabular-nums">
          <PhoneLabel text={t("groups.members")} />
          {formatCount(group.members, i18n.language)}
        </span>
        <span>
          <PhoneLabel text={t("groups.rights")} />
          {rightsText(group.rights, t)}
        </span>
      </span>
    </div>
  )
}

// The menu button of a group, which takes the focus when its form or its question closes.
export const groupMenuId = (id: string) => `group-menu-${id}`

function RowMenu({ id, name }: { id: string; name: string }) {
  const { t } = useTranslation()
  const { waiting, ...on } = useGroupActions()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        id={groupMenuId(id)}
        render={<Button variant="ghost" size="icon-sm" aria-label={t("groups.actions", { name })} />}
        disabled={waiting}
      >
        <RiMoreLine aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-44">
        <GroupItems onEdit={() => on.onEdit(id)} onDelete={() => on.onDelete(id)} />
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// The items of the menu of a group, in its row and in its panel.
export function GroupItems({
  onEdit,
  onDelete,
  disabled = false,
}: {
  onEdit: () => void
  onDelete: () => void
  disabled?: boolean
}): ReactNode {
  const { t } = useTranslation()
  return (
    <>
      <DropdownMenuItem disabled={disabled} onClick={onEdit}>
        {t("groups.edit")}
      </DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem variant="destructive" disabled={disabled} onClick={onDelete}>
        {t("groups.delete")}
      </DropdownMenuItem>
    </>
  )
}
