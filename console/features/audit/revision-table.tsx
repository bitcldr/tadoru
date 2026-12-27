import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { WhatCell } from "@/features/audit/what"
import { textOf } from "@/lib/phrase"
import { type RevisionRow, stateInfoKey, type StateWord } from "@/features/audit/revision-view"

const STATE_CLASS: Readonly<Record<StateWord["color"], string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "revision" | "when" | "who" | "what" | "state" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks: the revision, the state and the time on
// the first line, then who, then what changed.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  revision: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:order-1" },
  when: { head: "", cell: "whitespace-nowrap tabular-nums max-md:order-3" },
  who: { head: "", cell: "break-words max-md:order-4 max-md:basis-full md:max-w-48" },
  what: { head: "", cell: "w-full min-w-0 break-words max-md:order-5 max-md:basis-full" },
  state: { head: "", cell: "whitespace-nowrap max-md:order-2" },
  // On a phone, the menu sits at the right of the second line.
  actions: {
    head: "",
    cell: "w-0 px-2 py-1.5 text-right whitespace-nowrap max-md:absolute max-md:top-7 max-md:right-2 max-md:w-auto",
  },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, RevisionRow>()

// The id of the row of a revision, for the link of ?revision=.
export function rowId(revision: number): string {
  return `revision-${revision}`
}

type RevisionTableProps = {
  rows: RevisionRow[]
  // The revision of ?revision=, which the table marks.
  marked: number | null
  // The menu of a row, with "Roll back to this", for an operator and an admin only, on the rows of
  // canRollBack.
  actions: (row: RevisionRow) => ReactNode
  // Opens the panel of the revision.
  onOpen: (revision: number) => void
}

// The page makes new functions at each render, so the cells read them here, and the columns stay the
// same. Each cell then stays mounted, with an open menu.
const RowPartsOf = createContext<Pick<RevisionTableProps, "actions" | "onOpen"> | null>(null)

function NumberCell({ revision }: { revision: number }) {
  const { t } = useTranslation()
  const parts = useContext(RowPartsOf)
  return (
    <OpenRow label={t("revisions.open", { revision })} onClick={() => parts?.onOpen(revision)}>
      {revision}
    </OpenRow>
  )
}

function ActionsCell({ row }: { row: RevisionRow }) {
  return useContext(RowPartsOf)?.actions(row) ?? null
}

// The revisions of the settings, newest first, in the order of the server.
// A refused row shows the words of the server under it. A click on a row opens
// the panel of the revision.
export function RevisionTable({ rows, marked, actions, onOpen }: RevisionTableProps) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("revision", {
          id: "revision" satisfies ColumnId,
          header: t("revisions.revision"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("revisions.revision")} />
              <NumberCell revision={row.original.revision} />
            </>
          ),
        }),
        helper.accessor("time", {
          id: "when" satisfies ColumnId,
          header: t("revisions.when"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("revisions.when")} />
              {row.original.time}
            </>
          ),
        }),
        helper.display({
          id: "who" satisfies ColumnId,
          header: t("revisions.who"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("revisions.who")} />
              {textOf(row.original.who, t)}
            </>
          ),
        }),
        helper.display({
          id: "what" satisfies ColumnId,
          header: t("revisions.what"),
          cell: ({ row }) => <WhatCell summary={row.original.summary} what={row.original.what} />,
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("revisions.state"),
          cell: ({ row }) => {
            const word = row.original.state
            const info = stateInfoKey(word)
            return (
              <CodeTip info={info === null ? null : t(info)} className={STATE_CLASS[word.color]}>
                {t(word.key, word.values)}
              </CodeTip>
            )
          },
        }),
        helper.display({
          id: "actions" satisfies ColumnId,
          header: "",
          cell: ({ row }) => <ActionsCell row={row.original} />,
        }),
      ]),
    [t],
  )
  // The server gives each revision once, so its number names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => String(row.revision) })
  return (
    <RowPartsOf value={{ actions, onOpen }}>
      <DataTable
        table={table}
        label={t("revisions.title")}
        phone="stack"
        opens={() => true}
        columns={COLUMN_CLASS}
        rowClass="max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1"
        group={(row) => {
          const revision = row.original
          const isMarked = marked === revision.revision
          return {
            id: rowId(revision.revision),
            "aria-current": isMarked ? "true" : undefined,
            className: `max-md:relative scroll-mt-4 ${isMarked ? "bg-muted" : ""}`,
            under:
              revision.problem !== null ? (
                <p className="text-muted-foreground max-w-prose text-sm [overflow-wrap:anywhere]">{revision.problem}</p>
              ) : null,
          }
        }}
      />
    </RowPartsOf>
  )
}
