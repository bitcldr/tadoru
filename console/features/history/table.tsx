import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { type ReactNode, useId, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PhoneLabel } from "@/components/tables/phone-label"
import { WhatCell } from "@/features/history/what"
import { textOf } from "@/lib/phrase"
import { type RevisionRow, stateInfoKey, type StateWord } from "@/features/history/view"

const STATE_CLASS: Readonly<Record<StateWord["color"], string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "revision" | "when" | "who" | "what" | "state"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks: the revision, the state and the time on
// the first line, then who, then what changed.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  revision: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:order-1" },
  when: { head: "", cell: "whitespace-nowrap tabular-nums max-md:order-3" },
  who: { head: "", cell: "break-words max-md:order-4 max-md:basis-full md:max-w-48" },
  what: { head: "", cell: "w-full min-w-0 break-words max-md:order-5 max-md:basis-full" },
  state: { head: "", cell: "whitespace-nowrap max-md:order-2" },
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
  // "Roll back to this" of a row, for an operator and an admin only, on the
  // rows of canRollBack.
  actions?: (row: RevisionRow, describedBy: string) => ReactNode
}

// The revisions of the settings, newest first, in the order of the server.
// A refused row shows the words of the server under it. A row that offers
// "Roll back to this" shows the button under it.
export function RevisionTable({ rows, marked, actions }: RevisionTableProps) {
  const { t } = useTranslation()
  // The id of the revision number of each row, which its button points to.
  const numberId = useId()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("revision", {
          id: "revision" satisfies ColumnId,
          header: t("revisions.revision"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("revisions.revision")} />
              <span id={`${numberId}-${row.original.revision}`}>{row.original.revision}</span>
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
          cell: ({ row }) => (
            <WhatCell
              summary={row.original.summary}
              what={row.original.what}
              describedBy={`${numberId}-${row.original.revision}`}
            />
          ),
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
      ]),
    [t, numberId],
  )
  // The server gives each revision once, so its number names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => String(row.revision) })
  const span = columns.length
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("revisions.title")}>
        <thead className="text-muted-foreground text-left max-md:hidden">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th
                  key={header.id}
                  scope="col"
                  className={`px-3 font-normal whitespace-nowrap ${COLUMN_CLASS[header.column.id as ColumnId].head}`}
                >
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        {table.getRowModel().rows.map((row) => {
          const revision = row.original
          const describedBy = `${numberId}-${revision.revision}`
          const action = actions ? actions(revision, describedBy) : null
          const under = revision.problem !== null || action !== null
          const isMarked = marked === revision.revision
          return (
            <tbody
              key={row.id}
              id={rowId(revision.revision)}
              aria-current={isMarked ? "true" : undefined}
              className={`scroll-mt-4 border-b last:border-b-0 max-md:block ${isMarked ? "bg-muted" : ""}`}
            >
              <tr
                className={`align-top max-md:flex max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1 max-md:px-3 max-md:pt-2.5 ${under ? "" : "max-md:pb-2.5"}`}
              >
                {row.getAllCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={`px-3 pt-2.5 max-md:block max-md:p-0 ${under ? "" : "pb-2.5"} ${COLUMN_CLASS[cell.column.id as ColumnId].cell}`}
                  >
                    <table.FlexRender cell={cell} />
                  </td>
                ))}
              </tr>
              {under ? (
                <tr className="max-md:block">
                  <td colSpan={span} className="px-3 pt-1 pb-2.5 max-md:block">
                    <div className="flex flex-col gap-2 md:flex-row md:items-start md:justify-between md:gap-4">
                      {revision.problem !== null ? (
                        <p className="text-muted-foreground max-w-prose text-sm [overflow-wrap:anywhere]">
                          {revision.problem}
                        </p>
                      ) : (
                        <span />
                      )}
                      {action}
                    </div>
                  </td>
                </tr>
              ) : null}
            </tbody>
          )
        })}
      </table>
    </div>
  )
}
