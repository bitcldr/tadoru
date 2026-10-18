"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { type ReactNode, useId, useMemo } from "react"
import { useTranslation } from "react-i18next"

import type { Phrase } from "@/lib/phrase"
import type { RevisionRow, StateWord } from "@/lib/revisions/view"

const STATE_CLASS: Readonly<Record<StateWord["color"], string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "revision" | "when" | "who" | "what" | "state"

// The class of the header and of the cells of each column. On a phone, the
// header goes and each row stacks in two lines: the revision, the state and
// the time, then who and the summary. The who cell holds the summary on a
// phone, so the summary column goes there.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  revision: { head: "text-right", cell: "text-right font-medium whitespace-nowrap tabular-nums max-md:order-1" },
  when: { head: "", cell: "whitespace-nowrap tabular-nums max-md:order-3" },
  who: { head: "", cell: "break-words max-md:order-4 max-md:basis-full md:max-w-48" },
  what: { head: "", cell: "w-full min-w-0 break-words max-md:hidden" },
  state: { head: "", cell: "font-medium whitespace-nowrap max-md:order-2" },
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
  const say = useMemo(() => (who: Phrase | string) => (typeof who === "string" ? who : t(who.key, who.values)), [t])
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("revision", {
          id: "revision" satisfies ColumnId,
          header: t("revisions.revision"),
          cell: ({ row }) => <span id={`${numberId}-${row.original.revision}`}>{row.original.revision}</span>,
        }),
        helper.accessor("time", {
          id: "when" satisfies ColumnId,
          header: t("revisions.when"),
          cell: ({ row }) => row.original.time,
        }),
        helper.display({
          id: "who" satisfies ColumnId,
          header: t("revisions.who"),
          cell: ({ row }) => (
            <div className="max-md:flex max-md:flex-wrap max-md:gap-x-2">
              <span className="font-medium md:font-normal">{say(row.original.who)}</span>
              {/* On a phone, the summary follows who on the second line. */}
              <span className="text-muted-foreground min-w-0 break-words md:hidden">{row.original.summary}</span>
            </div>
          ),
        }),
        helper.accessor("summary", {
          id: "what" satisfies ColumnId,
          header: t("revisions.what"),
          cell: ({ row }) => row.original.summary,
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("revisions.state"),
          cell: ({ row }) => {
            const word = row.original.state
            return <span className={STATE_CLASS[word.color]}>{t(word.key, word.values)}</span>
          },
        }),
      ]),
    [t, say, numberId],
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
                  className={`px-3 font-medium whitespace-nowrap ${COLUMN_CLASS[header.column.id as ColumnId].head}`}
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
                        <p className="text-muted-foreground max-w-prose text-sm break-words">{revision.problem}</p>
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
