"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { type ReactNode, useId, useMemo } from "react"
import { useTranslation } from "react-i18next"

import type { SourceReport } from "@/lib/api/blocklists"
import {
  attemptOf,
  countParts,
  fetchedPhrase,
  lastReadTime,
  type RowLine,
  rowLines,
  stateOf,
  type StateWord,
  unreadParts,
} from "@/lib/blocklists/view"
import { formatBytes, formatCount } from "@/lib/format"

const STATE_CLASS: Readonly<Record<StateWord["color"], string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "list" | "state" | "rules" | "size" | "lastRead"

// The class of the header and of the cells of each column. On a phone, the
// header goes, the list takes the first line, and the other parts share the
// second line.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  list: { head: "", cell: "w-full min-w-0 max-md:basis-full" },
  state: { head: "", cell: "whitespace-nowrap" },
  rules: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:text-left" },
  size: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:text-left" },
  lastRead: { head: "", cell: "whitespace-nowrap" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SourceReport>()

// The sources of the server, in the order of blocking.toml. Each source is
// one row with the lines that apply under it, and "Details" with the counts
// of its body. On a phone, the header goes and each row stacks its parts.
// `actions` gives the buttons of a row, for an operator and an admin only.
// The row of `busy` waits for its pass.
export function BlocklistTable({
  sources,
  actions,
  busy = null,
}: {
  sources: SourceReport[]
  actions?: (source: SourceReport) => ReactNode
  busy?: string | null
}) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  // The id of the name of each source, which its "Details" points to.
  const nameId = useId()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("id", {
          id: "list" satisfies ColumnId,
          header: t("blocklists.list"),
          cell: ({ row }) => (
            <div className="flex min-w-0 flex-col font-mono">
              <span id={`${nameId}-${row.index}`} className="font-medium break-all">
                {row.original.id}
              </span>
              <span className="text-muted-foreground text-sm break-all">{row.original.origin}</span>
            </div>
          ),
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("blocklists.state"),
          cell: ({ row }) => {
            const word = stateOf(row.original)
            return <span className={`font-medium ${STATE_CLASS[word.color]}`}>{t(word.key, word.values)}</span>
          },
        }),
        helper.display({
          id: "rules" satisfies ColumnId,
          header: t("blocklists.rules"),
          cell: ({ row }) => {
            const rules = row.original.serving?.rules ?? 0
            return (
              <>
                <span className="max-md:hidden">{formatCount(rules, lang)}</span>
                <span className="md:hidden">{t("blocklists.totalRules", { count: rules })}</span>
              </>
            )
          },
        }),
        helper.display({
          id: "size" satisfies ColumnId,
          header: t("blocklists.size"),
          cell: ({ row }) => formatBytes(row.original.serving?.bytes ?? 0, lang),
        }),
        helper.display({
          id: "lastRead" satisfies ColumnId,
          header: t("blocklists.lastRead"),
          cell: ({ row }) => {
            const last = row.original.last_attempt
            const attempt = attemptOf(last)
            const time = lastReadTime(last)
            return (
              <div className="flex flex-col max-md:flex-row max-md:gap-x-2">
                {time ? <span className="tabular-nums">{time}</span> : null}
                <span className="text-muted-foreground text-sm">{t(attempt.key, attempt.values)}</span>
              </div>
            )
          },
        }),
      ]),
    [t, lang, nameId],
  )
  // The server names each source once, so the id names the row.
  const table = useTable({ features, columns, data: sources, getRowId: (source) => source.id })
  const span = columns.length
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("blocklists.title")}>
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
          const source = row.original
          const lines = rowLines(source)
          const under = lines.length > 0 || source.serving !== undefined || actions !== undefined
          const waits = busy === source.id
          return (
            <tbody
              key={row.id}
              aria-busy={waits}
              className={`border-b last:border-b-0 max-md:block ${waits ? "opacity-60" : ""}`}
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
                      <Under source={source} lines={lines} describedBy={`${nameId}-${row.index}`} />
                      {actions ? actions(source) : null}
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

// The lines under a row, in small text, and "Details" for a source that
// serves a body.
function Under({ source, lines, describedBy }: { source: SourceReport; lines: RowLine[]; describedBy: string }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-1">
      {lines.length > 0 ? (
        <ul className="flex flex-col gap-0.5 text-sm">
          {lines.map((line, index) => (
            <li
              key={index}
              className={`break-words ${line.kind === "phrase" && line.color === "ochre" ? "text-ochre" : "text-muted-foreground"}`}
            >
              {line.kind === "server" ? line.text : t(line.key, line.values)}
            </li>
          ))}
        </ul>
      ) : null}
      {source.serving ? <Details serving={source.serving} describedBy={describedBy} /> : null}
    </div>
  )
}

// "Details": the counts of the body above 0, the shapes of rule that the
// server cannot read, and the time of the body. Each "Details" names its
// source to a screen reader.
function Details({ serving, describedBy }: { serving: NonNullable<SourceReport["serving"]>; describedBy: string }) {
  const { t } = useTranslation()
  const counts = countParts(serving.counts)
  const unread = unreadParts(serving.counts.unread)
  const fetched = fetchedPhrase(serving)
  return (
    <details className="text-sm">
      <summary
        aria-describedby={describedBy}
        className="focus-visible:ring-ring/50 w-fit cursor-pointer rounded-sm outline-none focus-visible:ring-[3px]"
      >
        {t("blocklists.details")}
      </summary>
      <div className="flex flex-col gap-1 pt-1 pl-4 tabular-nums">
        {fetched ? <p>{t(fetched.key, fetched.values)}</p> : null}
        {counts.length > 0 ? (
          <ul className="flex flex-col gap-0.5">
            {counts.map((part) => (
              <li key={part.key}>{t(part.key, part.values)}</li>
            ))}
          </ul>
        ) : null}
        {unread.length > 0 ? (
          <ul className="text-muted-foreground flex flex-col gap-0.5 pl-4">
            {unread.map((part) => (
              <li key={part.key}>{t(part.key, part.values)}</li>
            ))}
          </ul>
        ) : null}
      </div>
    </details>
  )
}
