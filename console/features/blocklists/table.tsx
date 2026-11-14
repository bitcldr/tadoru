import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, use, useEffect, useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PhoneLabel } from "@/components/tables/phone-label"
import { useApi } from "@/contexts/api"
import type { SourceReport } from "@/lib/api/blocklists"
import type { JoinedRow, Mark, SourceRefusal } from "@/features/blocklists/edits"
import { problemText } from "@/lib/feedback/problem-message"
import {
  attemptOf,
  countParts,
  fetchedPhrase,
  lastReadTime,
  nextReadOf,
  nextReadWait,
  rowLabels,
  type RowLine,
  rowLines,
  showsNextRead,
  stateInfoKey,
  stateOf,
  type StateWord,
  unreadParts,
} from "@/features/blocklists/view"
import { formatBytes, formatCount } from "@/lib/format"

const STATE_CLASS: Readonly<Record<StateWord["color"], string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "list" | "state" | "rules" | "size" | "lastRead" | "nextRead"

// The class of the header and of the cells of each column. On a phone, the
// header goes, the list takes the first line, and the other parts share the
// second line. "Next read" is a line of its own under them, and a row with
// no report has no such line.
const COLUMN_CLASS: Readonly<Record<ColumnId, { head: string; cell: string }>> = {
  list: { head: "", cell: "w-full min-w-0 max-md:basis-full" },
  state: { head: "", cell: "whitespace-nowrap" },
  rules: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:text-left" },
  size: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:text-left" },
  lastRead: { head: "", cell: "whitespace-nowrap" },
  nextRead: { head: "", cell: "whitespace-nowrap tabular-nums max-md:basis-full max-md:empty:hidden" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, JoinedRow>()

// The class of the mark at the left edge of a changed row (ADR-040).
const MARK_CLASS: Readonly<Record<Mark, string>> = {
  new: "border-l-primary",
  changed: "border-l-primary",
  moved: "border-l-primary",
  removed: "border-l-muted-foreground",
}

// When the answer of the reports came, for each cell of "Next read". It goes
// through a context, not through the columns, so a new read does not make
// the columns again: TanStack Table would mount each cell again, and an open
// tip of any cell would close.
const ReceivedAt = createContext(0)

// The sources of blocking.toml, in the order of the draft, each with the
// report of its id. Each source is one row with the lines that apply under
// it, and "Details" with the counts of its body. A row with no report says
// "Not read yet", or "State unknown" where the read of the state failed
// (`stateKnown`). A changed row has a mark at its left edge with its word. On
// a phone, the header goes and each row stacks its parts. The column "Next
// read" shows where the server gives `next_at` (showsNextRead), and
// `receivedAt` is when the answer of the reports came. `actions` gives the
// buttons and the menu of a row, or null for a row with none. The row of `busy`
// waits for its pass. The row that `refusal` names shows the words of the
// server under it, and takes the error mark (ADR-040.6).
export function BlocklistTable({ receivedAt, ...rest }: TableProps & { receivedAt: number }) {
  return (
    <ReceivedAt value={receivedAt}>
      <Table {...rest} />
    </ReceivedAt>
  )
}

type TableProps = {
  rows: JoinedRow[]
  stateKnown: boolean
  refusal?: SourceRefusal | null
  actions?: (row: JoinedRow) => ReactNode
  busy?: string | null
}

function Table({ rows, stateKnown, refusal = null, actions, busy = null }: TableProps) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  // The id of the name of each source, which its "Details" points to.
  const nameId = useId()
  const api = useApi()
  const nextRead = api.kind === "ready" && showsNextRead(api.spec)
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "list" satisfies ColumnId,
          header: t("blocklists.list"),
          cell: ({ row }) => {
            const { mark } = row.original
            const struck = mark === "removed" ? "line-through text-muted-foreground" : ""
            return (
              <div className="flex min-w-0 flex-col font-mono">
                <span className="flex flex-wrap items-baseline gap-x-2">
                  <span id={`${nameId}-${row.index}`} className={`break-all ${struck}`}>
                    {String(row.original.entry.id ?? "")}
                  </span>
                  {rowLabels(row.original.entry).map((label) => (
                    <span key={label.key} className="text-muted-foreground font-sans text-xs">
                      {t(label.key, label.values)}
                    </span>
                  ))}
                  {mark ? (
                    <span className="text-muted-foreground font-sans text-xs">{t(`blocklists.mark.${mark}`)}</span>
                  ) : null}
                </span>
                <span className={`text-muted-foreground text-sm break-all ${struck}`}>{row.original.origin}</span>
              </div>
            )
          },
        }),
        helper.display({
          id: "state" satisfies ColumnId,
          header: t("blocklists.state"),
          cell: ({ row }) => {
            const { report } = row.original
            if (report === null) {
              return (
                <span className="text-muted-foreground">
                  {t(stateKnown ? "blocklists.notReadYet" : "blocklists.stateUnknown")}
                </span>
              )
            }
            const word = stateOf(report)
            const info = stateInfoKey(word, report.action)
            return (
              <CodeTip info={info === null ? null : t(info)} className={STATE_CLASS[word.color]}>
                {t(word.key, word.values)}
              </CodeTip>
            )
          },
        }),
        helper.display({
          id: "rules" satisfies ColumnId,
          header: t("blocklists.rules"),
          cell: ({ row }) => {
            if (row.original.report === null) return null
            const rules = row.original.report.serving?.rules ?? 0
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
          cell: ({ row }) =>
            row.original.report === null ? null : (
              <>
                <PhoneLabel text={t("blocklists.size")} />
                {formatBytes(row.original.report.serving?.bytes ?? 0, lang)}
              </>
            ),
        }),
        helper.display({
          id: "lastRead" satisfies ColumnId,
          header: t("blocklists.lastRead"),
          cell: ({ row }) => {
            if (row.original.report === null) return null
            const last = row.original.report.last_attempt
            const attempt = attemptOf(last)
            const attemptInfo = stateInfoKey(attempt, row.original.report.action)
            const time = lastReadTime(last)
            return (
              <div className="flex flex-col max-md:flex-row max-md:flex-wrap max-md:gap-x-2">
                {time ? (
                  <span className="tabular-nums">
                    <PhoneLabel text={t("blocklists.lastRead")} />
                    {time}
                  </span>
                ) : null}
                <CodeTip
                  info={attemptInfo === null ? null : t(attemptInfo)}
                  className="text-muted-foreground w-fit text-left text-sm"
                >
                  {t(attempt.key, attempt.values)}
                </CodeTip>
              </div>
            )
          },
        }),
        ...(nextRead
          ? [
              helper.display({
                id: "nextRead" satisfies ColumnId,
                header: () => <CodeTip info={t("blocklists.nextReadInfo")}>{t("blocklists.nextRead")}</CodeTip>,
                cell: ({ row }) => <NextRead source={row.original.report} />,
              }),
            ]
          : []),
      ]),
    [t, lang, nameId, stateKnown, nextRead],
  )
  // The key of the console names each row, also a new one (ADR-040.3).
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.key })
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
                  className={`px-3 font-normal whitespace-nowrap ${COLUMN_CLASS[header.column.id as ColumnId].head}`}
                >
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        {table.getRowModel().rows.map((row) => {
          const source = row.original.report
          const lines = source ? rowLines(source) : []
          const refused = refusal !== null && refusal.key === row.original.key ? refusal.problem : null
          const own = actions ? actions(row.original) : null
          const under = lines.length > 0 || source?.serving !== undefined || own !== null || refused !== null
          const waits = busy === row.original.entry.id
          const mark = refused
            ? "border-l-crimson"
            : row.original.mark
              ? MARK_CLASS[row.original.mark]
              : "border-l-transparent"
          return (
            <tbody
              key={row.id}
              aria-busy={waits}
              className={`border-b border-l-2 last:border-b-0 max-md:block ${mark}`}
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
                      <div className="flex flex-col gap-1">
                        {refused ? <p className="text-crimson text-sm break-words">{problemText(refused, t)}</p> : null}
                        {source ? <Under source={source} lines={lines} describedBy={`${nameId}-${row.index}`} /> : null}
                      </div>
                      {own}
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

// The time of the next read of a row, or "Soon". A time that passes while
// the page is open turns to "Soon": the cell sets one timer to the time of
// the read (nextReadWait), and none once the time has passed. A new report
// clears the timer and sets its own.
function NextRead({ source }: { source: SourceReport | null }) {
  const { t } = useTranslation()
  const receivedAt = use(ReceivedAt)
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const wait = nextReadWait(source, now, receivedAt, Date.now())
    if (wait === null) return
    const timer = setTimeout(() => setNow(Date.now()), wait)
    return () => clearTimeout(timer)
  }, [source, now, receivedAt])
  const next = nextReadOf(source, now, receivedAt)
  if (next === null) return null
  return (
    <>
      <PhoneLabel text={t("blocklists.nextRead")} info={t("blocklists.nextReadInfo")} />
      {typeof next === "string" ? next : t(next.key, next.values)}
    </>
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
