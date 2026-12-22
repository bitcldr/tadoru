import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, use, useEffect, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { useSession } from "@/contexts/session"
import type { SourceReport } from "@/lib/api/blocklists"
import type { JoinedRow, Mark, SourceRefusal } from "@/features/blocklists/edits"
import { problemText } from "@/lib/feedback/problem-message"
import {
  lastReadTime,
  nextReadOf,
  nextReadWait,
  rowLabels,
  type RowLine,
  troubleLines,
  stateInfoKey,
  stateOf,
  type StateWord,
} from "@/features/blocklists/view"
import { formatCount } from "@/lib/format"

export const STATE_CLASS: Readonly<Record<StateWord["color"], string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}

type ColumnId = "list" | "state" | "rules" | "lastRead" | "nextRead" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes, the list and its menu share the first line, and the other parts
// follow under it. A row with no report has no line of its reads.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  list: { head: "", cell: "w-full min-w-0 max-md:order-1 max-md:w-auto max-md:flex-1" },
  state: { head: "", cell: "whitespace-nowrap max-md:order-2" },
  rules: {
    head: "text-right",
    cell: "text-right whitespace-nowrap tabular-nums max-md:order-2 max-md:text-left max-md:empty:hidden",
  },
  lastRead: { head: "", cell: "whitespace-nowrap tabular-nums max-md:order-3 max-md:empty:hidden" },
  nextRead: { head: "", cell: "whitespace-nowrap tabular-nums max-md:order-3 max-md:empty:hidden" },
  actions: { head: "w-px", cell: "py-1 text-right max-md:order-1 md:w-px" },
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, JoinedRow>()

// The class of the mark at the left edge of a changed row.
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

// The sources of blocking.toml, each with the
// report of its id, on one line. The name opens the list in full (`onOpen`). A list that needs a look says
// why under its row. A row with no report says
// "Not read yet", or "State unknown" where the read of the state failed
// (`stateKnown`). A changed row has a mark at its left edge with its word. On
// a phone, the header goes and each row stacks its parts. `receivedAt` is
// when the answer of the reports came. `actions` gives the menu of a row or its
// "Undo", or null for a row with none. The row of `busy` waits for its
// pass. The row that `refusal` names shows the words of the server under it,
// and takes the error mark.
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
  onOpen: (key: string) => void
}

function Table({ rows, stateKnown, refusal = null, actions, busy = null, onOpen }: TableProps) {
  const { t, i18n } = useTranslation()
  // An admin reads the text of the server under the kind of a failure (rowLines).
  const role = useSession()?.identity.role ?? "viewer"
  const lang = i18n.language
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
              <span className="flex min-w-0 flex-wrap items-baseline gap-x-2 font-mono">
                <NameButton row={row.original} struck={struck} />
                {rowLabels(row.original.entry).map((label) => (
                  <span key={label.key} className="text-muted-foreground font-sans text-xs">
                    {t(label.key, label.values)}
                  </span>
                ))}
                {mark ? (
                  <span className="text-muted-foreground font-sans text-xs">{t(`blocklists.mark.${mark}`)}</span>
                ) : null}
              </span>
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
          id: "lastRead" satisfies ColumnId,
          header: t("blocklists.lastRead"),
          cell: ({ row }) => {
            const time = lastReadTime(row.original.report?.last_attempt)
            return time === null ? null : (
              <>
                <PhoneLabel text={t("blocklists.lastRead")} />
                {time}
              </>
            )
          },
        }),
        helper.display({
          id: "nextRead" satisfies ColumnId,
          header: () => <CodeTip info={t("blocklists.nextReadInfo")}>{t("blocklists.nextRead")}</CodeTip>,
          cell: ({ row }) => <NextRead source={row.original.report} labeled />,
        }),
        helper.display({
          id: "actions" satisfies ColumnId,
          header: "",
          cell: ({ row }) => <ActionsCell row={row.original} />,
        }),
      ]),
    [t, lang, stateKnown],
  )
  // The key of the console names each row, also a new one.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.key })
  return (
    <RowPartsOf value={{ actions, onOpen }}>
      <DataTable
        table={table}
        label={t("blocklists.title")}
        phone="stack"
        columns={COLUMN_CLASS}
        // On a phone, an empty element after the name and the menu breaks the line.
        rowClass="max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1 max-md:after:order-1 max-md:after:h-0 max-md:after:basis-full"
        group={(row) => {
          const source = row.original.report
          const lines = source ? troubleLines(source, role) : []
          const refused = refusal !== null && refusal.key === row.original.key ? refusal.problem : null
          const mark = refused
            ? "border-l-crimson"
            : row.original.mark
              ? MARK_CLASS[row.original.mark]
              : "border-l-transparent"
          return {
            "aria-busy": busy === row.original.entry.id,
            className: `border-l-2 ${mark}`,
            under:
              lines.length > 0 || refused !== null ? (
                <div className="flex flex-col gap-1">
                  {refused ? <p className="text-crimson text-sm break-words">{problemText(refused, t)}</p> : null}
                  <TroubleLines lines={lines} />
                </div>
              ) : null,
          }
        }}
      />
    </RowPartsOf>
  )
}

// What the cells take from the page. The page makes new functions at each render, so the cells read them
// here, and the columns stay the same. Each cell then stays mounted, with an open menu.
type RowParts = Pick<TableProps, "actions" | "onOpen">
const RowPartsOf = createContext<RowParts | null>(null)

function ActionsCell({ row }: { row: JoinedRow }) {
  return use(RowPartsOf)?.actions?.(row) ?? null
}

// The name of the list, as the button that opens it in full.
function NameButton({ row, struck }: { row: JoinedRow; struck: string }) {
  const { t } = useTranslation()
  const parts = use(RowPartsOf)
  const id = String(row.entry.id ?? "")
  return (
    <button
      type="button"
      data-open-list={row.key}
      aria-label={t("blocklists.open", { id })}
      onClick={() => parts?.onOpen(row.key)}
      className={`decoration-muted-foreground/50 hover:decoration-foreground focus-visible:outline-ring rounded-sm text-left break-all underline underline-offset-4 focus-visible:outline-2 ${struck}`}
    >
      {id}
    </button>
  )
}

// The time of the next read of a row, or "Soon". A time that passes while
// the page is open turns to "Soon": the cell sets one timer to the time of
// the read (nextReadWait), and none once the time has passed. A new report
// clears the timer and sets its own.
export function NextRead({ source, labeled = false }: { source: SourceReport | null; labeled?: boolean }) {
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
      {labeled ? <PhoneLabel text={t("blocklists.nextRead")} info={t("blocklists.nextReadInfo")} /> : null}
      {typeof next === "string" ? next : t(next.key, next.values)}
    </>
  )
}

// Why a list needs a look, in small text.
export function TroubleLines({ lines }: { lines: RowLine[] }) {
  const { t } = useTranslation()
  if (lines.length === 0) return null
  return (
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
  )
}
