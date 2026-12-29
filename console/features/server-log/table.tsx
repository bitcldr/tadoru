import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type RefObject, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { useIsMobile } from "@/hooks/use-mobile"
import type { LogLine } from "@/lib/api/logs"
import { SERVER_LOG_LEVELS, type ServerLogRange } from "@/lib/polling/server-log-filters"
import { LevelMark } from "@/features/server-log/level-mark"
import { lineTime, messageOf } from "@/features/server-log/lines"

type ColumnId = "time" | "level" | "source" | "message"

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, LogLine>()

// Opens a line in the drawer. `opener` is the button of its row, which takes the focus back.
export type OpenLine = (line: LogLine, opener: HTMLElement) => void

// What the cells take from the table, so the columns stay the same between two polls, and no cell
// mounts again. The table reads the width of the screen once for all its rows.
type RowParts = { range: ServerLogRange; onOpen: OpenLine; phone: boolean }
const RowPartsOf = createContext<RowParts | null>(null)

function useRowParts(): RowParts {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A cell of the server log needs its LineTable.")
  return parts
}

// On a phone the header row hides, and each row has the time, the level and the source, then the
// message at the full width of the row. Each value then has its label (PhoneLabel), which a screen
// reader hears.
const ROW_CLASS = "max-md:flex-wrap max-md:items-baseline max-md:gap-x-4 max-md:gap-y-1"

// The column of the time is wider where the time holds the day. A screen between a phone and 1024 px
// has no column of the source, so the message has room, and one up to 1280 px cuts a long source. The
// drawer has the whole one.
function columnClass(range: ServerLogRange): Readonly<Record<ColumnId, ColumnClass>> {
  return {
    time: { head: range === "15m" || range === "1h" ? "w-24" : "w-36", cell: "tabular-nums max-md:text-xs" },
    level: { head: "w-28", cell: "max-md:text-xs" },
    source: {
      head: "w-44 max-lg:hidden xl:w-68",
      cell: "md:max-lg:hidden md:truncate max-md:basis-full max-md:text-xs",
    },
    message: { cell: "max-md:basis-full" },
  }
}

// The lines of one page, newest first: the time, the level, the source and the message. A click on a
// row, or Enter or Space on its time, opens the line. A message shows two lines at most, and a page
// holds 500 lines at most, so the table keeps every row in the DOM with its whole message, and the
// find of the browser reaches each of them. The browser does not move the view when lines come in
// above it.
export function LineTable({
  lines,
  range,
  box,
  run,
  onOpen,
}: {
  lines: readonly LogLine[]
  range: ServerLogRange
  // The scroll box, whose place tells the poll whether the reader sees the top.
  box: RefObject<HTMLDivElement | null>
  // The count of the runs of the server that the panel saw. The key of a row holds it, so a row of
  // a new run never reuses the row of an old line with the same seq.
  run: number
  onOpen: OpenLine
}) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "time" satisfies ColumnId,
          header: () => <CodeTip info={t("serverLog.timeInfo")}>{t("serverLog.column.time")}</CodeTip>,
          cell: ({ row }) => <TimeCell line={row.original} />,
        }),
        helper.display({
          id: "level" satisfies ColumnId,
          header: () => <LevelTip label={t("serverLog.column.level")} />,
          cell: ({ row }) => <LevelCell line={row.original} />,
        }),
        helper.display({
          id: "source" satisfies ColumnId,
          header: t("serverLog.source"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("serverLog.source")} />
              <span title={row.original.target} className="text-muted-foreground font-mono">
                {row.original.target}
              </span>
            </>
          ),
        }),
        helper.display({
          id: "message" satisfies ColumnId,
          header: t("serverLog.column.message"),
          cell: ({ row }) => <MessageCell line={row.original} />,
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: lines, getRowId: (line) => `${run}-${line.seq}` })
  return (
    <RowPartsOf value={{ range, onOpen, phone }}>
      <DataTable
        table={table}
        label={t("serverLog.rows")}
        phone="stack"
        columns={columnClass(range)}
        opens={() => true}
        box="fit:max-h-none relative max-h-[70dvh] overflow-auto rounded-lg border [overflow-anchor:none]"
        boxRef={box}
        tableClass="table-fixed"
        headClass="bg-background sticky top-0 z-10"
        rowClass={(row) => (row.original.level === "error" ? `${ROW_CLASS} bg-crimson/5` : ROW_CLASS)}
      />
    </RowPartsOf>
  )
}

function TimeCell({ line }: { line: LogLine }) {
  const { t } = useTranslation()
  const { range, onOpen } = useRowParts()
  const { text, full } = lineTime(line.at_ms, range)
  return (
    <>
      <PhoneLabel text={t("serverLog.column.time")} info={t("serverLog.timeInfo")} />
      <OpenRow
        label={t("serverLog.open", { time: text })}
        title={full}
        onClick={(event) => onOpen(line, event.currentTarget)}
      >
        {text}
      </OpenRow>
    </>
  )
}

// A phone has no header "Level" with the tip of the levels, so there the word opens its own meaning.
function LevelCell({ line: { level } }: { line: LogLine }) {
  const { t } = useTranslation()
  const { phone } = useRowParts()
  const word = t(`serverLog.level.${level}`)
  return (
    <>
      <PhoneLabel text={t("serverLog.column.level")} />
      <LevelMark level={level}>
        {phone ? <CodeTip info={t(`serverLog.levelInfo.${level}`)}>{word}</CodeTip> : word}
      </LevelMark>
    </>
  )
}

// The message as React text, never as HTML. A long path or address breaks inside the cell.
function MessageCell({ line }: { line: LogLine }) {
  const { t } = useTranslation()
  return (
    <>
      <span className="sr-only md:hidden">
        <PhoneLabel text={t("serverLog.column.message")} />
      </span>
      <span dir="ltr" className="line-clamp-2 wrap-anywhere">
        {messageOf(line)}
      </span>
    </>
  )
}

// The name of the column Level, with a popup that says what each level means. A tap, a click,
// Enter or Space opens it. A resting pointer opens nothing, as for every help popup.
function LevelTip({ label }: { label: string }) {
  const { t } = useTranslation()
  return (
    <Popover>
      <PopoverTrigger
        render={
          <button
            type="button"
            className="decoration-muted-foreground cursor-help underline decoration-dotted underline-offset-4"
          />
        }
      >
        {label}
      </PopoverTrigger>
      <PopoverContent
        align="start"
        className="max-h-(--available-height) w-96 max-w-(--available-width) gap-2 overflow-y-auto p-3 text-sm"
      >
        <PopoverTitle className="font-semibold">{t("serverLog.levelTip")}</PopoverTitle>
        <dl className="flex flex-col gap-2">
          {SERVER_LOG_LEVELS.map((level) => (
            <div key={level}>
              <dt className="text-foreground">{t(`serverLog.level.${level}`)}</dt>
              <dd className="text-muted-foreground">{t(`serverLog.levelInfo.${level}`)}</dd>
            </div>
          ))}
        </dl>
      </PopoverContent>
    </Popover>
  )
}
