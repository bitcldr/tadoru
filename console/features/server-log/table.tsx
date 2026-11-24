import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type RefObject, useContext, useLayoutEffect, useMemo, useRef } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { useIsMobile } from "@/hooks/use-mobile"
import type { LogLine } from "@/lib/api/logs"
import { SERVER_LOG_LEVELS, type ServerLogRange } from "@/lib/polling/server-log-filters"
import { foldOf, levelWord, lineTime } from "@/features/server-log/lines"

// The rows that the user unfolded, by the seq of their line, and the change of one.
export type Fold = { open: ReadonlySet<number>; onFold: (seq: number, open: boolean) => void }

type ColumnId = "time" | "level" | "line"

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, LogLine>()

// What the cells take from the table. The fold changes at each unfold, so the cells read it here,
// and the columns stay the same. No cell then mounts again, and the button of the fold keeps its
// focus. The table reads the width of the screen once for all its rows.
type RowParts = { range: ServerLogRange; fold: Fold; phone: boolean }
const RowPartsOf = createContext<RowParts | null>(null)

function useRowParts(): RowParts {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A cell of the server log needs its LineTable.")
  return parts
}

// On a phone the header row hides, and each row has two lines: the time and the level, then the
// line at the full width of the row. Each value then has its label (PhoneLabel), which a screen
// reader hears.
const ROW_CLASS = "max-md:flex-wrap max-md:items-baseline max-md:gap-x-4 max-md:gap-y-1"

// The column of the time is wider where the time holds the day.
function columnClass(range: ServerLogRange): Readonly<Record<ColumnId, ColumnClass>> {
  return {
    time: { head: range === "15m" || range === "1h" ? "w-24" : "w-36", cell: "tabular-nums max-md:text-xs" },
    level: { head: "w-24", cell: "max-md:text-xs" },
    line: { cell: "max-md:basis-full" },
  }
}

// The lines of one page, newest first: the time, the level and the line as the log wrote it.
// A line of text wraps, so the rows have no fixed height, and a page holds 500 lines at most, so
// the table keeps every row in the DOM, and the find of the browser reaches each of them. The
// browser does not move the view when lines come in above it.
export function LineTable({
  lines,
  range,
  box,
  run,
  fold,
}: {
  lines: readonly LogLine[]
  range: ServerLogRange
  // The scroll box, whose place tells the poll whether the reader sees the top.
  box: RefObject<HTMLDivElement | null>
  // The count of the runs of the server that the panel saw. The key of a row holds it, so a row of
  // a new run never reuses the row of an old line with the same seq.
  run: number
  fold: Fold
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
          id: "line" satisfies ColumnId,
          header: t("serverLog.column.line"),
          cell: ({ row }) => <LineCell line={row.original} />,
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: lines, getRowId: (line) => `${run}-${line.seq}` })
  return (
    <RowPartsOf value={{ range, fold, phone }}>
      <DataTable
        table={table}
        label={t("serverLog.rows")}
        phone="stack"
        size="wrap"
        columns={columnClass(range)}
        box="max-h-[70dvh] overflow-auto rounded-lg border [overflow-anchor:none]"
        boxRef={box}
        tableClass="table-fixed"
        headClass="bg-background sticky top-0 z-10"
        rowClass={ROW_CLASS}
      />
    </RowPartsOf>
  )
}

function TimeCell({ line }: { line: LogLine }) {
  const { t } = useTranslation()
  const { range } = useRowParts()
  return (
    <>
      <PhoneLabel text={t("serverLog.column.time")} info={t("serverLog.timeInfo")} />
      <Time line={line} range={range} />
    </>
  )
}

// A phone has no header "Level" with the tip of the levels, so there the word opens its own meaning.
function LevelCell({ line }: { line: LogLine }) {
  const { t } = useTranslation()
  const { phone } = useRowParts()
  return (
    <>
      <PhoneLabel text={t("serverLog.column.level")} />
      <Level line={line} tip={phone} />
    </>
  )
}

function LineCell({ line }: { line: LogLine }) {
  const { t } = useTranslation()
  const { fold } = useRowParts()
  return (
    <>
      <span className="text-xs">
        <PhoneLabel text={t("serverLog.column.line")} />
      </span>
      <Text line={line} fold={fold} />
    </>
  )
}

function Time({ line, range }: { line: LogLine; range: ServerLogRange }) {
  const { text, full } = lineTime(line.at_ms, range)
  return <span title={full}>{text}</span>
}

const LEVEL_CLASS = { crimson: "text-crimson", ochre: "text-ochre", muted: "text-muted-foreground" } as const

// The word of the level carries it, so the color is never alone. With `tip`, the word opens the
// meaning of its level.
function Level({ line, tip = false }: { line: LogLine; tip?: boolean }) {
  const { t } = useTranslation()
  const { key, color } = levelWord(line.level)
  const className = color === null ? undefined : LEVEL_CLASS[color]
  if (tip)
    return (
      <CodeTip info={t(`serverLog.levelInfo.${line.level}`)} className={className}>
        {t(key)}
      </CodeTip>
    )
  return <span className={className}>{t(key)}</span>
}

// The line as the server gives it. React writes it as text, never as HTML. The console never reads
// it, because its form can be text or JSON. A long path or address breaks inside the cell.
//
// A line of more than 600 characters or 5 lines folds (foldOf). Where the browser knows
// hidden="until-found", the rest stays in the DOM with it, so the find of the browser still finds
// it, and a find that opens it unfolds the row (the event beforematch). The rest is then a block
// while it is folded, because the browser hides content of until-found only in a box that is not
// inline. Elsewhere, such as in an older Safari, the rest has a plain hidden. React
// types `hidden` as a boolean, so a layout effect sets until-found before the browser paints.
function Text({ line, fold }: { line: LogLine; fold: Fold }) {
  const { t } = useTranslation()
  const { shown, hidden } = foldOf(line.line)
  const open = fold.open.has(line.seq)
  const rest = useRef<HTMLSpanElement>(null)
  const { onFold } = fold
  const { seq } = line
  const findable = untilFound()
  useLayoutEffect(() => {
    const node = rest.current
    if (node === null || !findable) return
    if (open) node.removeAttribute("hidden")
    else node.setAttribute("hidden", "until-found")
    const unfold = () => onFold(seq, true)
    node.addEventListener("beforematch", unfold)
    return () => node.removeEventListener("beforematch", unfold)
  }, [open, onFold, seq, hidden, findable])
  return (
    <>
      <span dir="ltr" className="font-mono [overflow-wrap:anywhere] whitespace-pre-wrap">
        {shown}
        {hidden === "" ? null : findable ? (
          <span ref={rest} className={open ? undefined : "block"}>
            {hidden}
          </span>
        ) : (
          <span hidden={!open}>{hidden}</span>
        )}
      </span>
      {hidden === "" ? null : (
        <span className="block">
          <Button
            variant="link"
            size="sm"
            className="h-auto px-0"
            aria-expanded={open}
            onClick={() => onFold(seq, !open)}
          >
            {t(open ? "serverLog.less" : "serverLog.whole")}
          </Button>
        </span>
      )}
    </>
  )
}

// Whether the browser knows hidden="until-found": it then has the event beforematch.
function untilFound(): boolean {
  return typeof document !== "undefined" && "onbeforematch" in document.body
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
