import type { RefObject } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { useIsMobile } from "@/hooks/use-mobile"
import type { LogLine } from "@/lib/api/logs"
import { SERVER_LOG_LEVELS, type ServerLogRange } from "@/lib/polling/server-log-filters"
import { levelWord, lineTime } from "@/features/server-log/lines"

// The lines of one page, newest first: the time, the level and the line as the log wrote it
// (docs/07-parity/05-server-log.md, "The table"). A line of text wraps, so the rows have no fixed
// height, and a page holds 500 lines at most, so the table keeps every row in the DOM. The browser
// does not move the view when lines come in above it.
export function LineTable({
  lines,
  range,
  box,
}: {
  lines: readonly LogLine[]
  range: ServerLogRange
  // The scroll box, whose place tells the poll whether the reader sees the top.
  box: RefObject<HTMLDivElement | null>
}) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  return (
    <div ref={box} className="max-h-[70dvh] overflow-auto rounded-lg border [overflow-anchor:none]">
      <table className="w-full table-fixed text-sm" aria-label={t("serverLog.rows")}>
        {phone ? null : (
          <thead className="bg-background text-muted-foreground sticky top-0 z-10 text-left">
            <tr className="h-10 border-b">
              <th scope="col" className={`px-3 font-normal ${timeWidth(range)}`}>
                <CodeTip info={t("serverLog.timeInfo")}>{t("serverLog.column.time")}</CodeTip>
              </th>
              <th scope="col" className="w-24 px-3 font-normal">
                <LevelTip label={t("serverLog.column.level")} />
              </th>
              <th scope="col" className="px-3 font-normal">
                {t("serverLog.column.line")}
              </th>
            </tr>
          </thead>
        )}
        <tbody>
          {lines.map((line) =>
            phone ? (
              <PhoneRow key={line.seq} line={line} range={range} />
            ) : (
              <WideRow key={line.seq} line={line} range={range} />
            ),
          )}
        </tbody>
      </table>
    </div>
  )
}

// The column of the time is wider where the time holds the day.
function timeWidth(range: ServerLogRange): string {
  return range === "15m" || range === "1h" ? "w-24" : "w-36"
}

const ROW_CLASS = "border-b align-top last:border-b-0"

function WideRow({ line, range }: { line: LogLine; range: ServerLogRange }) {
  return (
    <tr className={ROW_CLASS}>
      <td className="px-3 py-2 tabular-nums">
        <Time line={line} range={range} />
      </td>
      <td className="px-3 py-2">
        <Level line={line} />
      </td>
      <td className="px-3 py-2">
        <Text line={line} />
      </td>
    </tr>
  )
}

// On a phone the table has no head row, so each value has its label (PhoneLabel), and the line
// takes the whole width under the time and the level. A screen reader hears the labels.
function PhoneRow({ line, range }: { line: LogLine; range: ServerLogRange }) {
  const { t } = useTranslation()
  return (
    <tr className={ROW_CLASS}>
      <td className="flex flex-col gap-1 px-3 py-2">
        <div className="flex items-baseline gap-4 text-xs">
          <span className="tabular-nums">
            <PhoneLabel text={t("serverLog.column.time")} info={t("serverLog.timeInfo")} />
            <Time line={line} range={range} />
          </span>
          <span>
            <PhoneLabel text={t("serverLog.column.level")} />
            <Level line={line} tip />
          </span>
        </div>
        <div>
          <span className="text-xs">
            <PhoneLabel text={t("serverLog.column.line")} />
          </span>
          <Text line={line} />
        </div>
      </td>
    </tr>
  )
}

function Time({ line, range }: { line: LogLine; range: ServerLogRange }) {
  const { text, full } = lineTime(line.at_ms, range)
  return <span title={full}>{text}</span>
}

const LEVEL_CLASS = { crimson: "text-crimson", ochre: "text-ochre", muted: "text-muted-foreground" } as const

// The word of the level carries it, so the color is never alone (03-design-system.md, "Color").
// A phone has no head row with the tip of the levels, so there the word opens its own meaning.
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
function Text({ line }: { line: LogLine }) {
  return (
    <span dir="ltr" className="font-mono [overflow-wrap:anywhere] whitespace-pre-wrap">
      {line.line}
    </span>
  )
}

// The name of the column Level, with a popup that says what each level means. A tap, a click,
// Enter or Space opens it. A resting pointer opens nothing, as for every help popup (decision 536).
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
