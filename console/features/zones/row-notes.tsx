import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { formatHourOfDate } from "@/lib/format"
import { type NoteLine, utcText } from "@/features/zones/notes"

// The expiry time and the comment of a record, under its data, as labeled
// values (docs/06-serve/05-replace-and-notes.md, "The comment and the expiry
// time on the page"). The labels use the interface face in muted-foreground
// at 400, as the labels of the data fields do. The comment is the words of a
// person, so it is body text in the interface face. A value that the draft
// changes shows struck through, with the new value under it. The time is the
// local time of the browser, to the minute, and its tip gives UTC, as the zone
// file writes it. A time at or before the read says "Past its expiry time" in
// ochre, so the word carries the state.
export function RowNotes({ lines }: { lines: NoteLine[] }) {
  const { t } = useTranslation()
  if (lines.length === 0) return null
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-sans text-sm">
      {lines.map((line) => (
        <div key={line.kind} className="contents">
          <dt className="text-muted-foreground">
            {t(line.kind === "expiry" ? "zones.notes.expiry" : "zones.notes.comment")}
          </dt>
          <dd className="flex min-w-0 flex-col gap-0.5">
            {line.kind === "expiry" ? (
              <>
                {line.old === undefined ? null : <Expiry at={line.old} struck />}
                <Expiry at={line.at} past={line.past} struck={line.struck === true} />
              </>
            ) : (
              <>
                {line.old === undefined ? null : <Comment text={line.old} struck />}
                <Comment text={line.text} struck={line.struck === true} />
              </>
            )}
          </dd>
        </div>
      ))}
    </dl>
  )
}

function Expiry({ at, past = false, struck = false }: { at: number | null; past?: boolean; struck?: boolean }) {
  const { t } = useTranslation()
  if (at === null) {
    return <span className={struck ? "text-muted-foreground line-through" : ""}>{t("zones.notes.noExpiry")}</span>
  }
  // A struck time is a plain span: a line through a wrapper does not reach the
  // button of a tip, and a time that leaves needs no tip (review RN6-A-003).
  if (struck) {
    return (
      <span className="text-muted-foreground font-mono tabular-nums line-through">{formatHourOfDate(at * 1000)}</span>
    )
  }
  return (
    <span className="flex flex-wrap items-baseline gap-x-2">
      <CodeTip info={utcText(at)} className="font-mono tabular-nums">
        {formatHourOfDate(at * 1000)}
      </CodeTip>
      {past ? <span className="text-ochre">{t("zones.notes.past")}</span> : null}
    </span>
  )
}

function Comment({ text, struck = false }: { text: string | null; struck?: boolean }) {
  const { t } = useTranslation()
  const shown = text ?? t("zones.notes.noComment")
  return <span className={`wrap-anywhere ${struck ? "text-muted-foreground line-through" : ""}`}>{shown}</span>
}
