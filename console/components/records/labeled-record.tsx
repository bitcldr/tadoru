import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type LabeledPart, labeledParts, lineTypeInfoKey, type RecordParts } from "@/lib/record-line"

type LabeledRecordProps = {
  record: RecordParts
  // The description of the TTL in the words of the page: a TTL of a zone says
  // how long other servers keep the record, and one of the cache how long the
  // cache keeps it.
  ttlInfo: string
  className?: string
}

// A record as a line of a zone file, with the label of each part before it:
// Name, TTL with its tip, Type with the tip of the type, and Data for the whole
// data (03-design-system.md, "Words"). labeledParts leaves out a part that
// the line does not have. The labels use the interface face in
// muted-foreground, and the values the mono face. The parts wrap, and each
// value wraps anywhere, so the line fits 360 px.
export function LabeledRecord({ record, ttlInfo, className = "" }: LabeledRecordProps) {
  const { t } = useTranslation()
  return (
    <span className={`flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5 font-mono ${className}`}>
      {labeledParts(record).map((part) => (
        // The space after the label keeps the two apart in a copy and for a
        // screen reader.
        <span key={part.key} className="min-w-0 wrap-anywhere">
          <span className="text-muted-foreground mr-1 font-sans font-normal">
            {part.key === "recordLine.ttl" ? <CodeTip info={ttlInfo}>{t("recordLine.ttl")}</CodeTip> : t(part.key)}{" "}
          </span>
          <PartValue part={part} />
        </span>
      ))}
    </span>
  )
}

function PartValue({ part }: { part: LabeledPart }) {
  switch (part.key) {
    case "recordLine.owner":
      return <span className="font-medium">{part.value}</span>
    case "recordLine.ttl":
      return <span className="tabular-nums">{part.value}</span>
    case "recordLine.type":
      return <RecordType type={part.value} />
    case "recordLine.data":
      return part.value
  }
}

// A record type, such as MX or CH TXT, with its plain description where the
// console has one.
export function RecordType({ type }: { type: string }) {
  const { t } = useTranslation()
  const key = lineTypeInfoKey(type)
  return <CodeTip info={key === null ? null : t(key)}>{type}</CodeTip>
}
