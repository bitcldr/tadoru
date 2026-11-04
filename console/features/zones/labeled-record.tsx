import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type LabeledPart, labeledParts, lineTypeInfoKey, type RecordParts } from "@/features/zones/view"

// A record as a line of a zone file, with the label of each part before it:
// Name, TTL with its tip, Type with the tip of the type, and Data for the whole
// data (03-design-system.md, "Words"). labeledParts leaves out a part that
// the line does not have. The labels use the interface face in
// muted-foreground, and the values the mono face. The parts wrap, and each
// value wraps anywhere, so the line fits 360 px.
export function LabeledRecord({ record, className = "" }: { record: RecordParts; className?: string }) {
  const { t } = useTranslation()
  return (
    <span className={`flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5 font-mono ${className}`}>
      {labeledParts(record).map((part) => (
        // The space after the label keeps the two apart in a copy and for a
        // screen reader.
        <span key={part.key} className="min-w-0 wrap-anywhere">
          <span className="text-muted-foreground mr-1 font-sans font-normal">
            {part.key === "zones.ttl" ? (
              <CodeTip info={t("zones.ttlInfo")}>{t("zones.ttl")}</CodeTip>
            ) : (
              t(part.key)
            )}{" "}
          </span>
          <PartValue part={part} />
        </span>
      ))}
    </span>
  )
}

function PartValue({ part }: { part: LabeledPart }) {
  switch (part.key) {
    case "zones.owner":
      return <span className="font-medium">{part.value}</span>
    case "zones.ttl":
      return <span className="tabular-nums">{part.value}</span>
    case "zones.type":
      return <RecordType type={part.value} />
    case "zones.data":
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
