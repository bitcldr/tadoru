// The search of the records of a zone, as pure functions. The page reads the rest of the zone before
// it says that a search is complete (records-part.tsx), so these functions take the loaded lines.
import type { RecordLine } from "../../../lib/api/zones.ts"
import { splitRecord, withoutFinalDot } from "../../../lib/record-line.ts"

// The text of the field and the type that is on, each empty where it keeps every record.
export type RecordFind = { text: string; type: string }

export function isFinding({ text, type }: RecordFind): boolean {
  return text.trim() !== "" || type !== ""
}

// True where the name, the data or the comment of the line holds the text. The name counts as the
// table shows it, relative to the zone, because every name of the zone holds the name of the zone. A
// text that ends with the name of the zone is a whole name, so it looks at the whole names.
function matcher(text: string, apex: string): (line: RecordLine) => boolean {
  const wanted = withoutFinalDot(text.trim().toLowerCase())
  if (wanted === "") return () => true
  const zone = withoutFinalDot(apex.toLowerCase())
  const whole = zone !== "" && (wanted === zone || wanted.endsWith(`.${zone}`))
  return (line) => {
    const { owner, data } = splitRecord(line.record, apex)
    const absolute = owner === "@" ? zone : `${owner.toLowerCase()}.${zone}`
    return (
      (whole ? absolute : owner.toLowerCase()).includes(wanted) ||
      data.toLowerCase().includes(wanted) ||
      (line.comment ?? "").toLowerCase().includes(wanted)
    )
  }
}

export function findRecords(records: readonly RecordLine[], find: RecordFind, apex: string): readonly RecordLine[] {
  if (!isFinding(find)) return records
  const matches = matcher(find.text, apex)
  return records.filter(
    (line) => (find.type === "" || splitRecord(line.record, apex).type === find.type) && matches(line),
  )
}

export type TypeCount = { type: string; count: number }

// Each type that the lines hold, by name, with the count of its records that the text finds. A type
// with none keeps its place, so the buttons do not move while the user types.
export function typeCounts(records: readonly RecordLine[], text: string, apex: string): TypeCount[] {
  const matches = matcher(text, apex)
  const counts = new Map<string, number>()
  for (const line of records) {
    const { type } = splitRecord(line.record, apex)
    counts.set(type, (counts.get(type) ?? 0) + (matches(line) ? 1 : 0))
  }
  return [...counts].map(([type, count]) => ({ type, count })).sort((a, b) => (a.type < b.type ? -1 : 1))
}
