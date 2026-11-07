// The parts of a record line as the server writes it, such as
// `www.home.arpa. 300 IN A 192.168.1.10`. The Zones and the Cache pages show
// each part with its label (03-design-system.md, "Words"). This file gives
// keys of common.json and no English.
import { recordTypeInfoKey } from "./query-rows.ts"

// The parts of one record line. The owner is relative to the apex, or whole
// where no apex is given, and the type carries a class other than IN, such as
// "CH TXT". An empty part is not on the line.
export type RecordParts = { owner: string; ttl: string; type: string; data: string }

// A name without its final dot.
export function withoutFinalDot(name: string): string {
  return name.endsWith(".") ? name.slice(0, -1) : name
}

// The name of a zone as the console shows it: without its final dot, and "."
// for the root zone, which would be empty with no dot.
export function zoneName(name: string): string {
  return name === "." ? name : withoutFinalDot(name)
}

// "@" for the apex, "ns" for ns.home.arpa. in home.arpa. A name outside the
// zone stays absolute.
export function relativeOwner(owner: string, apex: string): string {
  const bare = withoutFinalDot(owner)
  const name = bare.toLowerCase()
  const zone = withoutFinalDot(apex).toLowerCase()
  if (name === zone) return "@"
  if (name.endsWith(`.${zone}`)) return bare.slice(0, bare.length - zone.length - 1)
  return owner
}

// owner, an optional TTL, class, type and data. A class and a type start
// with a letter, so a TTL is never read as a class.
const RECORD_LINE = /^(\S+)\s+(?:(\d+)\s+)?([A-Za-z]\S*)\s+([A-Za-z]\S*)\s+(\S.*?)\s*$/s

// Splits a master file line into its parts. The data is the rest of the line
// after the type, as the server wrote it. A new record of a zone draft can
// have no TTL. With no apex, the name stays whole: the name that the server
// gets for a new record, and every name of the cache. A line that does not
// read gives the whole line as data.
export function splitRecord(line: string, apex: string | null): RecordParts {
  const match = RECORD_LINE.exec(line)
  if (match === null) return { owner: "", ttl: "", type: "", data: line }
  const [, owner = "", ttl = "", recordClass = "", type = "", data = ""] = match
  return {
    owner: apex === null ? owner : relativeOwner(owner, apex),
    ttl,
    type: recordClass.toUpperCase() === "IN" ? type : `${recordClass} ${type}`,
    data,
  }
}

// The label of each part of a record line, in the order of the line, as
// LabeledRecord draws them. A part that the line does not have is left out.
export type LabeledPart = {
  key: "recordLine.owner" | "recordLine.ttl" | "recordLine.type" | "recordLine.data"
  value: string
}

export function labeledParts(parts: RecordParts): LabeledPart[] {
  const all: LabeledPart[] = [
    { key: "recordLine.owner", value: parts.owner },
    { key: "recordLine.ttl", value: parts.ttl },
    { key: "recordLine.type", value: parts.type },
    { key: "recordLine.data", value: parts.data },
  ]
  return all.filter((part) => part.value !== "")
}

// The key of the plain description of the type of a record line, or null for
// a type with none. A class other than IN comes before the type, as in
// "CH TXT" (splitRecord), so the type is the last word.
export function lineTypeInfoKey(type: string): string | null {
  return recordTypeInfoKey(type.split(" ").at(-1) ?? "")
}
