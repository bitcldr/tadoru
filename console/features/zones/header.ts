// The header of the page of one zone, as text. The component gives `t`, so a
// test gives a stub and Node never loads i18next. The design is in
// docs/06-serve/01-zones.md.
import type { ZoneRow } from "../../lib/api/zones.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { textOf } from "../../lib/phrase.ts"
import { withoutFinalDot } from "../../lib/record-line.ts"
import { kindWord, zoneState } from "./view.ts"

// `name` has no final dot. `line` is "Primary. Takes updates. Serial 7." or
// "Stub, learned from its primaries.", or "Stub." `records` is the count line, or null
// where the server gives no count or the zone is a stub. `reason` is the words
// of the server for a zone that is not served as usual, or null.
export type ZoneHeader = { name: string; line: string; records: string | null; reason: string | null }

export function zoneHeader(zone: ZoneRow, now: number, lang: string, t: Translate): ZoneHeader {
  const name = withoutFinalDot(zone.name)
  if (zone.kind === "stub") {
    const key =
      zone.stub?.source === "learned"
        ? "zones.headerLearned"
        : zone.stub?.source === "static"
          ? "zones.headerStatic"
          : "zones.headerStub"
    return { name, line: t(key), records: null, reason: zone.reason ?? null }
  }
  const line = t("zones.header", {
    kind: textOf(kindWord(zone.kind), t),
    state: textOf(zoneState(zone, now, lang).word, t),
    serial: zone.serial ?? "–",
  })
  return { name, line, records: recordsLine(zone, t), reason: zone.reason ?? null }
}

function recordsLine(zone: ZoneRow, t: Translate): string | null {
  const { records, records_off: off } = zone
  if (records === undefined) return null
  if (off !== undefined && off > 0) return t("zones.headerRecordsOff", { records, off })
  return t("zones.headerRecords", { count: records })
}
