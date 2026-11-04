import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import type { SetTtl } from "@/lib/api/zones"
import { LabeledRecord } from "@/components/records/labeled-record"
import { editId, type RecordEdit, setKey, ttlId } from "@/features/zones/records-draft"
import { shownSet } from "@/features/zones/review-rows"
import { relativeOwner, splitRecord } from "@/lib/record-line"

type NewRecordsProps = {
  edits: readonly RecordEdit[]
  onUndo: (id: string) => void
}

// The records that the draft adds. They are not in the table, because the
// server gives its order. Each line has the parts of the record as the
// review sends it, with the whole name, and a label on each part.
export function NewRecords({ edits, onUndo }: NewRecordsProps) {
  const { t } = useTranslation()
  const adds = edits.filter((edit): edit is Extract<RecordEdit, { kind: "add" }> => edit.kind === "add")
  if (adds.length === 0) return null
  return (
    <section aria-labelledby="new-records" className="flex flex-col gap-2">
      <h2 id="new-records" tabIndex={-1} className="text-sm font-semibold outline-none">
        {t("zones.edit.newTitle")}
      </h2>
      <ul className="divide-y rounded-lg border">
        {adds.map((edit) => (
          <li key={editId(edit)} className="flex items-center gap-3 px-3 py-1.5 text-sm">
            <LabeledRecord record={splitRecord(edit.line, null)} ttlInfo={t("zones.ttlInfo")} className="flex-1" />
            <Button
              variant="ghost"
              size="xs"
              onClick={() => onUndo(editId(edit))}
              aria-label={t("zones.edit.undoLabel", { record: edit.line })}
            >
              {t("zones.edit.undo")}
            </Button>
          </li>
        ))}
      </ul>
    </section>
  )
}

type NewTtlsProps = {
  ttls: readonly SetTtl[]
  // The sets that no record keeps, by setKey. The save waits for them.
  empty: ReadonlySet<string>
  apex: string
  onUndo: (id: string) => void
}

// The new TTL of each set that the draft changes. A TTL belongs to the whole
// set and not to one row, so it has its own "Undo" here. Each row of the set
// shows it in the table. The name, the TTL and the type each have their
// label (03-design-system.md, "Words").
export function NewTtls({ ttls, apex, empty, onUndo }: NewTtlsProps) {
  const { t } = useTranslation()
  if (ttls.length === 0) return null
  return (
    <section aria-labelledby="new-ttls" className="flex flex-col gap-2">
      <h2 id="new-ttls" tabIndex={-1} className="text-sm font-semibold outline-none">
        {t("zones.edit.newTtlsTitle")}
      </h2>
      <ul className="divide-y rounded-lg border">
        {ttls.map((entry) => {
          const set = `${relativeOwner(entry.owner, apex)} ${entry.type}`
          const key = setKey(entry.owner, entry.type)
          const id = ttlId(key)
          return (
            <li key={id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 text-sm">
              <LabeledRecord
                record={{ ...shownSet(entry, apex), ttl: String(entry.ttl) }}
                ttlInfo={t("zones.ttlInfo")}
                className="flex-1"
              />
              <Button
                variant="ghost"
                size="xs"
                onClick={() => onUndo(id)}
                aria-label={t("zones.edit.undoTtlLabel", { set })}
              >
                {t("zones.edit.undo")}
              </Button>
              {empty.has(key) ? <p className="text-crimson w-full font-medium">{t("zones.edit.emptySet")}</p> : null}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
