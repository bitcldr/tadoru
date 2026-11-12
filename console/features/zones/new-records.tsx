import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import type { ReplaceItem, SetTtl } from "@/lib/api/zones"
import { LabeledRecord } from "@/components/records/labeled-record"
import { editId, type RecordEdit, replaceId, setKey, ttlId } from "@/features/zones/records-draft"
import { shownSet } from "@/features/zones/review-rows"
import { noteLines, notesAfter, notesOfLine } from "@/features/zones/notes"
import { RowNotes } from "@/features/zones/row-notes"
import { relativeOwner, splitRecord } from "@/lib/record-line"

type NewRecordsProps = {
  edits: readonly RecordEdit[]
  // The adds whose TTL the server refuses as `lifetime-differs`, by edit id
  // (ttlConflicts), each with a line under it.
  conflicts: ReadonlySet<string>
  onUndo: (id: string) => void
}

// The records that the draft adds. They are not in the table, because the
// server gives its order. Each line has the parts of the record as the
// review sends it, with the whole name, and a label on each part.
export function NewRecords({ edits, conflicts, onUndo }: NewRecordsProps) {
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
          <li key={editId(edit)} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 text-sm">
            <LabeledRecord record={splitRecord(edit.line, null)} ttlInfo={t("zones.ttlInfo")} className="flex-1" />
            <Button
              variant="ghost"
              size="xs"
              onClick={() => onUndo(editId(edit))}
              aria-label={t("zones.edit.undoLabel", { record: edit.line })}
            >
              {t("zones.edit.undo")}
            </Button>
            {/* The comment and the expiry time that the new record gets. The
                dialog checked that a new time is to come, so none is past. */}
            <div className="w-full empty:hidden">
              <RowNotes lines={noteLines(notesAfter(notesOfLine(undefined), edit.notes, true), undefined, 0)} />
            </div>
            {conflicts.has(editId(edit)) ? <p className="text-crimson w-full">{t("zones.edit.ttlDiffers")}</p> : null}
          </li>
        ))}
      </ul>
    </section>
  )
}

type ReplacedSetsProps = {
  replaces: readonly ReplaceItem[]
  apex: string
  onUndo: (id: string) => void
}

// The sets that the draft replaces, each as its name and its type, with its
// own "Undo", above "New records". A replace belongs to a whole set, as a new
// TTL does (ADR-074).
export function ReplacedSets({ replaces, apex, onUndo }: ReplacedSetsProps) {
  const { t } = useTranslation()
  if (replaces.length === 0) return null
  return (
    <section aria-labelledby="replaced-sets" className="flex flex-col gap-2">
      <h2 id="replaced-sets" tabIndex={-1} className="text-sm font-semibold outline-none">
        {t("zones.replaceSet.listTitle")}
      </h2>
      <p className="text-muted-foreground text-sm">{t("zones.replaceSet.listHelp")}</p>
      <ul className="divide-y rounded-lg border">
        {replaces.map((entry) => {
          const id = replaceId(setKey(entry.owner, entry.type))
          return (
            <li key={id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 text-sm">
              <LabeledRecord record={shownSet(entry, apex)} ttlInfo={t("zones.ttlInfo")} className="flex-1" />
              <Button
                variant="ghost"
                size="xs"
                onClick={() => onUndo(id)}
                aria-label={t("zones.replaceSet.undoLabel", {
                  set: `${relativeOwner(entry.owner, apex)} ${entry.type}`,
                })}
              >
                {t("zones.edit.undo")}
              </Button>
            </li>
          )
        })}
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
              {empty.has(key) ? <p className="text-crimson w-full">{t("zones.edit.emptySet")}</p> : null}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
