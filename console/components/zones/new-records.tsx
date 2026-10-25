"use client"

import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { editId, type RecordEdit } from "@/lib/zones/records-draft"

type NewRecordsProps = {
  edits: readonly RecordEdit[]
  onUndo: (id: string) => void
}

// The records that the draft adds. They are not in the table, because the
// server gives its order. Each line is the record as the review sends it.
export function NewRecords({ edits, onUndo }: NewRecordsProps) {
  const { t } = useTranslation()
  const adds = edits.filter((edit): edit is Extract<RecordEdit, { kind: "add" }> => edit.kind === "add")
  if (adds.length === 0) return null
  return (
    <section aria-labelledby="new-records" className="flex flex-col gap-2">
      <h2 id="new-records" className="text-sm font-semibold">
        {t("zones.edit.newTitle")}
      </h2>
      <ul className="divide-y rounded-lg border">
        {adds.map((edit) => (
          <li key={editId(edit)} className="flex items-center gap-3 px-3 py-1.5 text-sm">
            <span className="min-w-0 flex-1 font-mono wrap-anywhere">{edit.line}</span>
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
