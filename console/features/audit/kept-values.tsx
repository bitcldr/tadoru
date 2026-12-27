import { useQuery } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { Loading, PanelFailure } from "@/components/feedback/states"
import { FileList } from "@/features/audit/file-list"
import { whatOf } from "@/features/audit/changes"
import { keptFiles, keptNote, namesLeft } from "@/features/audit/kept"
import { entryQuery } from "@/features/audit/reads"
import { Lines } from "@/features/audit/what"
import type { AuditRow, KeptChanges } from "@/lib/api/audit"
import type { Changes } from "@/lib/api/revisions"

// What the audit kept of one change: each file with its settings, and a line where something is missing.
export function KeptFiles({ values, changed }: { values: KeptChanges; changed: Changes | null | undefined }) {
  const { t } = useTranslation()
  const files = keptFiles(values, changed ?? undefined)
  const note = keptNote(values)
  const left = namesLeft(values, changed)
  return (
    <>
      {files.length > 0 ? <FileList files={files} /> : null}
      {left === null ? null : <Lines lines={left.all ?? left.short} />}
      {note === null ? null : <p className="text-muted-foreground">{t(note.key, note.values)}</p>}
      {files.length === 0 && note === null ? <p className="text-muted-foreground">{t("audit.kept.nothing")}</p> : null}
    </>
  )
}

// The values of a row that another list shows, such as a revision whose files the server no longer has.
// Where the audit has none, it shows `fallback`. `known` has the names that the other list shows already,
// so they stay while the audit reads, and where the read fails.
export function KeptValues({
  ledger,
  row,
  known,
  fallback,
}: Pick<AuditRow, "ledger" | "row"> & { known: Changes | null; fallback: ReactNode }) {
  const read = useQuery(entryQuery({ ledger, row }))
  if (read.data === undefined) {
    if (read.error?.status === 404 || read.error?.status === 405) return fallback
    const what = known === null ? null : whatOf(known)
    return (
      <>
        {what === null ? null : <Lines lines={what.all ?? what.short} />}
        {read.error === null ? (
          <Loading rows={3} className="h-8" />
        ) : (
          <PanelFailure problem={read.error} onRetry={() => void read.refetch()} busy={read.isFetching} />
        )}
      </>
    )
  }
  const { values, changed } = read.data
  return values === undefined ? fallback : <KeptFiles values={values} changed={changed ?? known} />
}
