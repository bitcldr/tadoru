import { useInfiniteQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { DetailDrawer, DrawerBar } from "@/components/forms/side-drawer"
import { Loading, PanelFailure } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { KeptValues } from "@/features/audit/kept-values"
import { FileList } from "@/features/audit/file-list"
import { madeFiles } from "@/features/audit/made"
import { madeChangeQuery } from "@/features/audit/revision-reads"
import type { RevisionRow } from "@/features/audit/revision-view"
import { Lines } from "@/features/audit/what"
import { useKept } from "@/hooks/use-kept"
import { textOf } from "@/lib/phrase"

type RevisionPanelProps = {
  // The row of the open panel, or null while it is closed.
  row: RevisionRow | null
  // The server keeps the files of the revision, so it can have the values.
  kept: boolean
  // "Roll back to this", or null for an account or a revision without it.
  onRollBack: (() => void) | null
  busy: boolean
  onClose: () => void
  finalFocus: () => HTMLElement | boolean | null
}

// One revision in full, in the drawer of one item: when, who and the state, then each setting that it
// changed with the value before and the value after.
export function RevisionPanel({ row, kept, onRollBack, busy, onClose, finalFocus }: RevisionPanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last revision while it closes, so its text does not go away during the animation.
  const shown = useKept(row)
  return (
    <DetailDrawer
      open={row !== null}
      onClose={onClose}
      title={shown === null ? "" : t("revisions.panel.title", { revision: shown.revision })}
      description={t("revisions.panel.about")}
      finalFocus={finalFocus}
      actions={
        onRollBack === null ? null : (
          <DrawerBar>
            <Button variant="outline" disabled={busy} onClick={onRollBack}>
              {t("revisions.rollBackTo")}
            </Button>
          </DrawerBar>
        )
      }
    >
      {shown === null ? null : (
        <>
          <Facts row={shown} />
          <section className="flex flex-col gap-4 text-sm">
            <h3 className="text-base font-semibold">{t("revisions.panel.changes")}</h3>
            {kept ? <Values key={shown.revision} row={shown} /> : <Kept key={shown.revision} row={shown} />}
          </section>
          {shown.summary === "" ? null : (
            <section className="flex flex-col gap-2 text-sm">
              <h3 className="text-base font-semibold">{t("revisions.panel.serverWords")}</h3>
              <p className="text-muted-foreground wrap-anywhere">{shown.summary}</p>
            </section>
          )}
        </>
      )}
    </DetailDrawer>
  )
}

function Facts({ row }: { row: RevisionRow }) {
  const { t } = useTranslation()
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
      <dt className="text-muted-foreground">{t("revisions.when")}</dt>
      <dd className="tabular-nums">{row.time}</dd>
      <dt className="text-muted-foreground">{t("revisions.who")}</dt>
      <dd className="wrap-anywhere">{textOf(row.who, t)}</dd>
      <dt className="text-muted-foreground">{t("revisions.state")}</dt>
      <dd className="wrap-anywhere">
        {t(row.state.key, row.state.values)}
        {row.problem === null ? null : <p className="text-muted-foreground mt-1">{row.problem}</p>}
      </dd>
    </dl>
  )
}

// A revision whose files the server no longer has: the values that the audit kept of a change that
// applied, or else the names alone.
function Kept({ row }: { row: RevisionRow }) {
  const names = <Names row={row} />
  if (!row.applied) return names
  return <KeptValues ledger="configuration" row={`r${row.revision}`} known={row.changed} fallback={names} />
}

// The names alone, for a revision whose values the server does not have.
function Names({ row }: { row: RevisionRow }) {
  const { t } = useTranslation()
  if (row.what === null) return <p className="text-muted-foreground">{t("revisions.panel.nothing")}</p>
  return (
    <>
      <Lines lines={row.what.all ?? row.what.short} />
      <p className="text-muted-foreground">{t("revisions.panel.namesOnly")}</p>
    </>
  )
}

function Values({ row }: { row: RevisionRow }) {
  const { t } = useTranslation()
  const read = useInfiniteQuery(madeChangeQuery(row.revision))
  if (read.data === undefined) {
    if (read.error === null) return <Loading rows={3} className="h-8" />
    // The server no longer has the two files, or an older server has no such answer.
    if (read.error.status === 404 || read.error.status === 405) return <Kept row={row} />
    return <PanelFailure problem={read.error} onRetry={() => void read.refetch()} busy={read.isFetching} />
  }
  const files = madeFiles(read.data.pages)
  if (files.length === 0) return <Names row={row} />
  return (
    <>
      <FileList files={files} />
      {read.hasNextPage ? (
        <Button
          variant="outline"
          size="sm"
          className="self-start"
          disabled={read.isFetchingNextPage}
          onClick={() => void read.fetchNextPage()}
        >
          {t("revisions.preview.more")}
        </Button>
      ) : null}
    </>
  )
}
