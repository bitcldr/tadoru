import { useInfiniteQuery } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { DetailDrawer, DrawerBar } from "@/components/forms/side-drawer"
import { Loading, PanelFailure } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { type Entry, madeFiles, type MadeFile, type MadeSetting } from "@/features/history/made"
import type { ValueText } from "@/features/history/preview"
import { madeChangeQuery } from "@/features/history/reads"
import { SettingName } from "@/features/history/setting-name"
import type { RevisionRow } from "@/features/history/view"
import { Line, Lines } from "@/features/history/what"
import { useKept } from "@/hooks/use-kept"
import { textOf } from "@/lib/phrase"

type RevisionPanelProps = {
  // The row of the open panel, or null while it is closed.
  row: RevisionRow | null
  // The server keeps the files of the revision, so it can have the values.
  kept: boolean
  // "Roll back to this", or null for a role or a revision without it.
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
            {kept ? <Values key={shown.revision} row={shown} /> : <Names row={shown} />}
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
    if (read.error.status === 404 || read.error.status === 405) return <Names row={row} />
    return <PanelFailure problem={read.error} onRetry={() => void read.refetch()} busy={read.isFetching} />
  }
  const files = madeFiles(read.data.pages)
  if (files.length === 0) return <Names row={row} />
  return (
    <>
      <ul role="list" className="flex flex-col gap-5">
        {files.map((file) => (
          <File key={file.file} file={file} />
        ))}
      </ul>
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

function File({ file }: { file: MadeFile }) {
  return (
    <li className="flex flex-col gap-3 wrap-anywhere">
      <span className="text-muted-foreground">
        <Line line={file.line} />
      </span>
      {file.settings && file.settings.length > 0 ? (
        <ul role="list" className="flex flex-col gap-4">
          {file.settings.map((setting) => (
            <Setting key={setting.setting} file={file.file} setting={setting} />
          ))}
        </ul>
      ) : null}
    </li>
  )
}

function Setting({ file, setting: { setting, change } }: { file: string; setting: MadeSetting }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-col gap-1.5">
      <h4 className="font-semibold">
        <SettingName file={file} setting={setting} withKey />
      </h4>
      <dl className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5">
        {change.kind === "values" ? (
          <>
            <Part label={t("revisions.panel.before")}>
              <Value value={change.before} />
            </Part>
            <Part label={t("revisions.panel.after")}>
              <Value value={change.after} />
            </Part>
          </>
        ) : (
          <>
            <Entries label={t("revisions.panel.added")} entries={change.added} />
            <Entries label={t("revisions.panel.removed")} entries={change.removed} />
            {change.changed.length === 0 ? null : (
              <Part label={t("revisions.panel.changed")}>
                <ul role="list" className="flex flex-col gap-1.5">
                  {change.changed.map((entry) => (
                    <li key={entry.name} className="font-mono text-[0.9em]">
                      {entry.name}
                      <span className="text-muted-foreground block line-through">{entry.before}</span>
                      <span className="block">{entry.after}</span>
                    </li>
                  ))}
                </ul>
              </Part>
            )}
          </>
        )}
      </dl>
      {change.kind === "entries" && change.same > 0 ? (
        <p className="text-muted-foreground">{t("revisions.panel.same", { count: change.same })}</p>
      ) : null}
    </li>
  )
}

function Entries({ label, entries }: { label: string; entries: readonly Entry[] }) {
  if (entries.length === 0) return null
  return (
    <Part label={label}>
      <ul role="list" className="flex flex-col gap-1">
        {entries.map((entry, index) => (
          <li key={`${entry.name}-${index}`} className="font-mono text-[0.9em]">
            {entry.name}
            {entry.rest === null ? null : <span className="text-muted-foreground block">{entry.rest}</span>}
          </li>
        ))}
      </ul>
    </Part>
  )
}

function Part({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  )
}

// A value as JSON in the mono face, or "Default" in the face of the text.
export function Value({ value }: { value: ValueText }) {
  const { t } = useTranslation()
  if (typeof value !== "string") return <span>{textOf(value, t)}</span>
  return <span className="font-mono text-[0.9em]">{value}</span>
}
