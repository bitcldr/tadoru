"use client"

import { RiAddLine, RiDownloadLine, RiRefreshLine } from "@remixicon/react"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { SaveBar } from "@/components/settings/save-bar"
import { Button, buttonVariants } from "@/components/ui/button"
import { AnameTable } from "@/components/zones/aname-table"
import { NewRecords } from "@/components/zones/new-records"
import { RecordDialog, type RecordDialogMode } from "@/components/zones/record-dialog"
import { RecordsReview } from "@/components/zones/records-review"
import { RecordsTable, type RecordsEditing } from "@/components/zones/records-table"
import { StubPanel } from "@/components/zones/stub-panel"
import { ReplaceDialog } from "@/components/zones/replace-dialog"
import { ThawDialog } from "@/components/zones/thaw-dialog"
import { ZoneMenu } from "@/components/zones/zone-menu"
import { useSession } from "@/contexts/session"
import { useUnsaved } from "@/contexts/unsaved"
import { useRead } from "@/hooks/use-read"
import { useRecordsSave } from "@/hooks/use-records-save"
import { useZoneChange } from "@/hooks/use-zone-change"
import { useZoneRecords } from "@/hooks/use-zone-records"
import { exportZone, type RecordLine, readZone } from "@/lib/api/zones"
import { failed } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"
import type { ZonePending } from "@/lib/zones/add"
import { questionKeys, stampZone } from "@/lib/zones/change"
import { zoneFileName } from "@/lib/zones/download"
import { zoneHeader } from "@/lib/zones/header"
import { loadMoreCount } from "@/lib/zones/paging"
import {
  editId,
  emptyDraft,
  type RecordsDraft,
  rowEdits,
  saveBlock,
  withEdit,
  withoutEdit,
} from "@/lib/zones/records-draft"
import { reviewRows } from "@/lib/zones/records-review"
import { anameLines, stubPanel } from "@/lib/zones/stub"
import {
  canChangeRecords,
  type RecordMenuItem,
  recordMenu,
  turnOnToEdit,
  withoutFinalDot,
  zoneGone,
  zoneIdOf,
  zoneMenu,
} from "@/lib/zones/view"

// The page of one zone: its header, its records page by page, and "Download
// zone file". The id comes from ?id=, because the export has no dynamic
// route segments. The page that holds this component gives the Suspense
// boundary that useSearchParams needs. The page does not poll (ADR-009). It
// reads on open and on "Read again". The design is a draft in
// docs/06-serve/01-zones.md.
export function ZonePage() {
  const id = zoneIdOf(useSearchParams().get("id"))
  // A new id gives a new body, so no state of the old zone stays.
  return id === null ? <NoId /> : <ZoneBody key={id} id={id} />
}

function ZoneBody({ id }: { id: string }) {
  const { t, i18n } = useTranslation()
  const read = useCallback(async (signal: AbortSignal) => stampZone(await readZone(id, signal)), [id])
  const { panel, reading, readAgain } = useRead(read)
  // "Read again" reads the records from the first page too.
  const [round, setRound] = useState(0)
  const zone = panel.data
  const role = useSession()?.identity.role ?? null
  // The pending change of each action: after an unknown outcome, the same
  // action sends the same key (ADR-023).
  const pending = useRef<ZonePending>(new Map())
  // A landed change reads the zone and its records again.
  const reload = () => {
    setRound((count) => count + 1)
    readAgain()
  }
  const change = useZoneChange({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    tag: zone?.etag,
    pendingRef: pending,
    reload,
  })
  // The changes of the records that the review sends as one request
  // (ADR-038), and the dialog that adds or edits one record.
  const [draft, setDraft] = useState<RecordsDraft>(emptyDraft)
  const [dialog, setDialog] = useState<RecordDialogMode | null>(null)
  // The version of the records that the table shows, for If-Match.
  const [recordsTag, setRecordsTag] = useState<string | undefined>(undefined)
  const save = useRecordsSave({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    etag: recordsTag,
    draft,
    setDraft,
    reload,
  })
  const editable = zone !== null && canChangeRecords(zone.data, role)
  // The shell asks before it leaves a page with changes.
  useUnsaved(editable ? draft.edits.length : 0)
  const header = useMemo(
    () => (zone ? zoneHeader(zone.data, zone.at, i18n.language, t) : null),
    [zone, i18n.language, t],
  )

  // The problem comes first: a zone that is gone shows no old data.
  if (panel.problem && !reading && zoneGone(panel.problem)) return <NotFound id={id} />
  if (zone === null || header === null) {
    return (
      <Shell>
        {panel.problem && !reading ? (
          <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
        ) : (
          <Loading rows={6} className="h-10" />
        )}
      </Shell>
    )
  }

  const stub = zone.data.kind === "stub"
  const menu = zoneMenu(zone.data, role)
  const keys = questionKeys(change.asked ?? "turnOff")
  const { stub: stubRow, anames } = zone.data
  const editing: RecordsEditing | undefined = editable
    ? {
        menu: (line) => recordMenu(line, zone.data.name),
        edits: rowEdits(draft),
        onAction: (line: RecordLine, item: RecordMenuItem) => {
          if (item === "edit") return setDialog({ kind: "edit", line })
          setDraft(withEdit(draft, { kind: item, line: line.record }))
        },
        onUndo: (line) => setDraft(withoutEdit(draft, editId({ kind: "remove", line: line.record }))),
      }
    : undefined
  return (
    <Shell>
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <h1 className="font-mono text-2xl font-semibold break-all">{header.name}</h1>
          <p className="text-muted-foreground text-sm">
            {header.line}
            {header.records ? ` ${header.records}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {editable ? (
            <Button size="sm" onClick={() => setDialog({ kind: "add" })}>
              <RiAddLine aria-hidden="true" data-icon="inline-start" />
              {t("zones.edit.add")}
            </Button>
          ) : null}
          {stub ? null : <Download id={id} name={zone.data.name} variant={editable ? "outline" : "default"} />}
          <Button variant="outline" size="sm" disabled={reading} onClick={reload}>
            <RiRefreshLine aria-hidden="true" data-icon="inline-start" />
            {t("zones.readAgain")}
          </Button>
          <ZoneMenu
            items={menu}
            disabled={change.busy || reading}
            name={header.name}
            onAsk={change.ask}
            onTurnOn={change.turnOn}
            onThaw={() => change.thaw.setOpen(true)}
            onReplace={() => change.replace.setOpen(true)}
          />
        </div>
      </header>
      {header.reason ? <p className="text-muted-foreground text-sm">{header.reason}</p> : null}
      <StaleProblem problem={panel.problem} />
      {stub && stubRow ? <StubPanel panel={stubPanel(stubRow, i18n.language)} /> : null}
      {anames && anames.length > 0 ? <AnameTable lines={anameLines(anames, zone.data.name)} /> : null}
      {turnOnToEdit(zone.data, role) ? (
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-muted-foreground text-sm">{t("zones.edit.turnOnFirst")}</p>
          <Button size="sm" variant="outline" disabled={change.busy || reading} onClick={change.turnOn}>
            {t("zones.turnOn")}
          </Button>
        </div>
      ) : null}
      {editable ? <NewRecords edits={draft.edits} onUndo={(undone) => setDraft(withoutEdit(draft, undone))} /> : null}
      {editable && save.moved ? (
        <p role="status" className="text-ochre text-sm font-medium">
          {t("zones.edit.moved")}
        </p>
      ) : null}
      {stub ? null : <Records key={round} id={id} apex={zone.data.name} editing={editing} onTag={setRecordsTag} />}
      {editable && draft.edits.length > 0 ? (
        <SaveBar
          count={draft.edits.length}
          waiting={0}
          onDiscard={() => setDraft(emptyDraft())}
          review={<Button onClick={() => save.setOpen(true)}>{t("settings.review")}</Button>}
        />
      ) : null}
      {editable ? (
        <RecordsReview
          open={save.open}
          onOpenChange={save.setOpen}
          name={header.name}
          rows={reviewRows(draft, zone.data.name)}
          block={saveBlock(draft, recordsTag)}
          saving={save.saving}
          shown={save.shown}
          onSave={() => void save.save()}
        />
      ) : null}
      {editable ? (
        <RecordDialog
          mode={dialog}
          apex={zone.data.name}
          onClose={() => setDialog(null)}
          onEdit={(edit) => setDraft(withEdit(draft, edit))}
        />
      ) : null}
      {menu.length > 0 ? (
        <>
          <Ask
            open={change.open}
            onOpenChange={change.setOpen}
            question={t(keys.title, { name: header.name })}
            description={t(keys.description, { name: header.name })}
            action={t(keys.action)}
            onConfirm={change.confirm}
          />
          <ReplaceDialog
            open={change.replace.open}
            onOpenChange={change.replace.setOpen}
            name={header.name}
            busy={change.busy || reading}
            shown={change.replace.shown}
            onReplace={change.replace.submit}
            download={<Download id={id} name={zone.data.name} variant="outline" />}
          />
          <ThawDialog
            open={change.thaw.open}
            onOpenChange={change.thaw.setOpen}
            name={header.name}
            busy={change.busy || reading}
            problem={change.thaw.problem}
            unknown={change.thaw.unknown}
            onThaw={change.thaw.submit}
          />
        </>
      ) : null}
    </Shell>
  )
}

function Shell({ children }: { children: React.ReactNode }) {
  return <div className="flex flex-col gap-6 px-4 py-8 md:px-8">{children}</div>
}

// A 404 or a 400 of the read: no zone has this id, and a new read cannot help.
function NotFound({ id }: { id: string }) {
  const { t } = useTranslation()
  return <Gone text={t("zones.notFound", { id })} />
}

// The address has no id, so the page reads nothing.
function NoId() {
  const { t } = useTranslation()
  return <Gone text={t("zones.noId")} />
}

function Gone({ text }: { text: string }) {
  const { t } = useTranslation()
  return (
    <Shell>
      <div className="flex flex-col items-start gap-3 rounded-lg border border-dashed p-6">
        <p className="font-medium break-all">{text}</p>
        <Link href="/zones/" className={buttonVariants({ variant: "outline" })}>
          {t("zones.backToZones")}
        </Link>
      </div>
    </Shell>
  )
}

// The records of the zone: the table, the line about a restart, and the
// button for the next page. A failed page keeps the lines loaded and names
// the problem above the button.
type RecordsProps = {
  id: string
  apex: string
  editing?: RecordsEditing
  // Gets the version of the records that the table shows, for If-Match.
  onTag: (etag: string | undefined) => void
}

function Records({ id, apex, editing, onTag }: RecordsProps) {
  const { t } = useTranslation()
  const { records, pageSize, next, etag, problem, notice, loading, loadNext, restart } = useZoneRecords(id)
  useEffect(() => onTag(etag), [etag, onTag])
  if (records.length === 0 && loading) return <Loading rows={6} className="h-10" />
  if (records.length === 0 && problem) return <Failure problem={problem} onRetry={restart} busy={loading} />
  return (
    <>
      {notice ? <p className="text-muted-foreground text-sm">{textOf(notice, t)}</p> : null}
      <RecordsTable records={records} apex={apex} editing={editing} />
      <StaleProblem problem={problem} />
      {next ? (
        <div>
          <Button variant="outline" disabled={loading} onClick={loadNext}>
            {t("zones.loadMore", { count: loadMoreCount(pageSize) })}
          </Button>
        </div>
      ) : null}
    </>
  )
}

// Reads the zone file, then saves its text under `<name>.zone` through a Blob
// and an object URL. The browser downloads the link by itself, so the policy
// of the server (default-src 'self') does not meet it.
function Download({ id, name, variant = "default" }: { id: string; name: string; variant?: "default" | "outline" }) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const save = async () => {
    setBusy(true)
    const result = await exportZone(id)
    setBusy(false)
    if (!result.ok) return failed(result.problem, t)
    const url = URL.createObjectURL(new Blob([result.data], { type: "text/plain" }))
    const link = document.createElement("a")
    link.href = url
    link.download = zoneFileName(name)
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 0)
  }
  return (
    <Button size="sm" variant={variant} disabled={busy} onClick={() => void save()}>
      <RiDownloadLine aria-hidden="true" data-icon="inline-start" />
      {t("zones.download")}
    </Button>
  )
}
