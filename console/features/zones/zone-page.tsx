import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useParams } from "@tanstack/react-router"
import { RiAddLine, RiDownloadLine, RiRefreshLine } from "@remixicon/react"
import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { SaveBar } from "@/components/forms/save-bar"
import { Button, buttonVariants } from "@/components/ui/button"
import { AnameTable } from "@/features/zones/stub/aname-table"
import { NewRecords, NewTtls, ReplacedSets } from "@/features/zones/records/new-records"
import { RecordDialog, type RecordDialogMode } from "@/features/zones/records/record-dialog"
import { RecordsReview } from "@/features/zones/records/records-review"
import { RECORDS_SHOWN } from "@/features/zones/records/record-pages"
import { RecordsTable, type RecordsEditing } from "@/features/zones/records/records-table"
import { NsTtlPanel } from "@/features/zones/ns-ttl-panel"
import { RecordExpiryPanel } from "@/features/zones/record-expiry-panel"
import { MembersPanel } from "@/features/zones/catalog/members-panel"
import { StubPanel } from "@/features/zones/stub/stub-panel"
import { LocalRootPanel } from "@/features/zones/local-root/local-root-panel"
import { localRootPanel } from "@/features/zones/local-root/local-root"
import { TransfersPanel } from "@/features/zones/transfers/transfers-panel"
import { ReplaceDialog } from "@/features/zones/import/replace-dialog"
import { RecordsImportDrawer } from "@/features/zones/import/records-import-form"
import { ThawDialog } from "@/features/zones/thaw-dialog"
import { SweepState } from "@/features/zones/sweep-state"
import { sweepLine } from "@/features/zones/expiry-sweep"
import { useClockResume } from "@/features/zones/use-clock-resume"
import { ConvertPanel } from "@/features/zones/convert/convert-panel"
import { useConvert } from "@/features/zones/convert/use-convert"
import { canRefresh } from "@/features/zones/stub/refresh"
import { useStubRefresh } from "@/features/zones/stub/use-stub-refresh"
import { ZoneMenu } from "@/features/zones/zone-menu"
import { zoneNames } from "@/features/zones/catalog/catalog"
import { useCrumb } from "@/contexts/crumb"
import { type RecordsHanded, useRecordsHandoff } from "@/contexts/records-handoff"
import { handoffStep } from "@/lib/records-handoff"
import { useSession } from "@/contexts/session"
import { useUnsaved } from "@/contexts/unsaved"
import { importOpen } from "@/features/zones/import/records-import"
import { useRecordsImport } from "@/features/zones/import/use-records-import"
import { useRecordsSave } from "@/features/zones/records/use-records-save"
import { useZoneChange } from "@/features/zones/use-zone-change"
import { useFindPanel } from "@/features/zones/use-find-panel"
import {
  exportChange,
  loadNextRecords,
  recordsQuery,
  type RecordsView,
  recordsView,
  zoneQuery,
} from "@/features/zones/reads"
import { keys as cacheKeys } from "@/lib/api/keys"
import type { Problem } from "@/lib/api/problem"
import { type RecordLine, type ZonesRead, zonesQuery } from "@/lib/api/zones"
import { downloadText } from "@/lib/download"
import { failed } from "@/lib/feedback/toast"
import { type Phrase, textOf } from "@/lib/phrase"
import type { ZonePending } from "@/features/zones/add"
import { questionKeys } from "@/features/zones/change"
import { zoneFileName } from "@/features/zones/download"
import { zoneHeader } from "@/features/zones/header"
import { loadMoreCount } from "@/features/zones/records/paging"
import {
  absoluteName,
  changeCount,
  draftTtlOfLine,
  editFields,
  replacedLines,
  replaceId,
  replacesSet,
  setKey,
  editId,
  rowEdits,
  setOfLine,
  draftTtls,
  withAdds,
  withEdit,
  ttlCheck,
  ttlConflicts,
  withoutEdit,
} from "@/features/zones/records/records-draft"
import { reviewHelpKey, reviewRows, shownSet } from "@/features/zones/records/review-rows"
import { changedLines } from "@/features/zones/records/row-marks"
import { noteFields, notesOfLine } from "@/features/zones/records/notes"
import { anameLines, stubPanel } from "@/features/zones/stub/stub"
import {
  draftWaits,
  type RecordMenuItem,
  readsRecords,
  recordMenu,
  turnOnToEdit,
  zoneGone,
  zoneMenu,
} from "@/features/zones/view"
import { splitRecord, withoutFinalDot } from "@/lib/record-line"
import { canWrite } from "@/lib/session/store"
import { canChangeRecords } from "@/lib/zone-rights"

// The page of one zone, /zones/<id>/: its header, its records page by page,
// and "Download zone file". The id comes from the path. The page does not
// poll. It reads on open and on "Read again".
export function ZonePage() {
  const { id } = useParams({ from: "/dashboard/zones/$id" })
  // A new id gives a new body, so no state of the old zone stays.
  return <ZoneBody key={id} id={id} />
}

function ZoneBody({ id }: { id: string }) {
  const { t, i18n } = useTranslation()
  // A failed read keeps the zone that the page had, with its problem.
  const query = useQuery(zoneQuery(id))
  const { error, isFetching: reading, refetch } = query
  const readAgain = () => void refetch()
  const client = useQueryClient()
  const zone = query.data ?? null
  const role = useSession()?.identity.role ?? null
  // ?panel= of a link, such as one of Shared keys. It runs before the early returns below, so the
  // key also goes where the zone is gone or its first read failed.
  useFindPanel({ zone: zone?.data ?? null, problem: error, reading })
  // The pending change of each action: after an unknown outcome, the same
  // action sends the same key.
  const pending = useRef<ZonePending>(new Map())
  // "Read again" and a landed change read the zone, and the records from the
  // first page with no older page. The records show their loading rows then.
  const [recordsNotice, setRecordsNotice] = useState<Phrase | null>(null)
  const reload = () => {
    readAgain()
    setRecordsNotice(null)
    void client.resetQueries({ queryKey: cacheKeys.records(id), exact: true })
  }
  // "Refresh now" of a learned stub, whose line stays until "Read again" or
  // a change of the zone.
  const refresh = useStubRefresh({ id, name: withoutFinalDot(zone?.data.name ?? id) })
  // "Resume the zone clock" of the line of the expiry times, whose answer stays until "Read again".
  const clock = useClockResume(id)
  // "Change kind". A convert that landed drops the lines of the page.
  const convert = useConvert({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    onLanded: () => {
      setRecordsNotice(null)
      refresh.clear()
    },
  })
  // The ids of the list, for a free id in "Change kind". The list reads
  // while the panel is open.
  const list = useQuery({ ...zonesQuery(), enabled: convert.open })
  const ids = list.data?.data.map((row) => row.id) ?? null
  // "Read again" also reads the DNS settings, where the transfers panel shows
  // them. An invalidation reads only a query that a component uses.
  const readAll = () => {
    refresh.clear()
    clock.clear()
    reload()
    void client.invalidateQueries({ queryKey: cacheKeys.settings("server"), exact: true })
  }
  const change = useZoneChange({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    tag: zone?.etag,
    pendingRef: pending,
    onRecordsReset: () => setRecordsNotice(null),
    names: zoneNames(client.getQueryData<ZonesRead>(cacheKeys.zones)?.data, zone?.data),
  })
  // The changes of the records that the review sends as one request,
  // and the dialog that adds or edits one record.
  const [dialog, setDialog] = useState<RecordDialogMode | null>(null)
  // The records page by page, once the zone has loaded and holds records that
  // a route reads: not a stub, and not a local root. The page reads them
  // itself, so the tag of If-Match and the read of the draft come from the
  // render that shows the records, with no effect between.
  const gone = error !== null && !reading && zoneGone(error)
  const hasRecords = zone !== null && readsRecords(zone.data.kind) && !gone
  const records = useInfiniteQuery({ ...recordsQuery(id), enabled: hasRecords })
  const view = useMemo(() => recordsView(records.data), [records.data])
  const complete = !view.more && !records.isFetching && records.error === null
  // A new object only for a new read, so the save takes each read once.
  const read = useMemo(
    () => (hasRecords ? { lines: view.records, complete } : null),
    [hasRecords, view.records, complete],
  )
  // The records a page of the table. It stays through "Read again" and a
  // save, which mount the table again.
  const [size, setSize] = useState(RECORDS_SHOWN)
  const save = useRecordsSave({ id, name: withoutFinalDot(zone?.data.name ?? id), etag: view.etag, read, reload })
  const { draft, setDraft } = save
  // The lines that "Add to a zone" of the DNS client handed to this zone go into the draft once, as
  // adds, under "New records", once the zone has loaded and the role can change its records.
  // Otherwise a line says why they did not go in. Either way the handoff lets them go.
  const handoff = useRecordsHandoff()
  const [taken, setTaken] = useState<RecordsHanded | null>(null)
  const step = handoffStep(handoff.held, taken, id, zone?.data ?? null, gone, role)
  if (step.kind !== "wait") {
    setTaken(step.handed)
    if (step.kind === "take") setDraft((current) => withAdds(current, step.handed.lines))
    else if (step.why !== "gone") setRecordsNotice({ key: `zones.edit.handoff.${step.why}`, values: {} })
  }
  const { release } = handoff
  useEffect(() => {
    if (taken !== null) release(taken)
  }, [taken, release])
  // "Import records from a file" of the menu.
  const imports = useRecordsImport({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    serial: zone?.data.serial,
    onRecordsReset: () => setRecordsNotice(null),
  })
  const editable = zone !== null && canChangeRecords(zone.data, role)
  // A zone that froze or went off closes the import, so the drawer does not
  // open by itself after a later Thaw or Turn on (importOpen).
  if (zone !== null && imports.open && !importOpen(imports.open, zone.data, role)) imports.setOpen(false)
  // The shell asks before it leaves a page with changes, also while the zone
  // cannot take them, so the draft is not lost.
  useUnsaved(changeCount(draft))
  const header = useMemo(
    () => (zone ? zoneHeader(zone.data, zone.at, i18n.language, t) : null),
    [zone, i18n.language, t],
  )

  // A convert to a new id whose outcome is not known can have landed. Then
  // the old id holds no zone. The page keeps what it read, and the panel
  // stays, while the check of that convert asks whether it landed: the hook
  // then opens the page of the new id, or the list where the zone is gone.
  // The check runs once as the old id goes. Its answer can leave the old id
  // with no zone, and then the page links the new id.
  const resolving = gone && convert.moveTo !== null
  const [resolved, setResolved] = useState(false)
  const resolveMove = useEffectEvent(() => void convert.resolve(zone?.etag).then(() => setResolved(true)))
  useEffect(() => {
    if (resolving) resolveMove()
  }, [resolving])
  // The problem comes first: a zone that is gone shows no old data.
  // The top bar names the zone as the title does.
  useCrumb(gone ? null : (header?.name ?? null))
  if (gone && !resolving) return <NotFound id={id} />
  if (zone === null || header === null) {
    return (
      <Shell>
        {error && !reading ? (
          <Failure problem={error} onRetry={readAgain} busy={reading} />
        ) : (
          <Loading rows={6} className="h-10" />
        )}
      </Shell>
    )
  }

  const stub = zone.data.kind === "stub"
  const showsRecords = readsRecords(zone.data.kind)
  const menu = zoneMenu(zone.data, role)
  const keys = questionKeys(change.asked ?? "turnOff", zone.data.kind)
  const catalog = zone.data.kind === "catalog"
  // A read of one zone gives the local root with its sources. A read with no sources draws no panel.
  const rootPanel = zone.data.kind === "local_root" ? localRootPanel(zone.data) : null
  const { stub: stubRow, anames } = zone.data
  const apex = zone.data.name
  const edits = rowEdits(draft)
  const ttls = draftTtls(draft)
  const replaced = new Set(replacedLines(draft, save.read).map((line) => line.record))
  const editing: RecordsEditing | undefined = editable
    ? {
        menu: (line) => recordMenu(line, apex),
        edits,
        setTtls: ttls,
        replaced,
        recordExpiry: zone.data.record_expiry === true,
        changed: changedLines(draft, save.read),
        onAction: (line: RecordLine, item: RecordMenuItem) => {
          if (item === "comment") {
            return setDialog({ kind: "comment", line, notes: noteFields(notesOfLine(line), edits.get(line.record)) })
          }
          if (item !== "edit") return setDraft((current) => withEdit(current, { kind: item, line: line.record }))
          const fields = editFields(line.record, apex, edits.get(line.record), draftTtlOfLine(draft, line.record))
          const notes = noteFields(notesOfLine(line), edits.get(line.record))
          setDialog({ kind: "edit", line, fields, notes, leaves: replaced.has(line.record) })
        },
        onUndo: (line) => {
          setDraft((current) => withoutEdit(current, editId({ kind: "remove", line: line.record })))
          focusLater(`[data-record-menu="${CSS.escape(line.record)}"]`)
        },
        // The replace of the set of the row goes, so each row of the set
        // comes back.
        onUndoReplace: (line) => {
          const set = setOfLine(line.record)
          if (set !== null) setDraft((current) => withoutEdit(current, replaceId(set)))
          focusLater(`[data-record-menu="${CSS.escape(line.record)}"]`)
        },
      }
    : undefined
  const count = changeCount(draft)
  const waits = draftWaits(zone.data, role, count)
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
            <Button id="add-record" size="sm" onClick={() => setDialog({ kind: "add" })}>
              <RiAddLine aria-hidden="true" data-icon="inline-start" />
              {t("zones.edit.add")}
            </Button>
          ) : null}
          {showsRecords ? <Download id={id} name={zone.data.name} variant={editable ? "outline" : "default"} /> : null}
          <Button variant="outline" size="sm" disabled={reading} onClick={readAll}>
            <RiRefreshLine aria-hidden="true" data-icon="inline-start" />
            {t("zones.readAgain")}
          </Button>
          <ZoneMenu
            items={menu}
            disabled={change.busy || reading || imports.sending || convert.sending}
            name={header.name}
            onAsk={change.ask}
            onTurnOn={change.turnOn}
            onThaw={() => change.thaw.setOpen(true)}
            onReplace={() => change.replace.setOpen(true)}
            onImportRecords={() => imports.setOpen(true)}
            onConvert={() => convert.setOpen(true)}
          />
        </div>
      </header>
      {header.reason ? <p className="text-muted-foreground text-sm">{header.reason}</p> : null}
      <SweepState
        line={sweepLine(zone.data.expiry, Math.floor(zone.at / 1000))}
        resume={role !== null && canWrite(role) ? clock : undefined}
      />
      <StaleProblem problem={error} />
      {resolving && resolved && convert.moveTo !== null ? (
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-ochre text-sm">{t("zones.convert.moveUnknown", { id: convert.moveTo })}</p>
          <NavLink
            to="/zones/$id/"
            params={{ id: convert.moveTo }}
            className={buttonVariants({ variant: "outline", size: "sm" })}
          >
            {t("zones.convert.openMoved", { id: convert.moveTo })}
          </NavLink>
        </div>
      ) : null}
      {stub && stubRow ? (
        <StubPanel
          panel={stubPanel(stubRow, i18n.language, { enabled: zone.data.enabled, at: zone.at })}
          refresh={
            canRefresh(zone.data, role)
              ? { asking: refresh.asking, line: refresh.line, onAsk: () => void refresh.ask() }
              : undefined
          }
        />
      ) : null}
      {rootPanel === null ? null : <LocalRootPanel panel={rootPanel} />}
      {catalog ? <MembersPanel zone={zone.data} tag={zone.etag} /> : null}
      {zone.data.kind === "primary" || catalog ? <TransfersPanel zone={zone.data} tag={zone.etag} /> : null}
      {zone.data.kind === "primary" ? <NsTtlPanel zone={zone.data} tag={zone.etag} /> : null}
      <RecordExpiryPanel zone={zone.data} tag={zone.etag} />
      {anames && anames.length > 0 ? <AnameTable lines={anameLines(anames, zone.data.name)} /> : null}
      {turnOnToEdit(zone.data, role) ? (
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-muted-foreground text-sm">{t("zones.edit.turnOnFirst")}</p>
          <Button size="sm" variant="outline" disabled={change.busy || reading} onClick={change.turnOn}>
            {t("zones.turnOn")}
          </Button>
        </div>
      ) : null}
      {editable ? (
        <ReplacedSets
          replaces={draft.replaces}
          apex={apex}
          onUndo={(undone) => {
            setDraft((current) => withoutEdit(current, undone))
            focusLater("#replaced-sets", "#add-record")
          }}
        />
      ) : null}
      {editable ? (
        <NewRecords
          edits={draft.edits}
          conflicts={new Set(ttlConflicts(draft, save.read))}
          onUndo={(undone) => {
            setDraft((current) => withoutEdit(current, undone))
            // The heading goes with the last new record.
            focusLater("#new-records", "#add-record")
          }}
        />
      ) : null}
      {editable ? (
        <NewTtls
          ttls={draft.ttls}
          apex={apex}
          empty={new Set(save.emptySets)}
          onUndo={(undone) => {
            setDraft((current) => withoutEdit(current, undone))
            focusLater("#new-ttls", "#add-record")
          }}
        />
      ) : null}
      {editable && save.moved ? (
        <p role="status" className="text-ochre text-sm">
          {t("zones.edit.moved")}
        </p>
      ) : null}
      {catalog ? <p className="text-muted-foreground text-sm">{t("zones.catalog.recordsLine")}</p> : null}
      {zone.data.kind === "local_root" ? (
        <p className="text-muted-foreground text-sm">{t("zones.localRoot.line")}</p>
      ) : null}
      {showsRecords ? (
        <Records
          id={id}
          apex={zone.data.name}
          editing={editing}
          size={size}
          onSize={setSize}
          view={view}
          problem={records.error}
          loading={records.isFetching}
          readAt={Math.floor(records.dataUpdatedAt / 1000)}
          fetchNext={() => records.fetchNextPage({ cancelRefetch: false })}
          notice={recordsNotice}
          onNotice={setRecordsNotice}
        />
      ) : null}
      {count > 0 ? (
        <SaveBar
          count={count}
          waiting={0}
          line={
            waits !== null
              ? { text: t(WAIT_KEYS[waits]), tone: "ochre" }
              : save.unknown
                ? { text: t("zones.edit.unknownShort"), tone: "crimson" }
                : undefined
          }
          onDiscard={save.discard}
          review={
            <Button disabled={!editable} onClick={() => save.setOpen(true)}>
              {t("settings.review")}
            </Button>
          }
        />
      ) : null}
      {editable ? (
        <RecordsReview
          open={save.open}
          onOpenChange={save.setOpen}
          name={header.name}
          help={reviewHelpKey(draft)}
          rows={reviewRows(draft, apex, save.read)}
          block={save.block}
          saving={save.saving}
          shown={save.shown}
          unknown={save.unknown}
          dropped={save.dropped.map((change) => {
            switch (change.kind) {
              case "edit":
                return { text: t("zones.edit.droppedOff"), record: splitRecord(change.line, apex) }
              case "ttl":
                return { text: t("zones.edit.droppedTtl"), record: shownSet(change.set, apex) }
              case "note":
                return {
                  text: t(change.why === "gone" ? "zones.notes.dropped" : "zones.replaceSet.droppedNote"),
                  record: splitRecord(change.line, apex),
                }
            }
          })}
          empty={draft.ttls
            .filter((entry) => save.emptySets.includes(setKey(entry.owner, entry.type)))
            .map((entry) => ({
              text: t("zones.edit.emptySetLead"),
              record: shownSet(entry, apex),
              after: t("zones.edit.emptySetUndo"),
            }))}
          onSave={save.save}
        />
      ) : null}
      {editable ? (
        <RecordDialog
          mode={dialog}
          apex={apex}
          onClose={() => setDialog(null)}
          onChange={setDraft}
          onRowEdit={save.rowEdit}
          onRowNotes={save.rowNotes}
          recordExpiry={zone.data.record_expiry === true}
          ttlOf={(name, type, row, ttl) => ttlCheck(draft, absoluteName(name, apex), type, row, ttl)}
          replaces={(name, type) => replacesSet(draft, absoluteName(name, apex), type)}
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
          {menu.includes("convert") || convert.open ? (
            <ConvertPanel
              convert={convert}
              zone={zone.data}
              tag={zone.etag}
              ids={ids}
              blocked={
                count > 0 || save.saving || imports.sending ? { key: "zones.convert.waitsRecords", values: {} } : null
              }
              download={<Download id={id} name={zone.data.name} variant="outline" />}
            />
          ) : null}
          <ReplaceDialog
            open={change.replace.open}
            onOpenChange={change.replace.setOpen}
            name={header.name}
            busy={change.busy || reading}
            shown={change.replace.shown}
            onReplace={change.replace.submit}
            download={<Download id={id} name={zone.data.name} variant="outline" />}
          />
          {editable ? (
            <RecordsImportDrawer
              open={importOpen(imports.open, zone.data, role)}
              onOpenChange={imports.setOpen}
              zone={zone.data}
              count={count}
              saving={save.saving}
              sending={imports.sending}
              onSend={imports.send}
              onReadAgain={reload}
              download={<Download id={id} name={zone.data.name} variant="outline" />}
            />
          ) : null}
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

function Gone({ text }: { text: string }) {
  const { t } = useTranslation()
  return (
    <Shell>
      <div className="flex flex-col items-start gap-3 rounded-lg border border-dashed p-6">
        <p className="font-semibold break-all">{text}</p>
        <NavLink to="/zones/" className={buttonVariants({ variant: "outline" })}>
          {t("zones.backToZones")}
        </NavLink>
      </div>
    </Shell>
  )
}

// The records of the zone: the table, the line about a restart, and the
// button for the next page. A failed page keeps the lines loaded and names
// the problem above the button. The page of the zone reads the records and
// passes the read down.
type RecordsProps = {
  id: string
  apex: string
  editing?: RecordsEditing
  size: number
  onSize: (size: number) => void
  // Every line loaded, whether the server holds more, and the size of the
  // last page.
  view: RecordsView
  // The problem of the last read, whether a read runs, and the time of the
  // read in seconds since 1970.
  problem: Problem | null
  loading: boolean
  readAt: number
  // Reads the next page.
  fetchNext: Parameters<typeof loadNextRecords>[2]
  // The line after the records moved under a page. The page keeps it, so
  // "Read again" and a save clear it.
  notice: Phrase | null
  onNotice: (notice: Phrase | null) => void
}

function Records(props: RecordsProps) {
  const { id, apex, editing, size, onSize, view, problem, loading, readAt, fetchNext, notice, onNotice } = props
  const { t } = useTranslation()
  const client = useQueryClient()
  const { records, more: next, pageSize } = view
  // A failed first page offers the first page again.
  const restart = () => void client.resetQueries({ queryKey: cacheKeys.records(id), exact: true })
  // The line about a move goes when the next page loads, and a 409 brings it.
  const loadNext = async () => {
    onNotice(null)
    onNotice(await loadNextRecords(client, id, fetchNext))
  }
  if (records.length === 0 && loading) return <Loading rows={6} className="h-10" />
  if (records.length === 0 && problem) return <Failure problem={problem} onRetry={restart} busy={loading} />
  return (
    <>
      {notice ? <p className="text-muted-foreground text-sm">{textOf(notice, t)}</p> : null}
      <RecordsTable
        records={records}
        apex={apex}
        more={next}
        size={size}
        onSize={onSize}
        editing={editing}
        readAt={readAt}
      />
      <StaleProblem problem={problem} />
      {next ? (
        <div>
          <Button variant="outline" disabled={loading} onClick={() => void loadNext()}>
            {t("zones.loadMore", { count: loadMoreCount(pageSize) })}
          </Button>
        </div>
      ) : null}
    </>
  )
}

// Reads the zone file, then saves its text under `<name>.zone`.
function Download({ id, name, variant = "default" }: { id: string; name: string; variant?: "default" | "outline" }) {
  const { t } = useTranslation()
  const { mutateAsync, isPending: busy, reset } = useMutation(exportChange(id))
  const save = async () => {
    const result = await mutateAsync()
    // The text goes to the file alone, not the cache.
    reset()
    if (!result.ok) return failed(result.problem, t)
    downloadText(result.data, zoneFileName(name))
  }
  return (
    <Button size="sm" variant={variant} disabled={busy} onClick={() => void save()}>
      <RiDownloadLine aria-hidden="true" data-icon="inline-start" />
      {t("zones.download")}
    </Button>
  )
}

// The line of the bar for each reason why the draft waits.
const WAIT_KEYS = {
  kind: "zones.edit.waitsKind",
  frozen: "zones.edit.waitsFrozen",
  off: "zones.edit.waitsOff",
  role: "zones.edit.waitsRole",
} as const

// Moves the focus after React draws the change: to the first element that
// one of the selectors finds.
function focusLater(...selectors: string[]) {
  setTimeout(() => {
    for (const selector of selectors) {
      const element = document.querySelector<HTMLElement>(selector)
      if (element) return element.focus()
    }
  }, 0)
}
