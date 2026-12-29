import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useParams, useSearch } from "@tanstack/react-router"
import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { Ask } from "@/components/feedback/ask"
import { Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { PageTab } from "@/components/shell/page-tab"
import { SaveBar } from "@/components/forms/save-bar"
import { Button, buttonVariants } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { AnameTable } from "@/features/zones/stub/aname-table"
import { NewRecords, NewTtls, ReplacedSets } from "@/features/zones/records/new-records"
import { RecordDialog, type RecordDialogMode } from "@/features/zones/records/record-dialog"
import { RecordsReview } from "@/features/zones/records/records-review"
import { type PageSize, RECORDS_SHOWN } from "@/features/zones/records/record-pages"
import { RecordsPart } from "@/features/zones/records/records-part"
import type { RecordsEditing } from "@/features/zones/records/records-table"
import { NsTtlPanel } from "@/features/zones/ns-ttl-panel"
import { RecordExpiryPanel } from "@/features/zones/record-expiry-panel"
import { SigningTab } from "@/features/zones/signing/tab"
import { UpdatesPanel } from "@/features/zones/updates/updates-panel"
import { consumerOf, madeMembers } from "@/features/zones/catalog/made-members"
import { MadeMembersPanel } from "@/features/zones/catalog/made-members-panel"
import { MembersPanel } from "@/features/zones/catalog/members-panel"
import { StubPanel } from "@/features/zones/stub/stub-panel"
import { LocalRootPanel } from "@/features/zones/local-root/local-root-panel"
import { localRootPanel } from "@/features/zones/local-root/local-root"
import { PrimaryCheckPanel } from "@/features/zones/secondary-check/check-panel"
import { SecondaryPanel } from "@/features/zones/secondary/panel"
import { secondaryPanel } from "@/features/zones/secondary/copy"
import { TransfersPanel } from "@/features/zones/transfers/transfers-panel"
import { ReplaceDialog } from "@/features/zones/import/replace-dialog"
import { RecordsImportDrawer } from "@/features/zones/import/records-import-form"
import { ThawDialog } from "@/features/zones/thaw-dialog"
import { SweepState } from "@/features/zones/sweep-state"
import { sweepLine } from "@/features/zones/expiry-sweep"
import { useClockResume } from "@/features/zones/use-clock-resume"
import { ConvertPanel } from "@/features/zones/convert/convert-panel"
import { useConvert } from "@/features/zones/convert/use-convert"
import { canRefresh, canTransferWhole, copiesZone, refreshWords } from "@/features/zones/refresh"
import { useRefreshNow } from "@/features/zones/use-refresh-now"
import { ZoneMenu } from "@/features/zones/zone-menu"
import { zoneNames } from "@/features/zones/catalog/catalog"
import { useCrumb } from "@/contexts/crumb"
import { type RecordsHanded, useRecordsHandoff } from "@/contexts/records-handoff"
import { handoffStep } from "@/lib/records-handoff"
import { useCan } from "@/hooks/use-can"
import { useSession } from "@/contexts/session"
import { useZoneRights } from "@/hooks/use-zone-rights"
import { rightsOf } from "@/lib/session/rights"
import { menuRights } from "@/features/zones/remove"
import { useUnsaved } from "@/contexts/unsaved"
import { importOpen } from "@/features/zones/import/records-import"
import { useRecordsImport } from "@/features/zones/import/use-records-import"
import { useRecordsSave } from "@/features/zones/records/use-records-save"
import { useZoneChange } from "@/features/zones/use-zone-change"
import { useFindPanel } from "@/features/zones/use-find-panel"
import { exportChange, recordsQuery, recordsView, signingQuery, zoneQuery } from "@/features/zones/reads"
import { keys as cacheKeys } from "@/lib/api/keys"
import { settingsQuery } from "@/lib/api/settings"
import { type RecordLine, type ZonesRead, zonesQuery } from "@/lib/api/zones"
import { downloadText } from "@/lib/download"
import { failed } from "@/lib/feedback/toast"
import type { Problem } from "@/lib/api/problem"
import type { Phrase } from "@/lib/phrase"
import type { ZonePending } from "@/features/zones/add"
import { questionKeys } from "@/features/zones/change"
import { zoneFileName } from "@/features/zones/download"
import { zoneHeader } from "@/features/zones/header"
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
  hasTransfers,
  type RecordMenuItem,
  type ZoneTab,
  readsRecords,
  recordMenu,
  turnOnToEdit,
  zoneGone,
  zoneMenu,
  zoneTab,
  zoneTabs,
} from "@/features/zones/view"
import { splitRecord, withoutFinalDot } from "@/lib/record-line"
import { canChangeRecords } from "@/lib/zone-rights"

// The page of one zone, /zones/<id>/: its header, its records page by page,
// and "Download zone file". A primary zone has its records and its settings in
// two tabs, with a third one for its signing where the server can sign it, and a catalog zone and a secondary catalog their members and their records, so the list that
// most visits are for comes first. The id comes from the path. The page does not
// poll. It reads on open and on "Read again".
export function ZonePage() {
  const { id } = useParams({ from: "/dashboard/zones/$id" })
  // A new id gives a new body, so no state of the old zone stays.
  return <ZoneBody key={id} id={id} />
}

// The open tab is a focus stop after the tabs, so it shows the ring.
const PANEL =
  "focus-visible:outline-ring flex flex-col gap-6 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-solid"

function ZoneBody({ id }: { id: string }) {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const tabInAddress = useSearch({ strict: false, select: (search) => search.tab })
  // A failed read keeps the zone that the page had, with its problem.
  const query = useQuery(zoneQuery(id))
  const { error, isFetching: reading, refetch } = query
  const readAgain = () => void refetch()
  const client = useQueryClient()
  const zone = query.data ?? null
  const session = useSession()
  const rights = useZoneRights(zone?.data.name ?? "")
  const seesDns = useCan("resolver", "view")
  // ?panel= of a link, such as one of Shared keys. It runs before the early returns below, so the
  // key also goes where the zone is gone or its first read failed.
  useFindPanel({ zone: zone?.data ?? null, problem: error, reading })
  // The pending change of each action: after an unknown outcome, the same
  // action sends the same key.
  const pending = useRef<ZonePending>(new Map())
  // "Read again" and a landed change read the zone, and the records from the
  // first page with no older page. The records show their loading rows then.
  const [recordsNotice, setRecordsNotice] = useState<Phrase | null>(null)
  const resetRecords = () => {
    setRecordsNotice(null)
    void client.resetQueries({ queryKey: cacheKeys.records(id), exact: true })
  }
  const reload = () => {
    readAgain()
    resetRecords()
  }
  // "Refresh now" of a learned stub or a secondary zone, whose line stays
  // until "Read again" or a change of the zone.
  const refresh = useRefreshNow({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    words: refreshWords(zone?.data.kind ?? "stub"),
  })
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
  // The `zonemd` of [zones] in the DNS settings, for the row of the last ZONEMD check of a
  // secondary zone whose zone.toml names none. The transfers panel shares the query. The server
  // takes `verify` where [zones] names none either.
  const zonemdFromDns = zone !== null && copiesZone(zone.data.kind) && zone.data.secondary?.zonemd === null
  const dns = useQuery({ ...settingsQuery("server"), enabled: seesDns && zonemdFromDns })
  const zonemdInDns = dns.data === undefined ? null : (dns.data.settings.zones?.zonemd ?? "verify")
  const ids = list.data?.data.map((row) => row.id) ?? null
  // "Read again" also reads the DNS settings, where the transfers panel shows
  // them. An invalidation reads only a query that a component uses.
  const readAll = () => {
    refresh.clear()
    clock.clear()
    reload()
    void client.invalidateQueries({ queryKey: cacheKeys.settings("server"), exact: true })
    void client.invalidateQueries({ queryKey: cacheKeys.zoneSigning(id), exact: true })
  }
  const change = useZoneChange({
    id,
    name: withoutFinalDot(zone?.data.name ?? id),
    tag: zone?.etag,
    pendingRef: pending,
    onRecordsReset: () => setRecordsNotice(null),
    // The line of an ask speaks of a try from before the turn. The copy of a zone moves on its own,
    // so its records can be older than the zone that the page reads now. The records of a primary
    // stay, because its draft depends on their read.
    onTurned: () => {
      refresh.clear()
      if (zone !== null && copiesZone(zone.data.kind)) resetRecords()
    },
    names: zoneNames(client.getQueryData<ZonesRead>(cacheKeys.zones)?.data, zone?.data),
  })
  // The changes of the records that the review sends as one request,
  // and the dialog that adds or edits one record.
  const [dialog, setDialog] = useState<RecordDialogMode | null>(null)
  // The records page by page, once the zone has loaded and holds records that
  // a route reads: not a stub, and not a local root. The page reads them
  // itself, so the tag of If-Match and the read of the draft come from the
  // render that shows the records, with no effect between.
  const signs = zone !== null && zoneTab(zoneTabs(zone.data), tabInAddress) === "signing"
  // The signing reads when its tab opens. A closed tab sends no read, and keeps what it read.
  const signing = useQuery({ ...signingQuery(id), enabled: signs })
  const noZone = (problem: Problem | null, busy: boolean) => problem !== null && !busy && zoneGone(problem)
  const gone = noZone(error, reading) || noZone(signing.error, signing.isFetching)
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
  const [size, setSize] = useState<PageSize>(RECORDS_SHOWN)
  const save = useRecordsSave({ id, name: withoutFinalDot(zone?.data.name ?? id), etag: view.etag, read, reload })
  const { draft, setDraft } = save
  // The lines that "Add to a zone" of the DNS client handed to this zone go into the draft once, as
  // adds, under "New records", once the zone has loaded and the account can change its records.
  // Otherwise a line says why they did not go in. Either way the handoff lets them go.
  const handoff = useRecordsHandoff()
  const [taken, setTaken] = useState<RecordsHanded | null>(null)
  const step = handoffStep(handoff.held, taken, id, zone?.data ?? null, gone, rights)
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
  const editable = zone !== null && canChangeRecords(zone.data, rights)
  // A zone that froze or went off closes the import, so the drawer does not
  // open by itself after a later Thaw or Turn on (importOpen).
  if (zone !== null && imports.open && !importOpen(imports.open, zone.data)) imports.setOpen(false)
  // The shell asks before it leaves a page with changes, also while the zone
  // cannot take them, so the draft is not lost.
  useUnsaved(changeCount(draft))
  const header = useMemo(
    () => (zone ? zoneHeader(zone.data, zone.at, i18n.language, t) : null),
    [zone, i18n.language, t],
  )
  // A read of one zone gives a secondary catalog with its members and its last plan. A new object
  // only for a new read, so the drawer of its names sees a new read as such.
  const zoneData = zone?.data
  const made = useMemo(() => {
    const row = zoneData === undefined ? null : consumerOf(zoneData)
    return zoneData === undefined || row === null ? null : madeMembers(row, zoneData.enabled)
  }, [zoneData])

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
  const menu = zoneMenu(zone.data, menuRights(session, zone.data))
  const catalog = zone.data.kind === "catalog"
  // A read of one zone gives the local root with its sources. A read with no sources draws no panel.
  const rootPanel = zone.data.kind === "local_root" ? localRootPanel(zone.data) : null
  // A read of one zone gives a secondary zone with `secondary`. The list gives none.
  const copyRow = copiesZone(zone.data.kind) ? zone.data.secondary : undefined
  const memberCount = made?.rows.length ?? 0
  const keys = questionKeys(change.asked ?? "turnOff", zone.data.kind, memberCount, zone.data.member_of !== undefined)
  const refreshControl = canRefresh(zone.data, rights)
    ? {
        asking: refresh.asking,
        line: refresh.line,
        onAsk: () => void refresh.ask(),
        ...(canTransferWhole(zone.data, rights)
          ? { whole: { name: header.name, onAsk: () => void refresh.ask(true) } }
          : {}),
      }
    : undefined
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
  const waits = draftWaits(zone.data, rights, count)
  const tabs = zoneTabs(zone.data)
  const tab = zoneTab(tabs, tabInAddress)
  // A move of the tab replaces the address, so Back leaves the page.
  const openTab = (next: ZoneTab) =>
    void navigate({
      to: "./",
      search: (old: Record<string, unknown>) => ({ ...old, tab: next === tabs[0] ? undefined : next }),
      replace: true,
      resetScroll: false,
    })
  const recordsPart = (
    <>
      {turnOnToEdit(zone.data, rights) ? (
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
        <RecordsPart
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
          onAdd={editable ? () => setDialog({ kind: "add" }) : undefined}
        />
      ) : null}
      {anames && anames.length > 0 ? <AnameTable lines={anameLines(anames, zone.data.name)} /> : null}
    </>
  )
  // The parts of the tabs. The transfers are what a catalog zone is for, so they stand with its members.
  const parts: Record<ZoneTab, React.ReactNode> = {
    members: (
      <>
        {zone.data.kind === "catalog" ? <MembersPanel zone={zone.data} tag={zone.etag} /> : null}
        {made === null ? null : (
          <MadeMembersPanel
            id={id}
            name={header.name}
            made={made}
            tag={zone.etag}
            primaries={copyRow?.primaries ?? []}
          />
        )}
        <TransfersPanel zone={zone.data} tag={zone.etag} />
      </>
    ),
    records: recordsPart,
    settings: (
      <>
        <TransfersPanel zone={zone.data} tag={zone.etag} />
        <UpdatesPanel zone={zone.data} tag={zone.etag} />
        <NsTtlPanel zone={zone.data} tag={zone.etag} />
        <RecordExpiryPanel zone={zone.data} tag={zone.etag} />
      </>
    ),
    signing: (
      <SigningTab
        read={signing.data ?? null}
        problem={signing.error}
        busy={signing.isFetching}
        onRetry={() => void signing.refetch()}
        decides={rightsOf(session).admin}
        enabled={zone.data.enabled}
        changes={rights.settings}
        writes={rights.write}
        frozen={zone.data.state === "frozen"}
        tag={zone.etag}
        zone={id}
        name={header.name}
      />
    ),
  }
  return (
    <Shell>
      <PageHeader
        title={header.name}
        mono
        about={t("zones.zoneIntro")}
        facts={
          <>
            {header.line}
            {header.records ? ` ${header.records}` : ""}
          </>
        }
        actions={
          <>
            {showsRecords ? <Download id={id} name={zone.data.name} /> : null}
            <Button variant="outline" size="sm" disabled={reading} onClick={readAll}>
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
          </>
        }
      />
      {header.reason ? <p className="text-muted-foreground text-sm">{header.reason}</p> : null}
      <SweepState
        line={sweepLine(zone.data.expiry, Math.floor(zone.at / 1000))}
        resume={rights.settings ? clock : undefined}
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
          refresh={refreshControl}
        />
      ) : null}
      {copyRow === undefined ? null : (
        <SecondaryPanel panel={secondaryPanel(copyRow, i18n.language, zone.at, zonemdInDns)} refresh={refreshControl} />
      )}
      {copyRow === undefined ? null : <PrimaryCheckPanel zone={zone.data} tag={zone.etag} />}
      {rootPanel === null ? null : <LocalRootPanel panel={rootPanel} />}
      {/* A secondary zone passes its copy on: who can transfer it, and whom it notifies. It has
          no tabs, so the panel stands above its records. A secondary catalog has it in its first tab. */}
      {tabs.length === 0 && copyRow !== undefined && hasTransfers(zone.data) ? (
        <TransfersPanel zone={zone.data} tag={zone.etag} />
      ) : null}
      {tabs.length === 0 ? (
        recordsPart
      ) : (
        <Tabs value={tab} onValueChange={(value) => openTab(value as ZoneTab)} className="gap-4">
          <TabsList aria-label={t("zones.tabs.label")}>
            {tabs.map((each) => (
              <PageTab key={each} value={each}>
                {t(`zones.tabs.${each}`)}
              </PageTab>
            ))}
          </TabsList>
          {/* Each part stays mounted, so a move to the other tab keeps its page and its open rows. */}
          {tabs.map((each) => (
            <TabsContent key={each} value={each} keepMounted className={PANEL}>
              {parts[each]}
            </TabsContent>
          ))}
        </Tabs>
      )}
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
      {/* What the menu opens stays where the right goes away, so it still shows the answer of the server. */}
      <Ask
        open={change.open}
        onOpenChange={change.setOpen}
        question={t(keys.title, { name: header.name })}
        description={t(keys.description, { name: header.name, count: memberCount })}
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
          download={<Download id={id} name={zone.data.name} />}
        />
      ) : null}
      <ReplaceDialog
        open={change.replace.open}
        onOpenChange={change.replace.setOpen}
        name={header.name}
        busy={change.busy || reading}
        shown={change.replace.shown}
        onReplace={change.replace.submit}
        download={<Download id={id} name={zone.data.name} />}
      />
      <RecordsImportDrawer
        open={importOpen(imports.open, zone.data)}
        onOpenChange={imports.setOpen}
        zone={zone.data}
        count={count}
        saving={save.saving}
        sending={imports.sending}
        onSend={imports.send}
        onReadAgain={reload}
        download={<Download id={id} name={zone.data.name} />}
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
    </Shell>
  )
}

function Shell({ children }: { children: React.ReactNode }) {
  return <Page>{children}</Page>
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

// Reads the zone file, then saves its text under `<name>.zone`.
function Download({ id, name }: { id: string; name: string }) {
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
    <Button size="sm" variant="outline" disabled={busy} onClick={() => void save()}>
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
