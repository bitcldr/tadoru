import { RiShieldCrossLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { RefreshAll, RowActions } from "@/features/blocklists/actions"
import { offersCatalog } from "@/features/blocklists/catalog"
import { CatalogDrawer } from "@/features/blocklists/catalog-drawer"
import { DeleteReview, RemoveQuestion, SourceMenu } from "@/features/blocklists/edit-parts"
import { SourceDialog } from "@/features/blocklists/source-dialog"
import { BlocklistTable } from "@/features/blocklists/table"
import { offersUpload, writeWaits } from "@/features/blocklists/upload"
import type { UploadLink } from "@/features/blocklists/upload-form"
import { useDelete } from "@/features/blocklists/use-delete"
import { useUpload } from "@/features/blocklists/use-upload"
import { Empty, Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { ListsReview, RefusalLines } from "@/components/forms/list-parts"
import { SaveBar } from "@/components/forms/save-bar"
import { Button } from "@/components/ui/button"
import { useApi } from "@/contexts/api"
import { useSession } from "@/contexts/session"
import { useListsEdit } from "@/hooks/use-lists-edit"
import { readListFile, type SourceReport, sourcesQuery } from "@/lib/api/blocklists"
import type { Problem } from "@/lib/api/problem"
import { type BlockingSettings, type Settings, settingsQuery } from "@/lib/api/settings"
import {
  aboutDevices,
  joinRows,
  type JoinedRow,
  readEntry,
  removalAction,
  SOURCE,
  takenIds,
} from "@/features/blocklists/edits"
import {
  downloadProblem,
  isNotRunning,
  rowMenu,
  ruleParts,
  settingOffShown,
  totalsOf,
} from "@/features/blocklists/view"
import { downloadBlob } from "@/lib/download"
import { problemMessage } from "@/lib/feedback/problem-message"
import { stopped } from "@/lib/feedback/toast"
import { formatBytes } from "@/lib/format"
import { nextShown, type Shown, takesDone } from "@/lib/form-close"
import { canWrite } from "@/lib/session/store"
import { historyHref } from "@/lib/drafts/form"
import type { Entry } from "@/lib/drafts/list-changes"
import { draftOf, entryChanges, refusalAbove, rowsOf } from "@/lib/drafts/lists-draft"
import { BLOCKING_LISTS } from "@/lib/drafts/lists-save"

const SOURCES = [SOURCE]

// The read of blocking.toml is the query of the draft of the sources, so this
// adds no request.
const settingOff = (read: Settings<BlockingSettings>) => settingOffShown(read.settings)

// The open form of a source: the key of its row, or "new", and the entry
// that it edits as it opened. `version` is "Upload a new version" of an
// uploaded row. The drawer keeps it while it slides out, so its title does
// not change.
type Opened = { key: string; entry?: Entry; version?: true }

// The blocklists page: the header line with the totals, "Read again", and
// the table of the sources of blocking.toml, each with its state. The design
// is in docs/03-filter/02-blocklists.md. The page does not poll (ADR-009).
// It reads the file and the state on open, on "Read again", and after each
// save. It reads the state after each refresh or accept. The state is the
// query of sourcesQuery, and the passes are the changes of
// features/blocklists/reads.ts. Only an operator
// and an admin see "Refresh", "Refresh all", "Accept this copy", "Add a
// list" and the save bar (ADR-007, ADR-040). The menu of a row gives each
// role its items (rowMenu), so a viewer gets "Download the file" alone.
export function Blocklists() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const session = useSession()
  // A failed read keeps the sources that the page had, with its problem.
  const query = useQuery(sourcesQuery())
  const reading = query.isFetching
  const readAgain = () => void query.refetch()
  const edit = useListsEdit(SOURCES, "source", BLOCKING_LISTS)
  const off = useQuery({ ...settingsQuery("blocking"), select: settingOff }).data === true
  // The form of a source, or null.
  const [dialog, setDialog] = useState<Opened | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  // The row whose uploaded list the review of "Delete" names, or null.
  const [deleting, setDeleting] = useState<string | null>(null)
  // "Add a known list" is open.
  const [knownOpen, setKnownOpen] = useState(false)
  const api = useApi()

  // The server runs one pass at a time, and answers a second one with a 409.
  // So while "Refresh all" or the pass of one row runs, the other actions
  // wait for it. The pass of a row holds the id of its source. A read of the
  // page and the pass of a row never run at once, so an older read never
  // overwrites the row of a newer pass. "Refresh all" is the one exception:
  // it reads the list while its pass runs, and fills the table with each
  // read. So "Read again", the rows and the save wait for it.
  const [allRunning, setAllRunning] = useState(false)
  const [rowRunning, setRowRunning] = useState<string | null>(null)
  const passing = allRunning || rowRunning !== null
  const readBoth = () => {
    readAgain()
    edit.readAgain()
  }
  // The control of a row that takes the focus after the render of a change:
  // the "Undo" of a removed row, or the menu button of a row.
  const control = (key: string, kind: "undo" | "menu") =>
    document.querySelector<HTMLElement>(`[data-row="${key}"] [data-focus="${kind}"]`)
  const focusLater = (key: string, kind: "undo" | "menu") => requestAnimationFrame(() => control(key, kind)?.focus())
  // The row whose control takes the focus when the review or the remove
  // question closes: the menu button of a row that a refusal of the check
  // names, and the "Undo" or the menu button of the row of the question.
  const afterReview = useRef<string | null>(null)
  const asked = useRef<string | null>(null)
  // "Add a list" takes the focus after a delete, because the row and its
  // menu button have gone.
  const addButton = useRef<HTMLButtonElement>(null)
  const deleted = useRef(false)
  // The row of the review of "Delete", whose menu button takes the focus
  // after a close with no delete.
  const deleteRow = useRef<string | null>(null)

  const writer = session !== null && canWrite(session.identity.role)
  // "Add a known list" needs a writer and a server with the route of the catalog.
  const known = writer && api.kind === "ready" && offersCatalog(api.spec)
  const { state } = edit
  const draft = draftOf(state, "source")
  // "A file from this computer" of "Add a list" needs a writer and a server
  // with the route of the upload. It waits for the draft, "Refresh all" and a
  // save (ADR-069.4), and the page keeps its pending key (use-upload.ts).
  const uploads = useUpload(state.etag)
  const uploadOf = (from: "add" | "row"): UploadLink | undefined =>
    writer && api.kind === "ready" && offersUpload(api.spec)
      ? {
          ...uploads,
          held: { read: draft.base.map((item) => item.entry), draft: draft.list.map((item) => item.entry) },
          waits: writeWaits(edit.count > 0, allRunning, edit.saving, from, state.etag !== undefined),
          onReadAgain: readBoth,
        }
      : undefined
  // The delete of an uploaded list waits for the same causes as the upload,
  // and the page keeps its pending key (use-delete.ts).
  const deletes = useDelete(
    state.etag,
    state.loaded ? { entries: draft.base.map((item) => item.entry), etag: state.etag } : null,
  )
  const deletingEntry = deleting === null ? null : (draft.list.find((item) => item.key === deleting)?.entry ?? null)
  // A row that went, such as after a read, closes its review.
  if (deleting !== null && deletingEntry === null) setDeleting(null)
  const sources = query.data ?? null
  const rows = joinRows(rowsOf(state, "source"), sources)
  const changes = entryChanges(state, "source")
  const removingRow = removing === null ? undefined : rows.find((row) => row.key === removing)
  // A refusal that names no row shows above the table (refusalAbove).
  const above = refusalAbove(state)
  // The source that the form edits, or null. A source that went away, such
  // as by a pick of the other list, closes its form.
  const editing =
    dialog === null || dialog.key === "new" ? null : (draft.list.find((item) => item.key === dialog.key) ?? null)
  if (dialog !== null && dialog.key !== "new" && editing === null) setDialog(null)
  const open = dialog !== null && (dialog.key === "new" || editing !== null) ? dialog : null
  // The drawer keeps its last form while it slides out (nextShown).
  const [shown, setShown] = useState<Shown<Opened>>(null)
  const next = nextShown(shown, open)
  if (next !== shown) setShown(next)
  // "Done" adds or edits only while the form is open (takesDone).
  function done(entry: Entry) {
    const form = takesDone(open !== null) ? open : null
    if (form === null) return
    if (form.key === "new") edit.add("source", entry)
    else edit.edit("source", form.key, entry)
    setDialog(null)
  }

  // "Download the file" saves the file of the running revision as <id>.txt,
  // byte for byte. A 404 or a 409 no-list-file says that the revision moved,
  // so the page reads both answers again (downloadProblem).
  async function download(id: string) {
    const result = await readListFile(id)
    if (result.ok) return downloadBlob(result.data, `${id}.txt`)
    const { phrase, readAgain } = downloadProblem(result.problem, id)
    stopped(t(phrase.key, phrase.values), result.problem, t)
    if (readAgain) readBoth()
  }

  const actions = (row: JoinedRow) => {
    if (row.mark === "removed") {
      return (
        <div data-row={row.key}>
          <Button
            variant="outline"
            size="sm"
            data-focus="undo"
            onClick={() => {
              edit.undo("source", row.key)
              focusLater(row.key, "menu")
            }}
          >
            {t("blocklists.undo")}
          </Button>
        </div>
      )
    }
    const place = draft.list.findIndex((item) => item.key === row.key)
    const report = row.mark === "new" ? null : row.report
    const id = String(row.entry.id)
    // While the OpenAPI document loads or after its read failed, the menu
    // offers no item of a route of the list file (rowMenu).
    const items =
      session === null
        ? []
        : rowMenu(
            readEntry(state, row.key) ?? null,
            { up: place > 0, down: place < draft.list.length - 1 },
            session.identity.role,
            api.kind === "ready" ? api.spec : null,
          )
    if (!writer && items.length === 0) return null
    return (
      <div data-row={row.key} className="flex flex-wrap items-start gap-2 md:justify-end">
        {writer && report ? (
          <RowActions
            source={report}
            waiting={reading || allRunning || (rowRunning !== null && rowRunning !== report.id)}
            onRunning={setRowRunning}
          />
        ) : null}
        <SourceMenu
          id={id}
          items={items}
          on={{
            edit: () => setDialog({ key: row.key, entry: row.entry }),
            moveUp: () => edit.move("source", row.key, -1),
            moveDown: () => edit.move("source", row.key, 1),
            download: () => void download(id),
            uploadNew: () => setDialog({ key: row.key, entry: row.entry, version: true }),
            delete: () => {
              deleteRow.current = row.key
              // A delete of an earlier review that ended after its drawer
              // closed, such as after the back gesture while it sent, does
              // not move the focus of this one.
              deleted.current = false
              setDeleting(row.key)
            },
            remove: () => {
              asked.current = row.key
              setRemoving(row.key)
            },
          }}
        />
      </div>
    )
  }

  let body: React.ReactNode
  if (!state.loaded) {
    body =
      edit.panel.problem && !edit.reading ? (
        <Failure problem={edit.panel.problem} onRetry={edit.readAgain} busy={edit.saving} />
      ) : (
        <Loading rows={4} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("blocklists.empty")} description={writer ? undefined : t("blocklists.emptyViewer")} />
  } else {
    body = (
      <BlocklistTable
        rows={rows}
        receivedAt={query.dataUpdatedAt}
        stateKnown={sources !== null}
        refusal={state.refusal}
        busy={rowRunning}
        actions={actions}
      />
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h1 className="text-2xl font-semibold">{t("blocklists.title")}</h1>
          {sources && sources.length > 0 ? <Totals sources={sources} /> : null}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={reading || edit.reading || edit.saving || passing}
            onClick={readBoth}
          >
            {t("blocklists.readAgain")}
          </Button>
          {writer && sources && sources.length > 0 ? (
            <RefreshAll
              sources={sources}
              waiting={reading || rowRunning !== null || edit.saving}
              onRunning={setAllRunning}
            />
          ) : null}
          {known && state.loaded ? (
            <Button variant="outline" size="sm" onClick={() => setKnownOpen(true)}>
              {t("blocklists.known.open")}
            </Button>
          ) : null}
          {writer && state.loaded ? (
            <Button ref={addButton} size="sm" onClick={() => setDialog({ key: "new" })}>
              {t("blocklists.add")}
            </Button>
          ) : null}
        </div>
      </div>
      {off && state.loaded ? <SettingOff /> : null}
      {query.error && state.loaded ? <StateProblem problem={query.error} /> : null}
      {edit.panel.problem && state.loaded ? <ProblemLines problem={edit.panel.problem} /> : null}
      {draft.theirs !== null ? (
        <div role="status" className="flex flex-wrap items-center gap-3 text-sm">
          <p className="text-ochre">{t("blocklists.conflict", { revision: draft.theirs.revision ?? "" })}</p>
          <Button variant="outline" size="sm" onClick={() => edit.pick("source", "mine")}>
            {t("blocklists.keepMine")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => edit.pick("source", "theirs")}>
            {t("blocklists.takeTheirs", { revision: draft.theirs.revision ?? "" })}
          </Button>
        </div>
      ) : null}
      {above !== null ? (
        <div className="flex flex-col gap-2">
          <RefusalLines problem={above.problem} />
          {aboutDevices(above) ? (
            <NavLink to="/devices/" className="text-sm underline underline-offset-4">
              {t("blocklists.toDevices")}
            </NavLink>
          ) : null}
        </div>
      ) : null}
      {body}
      {writer && edit.count > 0 ? (
        <SaveBar
          count={edit.count}
          waiting={0}
          onDiscard={edit.discard}
          line={
            draft.theirs !== null
              ? { text: t("blocklists.pickFirst"), tone: "ochre" }
              : allRunning
                ? { text: t("blocklists.saveWaits"), tone: "ochre" }
                : undefined
          }
          review={
            allRunning ? (
              <Button disabled>{t("settings.review")}</Button>
            ) : (
              <ListsReview
                groups={[{ changes }]}
                about={t("blocklists.reviewAbout")}
                pickFirst={t("blocklists.pickFirst")}
                ready={state.etag !== undefined}
                conflict={draft.theirs !== null}
                stale={state.stale}
                saving={edit.saving}
                unknown={state.unknown}
                refusal={state.refusal}
                check={edit.check}
                onOpen={() => void edit.runCheck()}
                onClose={() => {
                  // A refusal of the check that names an entry goes to its row.
                  afterReview.current = edit.closeCheck()
                }}
                finalFocus={() => {
                  const key = afterReview.current
                  afterReview.current = null
                  return key === null ? true : (control(key, "menu") ?? true)
                }}
                onSave={() =>
                  edit.save((revision) => ({
                    label: t("settings.showInHistory"),
                    onClick: () => void navigate(historyHref(revision)),
                  }))
                }
              />
            )
          }
        />
      ) : null}
      {shown === null ? null : (
        <SourceDialog
          open={open !== null}
          entry={shown.item.entry}
          added={shown.item.key !== "new" && draft.added.includes(shown.item.key)}
          base={shown.item.key === "new" ? undefined : readEntry(state, shown.item.key)}
          taken={takenIds(state, shown.item.key === "new" ? null : shown.item.key)}
          onClose={() => setDialog(null)}
          onDone={done}
          version={shown.item.version === true}
          upload={shown.item.key === "new" ? uploadOf("add") : shown.item.version ? uploadOf("row") : undefined}
        />
      )}
      {known ? (
        <CatalogDrawer
          open={knownOpen}
          draft={draft.list.map((item) => item.entry)}
          taken={takenIds(state, null)}
          onClose={() => setKnownOpen(false)}
          onAdd={(entry) => edit.add("source", entry)}
        />
      ) : null}
      <DeleteReview
        entry={deletingEntry}
        deletes={deletes}
        waits={writeWaits(edit.count > 0, allRunning, edit.saving, "row", state.etag !== undefined)}
        onReadAgain={readBoth}
        onClose={() => setDeleting(null)}
        onGone={() => {
          deleted.current = true
        }}
        finalFocus={() => {
          const key = deleteRow.current
          const after = deleted.current
          deleteRow.current = null
          deleted.current = false
          if (after || key === null) return addButton.current ?? true
          return control(key, "menu") ?? addButton.current ?? true
        }}
      />
      <RemoveQuestion
        id={removing === null ? null : String(removingRow?.entry.id ?? "")}
        action={removing === null ? "block" : removalAction(state, removing, removingRow?.report ?? null)}
        onClose={() => setRemoving(null)}
        finalFocus={() => {
          const key = asked.current
          asked.current = null
          return key === null ? true : (control(key, "undo") ?? control(key, "menu") ?? true)
        }}
        onRemove={() => {
          if (removing === null) return
          edit.remove("source", removing)
        }}
      />
    </div>
  )
}

// The line above the table while the setting Blocking of blocking.toml turns
// blocking off for every device, so no list blocks. Its link opens the
// setting, which the switch of the top bar cannot turn on.
function SettingOff() {
  const { t } = useTranslation()
  return (
    <div role="status" className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
      <p className="text-ochre flex items-start gap-2">
        <RiShieldCrossLine aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
        {t("blocklists.settingOff")}
      </p>
      <NavLink to="/settings/blocking/" search={{ setting: "enabled" }} className="underline underline-offset-4">
        {t("blocklists.openSetting")}
      </NavLink>
    </div>
  )
}

// The line above the table when the read of the state failed. A server that
// keeps no blocklists answers 503, and the line says so first.
function StateProblem({ problem }: { problem: Problem }) {
  const { t } = useTranslation()
  const message = problemMessage(problem, t)
  return (
    <p role="alert" className="text-crimson text-sm">
      {isNotRunning(problem) ? `${t("blocklists.notRunning")} ` : ""}
      {message.detail ?? message.title}
    </p>
  )
}

// "3 lists, 224,572 rules, 5.2 MB". A rule in two lists counts twice, as on
// the overview card. Where a list allows, the rules are "block rules" and
// "allow rules".
function Totals({ sources }: { sources: SourceReport[] }) {
  const { t, i18n } = useTranslation()
  const totals = totalsOf(sources)
  return (
    <p className="text-muted-foreground flex flex-wrap gap-x-3 tabular-nums">
      <span>{t("blocklists.totalLists", { count: totals.lists })}</span>
      {ruleParts(totals).map((part) => (
        <span key={part.key}>{t(part.key, part.values)}</span>
      ))}
      <span>{t("blocklists.totalSize", { size: formatBytes(totals.bytes, i18n.language) })}</span>
    </p>
  )
}
