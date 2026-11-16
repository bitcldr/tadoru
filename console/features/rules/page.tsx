import { RiArrowDownSLine } from "@remixicon/react"
import { useNavigate } from "@tanstack/react-router"
import { useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { NameDialog } from "@/components/forms/name-dialog"
import { PatternDialog } from "@/features/rules/pattern-dialog"
import { RuleRows, type RowTarget, type TargetOutcome } from "@/features/rules/rule-list"
import { EntryMenu, ListsReview, RefusalLines } from "@/components/forms/list-parts"
import { SaveBar } from "@/components/forms/save-bar"
import { TabMarkIcon } from "@/components/forms/tab-mark"
import { PageTab } from "@/components/shell/page-tab"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useApi } from "@/contexts/api"
import { useSession } from "@/contexts/session"
import { useAddressTab, useOpenTab } from "@/hooks/use-address-tab"
import { useListsEdit } from "@/hooks/use-lists-edit"
import { formatCount } from "@/lib/format"
import { exportEntries } from "@/lib/api/rules"
import { downloadText } from "@/lib/download"
import { stopped } from "@/lib/feedback/toast"
import { ImportDrawer } from "@/features/rules/import-drawer"
import { EXPORTS, importWaits, offersExport, offersImport } from "@/features/rules/import"
import { useImport } from "@/features/rules/use-import"
import { entryText, filterRows, hiddenRefusal, type RuleList } from "@/features/rules/entries"
import {
  listOfKey,
  otherNames,
  removedNames,
  reviewGroups,
  ruleDone,
  ruleTabMarks,
  takenNames,
} from "@/features/rules/edits"
import { emptyPhrase, RULE_LISTS, RULE_TABS, ruleTab, totalsOf } from "@/features/rules/view"
import { nextShown, type Shown } from "@/lib/form-close"
import { BLOCKING_LISTS } from "@/lib/drafts/lists-save"
import { canWrite } from "@/lib/session/store"
import { historyHref } from "@/lib/drafts/form"
import type { Entry } from "@/lib/drafts/list-changes"
import { draftOf, type ListsState, refusalAbove, type Row, rowsOf, waitingLists } from "@/lib/drafts/lists-draft"

// The add button of each tab.
const ADD: Record<RuleList, string> = { block: "rules.addBlock", allow: "rules.addAllow", regex: "rules.addRegex" }

type Place = { list: RuleList; key: string }

// An open form: its place, and the entry that it edits as it opened. The
// drawer keeps it while it slides out, so its title does not change.
type Opened = Place & { entry?: Entry }

// The Rules page: the names that the operator blocks or allows, and the
// patterns, of blocking.toml. Three tabs, one for each list, with the
// active tab in ?tab= (ADR-024.7). "Find a name" filters the rows of the
// active tab in the browser. The page reads the file on open and keeps the
// draft of the three lists, with one save and one review (ADR-040,
// ADR-043). Only an operator and an admin see the add buttons, the menu of a
// row and the save bar (ADR-007). The design is in docs/03-filter/04-rules.md.
export function Rules() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const session = useSession()
  const writer = session !== null && canWrite(session.identity.role)
  const edit = useListsEdit(RULE_LISTS, "rule", BLOCKING_LISTS)
  const openTab = useOpenTab()
  const active = useAddressTab(ruleTab)
  const { state } = edit
  const api = useApi()
  const importing = writer && api.kind === "ready" && offersImport(api.spec)
  const exporting = api.kind === "ready" && offersExport(api.spec)
  const imports = useImport(state.etag)
  // The drawer of "Import from a file" keeps its first list while it slides
  // out (nextShown).
  const [importOpen, setImportOpen] = useState<RuleList | null>(null)
  const [shownImport, setShownImport] = useState<Shown<RuleList>>(null)
  const nextImport = nextShown(shownImport, importOpen)
  if (nextImport !== shownImport) setShownImport(nextImport)
  // The dialog of a name: its list, and the key of its row or "new".
  const [dialog, setDialog] = useState<Opened | null>(null)
  const [removing, setRemoving] = useState<Place | null>(null)
  // The text of "Find a name". It stays when the tab changes.
  const [filter, setFilter] = useState("")
  // The row that a refusal names, which the page opens after the review. The
  // list clears it once the focus moved, so a list drawn again later does not
  // take the focus back. A filter could hide the row, so it goes.
  const [target, setTarget] = useState<RowTarget | null>(null)
  const show = (key: string) => {
    const list = listOfKey(state, key)
    if (list === null) return
    openTab(list)
    setFilter("")
    setTarget((old) => ({ key, seq: (old?.seq ?? 0) + 1 }))
  }
  const control = (key: string, kind: "undo" | "menu") =>
    document.querySelector<HTMLElement>(`[data-row="${key}"] [data-focus="${kind}"]`)
  const focusLater = (key: string, kind: "undo" | "menu") => requestAnimationFrame(() => control(key, kind)?.focus())
  const asked = useRef<string | null>(null)
  const afterReview = useRef<string | null>(null)

  // A name that went away, such as by a pick of the other list, closes its
  // dialog.
  const editing =
    dialog === null || dialog.key === "new"
      ? null
      : (draftOf(state, dialog.list).list.find((item) => item.key === dialog.key) ?? null)
  if (dialog !== null && dialog.key !== "new" && editing === null) setDialog(null)
  // Each drawer keeps its last place while it slides out (nextShown).
  const open = dialog !== null && (dialog.key === "new" || editing !== null) ? dialog : null
  const [shownName, setShownName] = useState<Shown<Opened>>(null)
  const [shownPattern, setShownPattern] = useState<Shown<Opened>>(null)
  const nextName = nextShown(shownName, open?.list === "regex" ? null : open)
  if (nextName !== shownName) setShownName(nextName)
  const nextPattern = nextShown(shownPattern, open?.list === "regex" ? open : null)
  if (nextPattern !== shownPattern) setShownPattern(nextPattern)
  // "Done" adds or edits only in the open form (ruleDone).
  function done(form: "name" | "pattern", entry: Entry) {
    const step = ruleDone(open, form)
    if (step === null) return
    if (step.kind === "add") edit.add(step.list, entry)
    else edit.edit(step.list, step.key, entry)
    setDialog(null)
  }

  function rowActions(list: RuleList, row: Row): React.ReactNode {
    if (row.mark === "removed") {
      return (
        <Button
          variant="outline"
          size="sm"
          data-focus="undo"
          onClick={() => {
            edit.undo(list, row.key)
            focusLater(row.key, "menu")
          }}
        >
          {t("rules.undo")}
        </Button>
      )
    }
    const entry = entryText(list)(row.entry)
    return (
      <EntryMenu
        label={t("rules.rowActions", { entry })}
        items={[
          { label: t("rules.edit"), onClick: () => setDialog({ list, key: row.key, entry: row.entry }) },
          {
            label: t("rules.remove"),
            destructive: true,
            onClick: () => {
              asked.current = row.key
              setRemoving({ list, key: row.key })
            },
          },
        ]}
      />
    )
  }

  let body: React.ReactNode
  if (!state.loaded) {
    body =
      edit.panel.problem && !edit.reading ? (
        <Failure problem={edit.panel.problem} onRetry={edit.readAgain} busy={edit.saving} />
      ) : (
        <Loading rows={6} className="h-10" />
      )
  } else {
    body = (
      <RuleTabs
        state={state}
        writer={writer}
        filter={filter}
        onFilter={setFilter}
        target={target}
        onTargetDone={() => setTarget(null)}
        actions={writer ? rowActions : undefined}
        onAdd={(list) => setDialog({ list, key: "new" })}
        onPick={edit.pick}
      />
    )
  }
  // A refusal that names no row shows above the tabs (refusalAbove).
  const above = refusalAbove(state)
  const removed = removing === null ? null : rowsOf(state, removing.list).find((row) => row.key === removing.key)
  // The question keeps its last name while it closes, so its words do not
  // change during the animation.
  const [asking, setAsking] = useState("")
  const removedText = removed && removing ? entryText(removing.list)(removed.entry) : null
  if (removedText !== null && removedText !== asking) setAsking(removedText)
  const waits = waitingLists(state).length > 0

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h1 className="text-2xl font-semibold">{t("rules.title")}</h1>
          {state.loaded ? (
            <p className="text-muted-foreground flex flex-wrap gap-x-3 tabular-nums">
              {totalsOf(state).map((total) => (
                <span key={total.key}>{t(total.key, total.values)}</span>
              ))}
            </p>
          ) : null}
        </div>
        {(exporting || importing) && state.loaded ? (
          <div className="flex flex-wrap gap-2">
            {exporting ? <ExportMenu edited={edit.count > 0} /> : null}
            {importing ? (
              <Button variant="outline" size="sm" onClick={() => setImportOpen(active)}>
                {t("rules.import.open")}
              </Button>
            ) : null}
          </div>
        ) : null}
      </header>
      {edit.panel.problem && state.loaded ? <ProblemLines problem={edit.panel.problem} /> : null}
      {above !== null ? <RefusalLines problem={above.problem} /> : null}
      {body}
      {writer && edit.count > 0 ? (
        <SaveBar
          count={edit.count}
          waiting={0}
          onDiscard={edit.discard}
          line={waits ? { text: t("rules.pickFirst"), tone: "ochre" } : undefined}
          review={
            <ListsReview
              groups={reviewGroups(state).map((group) => ({ title: t(group.title), changes: group.changes }))}
              about={t("rules.reviewAbout")}
              pickFirst={t("rules.pickFirst")}
              ready={state.etag !== undefined}
              conflict={waits}
              stale={state.stale}
              saving={edit.saving}
              unknown={state.unknown}
              refusal={state.refusal}
              check={edit.check}
              onOpen={() => void edit.runCheck()}
              onClose={() => {
                // A refusal that names an entry opens its tab and its row.
                afterReview.current = edit.closeCheck() ?? state.refusal?.key ?? null
              }}
              finalFocus={() => {
                const key = afterReview.current
                afterReview.current = null
                if (key === null) return true
                show(key)
                return false
              }}
              onSave={() =>
                edit.save((revision) => ({
                  label: t("settings.showInHistory"),
                  onClick: () => void navigate(historyHref(revision)),
                }))
              }
            />
          }
        />
      ) : null}
      {shownPattern === null ? null : (
        <PatternDialog
          open={open?.list === "regex"}
          entry={shownPattern.item.entry}
          added={editing !== null && draftOf(state, "regex").added.includes(editing.key)}
          onClose={() => setDialog(null)}
          onDone={(entry) => done("pattern", entry)}
        />
      )}
      {shownName === null || shownName.item.list === "regex" ? null : (
        <NameDialog
          open={open !== null && open.list !== "regex"}
          list={shownName.item.list}
          entry={shownName.item.entry}
          taken={takenNames(state, shownName.item.list, editing?.key ?? null)}
          removed={removedNames(state, shownName.item.list)}
          other={otherNames(state, shownName.item.list)}
          onClose={() => setDialog(null)}
          onDone={(entry) => done("name", entry)}
        />
      )}
      {shownImport === null ? null : (
        <ImportDrawer
          open={importOpen !== null}
          start={shownImport.item}
          state={state}
          link={{
            ...imports,
            waits: importWaits(edit.count > 0, edit.saving, state.etag !== undefined),
            onReadAgain: edit.readAgain,
          }}
          onClose={() => setImportOpen(null)}
          onImported={openTab}
        />
      )}
      <Ask
        open={removing !== null}
        onOpenChange={(open) => (open ? undefined : setRemoving(null))}
        question={t("rules.askRemove", { entry: asking })}
        action={t("rules.remove")}
        onConfirm={() => {
          if (removing !== null) edit.remove(removing.list, removing.key)
        }}
        finalFocus={() => {
          const key = asked.current
          asked.current = null
          return key === null ? true : (control(key, "undo") ?? control(key, "menu") ?? true)
        }}
      />
    </div>
  )
}

// "Export": a menu with an item for each list of names. Each saves the names
// of the running revision as a file. While the draft holds a change, the menu
// says that the file holds the saved lists.
function ExportMenu({ edited }: { edited: boolean }) {
  const { t } = useTranslation()
  async function save(list: (typeof EXPORTS)[number]) {
    const result = await exportEntries(list.list)
    if (result.ok) downloadText(result.data, list.file)
    else stopped(t("rules.export.failed"), result.problem, t)
  }
  const items = EXPORTS.map((item) => (
    <DropdownMenuItem key={item.list} onClick={() => void save(item)}>
      {t(item.label)}
    </DropdownMenuItem>
  ))
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="outline" size="sm" />}>
        {t("rules.export.open")}
        <RiArrowDownSLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto max-w-72">
        {edited ? (
          <DropdownMenuGroup>
            <DropdownMenuLabel>{t("rules.export.saved")}</DropdownMenuLabel>
            {items}
          </DropdownMenuGroup>
        ) : (
          items
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

type TabsProps = {
  state: ListsState
  writer: boolean
  filter: string
  onFilter: (text: string) => void
  target: RowTarget | null
  onTargetDone: () => void
  actions?: (list: RuleList, row: Row) => React.ReactNode
  onAdd: (list: RuleList) => void
  onPick: (list: string, pick: "mine" | "theirs") => void
}

// The three tabs, the filter, and the list of the active tab. The filter
// stays when the tab changes. Only the active list is drawn, because a
// hidden list has no height to measure. A tab with a change, a conflict or
// a refusal shows its mark (ADR-024.5).
function RuleTabs(props: TabsProps) {
  const { state, writer, filter, onFilter, target, onTargetDone, actions, onAdd, onPick } = props
  const { t, i18n } = useTranslation()
  const active = useAddressTab(ruleTab)
  const openTab = useOpenTab()
  const marks = ruleTabMarks(state)
  // On a phone the tabs scroll sideways, so the active tab comes into view
  // when the page opens and when the tab changes.
  const strip = useRef<HTMLDivElement>(null)
  // A new mark makes the tab wider, so it comes into view again then.
  const activeMark = marks[active]
  useEffect(() => {
    strip.current
      ?.querySelector<HTMLElement>("[role=tab][aria-selected=true]")
      ?.scrollIntoView({ block: "nearest", inline: "nearest" })
  }, [active, activeMark])
  return (
    <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-4">
      {/* On a phone the list scrolls sideways in its own box. */}
      <div ref={strip} className="-m-1 overflow-x-auto p-1">
        <TabsList aria-label={t("rules.tabs")}>
          {RULE_TABS.map((tab) => (
            <PageTab key={tab.id} value={tab.id}>
              {t(tab.label)}
              <span className="text-muted-foreground tabular-nums">
                {formatCount(draftOf(state, tab.id).list.length, i18n.language)}
              </span>
              <TabMarkIcon mark={marks[tab.id]} />
            </PageTab>
          ))}
        </TabsList>
      </div>
      {RULE_TABS.map((tab) => {
        const theirs = draftOf(state, tab.id).theirs
        return (
          <TabsContent key={tab.id} value={tab.id} className="flex flex-col gap-4">
            {theirs !== null ? (
              <div role="status" className="flex flex-wrap items-center gap-3 text-sm">
                <p className="text-ochre">{t("rules.conflict", { revision: theirs.revision ?? "" })}</p>
                <Button variant="outline" size="sm" onClick={() => onPick(tab.id, "mine")}>
                  {t("rules.keepMine")}
                </Button>
                <Button variant="outline" size="sm" onClick={() => onPick(tab.id, "theirs")}>
                  {t("rules.takeTheirs", { revision: theirs.revision ?? "" })}
                </Button>
              </div>
            ) : null}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Input
                type="search"
                value={filter}
                onChange={(event) => onFilter(event.target.value)}
                placeholder={t("rules.find")}
                aria-label={t("rules.find")}
                className="max-w-sm"
              />
              {writer ? (
                <Button size="sm" onClick={() => onAdd(tab.id)}>
                  {t(ADD[tab.id])}
                </Button>
              ) : null}
            </div>
            <ListOf
              list={tab.id}
              label={t(tab.label)}
              state={state}
              filter={filter}
              target={target}
              onTarget={(outcome) => {
                // A row that did not come leaves the focus on its tab.
                if (outcome === "missing")
                  strip.current?.querySelector<HTMLElement>("[role=tab][aria-selected=true]")?.focus()
                onTargetDone()
              }}
              actions={actions ? (row) => actions(tab.id, row) : undefined}
            />
          </TabsContent>
        )
      })}
    </Tabs>
  )
}

type ListProps = {
  list: RuleList
  label: string
  state: ListsState
  filter: string
  target: RowTarget | null
  onTarget: (outcome: TargetOutcome) => void
  actions?: (row: Row) => React.ReactNode
}

function ListOf({ list, label, state, filter, target, onTarget, actions }: ListProps) {
  const { t } = useTranslation()
  const all = useMemo(() => rowsOf(state, list), [state, list])
  const rows = useMemo(() => filterRows(all, list, filter), [all, list, filter])
  // A refusal under a row that the filter hides shows above the list. It
  // comes and goes as the user types, so it is no alert.
  const hidden = hiddenRefusal(state.refusal, all, rows)
  const above = hidden === null ? null : <RefusalLines problem={hidden.problem} live={false} />
  if (rows.length === 0) {
    const words = emptyPhrase(list, filter)
    return (
      <>
        {above}
        <Empty title={t(words.key, words.values)} />
      </>
    )
  }
  return (
    <>
      {above}
      <RuleRows
        list={list}
        rows={rows}
        label={label}
        filter={filter}
        refusal={state.refusal}
        // Only the list that holds the row takes the target. The tab of another
        // list can still show while the address changes.
        target={target !== null && rows.some((row) => row.key === target.key) ? target : null}
        onTarget={onTarget}
        actions={actions}
      />
    </>
  )
}
