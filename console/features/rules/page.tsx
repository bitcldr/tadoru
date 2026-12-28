import { RiArrowDownSLine } from "@remixicon/react"
import { useNavigate } from "@tanstack/react-router"
import { useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { NameDialog } from "@/components/forms/name-dialog"
import { PatternDialog } from "@/features/rules/pattern-dialog"
import { RuleRows, type RowTarget, type TargetOutcome } from "@/features/rules/rule-list"
import { ConflictLine, EntryMenu, ListsReview, RefusalLines } from "@/components/forms/list-parts"
import { SaveBar } from "@/components/forms/save-bar"
import { TabMarkIcon } from "@/components/forms/tab-mark"
import { PageTab } from "@/components/shell/page-tab"
import { SearchField } from "@/components/forms/search-field"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { useAddressTab, useOpenTab } from "@/hooks/use-address-tab"
import { useEntryDialog } from "@/hooks/use-entry-dialog"
import { type FocusTarget, MENU, useFocusTarget } from "@/hooks/use-focus-target"
import { useKept, useShown } from "@/hooks/use-kept"
import { useListsEdit } from "@/hooks/use-lists-edit"
import { formatCount } from "@/lib/format"
import { exportEntries } from "@/lib/api/rules"
import { downloadText } from "@/lib/download"
import { stopped } from "@/lib/feedback/toast"
import { ImportDrawer } from "@/features/rules/import-drawer"
import { EXPORTS, importWaits } from "@/features/rules/import"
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
import { BLOCKING_LISTS } from "@/lib/drafts/lists-save"
import { canWrite } from "@/lib/session/store"
import { revisionHref } from "@/lib/drafts/form"
import type { Entry } from "@/lib/drafts/list-changes"
import { draftOf, type ListsState, refusalAbove, type Row, rowsOf, waitingLists } from "@/lib/drafts/lists-draft"

// The add button of each tab.
const ADD: Record<RuleList, string> = { block: "rules.addBlock", allow: "rules.addAllow", regex: "rules.addRegex" }

type Place = { list: RuleList; key: string }

// The drawers of the page: the dialog of a name and the dialog of a pattern.
const DRAWERS = ["name", "pattern"] as const

// An open form: its place, and the entry that it edits as it opened. The
// drawer keeps it while it slides out, so its title does not change.
type Opened = Place & { entry?: Entry }

// The Rules page: the names that the operator blocks or allows, and the
// patterns, of blocking.toml. Three tabs, one for each list, with the
// active tab in ?tab=. "Find a name" filters the rows of the active tab
// in the browser. The page reads the file on open and keeps the draft
// of the three lists, with one save and one review. Only an operator
// and an admin see the add buttons, the menu of a row and the save bar.
export function Rules() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const session = useSession()
  const writer = session !== null && canWrite(session.identity.role)
  const edit = useListsEdit(RULE_LISTS, "rule", BLOCKING_LISTS)
  const openTab = useOpenTab()
  const active = useAddressTab(ruleTab)
  const { state } = edit
  const imports = useImport(state.etag)
  // The drawer of "Import from a file" keeps its first list while it slides
  // out.
  const [importOpen, setImportOpen] = useState<RuleList | null>(null)
  const shownImport = useShown(importOpen)
  // The rows give their elements to the focus targets of the page.
  const focus = useFocusTarget()
  // The dialog of a name or of a pattern, with its list and the key of its
  // row or "new", and the question before a removal.
  const forms = useEntryDialog<Opened, "name" | "pattern", Place>({
    state,
    focus,
    drawers: DRAWERS,
    drawerOf: (form) => (form.list === "regex" ? "pattern" : "name"),
  })
  const { open, editing, removing } = forms
  const shownName = forms.shownIn("name")
  const shownPattern = forms.shownIn("pattern")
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
  const afterReview = useRef<string | null>(null)

  // "Done" adds or edits only in the open form (ruleDone).
  function done(form: "name" | "pattern", entry: Entry) {
    const step = ruleDone(open, form)
    if (step === null) return
    if (step.kind === "add") edit.add(step.list, entry)
    else edit.edit(step.list, step.key, entry)
    forms.closeForm()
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
            focus.focusLater({ key: row.key, controls: [MENU] })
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
          { label: t("rules.edit"), onClick: () => forms.openForm({ list, key: row.key, entry: row.entry }) },
          {
            label: t("rules.remove"),
            destructive: true,
            onClick: () => forms.ask({ list, key: row.key }),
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
        focus={focus}
        onTargetDone={() => setTarget(null)}
        actions={writer ? rowActions : undefined}
        onOpen={writer ? (list, row) => forms.openForm({ list, key: row.key, entry: row.entry }) : undefined}
        onAdd={(list) => forms.openForm({ list, key: "new" })}
        onPick={edit.pick}
      />
    )
  }
  // A refusal that names no row shows above the tabs (refusalAbove).
  const above = refusalAbove(state)
  const removed = removing === null ? null : rowsOf(state, removing.list).find((row) => row.key === removing.key)
  // The question keeps its last name while it closes, so its words do not
  // change during the animation.
  const asking = useKept(removed && removing ? entryText(removing.list)(removed.entry) : null) ?? ""
  const waits = waitingLists(state).length > 0

  return (
    <Page>
      <PageHeader
        title={t("rules.title")}
        about={
          state.loaded ? (
            <p className="flex flex-wrap gap-x-3">
              {totalsOf(state).map((total) => (
                <span key={total.key}>{t(total.key, total.values)}</span>
              ))}
            </p>
          ) : null
        }
        actions={
          state.loaded ? (
            <>
              <ExportMenu edited={edit.count > 0} />
              {writer ? (
                <Button variant="outline" size="sm" onClick={() => setImportOpen(active)}>
                  {t("rules.import.open")}
                </Button>
              ) : null}
            </>
          ) : null
        }
      />
      {edit.panel.problem && state.loaded ? <ProblemLines problem={edit.panel.problem} /> : null}
      {above !== null ? <RefusalLines problem={above.problem} /> : null}
      {body}
      {edit.count > 0 ? (
        <SaveBar
          count={edit.count}
          waiting={0}
          onDiscard={edit.discard}
          line={writer && waits ? { text: t("rules.pickFirst"), tone: "ochre" } : undefined}
          review={
            writer ? (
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
                    label: t("settings.showInAudit"),
                    onClick: () => void navigate(revisionHref(revision)),
                  }))
                }
              />
            ) : null
          }
        />
      ) : null}
      {shownPattern === null ? null : (
        <PatternDialog
          open={open?.list === "regex"}
          entry={shownPattern.item.entry}
          added={editing !== null && draftOf(state, "regex").added.includes(editing.key)}
          onClose={forms.closeForm}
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
          onClose={forms.closeForm}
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
        onOpenChange={(open) => (open ? undefined : forms.closeQuestion())}
        question={t("rules.askRemove", { entry: asking })}
        action={t("rules.remove")}
        onConfirm={() => {
          if (removing !== null) edit.remove(removing.list, removing.key)
        }}
        finalFocus={forms.askedFocus}
      />
    </Page>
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
  focus: FocusTarget
  onTargetDone: () => void
  actions?: (list: RuleList, row: Row) => React.ReactNode
  onOpen?: (list: RuleList, row: Row) => void
  onAdd: (list: RuleList) => void
  onPick: (list: string, pick: "mine" | "theirs") => void
}

// The three tabs, the filter, and the list of the active tab. The filter
// stays when the tab changes. Only the active list is drawn, because a
// hidden list has no height to measure. A tab with a change, a conflict
// or a refusal shows its mark.
function RuleTabs(props: TabsProps) {
  const { state, writer, filter, onFilter, target, focus, onTargetDone, actions, onOpen, onAdd, onPick } = props
  const { t, i18n } = useTranslation()
  const active = useAddressTab(ruleTab)
  const openTab = useOpenTab()
  const marks = ruleTabMarks(state)
  // On a phone the tabs scroll sideways, so the active tab comes into view
  // when the page opens and when the tab changes.
  const strip = useRef<HTMLDivElement>(null)
  const field = useRef<HTMLInputElement>(null)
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
              <ConflictLine
                message={t("rules.conflict", { revision: theirs.revision ?? "" })}
                revision={theirs.revision}
                onPick={(pick) => onPick(tab.id, pick)}
              />
            ) : null}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <SearchField
                value={filter}
                onChange={onFilter}
                inputRef={field}
                words={{ label: t("rules.find"), hint: t("rules.find"), clear: t("rules.clearSearch") }}
                className="max-w-sm min-w-48 flex-1"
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
              focus={focus}
              onTarget={(outcome) => {
                // A row that did not come leaves the focus on its tab.
                if (outcome === "missing")
                  strip.current?.querySelector<HTMLElement>("[role=tab][aria-selected=true]")?.focus()
                onTargetDone()
              }}
              actions={actions ? (row) => actions(tab.id, row) : undefined}
              onOpen={onOpen ? (row) => onOpen(tab.id, row) : undefined}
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
  focus: FocusTarget
  onTarget: (outcome: TargetOutcome) => void
  actions?: (row: Row) => React.ReactNode
  onOpen?: (row: Row) => void
}

function ListOf({ list, label, state, filter, target, focus, onTarget, actions, onOpen }: ListProps) {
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
        <Empty
          title={t(words.key, words.values)}
          description={filter.trim() === "" ? t(`rules.emptyHelp.${list}`) : undefined}
        />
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
        focus={focus}
        onTarget={onTarget}
        actions={actions}
        onOpen={onOpen}
      />
    </>
  )
}
