import { useQuery } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { DeviceForm } from "@/features/devices/device-form"
import { GroupForm } from "@/features/devices/group-form"
import { InUseDialog } from "@/features/devices/in-use-dialog"
import { ChangedPages, GroupChip, HiddenLine, Pager, SearchField } from "@/features/devices/parts"
import {
  changedPages,
  hiddenChanges,
  noMatchPhrase,
  pageRows,
  pagerShows,
  placeOfKey,
  searchRows,
} from "@/features/devices/search"
import { DeviceTable, GroupTable } from "@/features/devices/tables"
import { pageOfStart } from "@/lib/pages"
import {
  DEVICE_TABS,
  devicesHref,
  type DevicesTab,
  type DevicesView,
  deviceTabMarks,
  groupDevicesHref,
  tabCounts,
  tabOfKey,
  viewOf,
} from "@/features/devices/tabs"
import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { EntryMenu, ListsReview, type MenuItem, RefusalLines } from "@/components/forms/list-parts"
import { SaveBar } from "@/components/forms/save-bar"
import { TabMarkIcon } from "@/components/forms/tab-mark"
import { NavLink } from "@/components/nav/link"
import { PageTab } from "@/components/shell/page-tab"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { useListsEdit } from "@/hooks/use-lists-edit"
import type { DevicePolicy } from "@/lib/api/devices"
import { settingsQuery } from "@/lib/api/settings"
import { DEFAULT_GROUP } from "@/features/devices/entries"
import {
  aboutRules,
  BUILT_IN,
  BUILT_IN_ENTRY,
  DEVICE_LISTS,
  type DeviceRow,
  deviceRows,
  formStep,
  groupChoices,
  groupRemoval,
  type GroupRow,
  groupRowId,
  groupRows,
  isUnnamed,
  questionPatterns,
  type QuestionPatterns,
  refusedRowId,
  removes,
  takenNames,
  undoAllowed,
} from "@/features/devices/view"
import { nextShown, type Shown } from "@/lib/form-close"
import { historyHref } from "@/lib/drafts/form"
import type { Entry } from "@/lib/drafts/list-changes"
import { draftOf, entryChanges, type ListsState, refusalAbove, waitingLists } from "@/lib/drafts/lists-draft"
import { CLIENTS_LISTS } from "@/lib/drafts/lists-save"
import { searchHref } from "@/lib/navigation"
import { formatCount } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import { canWrite } from "@/lib/session/store"

// The open form of a device or of a group: its list, the key of its row,
// "new", or BUILT_IN for the built-in group default, and the entry that it
// edits as it opened. The drawer keeps it while it slides out, so its title
// does not change.
type Opened = { list: "client" | "group"; key: string; entry?: Entry }

// The question before a removal: of a device, of a group, or of the group
// default of the file, which "Use the built-in policy" removes.
type Removing = { list: "client" | "group"; key: string; builtIn?: true }

// A key of a form that names no entry of the draft.
const unlisted = (key: string) => key === "new" || key === BUILT_IN

// The control of a row: the "Undo" of a removed row, or the menu button of a
// row. A row of another tab or of another page is not drawn.
const control = (id: string, kind: "undo" | "menu") =>
  document.querySelector<HTMLElement>(`[data-row="${id}"] [data-focus="${kind}"]`)

// The first control of the row of the id that can take the focus: its menu
// button, its "Undo", or else a link or a button of the row, such as an
// address of a viewer's row, which has no menu.
function rowFocus(id: string): HTMLElement | null {
  return (
    control(id, "menu") ??
    control(id, "undo") ??
    document.querySelector<HTMLElement>(`[data-key="${id}"] :is(a[href], button:not([disabled]))`)
  )
}

// The frames that the page waits for the row of a target to be drawn after a
// move to its tab or its page.
const TARGET_FRAMES = 30

// What takes the focus after a move of the view: the row of an id, or the box
// of the devices table, such as after a move to another page.
type Target = { kind: "row"; id: string } | { kind: "table" }

// The open tab panel is a focus stop after the tabs, so it shows the ring.
// outline-none of TabsContent sets the style of the outline to none, so the
// ring names its style.
const PANEL =
  "focus-visible:outline-ring flex flex-col gap-4 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-solid"

// The devices page: the devices that clients.toml names, with the addresses
// that pick each one and its group, and the policy of each group, in the tabs
// "Devices" and "Groups" (decision 487). The design is in
// docs/03-filter/03-devices.md (ADR-062). The tab, the search and the page of
// the devices table are in the address. The page keeps the draft of the two
// lists of the file, with one save and one review for both tabs (ADR-043). It
// does not poll (ADR-009). It reads on open, on "Read again" and after each
// save. Only an operator and an admin see "Add a group", "Add a device", the
// changes of the menu of a row and the save bar (ADR-007). Every role sees
// "Search lists for this device" (decision 181).
export function Devices() {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const view = viewOf(useSearch({ from: "/dashboard/devices" }))
  // A move of the view replaces the address, so Back leaves the page and does
  // not walk through the tabs, the pages or each letter of the search. Only
  // the query string changes, so the page keeps its place. The leave guard
  // does not ask, because these are view keys (lib/leave-guard.ts).
  const moveView = (next: Partial<DevicesView>) =>
    void navigate({ ...devicesHref({ ...view, ...next }), replace: true, resetScroll: false })
  // The text of the search follows the field at once, and the address after
  // it. A new search of the address, such as Back, takes the field.
  const [text, setText] = useState(view.q)
  const [synced, setSynced] = useState(view.q)
  if (view.q !== synced) {
    setSynced(view.q)
    setText(view.q)
  }
  const onSearch = (value: string) => {
    setText(value)
    moveView({ q: value, page: 0 })
  }
  const field = useRef<HTMLInputElement>(null)
  const tableBox = useRef<HTMLDivElement>(null)
  // What takes the focus after a move to another tab or page: the row that a
  // refusal names, the first row that the search hid, a new device, or the
  // table after a move to another page or the link of a group. The focus
  // waits a few frames for React to draw it. A row with no control, or a row
  // that did not come, gives the focus to the table, or else to the open tab.
  const [target, setTarget] = useState<(Target & { seq: number }) | null>(null)
  const aim = (next: Target) => setTarget((old) => ({ ...next, seq: (old?.seq ?? 0) + 1 }))
  useEffect(() => {
    if (target === null) return
    let tries = 0
    let frame = 0
    const step = () => {
      const found = target.kind === "row" ? rowFocus(target.id) : tableBox.current
      const drawn = target.kind === "row" && document.querySelector(`[data-key="${target.id}"]`) !== null
      if (found) found.focus({ preventScroll: target.kind === "table" })
      else if (drawn || tries >= TARGET_FRAMES) {
        ;(tableBox.current ?? document.querySelector<HTMLElement>("[role=tabpanel]"))?.focus()
      } else {
        tries += 1
        frame = requestAnimationFrame(step)
      }
    }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [target])
  // A new page starts at the top of the table, where the page had scrolled
  // past it, and the table takes the focus, because the button that moved can
  // be disabled or gone (as the records of a zone do).
  const turnTo = (next: Partial<DevicesView>) => {
    moveView(next)
    if ((tableBox.current?.getBoundingClientRect().top ?? 0) < 0) tableBox.current?.scrollIntoView({ block: "start" })
    aim({ kind: "table" })
  }
  const session = useSession()
  const writer = session !== null && canWrite(session.identity.role)
  const edit = useListsEdit(DEVICE_LISTS, "device", CLIENTS_LISTS)
  const { state, panel, reading, readAgain } = edit
  // A failed read keeps the policy that the page had, with its problem.
  const policy = panel.data?.settings as DevicePolicy | undefined
  const problem = panel.problem
  const [dialog, setDialog] = useState<Opened | null>(null)
  const [removing, setRemoving] = useState<Removing | null>(null)
  // The group whose "Remove" waits for its devices to move (decision 155).
  const [inUse, setInUse] = useState<{ name: string; devices: string[] } | null>(null)

  // The control of a row takes the focus after the render of a change.
  const focusLater = (key: string, kind: "undo" | "menu") => requestAnimationFrame(() => control(key, kind)?.focus())
  // The row whose control takes the focus when the review or the question
  // closes: the menu button of a row that a refusal names (show), and
  // the "Undo" of the row of the question.
  const afterReview = useRef<string | null>(null)
  const asked = useRef<string | null>(null)

  const devices = draftOf(state, "client")
  // The entry that the form edits, or null. An entry that went away, such as
  // by a pick of its list, closes its form.
  const editing =
    dialog === null || unlisted(dialog.key)
      ? null
      : (draftOf(state, dialog.list).list.find((item) => item.key === dialog.key) ?? null)
  if (dialog !== null && !unlisted(dialog.key) && editing === null) setDialog(null)
  const open = dialog !== null && (unlisted(dialog.key) || editing !== null) ? dialog : null
  // Each drawer keeps its last form while it slides out (nextShown).
  const [shownDevice, setShownDevice] = useState<Shown<Opened>>(null)
  const nextDevice = nextShown(shownDevice, open?.list === "client" ? open : null)
  if (nextDevice !== shownDevice) setShownDevice(nextDevice)
  const [shownGroup, setShownGroup] = useState<Shown<Opened>>(null)
  const nextGroup = nextShown(shownGroup, open?.list === "group" ? open : null)
  if (nextGroup !== shownGroup) setShownGroup(nextGroup)
  // "Done" adds or edits only in the open form of its list (formStep).
  // The keys of the devices before an add, so the close of the form finds the
  // new device and opens its page (show).
  const addedFrom = useRef<ReadonlySet<string> | null>(null)
  function done(list: Opened["list"], entry: Entry, edited = true) {
    const step = formStep(open, list, edited)
    if (step === null) return
    if (step.kind === "add" && list === "client") addedFrom.current = new Set(devices.list.map((item) => item.key))
    if (step.kind === "add") edit.add(list, entry)
    else if (step.kind === "edit") edit.edit(list, step.key, entry)
    setDialog(null)
  }
  const keyOf = (form: Shown<Opened>) => (form === null || unlisted(form.item.key) ? null : form.item.key)

  // The devices table shows the rows that the search keeps, a page at a time
  // (search.ts). A device with a change or a refusal that the search hides
  // has a line with a way to it.
  const everyOther = t("devices.everyOther")
  const all = policy === undefined ? [] : deviceRows(state, policy)
  const search = { q: text, group: view.group }
  const found = searchRows(all, search, everyOther)
  const page = pageRows(found, view.page, view.size)
  const hidden = hiddenChanges(all, found)
  const goToPage = (index: number) => turnTo({ page: index })
  // Opens the tab and the page of the row of the key, and gives its control
  // the focus. The search and the group stay where they keep the device, and
  // go else.
  const show = (key: string) => {
    const tab = tabOfKey(state, key)
    if (tab === "groups") {
      moveView({ tab })
      aim({ kind: "row", id: refusedRowId(state, key) })
    } else if (tab === "devices") {
      const place = placeOfKey(all, key, { ...search, size: view.size }, everyOther)
      if (place === null) return
      setText(place.q)
      moveView({ tab, ...place })
      aim({ kind: "row", id: key })
    }
  }
  // "Clear the search" of an empty search: no text and no group. The field
  // takes the focus, because the button goes.
  const clearSearch = () => {
    setText("")
    moveView({ q: "", group: "", page: 0 })
    field.current?.focus()
  }
  // The question keeps its last name while it closes, so its words do not
  // change during the animation.
  const [asking, setAsking] = useState("")
  const removed = removing && draftOf(state, removing.list).list.find((item) => item.key === removing.key)
  const removedName = removed ? String(removed.entry.name ?? "") : null
  if (removedName !== null && removedName !== asking) setAsking(removedName)
  // The patterns of blocking.toml that name the group of the question
  // (questionPatterns). The question keeps what it shows while it closes.
  const askingGroup = removing?.list === "group" && removing.builtIn !== true
  const blocking = useQuery({ ...settingsQuery("blocking"), enabled: askingGroup })
  const [about, setAbout] = useState<QuestionPatterns>({ loading: false, patterns: [] })
  const nextAbout = askingGroup
    ? questionPatterns(
        { blocking: blocking.data?.settings ?? null, fetching: blocking.isFetching, failed: blocking.isError },
        asking,
      )
    : about
  if (nextAbout.loading !== about.loading || nextAbout.patterns.join("\n") !== about.patterns.join("\n")) {
    setAbout(nextAbout)
  }
  // `focus` is the id of the row whose control takes the focus after the
  // question.
  const ask = (next: Removing, focus = next.key) => {
    asked.current = focus
    setRemoving(next)
  }

  // "Search lists for this device" writes nothing, so every role sees it (decision 181). A new or
  // changed device gets it after the save, because the server does not know it before.
  const searchItem = (client: string): MenuItem => ({
    label: t("devices.searchLists"),
    onClick: () => void navigate(searchHref({ client })),
  })
  const actions = (row: DeviceRow) => {
    if (row.kind === "every-other") {
      return (
        <div data-row="every-other">
          <EntryMenu
            label={t("devices.rowActions", { name: t("devices.everyOther") })}
            items={[searchItem("default")]}
          />
        </div>
      )
    }
    if (!writer) {
      return row.mark === null ? (
        <div data-row={row.key}>
          <EntryMenu label={t("devices.rowActions", { name: row.name })} items={[searchItem(row.name)]} />
        </div>
      ) : null
    }
    return writerActions(row)
  }

  const writerActions = (row: Extract<DeviceRow, { kind: "named" }>) =>
    row.mark === "removed" ? (
      <div data-row={row.key}>
        {undoAllowed(state, "client", row.key) ? (
          <Button
            variant="outline"
            size="sm"
            data-focus="undo"
            onClick={() => {
              edit.undo("client", row.key)
              focusLater(row.key, "menu")
            }}
          >
            {t("devices.undo")}
          </Button>
        ) : null}
      </div>
    ) : (
      <div data-row={row.key}>
        <EntryMenu
          label={t("devices.rowActions", { name: row.name })}
          items={[
            {
              label: t("devices.edit"),
              onClick: () =>
                setDialog({
                  list: "client",
                  key: row.key,
                  entry: devices.list.find((item) => item.key === row.key)?.entry,
                }),
            },
            ...(row.mark === null ? [searchItem(row.name)] : []),
            { label: t("devices.remove"), destructive: true, onClick: () => ask({ list: "client", key: row.key }) },
          ]}
        />
      </div>
    )

  // The menu of a group: "Edit" and "Remove". The menu of default holds
  // "Edit", and "Use the built-in policy" where the file holds a group
  // default. The built-in group has no key, so its form opens with the
  // values of the built-in policy.
  const groupActions = (row: GroupRow) => {
    const key = row.key
    const id = groupRowId(row)
    if (key !== null && row.mark === "removed") {
      return (
        <div data-row={id}>
          {undoAllowed(state, "group", key) ? (
            <Button
              variant="outline"
              size="sm"
              data-focus="undo"
              onClick={() => {
                edit.undo("group", key)
                focusLater(id, "menu")
              }}
            >
              {t("devices.undo")}
            </Button>
          ) : null}
        </div>
      )
    }
    const entry = key === null ? BUILT_IN_ENTRY : draftOf(state, "group").list.find((item) => item.key === key)?.entry
    const items: MenuItem[] = [
      { label: t("devices.edit"), onClick: () => setDialog({ list: "group", key: key ?? BUILT_IN, entry }) },
    ]
    if (key !== null && row.name === DEFAULT_GROUP) {
      items.push({
        label: t("devices.useBuiltIn"),
        destructive: true,
        onClick: () => ask({ list: "group", key, builtIn: true }, id),
      })
    } else if (key !== null) {
      items.push({
        label: t("devices.remove"),
        destructive: true,
        onClick: () => {
          const removal = groupRemoval(state, key)
          if (removal?.kind === "in-use") {
            asked.current = id
            setInUse({ name: removal.name, devices: removal.devices })
          } else if (removal?.kind === "free") ask({ list: "group", key }, id)
        },
      })
    }
    return (
      <div data-row={id}>
        <EntryMenu label={t("devices.rowActions", { name: row.name })} items={items} />
      </div>
    )
  }

  // The words of the question, which keep the last kind while it closes.
  const [question, setQuestion] = useState(QUESTIONS.client)
  const nextQuestion = removing === null ? question : QUESTIONS[removing.builtIn ? "builtIn" : removing.list]
  if (nextQuestion !== question) setQuestion(nextQuestion)
  // The focus goes back to the row of the question or of the dialog: its
  // "Undo" after a removal, else its menu button.
  const finalFocus = () => {
    const key = asked.current
    asked.current = null
    return key === null ? true : (control(key, "undo") ?? control(key, "menu") ?? true)
  }

  // A refusal that names no row shows above the tabs (refusalAbove).
  const above = refusalAbove(state)
  const marks = deviceTabMarks(state)
  const counts = policy === undefined ? { devices: 0, groups: 0 } : tabCounts(state, policy)
  const addDevice = (
    <Button size="sm" onClick={() => setDialog({ list: "client", key: "new" })}>
      {t("devices.addDevice")}
    </Button>
  )
  const waits = waitingLists(state).length > 0
  const reviewGroups = [
    { title: t("devices.title"), changes: entryChanges(state, "client") },
    { title: t("devices.groupsTable"), changes: entryChanges(state, "group") },
  ].filter((group) => group.changes.length > 0)

  let body: React.ReactNode
  if (!state.loaded || policy === undefined) {
    body =
      problem && !reading ? (
        <Failure problem={problem} onRetry={readAgain} busy={edit.saving} />
      ) : (
        <div className="flex flex-col gap-6">
          <Loading rows={3} className="h-10" />
          <Loading rows={2} className="h-12" />
        </div>
      )
  } else {
    body = (
      <>
        {problem ? <ProblemLines problem={problem} /> : null}
        {above !== null ? (
          <div className="flex flex-col gap-2">
            <RefusalLines problem={above.problem} />
            {aboutRules(above.problem) ? (
              <NavLink to="/rules/" className="w-fit text-sm underline underline-offset-4">
                {t("devices.toRules")}
              </NavLink>
            ) : null}
          </div>
        ) : null}
        <Tabs value={view.tab} onValueChange={(value) => moveView({ tab: value as DevicesTab })} className="gap-4">
          {/* On a phone the list scrolls sideways in its own box. */}
          <div className="-m-1 overflow-x-auto p-1">
            <TabsList aria-label={t("devices.tabs")}>
              {DEVICE_TABS.map((tab) => (
                <PageTab key={tab.id} value={tab.id}>
                  {t(tab.label)}
                  <span className="text-muted-foreground tabular-nums">
                    {formatCount(counts[tab.id], i18n.language)}
                  </span>
                  <TabMarkIcon mark={marks[tab.id]} />
                </PageTab>
              ))}
            </TabsList>
          </div>
          <TabsContent value="devices" className={PANEL}>
            <Conflict list="client" state={state} onPick={edit.pick} />
            {isUnnamed(state) ? (
              <Empty
                title={t("devices.unnamed")}
                description={writer ? undefined : t("devices.unnamedViewer")}
                action={writer ? addDevice : undefined}
              />
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <SearchField value={text} onChange={onSearch} inputRef={field} />
                    {view.group === "" ? null : (
                      <GroupChip
                        group={view.group}
                        onClear={() => {
                          moveView({ group: "", page: 0 })
                          field.current?.focus()
                        }}
                      />
                    )}
                  </div>
                  {writer ? addDevice : null}
                </div>
                <HiddenLine
                  count={hidden.length}
                  onShow={() => {
                    const [first] = hidden
                    if (first) show(first.key)
                  }}
                />
                {found.length === 0 ? (
                  <Empty
                    title={textOf(noMatchPhrase(search), t)}
                    action={
                      <Button variant="outline" size="sm" onClick={clearSearch}>
                        {t("devices.clearSearch")}
                      </Button>
                    }
                  />
                ) : (
                  // The box takes the focus after a move to another page.
                  <div
                    ref={tableBox}
                    role="region"
                    tabIndex={-1}
                    aria-label={t("devices.title")}
                    className="focus-visible:ring-ring scroll-mt-4 rounded-lg outline-none focus-visible:ring-2"
                  >
                    <DeviceTable rows={page.rows} actions={actions} />
                  </div>
                )}
                {pagerShows(page.place.total) ? (
                  <Pager
                    place={page.place}
                    size={view.size}
                    onPage={goToPage}
                    onSize={(size) => turnTo({ size, page: pageOfStart(page.place.start, size) })}
                  />
                ) : null}
                <ChangedPages pages={changedPages(found, page.place.index, view.size)} onPage={goToPage} />
              </>
            )}
          </TabsContent>
          <TabsContent value="groups" className={PANEL}>
            <Conflict list="group" state={state} onPick={edit.pick} />
            {writer ? (
              <div className="flex justify-end">
                <Button size="sm" onClick={() => setDialog({ list: "group", key: "new" })}>
                  {t("devices.addGroup")}
                </Button>
              </div>
            ) : null}
            <GroupTable
              rows={groupRows(state, policy)}
              actions={writer ? groupActions : undefined}
              devicesLink={(group) => groupDevicesHref(group, view.size)}
              // The link opens the tab "Devices", and its table takes the focus.
              onDevicesLink={() => aim({ kind: "table" })}
            />
          </TabsContent>
        </Tabs>
      </>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold">{t("devices.title")}</h1>
          <p className="text-muted-foreground max-w-prose text-sm">{t("devices.intro")}</p>
        </div>
        <Button variant="outline" size="sm" disabled={reading || edit.saving} onClick={readAgain}>
          {t("devices.readAgain")}
        </Button>
      </div>
      {body}
      {writer && edit.count > 0 ? (
        <SaveBar
          count={edit.count}
          waiting={0}
          onDiscard={edit.discard}
          line={waits ? { text: t("devices.pickFirst"), tone: "ochre" } : undefined}
          review={
            <ListsReview
              groups={reviewGroups}
              about={t("devices.reviewAbout")}
              comments={t("devices.comments")}
              pickFirst={t("devices.pickFirst")}
              ready={state.etag !== undefined}
              conflict={waits}
              stale={state.stale}
              saving={edit.saving}
              unknown={state.unknown}
              refusal={state.refusal}
              check={edit.check}
              onOpen={() => void edit.runCheck()}
              onClose={() => {
                // A refusal of the check or of the save that names an entry
                // opens the tab and the page of its row.
                afterReview.current = edit.closeCheck() ?? state.refusal?.key ?? null
              }}
              finalFocus={() => {
                const key = afterReview.current
                afterReview.current = null
                const tab = key === null ? null : tabOfKey(state, key)
                if (key === null || tab === null) return true
                // A row that shows takes the focus at once, or the save bar
                // keeps it where the row has no control.
                const id = tab === "groups" ? refusedRowId(state, key) : key
                if (tab === view.tab && document.querySelector(`[data-key="${id}"]`) !== null) {
                  return rowFocus(id) ?? true
                }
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
      {shownDevice === null ? null : (
        <DeviceForm
          open={open?.list === "client"}
          entry={shownDevice.item.entry}
          taken={takenNames(state, "client", keyOf(shownDevice))}
          groups={(current) => groupChoices(state, current)}
          onClose={() => setDialog(null)}
          // A new device goes to the end of the list, so its page opens and its
          // menu takes the focus. An edit gives the focus back to the menu
          // that opened it.
          finalFocus={() => {
            const before = addedFrom.current
            addedFrom.current = null
            const added = before && draftOf(state, "client").list.find((item) => !before.has(item.key))
            if (!added) return true
            show(added.key)
            return false
          }}
          onDone={(entry) => done("client", entry)}
        />
      )}
      {shownGroup === null ? null : (
        <GroupForm
          open={open?.list === "group"}
          entry={shownGroup.item.entry}
          taken={takenNames(state, "group", keyOf(shownGroup))}
          onClose={() => setDialog(null)}
          // The focus goes back to the menu of the row, also of the row of
          // default that the form of the built-in policy adds.
          finalFocus={() => {
            const { key, entry } = shownGroup.item
            if (key === "new") return true
            const id = groupRowId({ key: key === BUILT_IN ? null : key, name: String(entry?.name ?? "") })
            return control(id, "menu") ?? true
          }}
          onDone={(entry, edited) => done("group", entry, edited)}
        />
      )}
      <Ask
        open={removing !== null}
        onOpenChange={(next) => (next ? undefined : setRemoving(null))}
        question={t(question.title, { name: asking })}
        description={t(question.line)}
        action={t(question.action)}
        onConfirm={() => {
          // A device can join the group while the question shows (removes).
          if (removing !== null && removes(state, removing)) edit.remove(removing.list, removing.key)
        }}
        finalFocus={finalFocus}
      >
        {question === QUESTIONS.group && about.loading ? <Loading rows={1} className="h-5 w-48" /> : null}
        {question === QUESTIONS.group && about.patterns.length > 0 ? (
          <div className="text-ochre flex flex-col gap-1 text-sm">
            <p>{t("devices.patternNames", { name: asking })}</p>
            <ul className="flex flex-col gap-0.5">
              {about.patterns.map((pattern) => (
                <li key={pattern} className="font-mono break-all">
                  {pattern}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </Ask>
      <InUseDialog group={inUse} onClose={() => setInUse(null)} finalFocus={finalFocus} />
    </div>
  )
}

// The keys of the words of each question before a removal.
const QUESTIONS = {
  client: { title: "devices.removeDevice", line: "devices.removeDeviceLine", action: "devices.remove" },
  group: { title: "devices.removeGroup", line: "devices.removeGroupLine", action: "devices.remove" },
  builtIn: { title: "devices.builtIn", line: "devices.builtInLine", action: "devices.useBuiltIn" },
}

type ConflictProps = {
  list: "client" | "group"
  state: ListsState
  onPick: (list: string, pick: "mine" | "theirs") => void
}

// The line above a table whose list waits for a pick after a newer read
// came over its edits (ADR-043): "Keep your list" or "Take the list of
// revision N".
function Conflict({ list, state, onPick }: ConflictProps) {
  const { t } = useTranslation()
  const theirs = draftOf(state, list).theirs
  if (theirs === null) return null
  const revision = theirs.revision ?? ""
  return (
    <div role="status" className="flex flex-wrap items-center gap-3 text-sm">
      <p className="text-ochre">{t("devices.conflict", { revision })}</p>
      <Button variant="outline" size="sm" onClick={() => onPick(list, "mine")}>
        {t("devices.keepMine")}
      </Button>
      <Button variant="outline" size="sm" onClick={() => onPick(list, "theirs")}>
        {t("devices.takeTheirs", { revision })}
      </Button>
    </div>
  )
}
