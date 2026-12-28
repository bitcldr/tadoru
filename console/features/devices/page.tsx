import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useEffectEvent, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { DeviceForm } from "@/features/devices/device-form"
import { GroupForm } from "@/features/devices/group-form"
import { InUseDialog } from "@/features/devices/in-use-dialog"
import { ChangedPages, DevicePager, GroupChip, HiddenLine } from "@/features/devices/parts"
import {
  changedPages,
  hiddenChanges,
  noMatchPhrase,
  pageRows,
  pagerShows,
  placeOfKey,
  searchRows,
} from "@/features/devices/search"
import { draftDevices, seenQuery, unnamedRows } from "@/features/devices/seen"
import { SeenPart } from "@/features/devices/seen-part"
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
import { ConflictLine, EntryMenu, ListsReview, type MenuItem, RefusalLines } from "@/components/forms/list-parts"
import { SaveBar } from "@/components/forms/save-bar"
import { SearchField } from "@/components/forms/search-field"
import { TabMarkIcon } from "@/components/forms/tab-mark"
import { NavLink } from "@/components/nav/link"
import { PageTab } from "@/components/shell/page-tab"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useAuditAction } from "@/hooks/use-audit-action"
import { useEntryDialog } from "@/hooks/use-entry-dialog"
import { MENU, UNDO, useFocusTarget } from "@/hooks/use-focus-target"
import { useKept } from "@/hooks/use-kept"
import { useListsEdit } from "@/hooks/use-lists-edit"
import { isAddress } from "@/lib/address-form"
import type { DevicePolicy } from "@/lib/api/devices"
import { keys } from "@/lib/api/keys"
import { settingsQuery } from "@/lib/api/settings"
import { nameAt } from "@/lib/device-names"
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
import type { Shown } from "@/lib/form-close"
import type { Entry } from "@/lib/drafts/list-changes"
import { draftOf, entryChanges, type ListsState, refusalAbove, waitingLists } from "@/lib/drafts/lists-draft"
import { CLIENTS_LISTS } from "@/lib/drafts/lists-save"
import { searchHref } from "@/lib/navigation"
import { formatCount } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import { useCan } from "@/hooks/use-can"

// The open form of a device or of a group: its list, the key of its row,
// "new", or BUILT_IN for the built-in group default, and the entry that it
// edits as it opened. A new device can start with an `address`, and `from` says that the tab "Without
// a name" opened it. The drawer keeps it while it slides out, so its title
// does not change.
type Opened = { list: "client" | "group"; key: string; entry?: Entry; address?: string; from?: "seen" }

// The question before a removal: of a device, of a group, or of the group
// default of the file, which "Use the built-in policy" removes.
type Removing = { list: "client" | "group"; key: string; builtIn?: true }

// The lists of the file, each with the drawer of its form.
const LISTS = ["client", "group"] as const

// A key of a form that names no entry of the draft.
const unlisted = (key: string) => key === "new" || key === BUILT_IN

// The controls of a row that can take the focus, in order: its menu button,
// its "Undo", or else a link or a button of the row, such as an address of a
// viewer's row, which has no menu.
const ROW_CONTROLS = [MENU, UNDO, ":is(a[href], button:not([disabled]))"]

// The key of the box of the devices table among the rows (useFocusTarget).
const TABLE = "devices-table"

// The place of a view, so a focus target waits for the move to its tab, its
// search and its page.
const placeOf = (view: DevicesView) => [view.tab, view.q, view.group, view.page, view.size].join("\n")

// The open tab panel is a focus stop after the tabs, so it shows the ring.
// outline-none of TabsContent sets the style of the outline to none, so the
// ring names its style.
const PANEL =
  "focus-visible:outline-ring flex flex-col gap-4 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-solid"

// The devices page: the devices that clients.toml names, with the addresses
// that pick each one and its group, and the policy of each group, in the
// tabs "Devices" and "Groups". The tab "Without a name" has the addresses that asked and that no
// device has. The tab, the search and the page of the
// devices table are in the address. The page keeps the draft of the two
// lists of the file, with one save and one review for both tabs. It
// does not poll. It reads on open, on "Read again" and after each
// save. Only an account that can change the devices sees "Add a group", "Add a
// device" and the changes of the menu of a row. One that can see the lists sees
// "Search lists for this device".
export function Devices() {
  const { t, i18n } = useTranslation()
  const navigate = useNavigate()
  const inAudit = useAuditAction()
  const inAddress = useSearch({ from: "/dashboard/devices" })
  // The addresses with no name come from the query log, so the tab is there only for an account that sees it.
  const seesQueries = useCan("queries", "view")
  const tabs = DEVICE_TABS.filter((tab) => tab.id !== "seen" || seesQueries)
  const asked = viewOf(inAddress)
  const view: DevicesView = tabs.some((tab) => tab.id === asked.tab) ? asked : { ...asked, tab: "devices" }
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
  // What takes the focus after a move to another tab or page: the row that a
  // refusal names, the first row that the search hid, a new device, or the
  // table after a move to another page or the link of a group. The focus
  // waits for the address to reach the place of the target. There, a row
  // with no control, or a row that did not come, gives the focus to the
  // table, or else to the open tab.
  const focus = useFocusTarget(placeOf(view))
  // Each tab panel has a key of its own, because the old panel stays drawn
  // until it has gone. The fallback names the tab of the target.
  const tabPanel = (tab: DevicesTab) => focus.control(`panel-${tab}`)
  const aimRow = (id: string, next: DevicesView) =>
    focus.focusLater({
      key: id,
      controls: ROW_CONTROLS,
      at: placeOf(next),
      orElse: () => focus.control(TABLE) ?? tabPanel(next.tab),
    })
  const aimTable = (next: DevicesView) =>
    focus.focusLater({ key: TABLE, at: placeOf(next), orElse: () => tabPanel(next.tab), preventScroll: true })
  // A new page starts at the top of the table, where the page had scrolled
  // past it, and the table takes the focus, because the button that moved can
  // be disabled or gone (as the records of a zone do).
  const turnTo = (next: Partial<DevicesView>) => {
    moveView(next)
    const box = focus.control(TABLE)
    if ((box?.getBoundingClientRect().top ?? 0) < 0) box?.scrollIntoView({ block: "start" })
    aimTable({ ...view, ...next })
  }
  const writer = useCan("clients", "modify")
  const seesBlocking = useCan("blocking", "view")
  const edit = useListsEdit(DEVICE_LISTS, "device", CLIENTS_LISTS)
  const { state, panel, reading } = edit
  const client = useQueryClient()
  const seen = useQuery({ ...seenQuery(), enabled: seesQueries })
  const unnamed = seen.data === undefined ? null : unnamedRows(seen.data, state)
  const readAgain = () => {
    edit.readAgain()
    void client.invalidateQueries({ queryKey: keys.devicesSeen })
  }
  // A failed read keeps the policy that the page had, with its problem.
  const policy = panel.data?.settings as DevicePolicy | undefined
  const problem = panel.problem
  // The form of an entry, with a drawer for each list, and the question
  // before a removal.
  const forms = useEntryDialog<Opened, Opened["list"], Removing>({
    state,
    focus,
    drawers: LISTS,
    drawerOf: (form) => form.list,
    unlisted,
  })
  const { open, removing } = forms
  const nameAddress = (address: string, from?: "seen") => forms.openForm({ list: "client", key: "new", address, from })
  // ?add= of a link, once the page knows the devices. An address that has a name opens no form.
  const openAsked = useEffectEvent((address: string) => {
    if (writer && isAddress(address) && nameAt(address, draftDevices(state)) === null) nameAddress(address)
    moveView({})
  })
  const known = state.loaded && policy !== undefined
  useEffect(() => {
    if (inAddress.add !== undefined && known) openAsked(inAddress.add)
  }, [inAddress.add, known])
  const shownDevice = forms.shownIn("client")
  const shownGroup = forms.shownIn("group")
  // The group whose "Remove" waits for its devices to move.
  const [inUse, setInUse] = useState<{ name: string; devices: string[] } | null>(null)

  // The row whose control takes the focus when the review closes: the menu
  // button of a row that a refusal names (show).
  const afterReview = useRef<string | null>(null)

  const devices = draftOf(state, "client")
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
    forms.closeForm()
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
      aimRow(refusedRowId(state, key), { ...view, tab })
    } else if (tab === "devices") {
      const place = placeOfKey(all, key, { ...search, size: view.size }, everyOther)
      if (place === null) return
      setText(place.q)
      moveView({ tab, ...place })
      aimRow(key, { ...view, tab, ...place })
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
  const removed = removing && draftOf(state, removing.list).list.find((item) => item.key === removing.key)
  const asking = useKept(removed ? String(removed.entry.name ?? "") : null) ?? ""
  // The patterns of blocking.toml that name the group of the question
  // (questionPatterns). The question keeps what it shows while it closes.
  const askingGroup = removing?.list === "group" && removing.builtIn !== true
  const blocking = useQuery({ ...settingsQuery("blocking"), enabled: askingGroup && seesBlocking })
  const about =
    useKept(
      askingGroup
        ? questionPatterns(
            { blocking: blocking.data?.settings ?? null, fetching: blocking.isFetching, failed: blocking.isError },
            asking,
          )
        : null,
      samePatterns,
    ) ?? NO_PATTERNS
  const { ask } = forms

  // "Search lists for this device" writes nothing, so who can view blocking sees it. A new or
  // changed device gets it after the save, because the server does not know it before.
  const searchItem = (client: string): MenuItem => ({
    label: t("devices.searchLists"),
    onClick: () => void navigate(searchHref({ client })),
  })
  const openDevice = (key: string) =>
    forms.openForm({ list: "client", key, entry: devices.list.find((item) => item.key === key)?.entry })
  // The built-in group has no key, so its form opens with the values of the built-in policy.
  const openGroup = ({ key }: GroupRow) =>
    forms.openForm({
      list: "group",
      key: key ?? BUILT_IN,
      entry: key === null ? BUILT_IN_ENTRY : draftOf(state, "group").list.find((item) => item.key === key)?.entry,
    })
  const actions = (row: DeviceRow) => {
    if (row.kind === "every-other") {
      if (!seesBlocking) return null
      return (
        <div>
          <EntryMenu
            label={t("devices.rowActions", { name: t("devices.everyOther") })}
            items={[searchItem("default")]}
          />
        </div>
      )
    }
    if (!writer) {
      return row.mark === null && seesBlocking ? (
        <div>
          <EntryMenu label={t("devices.rowActions", { name: row.name })} items={[searchItem(row.name)]} />
        </div>
      ) : null
    }
    return writerActions(row)
  }

  const writerActions = (row: Extract<DeviceRow, { kind: "named" }>) =>
    row.mark === "removed" ? (
      <div>
        {undoAllowed(state, "client", row.key) ? (
          <Button
            variant="outline"
            size="sm"
            data-focus="undo"
            onClick={() => {
              edit.undo("client", row.key)
              focus.focusLater({ key: row.key, controls: [MENU] })
            }}
          >
            {t("devices.undo")}
          </Button>
        ) : null}
      </div>
    ) : (
      <div>
        <EntryMenu
          label={t("devices.rowActions", { name: row.name })}
          items={[
            {
              label: t("devices.edit"),
              onClick: () => openDevice(row.key),
            },
            ...(row.mark === null && seesBlocking ? [searchItem(row.name)] : []),
            { label: t("devices.remove"), destructive: true, onClick: () => ask({ list: "client", key: row.key }) },
          ]}
        />
      </div>
    )

  // The menu of a group: "Edit" and "Remove". The menu of default holds
  // "Edit", and "Use the built-in policy" where the file holds a group
  // default.
  const groupActions = (row: GroupRow) => {
    const key = row.key
    const id = groupRowId(row)
    if (key !== null && row.mark === "removed") {
      return (
        <div>
          {undoAllowed(state, "group", key) ? (
            <Button
              variant="outline"
              size="sm"
              data-focus="undo"
              onClick={() => {
                edit.undo("group", key)
                focus.focusLater({ key: id, controls: [MENU] })
              }}
            >
              {t("devices.undo")}
            </Button>
          ) : null}
        </div>
      )
    }
    const items: MenuItem[] = [{ label: t("devices.edit"), onClick: () => openGroup(row) }]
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
            forms.returnTo(id)
            setInUse({ name: removal.name, devices: removal.devices })
          } else if (removal?.kind === "free") ask({ list: "group", key }, id)
        },
      })
    }
    return (
      <div>
        <EntryMenu label={t("devices.rowActions", { name: row.name })} items={items} />
      </div>
    )
  }

  // The words of the question, which keep the last kind while it closes.
  const question =
    useKept(removing === null ? null : QUESTIONS[removing.builtIn ? "builtIn" : removing.list]) ?? QUESTIONS.client

  // A refusal that names no row shows above the tabs (refusalAbove).
  const above = refusalAbove(state)
  const marks = deviceTabMarks(state)
  const counts = { devices: 0, groups: 0, ...(policy && tabCounts(state, policy)), seen: unnamed?.length ?? null }
  const addDevice = (
    <Button size="sm" onClick={() => forms.openForm({ list: "client", key: "new" })}>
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
            {seesBlocking && aboutRules(above.problem) ? (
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
              {tabs.map((tab) => (
                <PageTab key={tab.id} value={tab.id}>
                  {t(tab.label)}
                  {counts[tab.id] === null ? null : (
                    <span className="text-muted-foreground tabular-nums">
                      {formatCount(counts[tab.id] ?? 0, i18n.language)}
                    </span>
                  )}
                  <TabMarkIcon mark={marks[tab.id]} />
                </PageTab>
              ))}
            </TabsList>
          </div>
          <TabsContent ref={focus.rowRef("panel-devices")} value="devices" className={PANEL}>
            <Conflict list="client" state={state} onPick={edit.pick} />
            {isUnnamed(state) ? (
              <Empty
                title={t("devices.unnamed")}
                description={writer ? undefined : t("devices.unnamedViewer")}
                action={
                  <div className="flex flex-wrap gap-2">
                    {writer ? addDevice : null}
                    {unnamed !== null && unnamed.length > 0 ? (
                      <Button variant="outline" size="sm" onClick={() => moveView({ tab: "seen" })}>
                        {t("devices.seen.show")}
                      </Button>
                    ) : null}
                  </div>
                }
              />
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <SearchField
                      value={text}
                      onChange={onSearch}
                      inputRef={field}
                      words={{ label: t("devices.find"), hint: t("devices.findHint"), clear: t("devices.clearSearch") }}
                      className="max-w-sm"
                    />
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
                    ref={focus.rowRef(TABLE)}
                    role="region"
                    tabIndex={-1}
                    aria-label={t("devices.title")}
                    className="focus-visible:ring-ring scroll-mt-4 rounded-lg outline-none focus-visible:ring-2"
                  >
                    <DeviceTable
                      rows={page.rows}
                      actions={actions}
                      onOpen={writer ? (row) => openDevice(row.key) : undefined}
                      rowRef={focus.rowRef}
                    />
                  </div>
                )}
                {pagerShows(page.place.total) ? (
                  <DevicePager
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
          {seesQueries ? (
            <TabsContent ref={focus.rowRef("panel-seen")} value="seen" className={PANEL}>
              <SeenPart
                query={seen}
                rows={unnamed}
                onName={writer ? (address) => nameAddress(address, "seen") : undefined}
              />
            </TabsContent>
          ) : null}
          <TabsContent ref={focus.rowRef("panel-groups")} value="groups" className={PANEL}>
            <Conflict list="group" state={state} onPick={edit.pick} />
            {writer ? (
              <div className="flex justify-end">
                <Button size="sm" onClick={() => forms.openForm({ list: "group", key: "new" })}>
                  {t("devices.addGroup")}
                </Button>
              </div>
            ) : null}
            <GroupTable
              rowRef={focus.rowRef}
              rows={groupRows(state, policy)}
              actions={writer ? groupActions : undefined}
              onOpen={writer ? openGroup : undefined}
              devicesLink={(group) => groupDevicesHref(group, view.size)}
              // The link opens the tab "Devices", and its table takes the focus.
              onDevicesLink={(group) => aimTable({ tab: "devices", q: "", group, page: 0, size: view.size })}
            />
          </TabsContent>
        </Tabs>
      </>
    )
  }

  return (
    <Page>
      <PageHeader
        title={t("devices.title")}
        about={t("devices.intro")}
        actions={
          <Button variant="outline" size="sm" disabled={reading || edit.saving} onClick={readAgain}>
            {t("devices.readAgain")}
          </Button>
        }
      />
      {body}
      {edit.count > 0 ? (
        <SaveBar
          count={edit.count}
          waiting={0}
          onDiscard={edit.discard}
          line={writer && waits ? { text: t("devices.pickFirst"), tone: "ochre" } : undefined}
          review={
            writer ? (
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
                  if (tab === view.tab && focus.control(id) !== null) {
                    return focus.control(id, ROW_CONTROLS) ?? true
                  }
                  show(key)
                  return false
                }}
                onSave={() => edit.save(inAudit)}
              />
            ) : null
          }
        />
      ) : null}
      {shownDevice === null ? null : (
        <DeviceForm
          open={open?.list === "client"}
          entry={shownDevice.item.entry}
          address={shownDevice.item.address}
          taken={takenNames(state, "client", keyOf(shownDevice))}
          groups={(current) => groupChoices(state, current)}
          onClose={forms.closeForm}
          // A new device goes to the end of the list, so its page opens and its
          // menu takes the focus. An edit gives the focus back to the menu of
          // its row, to the table where the search or the group now hides the
          // row, and to the open tab where no row is left.
          finalFocus={() => {
            const before = addedFrom.current
            addedFrom.current = null
            const added = before && draftOf(state, "client").list.find((item) => !before.has(item.key))
            // The user names one address after the other, so the page stays in the tab, and the button of
            // the first address that is left takes the focus.
            if (added && shownDevice.item.from === "seen") {
              const panel = tabPanel("seen")
              return panel?.querySelector<HTMLElement>("[data-name-address]") ?? panel ?? true
            }
            if (added) {
              show(added.key)
              return false
            }
            const key = keyOf(shownDevice)
            if (key === null) return true
            const menu = focus.control(key, [MENU])
            if (menu !== null) return menu
            // The drawer would give the focus to the first control inside the
            // box of the table, so the box takes it after the render, as after
            // a move to another page, or the open tab where no row is left.
            aimTable(view)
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
          onClose={forms.closeForm}
          // The focus goes back to the menu of the row, also of the row of
          // default that the form of the built-in policy adds.
          finalFocus={() => {
            const { key, entry } = shownGroup.item
            if (key === "new") return true
            const id = groupRowId({ key: key === BUILT_IN ? null : key, name: String(entry?.name ?? "") })
            return focus.control(id, [MENU]) ?? true
          }}
          onDone={(entry, edited) => done("group", entry, edited)}
        />
      )}
      <Ask
        open={removing !== null}
        onOpenChange={(next) => (next ? undefined : forms.closeQuestion())}
        question={t(question.title, { name: asking })}
        description={t(question.line)}
        action={t(question.action)}
        onConfirm={() => {
          // A device can join the group while the question shows (removes).
          if (removing !== null && removes(state, removing)) edit.remove(removing.list, removing.key)
        }}
        finalFocus={forms.askedFocus}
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
      <InUseDialog group={inUse} onClose={() => setInUse(null)} finalFocus={forms.askedFocus} />
    </Page>
  )
}

// The patterns of a question that names no group, and the compare of two
// reads of them: a new read with the same patterns shows the same.
const NO_PATTERNS: QuestionPatterns = { loading: false, patterns: [] }
const samePatterns = (a: QuestionPatterns, b: QuestionPatterns) =>
  a.loading === b.loading &&
  a.patterns.length === b.patterns.length &&
  a.patterns.every((name, at) => name === b.patterns[at])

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

// The line above a table whose list waits for a pick after a newer read came
// over its edits (ConflictLine).
function Conflict({ list, state, onPick }: ConflictProps) {
  const { t } = useTranslation()
  const theirs = draftOf(state, list).theirs
  if (theirs === null) return null
  return (
    <ConflictLine
      message={t("devices.conflict", { revision: theirs.revision ?? "" })}
      revision={theirs.revision}
      onPick={(pick) => onPick(list, pick)}
    />
  )
}
