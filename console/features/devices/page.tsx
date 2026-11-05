import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { DeviceForm } from "@/features/devices/device-form"
import { DeviceTable, GroupTable } from "@/features/devices/tables"
import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { EntryMenu, ListsReview, RefusalLines } from "@/components/forms/list-parts"
import { SaveBar } from "@/components/forms/save-bar"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useListsEdit } from "@/hooks/use-lists-edit"
import type { DevicePolicy } from "@/lib/api/devices"
import {
  aboutRules,
  DEVICE_LISTS,
  type DeviceRow,
  deviceRows,
  groupChoices,
  groupRows,
  isUnnamed,
  takenNames,
  undoAllowed,
} from "@/features/devices/view"
import { nextShown, type Shown, takesDone } from "@/lib/form-close"
import { historyHref } from "@/lib/drafts/form"
import type { Entry } from "@/lib/drafts/list-changes"
import { draftOf, entryChanges, type ListsState, refusalAbove, waitingLists } from "@/lib/drafts/lists-draft"
import { CLIENTS_LISTS } from "@/lib/drafts/lists-save"
import { canWrite } from "@/lib/session/store"

// The open form of a device: the key of its row, or "new", and the entry
// that it edits as it opened. The drawer keeps it while it slides out, so
// its title does not change.
type Opened = { key: string; entry?: Entry }

// The devices page: the devices that clients.toml names, with the addresses
// that pick each one and its group, and the policy of each group. The design
// is in docs/03-filter/03-devices.md (ADR-062). The page keeps the draft of
// the two lists of the file, with one save and one review (ADR-043). It
// does not poll (ADR-009). It reads on open, on "Read again" and after each
// save. Only an operator and an admin see "Add a device", the menu of a row
// and the save bar (ADR-007).
export function Devices() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const session = useSession()
  const writer = session !== null && canWrite(session.identity.role)
  const edit = useListsEdit(DEVICE_LISTS, "device", CLIENTS_LISTS)
  const { state, panel, reading, readAgain } = edit
  // A failed read keeps the policy that the page had, with its problem.
  const policy = panel.data?.settings as DevicePolicy | undefined
  const problem = panel.problem
  const [dialog, setDialog] = useState<Opened | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)

  // The control of a row that takes the focus after the render of a change:
  // the "Undo" of a removed row, or the menu button of a row.
  const control = (key: string, kind: "undo" | "menu") =>
    document.querySelector<HTMLElement>(`[data-row="${key}"] [data-focus="${kind}"]`)
  const focusLater = (key: string, kind: "undo" | "menu") => requestAnimationFrame(() => control(key, kind)?.focus())
  // The row whose control takes the focus when the review or the question
  // closes: the menu button of a row that a refusal of the check names, and
  // the "Undo" of the row of the question.
  const afterReview = useRef<string | null>(null)
  const asked = useRef<string | null>(null)

  const devices = draftOf(state, "client")
  // The device that the form edits, or null. A device that went away, such
  // as by a pick of the other list, closes its form.
  const editing =
    dialog === null || dialog.key === "new" ? null : (devices.list.find((item) => item.key === dialog.key) ?? null)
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
    if (form.key === "new") edit.add("client", entry)
    else edit.edit("client", form.key, entry)
    setDialog(null)
  }

  const rows = policy === undefined ? [] : deviceRows(state, policy)
  // The question keeps its last name while it closes, so its words do not
  // change during the animation.
  const [asking, setAsking] = useState("")
  const removed = rows.find((row) => row.kind === "named" && row.key === removing)
  const removedName = removed?.kind === "named" ? removed.name : null
  if (removedName !== null && removedName !== asking) setAsking(removedName)

  const actions = (row: Extract<DeviceRow, { kind: "named" }>) =>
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
                setDialog({ key: row.key, entry: devices.list.find((item) => item.key === row.key)?.entry }),
            },
            {
              label: t("devices.remove"),
              destructive: true,
              onClick: () => {
                asked.current = row.key
                setRemoving(row.key)
              },
            },
          ]}
        />
      </div>
    )

  // A refusal that names no row shows above the devices table
  // (refusalAbove).
  const above = refusalAbove(state)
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
        <Conflict list="client" state={state} onPick={edit.pick} />
        {isUnnamed(state) ? (
          <Empty title={t("devices.unnamed")} description={writer ? undefined : t("devices.unnamedViewer")} />
        ) : (
          <DeviceTable rows={rows} actions={writer ? actions : undefined} />
        )}
        <Conflict list="group" state={state} onPick={edit.pick} />
        <GroupTable rows={groupRows(state, policy)} />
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
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={reading || edit.saving} onClick={readAgain}>
            {t("devices.readAgain")}
          </Button>
          {writer && state.loaded ? (
            <Button size="sm" onClick={() => setDialog({ key: "new" })}>
              {t("devices.addDevice")}
            </Button>
          ) : null}
        </div>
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
          }
        />
      ) : null}
      {shown === null ? null : (
        <DeviceForm
          open={open !== null}
          entry={shown.item.entry}
          taken={takenNames(state, "client", shown.item.key === "new" ? null : shown.item.key)}
          groups={(current) => groupChoices(state, current)}
          onClose={() => setDialog(null)}
          onDone={done}
        />
      )}
      <Ask
        open={removing !== null}
        onOpenChange={(next) => (next ? undefined : setRemoving(null))}
        question={t("devices.removeDevice", { name: asking })}
        description={t("devices.removeDeviceLine")}
        action={t("devices.remove")}
        onConfirm={() => {
          if (removing !== null) edit.remove("client", removing)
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
