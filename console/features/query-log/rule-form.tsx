import { useMutation, useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type Ref, type RefObject, useEffect, useImperativeHandle, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { NameDialog } from "@/components/forms/name-dialog"
import type { Problem } from "@/lib/api/problem"
import { settingsQuery } from "@/lib/api/settings"
import type { Pending } from "@/lib/drafts/draft"
import type { Entry } from "@/lib/drafts/list-changes"
import type { ListsBody } from "@/lib/drafts/lists-draft"
import { BLOCKING_LISTS, listsSave } from "@/lib/drafts/lists-save"
import { notify } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import { slidOutStep } from "@/features/query-log/path-view"
import {
  afterRuleAdd,
  type RuleAction,
  ruleAddStep,
  ruleNames,
  ruleRead,
  ruleSending,
  settlesHere,
  clockNow,
  nextOpen,
  startRuleAdd,
} from "@/features/query-log/rule-add"

// The most frames that wait for the panel to show again.
const FOCUS_FRAMES = 30

// Opens the form, for the item of the menu.
export type RuleFormHandle = { open: () => void }

// The form of "Allow this name" or "Block this name", which an item of the menu "Actions" of the
// path panel opens (`ref`). It opens in the form drawer, and it shows alone: the path panel hides while the form is on
// screen (`onShown`, `pathView`), and comes back as the form has slid out,
// whatever closed it. The focus goes back to the button of the menu (`trigger`). The
// form reads blocking.toml as it opens, and "Add" saves the one name at
// once, through the mutation of the Rules page: the same tag, key, conflict
// and toasts. While the save runs, nothing closes the drawer. The page shows
// the item only to a role that may write.
export function RuleForm({
  ref,
  trigger,
  action,
  rowOpen,
  onShown,
}: {
  ref: Ref<RuleFormHandle>
  trigger: RefObject<HTMLButtonElement | null>
  action: RuleAction
  rowOpen: boolean
  onShown: (shown: boolean) => void
}) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  // The stamp of the open, or null while the form is closed. `stamp` holds
  // it for a save that settles after a close, and `opens` counts the opens,
  // so two opens in the same millisecond differ (nextOpen).
  const [openedAt, setOpenedAt] = useState<number | null>(null)
  const stamp = useRef<number | null>(null)
  const opens = useRef(0)
  // The open whose save runs, so a save of an earlier open does not hold a
  // new one (ruleSending).
  const [sentFor, setSentFor] = useState<number | null>(null)
  // Only a read at or after the floor fills the form: the time of the
  // open, then the time of the last conflict (ruleRead).
  const [floor, setFloor] = useState(0)
  const [line, setLine] = useState<Phrase | null>(null)
  const [refusal, setRefusal] = useState<Problem | null>(null)
  const [back, setBack] = useState(0)
  // The panel of this render, for the end of a slide-out that comes later.
  const rowOpenNow = useRef(rowOpen)
  useEffect(() => {
    rowOpenNow.current = rowOpen
  }, [rowOpen])
  // A form that goes away while it is on screen leaves the panel shown.
  useEffect(() => () => onShown(false), [onShown])
  useEffect(() => {
    if (back === 0) return
    // The panel comes back with a transition, and a button that is still out of sight takes no focus. So
    // each frame tries again until the button has it, for a few frames at most.
    let id = 0
    let left = FOCUS_FRAMES
    const focus = () => {
      trigger.current?.focus()
      left -= 1
      if (document.activeElement !== trigger.current && left > 0) id = requestAnimationFrame(focus)
    }
    id = requestAnimationFrame(focus)
    return () => cancelAnimationFrame(id)
  }, [back, trigger])
  const pending = useRef<Pending<ListsBody> | null>(null)
  const query = useQuery({ ...settingsQuery("blocking"), enabled: openedAt !== null })
  const saver = useMutation(listsSave(BLOCKING_LISTS))
  const read = ruleRead(query, floor)
  const { list } = action
  const busy = saver.isPending || read.kind === "waiting"

  function open() {
    const now = clockNow()
    const mine = nextOpen(opens.current)
    opens.current = mine
    stamp.current = mine
    pending.current = null
    setLine(null)
    setRefusal(null)
    setFloor(now)
    setOpenedAt(mine)
    onShown(true)
  }

  useImperativeHandle(ref, () => ({ open }))

  function close() {
    stamp.current = null
    setOpenedAt(null)
  }

  // The form has slid out: the panel may come back, unless the form opened
  // again while it slid.
  // The focus goes back to the button a frame or more later (`back`): a hidden
  // button cannot take it, and the focus that Base UI returns comes before
  // the panel is on screen again.
  function slidOut() {
    const step = slidOutStep(rowOpenNow.current, stamp.current !== null)
    onShown(step.formShown)
    if (step.focusBack) setBack((n) => n + 1)
  }

  // The save has no signal of the page, so it ends and shows its toast even
  // where the form closed while it ran, by the back gesture of a phone. A
  // save that settles after its form closed, or after a new open, changes
  // nothing in the form.
  async function add(entry: Entry) {
    const step = ruleAddStep(openedAt, read)
    if (step === "ignore") return
    if (step === "readAgain" || read.kind !== "ready") {
      void query.refetch()
      return
    }
    const start = startRuleAdd(read.read, list, entry, pending.current)
    if (start === null) {
      setLine({ key: "queries.rule.line.noRevision", values: {} })
      return
    }
    setLine(null)
    setRefusal(null)
    const name = String(entry.name ?? "")
    const mine = stamp.current
    setSentFor(mine)
    await saver.mutateAsync({
      body: start.body,
      etag: start.etag,
      key: start.key,
      settle: (outcome) => {
        const step = afterRuleAdd(start, outcome, list, name)
        notify(step.notices, t, () => ({
          label: t("queries.rule.show"),
          onClick: () => void navigate({ to: "/rules/", search: { tab: list } }),
        }))
        if (!settlesHere(mine, stamp.current)) return
        pending.current = step.pending
        if (step.readAgain) setFloor(clockNow())
        if (step.close) close()
        setLine(step.line)
        setRefusal(step.refusal)
      },
    })
  }

  const names = read.kind === "ready" ? ruleNames(read.read.settings, list) : { taken: [], other: [] }
  return (
    <NameDialog
      open={openedAt !== null}
      list={list}
      entry={undefined}
      start={action.name}
      taken={names.taken}
      removed={[]}
      other={names.other}
      words={{
        title: t(`queries.rule.${list}`),
        about: t(`queries.rule.about.${list}`),
        done: t(`queries.rule.add.${list}`),
      }}
      busy={busy}
      sending={ruleSending(saver.isPending, sentFor, openedAt)}
      onClosed={slidOut}
      // The item of the menu that opened the form is gone, so slidOut alone moves the focus.
      finalFocus={() => false}
      lines={
        <>
          <ProblemLines problem={read.kind === "failed" ? read.problem : refusal} />
          {line === null ? null : (
            <p role="status" className="text-ochre text-sm">
              {t(line.key, line.values)}
            </p>
          )}
        </>
      }
      onClose={close}
      onDone={(entry) => void add(entry)}
    />
  )
}
