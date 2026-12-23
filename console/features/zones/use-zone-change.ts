import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useSavedToast } from "@/features/zones/use-remove-zone"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Result } from "@/lib/api/client"
import type { Problem } from "@/lib/api/problem"
import type { Guard } from "@/lib/api/settings"
import { changeZone, freezeZone, removeZone, replaceRecords, thawZone } from "@/lib/api/zones"
import { failed, notify, saved } from "@/lib/feedback/toast"
import { historyHref } from "@/lib/drafts/form"
import { sendKeyed, type SentOutcome } from "@/lib/drafts/save"
import { dropPending, pendingAfterSend, sentFor, startPending, type ZonePending } from "@/features/zones/add"
import type { ZoneAction } from "@/features/zones/outcome"
import { importProblem } from "@/features/zones/import/import"
import { noTagProblem } from "@/features/zones/remove"
import { type PageStep, pageStep, replaceDialogCloses, type Question } from "@/features/zones/change"
import { changeOf, resetsRecords, runZoneChange, zoneChange } from "@/features/zones/reads"

type Options = {
  id: string
  // The name of the zone without its final dot, and the tag of its read.
  name: string
  tag: string | undefined
  pendingRef: React.RefObject<ZonePending>
  // A thaw or a replace reset the records: the page drops its line about a move.
  onRecordsReset: () => void
  // A turn off or a turn on landed, and the zone reads again.
  onTurned: () => void
  // The names of the zones by their ids, for the toast of a catalog zone that
  // zones name.
  names?: ReadonlyMap<string, string>
}

export type ReplaceShown = {
  problem: Problem | null
  line: "unknown" | "stale" | null
  count: number
}

const NO_REPLACE: ReplaceShown = { problem: null, line: null, count: 0 }

// The changes of the page of one zone: "Turn off", "Turn on", "Freeze",
// "Thaw", "Replace records" and "Remove zone". `pendingRef` keeps the key of a change with no
// known outcome, so the same action of the same zone sends it again. Each change
// is the mutation of zoneChange, which reads the zone and its records once,
// after the outcome: a turn and a freeze the zone, a thaw and a replace the
// records too, and a removal the list. The page itself reads the records again
// after the turn of a copy (`onTurned`).
export function useZoneChange({ id, name, tag, pendingRef, onRecordsReset, onTurned, names }: Options) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const savedToast = useSavedToast()
  const { mutateAsync, reset } = useMutation(zoneChange())
  const [asked, setAsked] = useState<Question | null>(null)
  const [open, setOpen] = useState(false)
  const [thawOpen, setThawOpen] = useState(false)
  // True from the send of a change until its outcome. The menu is off then,
  // and a click that comes anyway does nothing.
  const [busy, setBusy] = useState(false)
  const inFlight = useRef(false)
  const [thawProblem, setThawProblem] = useState<Problem | null>(null)
  const [thawUnknown, setThawUnknown] = useState(false)
  const [replaceOpen, setReplaceOpen] = useState(false)
  // What the Replace dialog shows after a refusal. `count` moves the focus
  // again when the same line comes twice.
  const [replaceShown, setReplaceShown] = useState<ReplaceShown>(NO_REPLACE)
  // True once the Replace drawer closed during its send. The back gesture of
  // a phone can close it then. The replace still runs to its outcome, and
  // keeps no pending key, so the text of the file does not stay in memory.
  const replaceClosed = useRef(false)

  async function once(change: () => Promise<void>) {
    if (inFlight.current) return
    inFlight.current = true
    setBusy(true)
    try {
      await change()
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  // Sends one change with the pending key of its action, and keeps the key
  // where the outcome is not known.
  async function send<T>(
    action: ZoneAction,
    body: unknown,
    change: (key: string) => Promise<SentOutcome<T>>,
    closed: () => boolean = () => false,
  ): Promise<SentOutcome<T>> {
    const sent = sentFor(pendingRef.current, action, id, body)
    pendingRef.current = startPending(pendingRef.current, action, id, sent)
    const outcome = await runZoneChange(mutateAsync, changeOf(action, id, "page"), () => change(sent.key), reset)
    if (resetsRecords(changeOf(action, id, "page"), outcome)) onRecordsReset()
    pendingRef.current = pendingAfterSend(pendingRef.current, action, id, sent, outcome, closed())
    return outcome
  }

  // A change that sends the tag of the zone in If-Match.
  function tagged<T>(
    action: ZoneAction,
    body: unknown,
    run: (guard: Guard) => Promise<Result<T>>,
    closed?: () => boolean,
  ): Promise<SentOutcome<T>> | null {
    if (tag === undefined) {
      failed(noTagProblem(), t)
      return null
    }
    return send(action, { ...(body as object), tag }, (key) => sendKeyed(run, tag, key, { signal: alive() }), closed)
  }

  function show(step: PageStep) {
    switch (step.kind) {
      // The mutation reads the zone again where a step asks for it.
      case "none":
      case "reload":
        break
      case "toast":
        notify([step.notice], t)
        if (step.leave) void navigate({ to: "/zones/", ignoreBlocker: true })
        break
      case "failed":
        failed(step.problem, t)
        break
      case "dialog":
        break
    }
  }

  async function turn(enabled: boolean) {
    const action = enabled ? "turnOn" : "turnOff"
    const outcome = await tagged(action, { enabled }, (guard) => changeZone(id, { enabled }, guard))
    if (outcome === null) return
    if (outcome.kind === "saved") {
      onTurned()
      savedToast(enabled ? "zones.turnedOn" : "zones.turnedOff", name, outcome.answer.revision)
      return
    }
    show(pageStep(action, outcome, name))
  }

  async function remove() {
    const outcome = await tagged("remove", {}, (guard) => removeZone(id, guard))
    if (outcome === null) return
    if (outcome.kind === "saved") {
      const { revision } = outcome.answer
      saved(t("zones.removed", { name }), {
        label: t("settings.showInHistory"),
        onClick: () => void navigate(historyHref(revision)),
      })
      // The zone is gone, so the page goes back to the list and reads nothing.
      void navigate({ to: "/zones/", ignoreBlocker: true })
      return
    }
    show(pageStep("remove", outcome, name, names))
  }

  async function freeze() {
    const outcome = await send("freeze", {}, (key) =>
      sendKeyed((guard) => freezeZone(id, guard), undefined, key, { signal: alive() }),
    )
    if (outcome.kind === "saved") {
      saved(t("zones.frozen", { name, serial: outcome.answer.serial }))
      return
    }
    show(pageStep("freeze", outcome, name))
  }

  async function thaw(serialBump: boolean) {
    setThawProblem(null)
    setThawUnknown(false)
    const outcome = await send("thaw", { serialBump }, (key) =>
      sendKeyed((guard) => thawZone(id, serialBump, guard), undefined, key, { signal: alive() }),
    )
    if (outcome.kind === "saved") {
      setThawOpen(false)
      savedToast("zones.thawed", name, outcome.answer.revision, { revision: outcome.answer.revision })
      return
    }
    const step = pageStep("thaw", outcome, name)
    if (step.kind === "dialog") {
      setThawProblem(step.problem)
      setThawUnknown(step.line === "unknown")
      return
    }
    setThawOpen(false)
    show(step)
  }

  // Sends the text of the file. The dialog reads the file and keeps its own
  // busy flag from that read on, so this runs after the flag is set.
  async function replace(text: string, fileName: string) {
    setReplaceShown((shown) => ({ ...NO_REPLACE, count: shown.count }))
    replaceClosed.current = false
    const outcome = await tagged(
      "replace",
      { text },
      (guard) => replaceRecords(id, text, guard),
      () => replaceClosed.current,
    )
    if (outcome === null) return
    if (outcome.kind === "saved") {
      closeReplace()
      savedToast("zones.replaced", name, outcome.answer.revision)
      return
    }
    const step = pageStep("replace", outcome, name)
    if (step.kind === "dialog") {
      const problem = step.problem === null ? null : importProblem(step.problem, fileName)
      setReplaceShown((shown) => ({ problem, line: step.line, count: shown.count + 1 }))
      return
    }
    // A gone or frozen zone has nothing to replace. Any other failure keeps
    // the dialog and its file.
    if (replaceDialogCloses(step)) closeReplace()
    show(step)
  }

  // A closed dialog drops its pending key, and with it the text of the file.
  function closeReplace() {
    pendingRef.current = dropPending(pendingRef.current, "replace", id)
    replaceClosed.current = true
    setReplaceOpen(false)
  }

  function confirm() {
    if (asked === "turnOff") void once(() => turn(false))
    else if (asked === "freeze") void once(freeze)
    else if (asked === "remove") void once(remove)
  }

  return {
    asked,
    open,
    setOpen,
    ask: (question: Question) => {
      setAsked(question)
      setOpen(true)
    },
    confirm,
    turnOn: () => void once(() => turn(true)),
    busy,
    replace: {
      open: replaceOpen,
      setOpen: (next: boolean) => {
        if (!next) return closeReplace()
        setReplaceShown(NO_REPLACE)
        setReplaceOpen(true)
      },
      shown: replaceShown,
      submit: (text: string, fileName: string) => once(() => replace(text, fileName)),
    },
    thaw: {
      open: thawOpen,
      setOpen: (next: boolean) => {
        if (next) {
          setThawProblem(null)
          setThawUnknown(false)
        }
        setThawOpen(next)
      },
      problem: thawProblem,
      unknown: thawUnknown,
      submit: (serialBump: boolean) => void once(() => thaw(serialBump)),
    },
  }
}
