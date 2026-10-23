"use client"

import { useRouter } from "next/navigation"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useSavedToast } from "@/hooks/use-remove-zone"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Result } from "@/lib/api/client"
import type { Problem } from "@/lib/api/problem"
import type { Guard } from "@/lib/api/settings"
import { changeZone, freezeZone, removeZone, thawZone } from "@/lib/api/zones"
import { failed, notify, saved } from "@/lib/feedback/toast"
import { historyHref } from "@/lib/settings/form"
import { sendKeyed, type SentOutcome } from "@/lib/settings/save"
import { keepPending, sentFor, startPending, type ZonePending } from "@/lib/zones/add"
import type { ZoneAction } from "@/lib/zones/outcome"
import { noTagProblem } from "@/lib/zones/remove"
import { type PageStep, pageStep, type Question } from "@/lib/zones/change"

type Options = {
  id: string
  // The name of the zone without its final dot, and the tag of its read.
  name: string
  tag: string | undefined
  pendingRef: React.RefObject<ZonePending>
  // Reads the zone and its records again.
  reload: () => void
}

// The changes of the page of one zone: "Turn off", "Turn on", "Freeze",
// "Thaw" and "Remove zone". `pendingRef` keeps the key of a change with no
// known outcome, so the same action of the same zone sends it again.
export function useZoneChange({ id, name, tag, pendingRef, reload }: Options) {
  const { t } = useTranslation()
  const router = useRouter()
  const alive = useUnmountSignal()
  const savedToast = useSavedToast(reload)
  const [asked, setAsked] = useState<Question | null>(null)
  const [open, setOpen] = useState(false)
  const [thawOpen, setThawOpen] = useState(false)
  // True from the send of a change until its outcome. The menu is off then,
  // and a click that comes anyway does nothing.
  const [busy, setBusy] = useState(false)
  const inFlight = useRef(false)
  const [thawProblem, setThawProblem] = useState<Problem | null>(null)
  const [thawUnknown, setThawUnknown] = useState(false)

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
  ): Promise<SentOutcome<T>> {
    const sent = sentFor(pendingRef.current, action, id, body)
    pendingRef.current = startPending(pendingRef.current, action, id, sent)
    const outcome = await change(sent.key)
    pendingRef.current = keepPending(pendingRef.current, action, id, sent, outcome)
    return outcome
  }

  // A change that sends the tag of the zone in If-Match.
  function tagged<T>(
    action: ZoneAction,
    body: unknown,
    run: (guard: Guard) => Promise<Result<T>>,
  ): Promise<SentOutcome<T>> | null {
    if (tag === undefined) {
      failed(noTagProblem(), t)
      return null
    }
    return send(action, { ...(body as object), tag }, (key) => sendKeyed(run, tag, key, { signal: alive() }))
  }

  function show(step: PageStep) {
    switch (step.kind) {
      case "none":
        break
      case "reload":
        reload()
        break
      case "toast":
        notify([step.notice], t)
        if (step.leave) router.push("/zones/")
        else if (step.reload) reload()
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
        onClick: () => router.push(historyHref(revision)),
      })
      // The zone is gone, so the page goes back to the list and reads nothing.
      router.push("/zones/")
      return
    }
    show(pageStep("remove", outcome, name))
  }

  async function freeze() {
    const outcome = await send("freeze", {}, (key) =>
      sendKeyed((guard) => freezeZone(id, guard), undefined, key, { signal: alive() }),
    )
    if (outcome.kind === "saved") {
      saved(t("zones.frozen", { name, serial: outcome.answer.serial }))
      reload()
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
      if (step.reload) reload()
      return
    }
    setThawOpen(false)
    show(step)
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
