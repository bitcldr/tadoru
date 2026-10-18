"use client"

import { RiArrowDownSLine, RiShieldLine } from "@remixicon/react"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useBlocking } from "@/contexts/blocking"
import { useSession } from "@/contexts/session"
import { useNow } from "@/hooks/use-now"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { BlockingChange } from "@/lib/api/blocking"
import { CHOICES, canSwitch, changedPhrase, countdownOf, endPhrase, switchAt } from "@/lib/blocking/switch"
import { problemMessage } from "@/lib/feedback/problem-message"
import { failed, saved } from "@/lib/feedback/toast"

// The ring of a part that the keyboard reaches and that is not a button.
const FOCUS_RING = "focus-visible:ring-ring/50 rounded-md outline-none focus-visible:ring-3"

// The blocking switch, at the right end of the top bar. It shows the state of
// blocking as an icon and a word in its color. An operator and an admin can
// turn blocking off from a menu, and on with one button. A viewer sees the
// state and the countdown, with no menu and no button (ADR-007). At 360 px,
// the words "Blocking on" and "Blocking off" are only for screen readers, and
// the end time moves into the tooltip of the countdown. The design is in
// docs/03-filter/01-blocking-switch.md.
export function BlockingSwitch() {
  const { t } = useTranslation()
  const session = useSession()
  const { current, problem, readNow, change } = useBlocking()
  const [busy, setBusy] = useState(false)
  const alive = useUnmountSignal()

  const until = current?.kind === "off" ? current.until : null
  const now = useNow(until !== null)
  const shown = current ? switchAt(current, now) : null

  // When a timed off ends, the state comes from the server, not from the
  // clock of the browser alone. One read for each end.
  const askedEnd = useRef<number | null>(null)
  useEffect(() => {
    if (until === null || until > now || askedEnd.current === until) return
    askedEnd.current = until
    readNow()
  }, [until, now, readNow])

  const allowed = session !== null && canSwitch(session.identity.role)

  // The change gets no signal: it runs to its end, and its toast says what
  // happened, also after the switch has closed.
  const run = async (next: BlockingChange) => {
    const signal = alive()
    setBusy(true)
    const result = await change(next)
    if (result.ok) {
      const words = changedPhrase(next)
      saved(t(words.key, words.values))
    } else {
      failed(result.problem, t)
    }
    if (!signal.aborted) setBusy(false)
  }

  if (shown === null) {
    if (problem === null) {
      return (
        <div role="status" className="ml-auto">
          <Skeleton className="h-7 w-32" />
          <span className="sr-only">{t("blocking.loading")}</span>
        </div>
      )
    }
    return (
      <div className="ml-auto">
        <Tooltip>
          <TooltipTrigger render={<span tabIndex={0} className={`text-muted-foreground text-sm ${FOCUS_RING} px-1`} />}>
            {t("blocking.unknown")}
          </TooltipTrigger>
          <TooltipContent>{problemMessage(problem, t).title}</TooltipContent>
        </Tooltip>
      </div>
    )
  }

  if (shown.kind === "on") {
    const state = (
      <>
        <RiShieldLine aria-hidden="true" className="text-pine size-4 shrink-0" />
        <span className="text-pine font-medium max-sm:sr-only">{t("blocking.on")}</span>
      </>
    )
    if (!allowed) return <div className="ml-auto flex items-center gap-1.5 text-sm">{state}</div>
    return (
      <div className="ml-auto">
        <DropdownMenu>
          <DropdownMenuTrigger render={<Button variant="ghost" size="sm" disabled={busy} />}>
            {state}
            <RiArrowDownSLine aria-hidden="true" />
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            {CHOICES.map((choice) => (
              <DropdownMenuItem key={choice.label.key} onClick={() => void run(choice.change)}>
                {t(choice.label.key, choice.label.values)}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    )
  }

  const word = shown.kind === "off" ? t("blocking.off") : t("blocking.other", { state: shown.state })
  const end = shown.kind === "off" && shown.until !== null ? shown.until : null
  const endWords = end !== null ? endPhrase(end) : null

  return (
    <div className="ml-auto flex items-center gap-2 text-sm">
      <span className="flex items-center gap-1.5">
        <RiShieldLine aria-hidden="true" className="text-ochre size-4 shrink-0" />
        <span className="text-ochre font-medium max-sm:sr-only">{word}</span>
      </span>
      {end !== null && endWords !== null ? (
        <Tooltip>
          {/* The countdown is hidden from screen readers, so a reader does not
              hear each second. They read the end time. At 360 px, the end time
              shows in the tooltip only. */}
          <TooltipTrigger render={<span tabIndex={0} className={`flex items-baseline gap-2 ${FOCUS_RING} px-1`} />}>
            <span aria-hidden="true" className="font-medium tabular-nums">
              {t("blocking.left", { time: countdownOf(end, now) })}
            </span>
            <span className="text-muted-foreground text-xs max-sm:sr-only">{t(endWords.key, endWords.values)}</span>
          </TooltipTrigger>
          <TooltipContent className="sm:hidden">{t(endWords.key, endWords.values)}</TooltipContent>
        </Tooltip>
      ) : null}
      {allowed ? (
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void run({ kind: "on" })}>
          {t("blocking.turnOn")}
        </Button>
      ) : null}
    </div>
  )
}
