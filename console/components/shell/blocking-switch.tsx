import { RiArrowDownSLine, RiErrorWarningLine, RiShieldCrossLine, RiShieldLine } from "@remixicon/react"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { SwitchSettingOff } from "@/components/shell/blocking-setting"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useBlocking } from "@/contexts/blocking"
import { useSession } from "@/contexts/session"
import { useNow } from "@/hooks/use-now"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { BlockingChange } from "@/lib/api/blocking"
import { CHOICES, changedPhrase, countdownOf, endOf, endPhrase, type Switch, switchAt } from "@/lib/blocking/switch"
import { problemMessage } from "@/lib/feedback/problem-message"
import { failed, info, saved } from "@/lib/feedback/toast"
import { canWrite } from "@/lib/session/store"

// The ring of a plain button with no look of its own: a tooltip trigger, such as the
// stale mark. It only shows its tooltip, so the ring of a Button would be too much.
const FOCUS_RING = "focus-visible:ring-ring/50 rounded-md outline-none focus-visible:ring-3"

// The blocking switch, at the right end of the top bar. It shows the state of
// blocking as an icon and a word in its color. An operator and an admin can
// turn blocking off from a menu, and on with one button. A viewer sees the
// state and the countdown, with no menu and no button (ADR-007). At 360 px,
// the words "Blocking on" and "Blocking off" are only for screen readers, and
// the end time moves into the tooltip of the countdown. The design is in
// docs/03-filter/01-blocking-switch.md. While the setting of blocking.toml
// turns blocking off, SwitchSettingOff takes the place of the switch.
//
// After a change works, the focus moves to the control that took the place
// of the old one: "Turn on" after a choice of the menu, the menu button after
// "Turn on", and the button of the popover of the setting where the answer
// says that the setting is off. So a keyboard user does not lose the place.
export function BlockingSwitch() {
  const { t } = useTranslation()
  const session = useSession()
  const { current, problem, answeredAt, readNow, change } = useBlocking()
  const [busy, setBusy] = useState(false)
  const alive = useUnmountSignal()
  const menuButton = useRef<HTMLButtonElement>(null)
  const turnOnButton = useRef<HTMLButtonElement>(null)
  const settingButton = useRef<HTMLButtonElement>(null)
  // True from a change that works until the new control has the focus.
  const refocus = useRef(false)

  const until = endOf(current)
  // The clock stops while no timed off runs, so right after a change it can
  // be older than the answer.
  const now = Math.max(useNow(until !== null), answeredAt)
  const shown = current ? switchAt(current, now) : null

  // When a timed off ends, the state comes from the server, not from the
  // clock of the browser alone. One read for each end.
  const askedEnd = useRef<number | null>(null)
  useEffect(() => {
    if (until === null || until > now || askedEnd.current === until) return
    askedEnd.current = until
    readNow()
  }, [until, now, readNow])

  const writer = session !== null && canWrite(session.identity.role)

  // The change gets no signal: it runs to its end, and its toast says what
  // happened, also after the switch has closed. The toast comes from the
  // answer, which can say that the setting of blocking.toml is off. It gives
  // true where the change worked.
  const run = async (next: BlockingChange): Promise<boolean> => {
    const signal = alive()
    setBusy(true)
    const result = await change(next)
    if (result.ok) {
      refocus.current = true
      const { phrase, kind } = changedPhrase(next, result.data)
      const show = kind === "info" ? info : saved
      show(t(phrase.key, phrase.values))
    } else {
      failed(result.problem, t)
    }
    if (!signal.aborted) setBusy(false)
    return result.ok
  }

  const kind = shown?.kind ?? null
  useEffect(() => {
    // A button that waits for the change cannot take the focus yet.
    if (!refocus.current || busy) return
    const target =
      kind === "on" ? menuButton.current : kind === "setting-off" ? settingButton.current : turnOnButton.current
    if (!target) return
    refocus.current = false
    target.focus()
  }, [kind, busy])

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
          <TooltipTrigger
            closeOnClick={false}
            render={<button type="button" className={`text-muted-foreground text-sm ${FOCUS_RING} px-1`} />}
          >
            {t("blocking.unknown")}
          </TooltipTrigger>
          <TooltipContent>{problemMessage(problem, t).title}</TooltipContent>
        </Tooltip>
      </div>
    )
  }

  // A failed read after one that worked keeps the last state. A mark says
  // that the state can be old, with the problem in its tooltip.
  const stale = problem === null ? null : <StaleMark title={problemMessage(problem, t).title} />

  if (shown.kind === "setting-off") {
    return (
      <SwitchSettingOff
        shown={shown}
        stale={stale}
        writer={writer}
        busy={busy}
        trigger={settingButton}
        onChange={run}
      />
    )
  }
  if (shown.kind === "on") {
    return <SwitchOn stale={stale} writer={writer} busy={busy} menuButton={menuButton} onChange={run} />
  }
  return (
    <SwitchOff
      shown={shown}
      now={now}
      stale={stale}
      writer={writer}
      busy={busy}
      turnOnButton={turnOnButton}
      onChange={run}
    />
  )
}

type SwitchProps = {
  // The mark of a failed read, or null.
  stale: React.ReactNode
  // True for an operator and an admin, who can change the state.
  writer: boolean
  busy: boolean
  onChange: (change: BlockingChange) => Promise<boolean>
}

// Blocking is on. A writer gets the menu of the choices to turn it off.
function SwitchOn({
  stale,
  writer,
  busy,
  menuButton,
  onChange,
}: SwitchProps & { menuButton: React.RefObject<HTMLButtonElement | null> }) {
  const { t } = useTranslation()
  const state = (
    <>
      <RiShieldLine aria-hidden="true" className="text-pine size-4 shrink-0" />
      <span className="text-pine max-sm:sr-only">{t("blocking.on")}</span>
    </>
  )
  if (!writer) {
    return (
      <div className="ml-auto flex items-center gap-1.5 text-sm">
        {stale}
        {state}
      </div>
    )
  }
  return (
    <div className="ml-auto flex items-center gap-1">
      {stale}
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button ref={menuButton} variant="ghost" size="sm" disabled={busy} />}>
          {state}
          <RiArrowDownSLine aria-hidden="true" />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          {CHOICES.map((choice) => (
            <DropdownMenuItem key={choice.label.key} onClick={() => void onChange(choice.change)}>
              {t(choice.label.key, choice.label.values)}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  )
}

// Blocking is off, or in a state that the console does not know. It shows the
// state, the countdown of a timed off, and "Turn on" for a writer.
function SwitchOff({
  shown,
  now,
  stale,
  writer,
  busy,
  turnOnButton,
  onChange,
}: SwitchProps & {
  shown: Exclude<Switch, { kind: "on" } | { kind: "setting-off" }>
  now: number
  turnOnButton: React.RefObject<HTMLButtonElement | null>
}) {
  const { t } = useTranslation()
  const word = shown.kind === "off" ? t("blocking.off") : t("blocking.other", { state: shown.state })
  const end = shown.kind === "off" ? shown.until : null
  return (
    <div className="ml-auto flex items-center gap-2 text-sm">
      {stale}
      <span className="flex items-center gap-1.5">
        {/* Under 640 px the word is gone, so the icon differs from the
            shield of "on" in its shape too, not in its color alone
            (03-design-system.md, "Color"). */}
        <RiShieldCrossLine aria-hidden="true" className="text-ochre size-4 shrink-0" />
        <span className="text-ochre max-sm:sr-only">{word}</span>
      </span>
      {end !== null ? <EndTime end={end} now={now} /> : null}
      {writer ? (
        <Button
          ref={turnOnButton}
          variant="outline"
          size="sm"
          disabled={busy}
          onClick={() => void onChange({ kind: "on" })}
        >
          {t("blocking.turnOn")}
        </Button>
      ) : null}
    </div>
  )
}

// The countdown and the end time of a timed off.
function EndTime({ end, now }: { end: number; now: number }) {
  const { t } = useTranslation()
  const endWords = endPhrase(end)
  return (
    <Tooltip>
      {/* The countdown is hidden from screen readers, so a reader does not
          hear each second. They read the end time. At 360 px, the end time
          shows in the tooltip only. */}
      <TooltipTrigger
        closeOnClick={false}
        render={<button type="button" className={`flex items-baseline gap-2 ${FOCUS_RING} px-1`} />}
      >
        <span aria-hidden="true" className="tabular-nums">
          {t("blocking.left", { time: countdownOf(end, now) })}
        </span>
        <span className="text-muted-foreground text-xs max-sm:sr-only">{t(endWords.key, endWords.values)}</span>
      </TooltipTrigger>
      <TooltipContent className="sm:hidden">{t(endWords.key, endWords.values)}</TooltipContent>
    </Tooltip>
  )
}

// A mark that the last read failed, so the state on the screen can be old.
// The keyboard reaches it, and its tooltip gives the problem.
function StaleMark({ title }: { title: string }) {
  const { t } = useTranslation()
  return (
    <Tooltip>
      <TooltipTrigger
        closeOnClick={false}
        render={<button type="button" className={`text-muted-foreground flex ${FOCUS_RING} p-0.5`} />}
      >
        <RiErrorWarningLine aria-hidden="true" className="size-4" />
        <span className="sr-only">{t("blocking.stale")}</span>
      </TooltipTrigger>
      <TooltipContent className="flex flex-col">
        <span>{t("blocking.stale")}</span>
        <span>{title}</span>
      </TooltipContent>
    </Tooltip>
  )
}
