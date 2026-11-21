import { RiPauseLine, RiPlayLine, RiRefreshLine } from "@remixicon/react"
import { useCallback, useEffect, useState } from "react"
import { Trans, useTranslation } from "react-i18next"

import { RollingNumber } from "@/components/polling/rolling-number"
import { Button } from "@/components/ui/button"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useFreshNow } from "@/hooks/use-fresh-now"
import type { Polling } from "@/hooks/use-polling"
import type { Problem } from "@/lib/api/problem"
import { problemMessage } from "@/lib/feedback/problem-message"
import { formatClock } from "@/lib/format"
import type { Phrase } from "@/lib/phrase"
import {
  countdownOf,
  countdownPhrase,
  READ_HOLD_MS,
  ringTiming,
  samePhrase,
  shownPhrase,
  widestPhrases,
} from "@/lib/polling/countdown"
import { cn } from "@/lib/utils"

type PollBarProps = {
  polling: Polling
  // The problem of the last poll, when it failed. The page keeps its last
  // data on the screen, and the bar names the failure.
  failure?: Problem | null
}

// Counts down to the next read, shows the time of the last read, and lets
// the user read at once or pause the reads. The ring around the icon of
// "Read now" drains over the time left. The words of the countdown are no
// live region, so a screen reader does not speak at each second or each
// poll.
export function PollBar({ polling, failure }: PollBarProps) {
  const { t } = useTranslation()
  const { lastReadAt, nextReadAt, intervalMs, reading, paused, pause, resume, readNow } = polling
  // The seconds of the text step once a second. The ring needs no render:
  // CSS drains it.
  const now = useFreshNow(nextReadAt)
  const readLasted = useReadLasted(reading, lastReadAt)
  const countdown = countdownOf({ reading, paused, nextReadAt, failed: Boolean(failure) }, now ?? 0, intervalMs)
  const fresh = countdownPhrase(countdown)
  // The bar holds its last words during a short read, so "Reading" does not
  // flicker at each poll, and until the clock has a fresh time.
  const holding = (reading && !readLasted) || (nextReadAt !== null && now === null)
  const [held, setHeld] = useState<Phrase | null>(null)
  if (!holding && !samePhrase(held, fresh)) setHeld(fresh)
  const phrase = shownPhrase(fresh, held, holding)

  return (
    <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-2 text-sm">
      <div className="flex items-center gap-2">
        <Tooltip>
          <TooltipTrigger
            render={
              <Button
                variant="ghost"
                size="icon-sm"
                className="rounded-full"
                onClick={readNow}
                disabled={reading}
                aria-label={t("poll.now")}
              />
            }
          >
            <span className="relative inline-flex size-6 items-center justify-center">
              <Ring key={nextReadAt ?? "none"} nextReadAt={nextReadAt} intervalMs={intervalMs} />
              <RiRefreshLine
                aria-hidden="true"
                className={cn("size-3.5", reading && readLasted && "animate-spin motion-reduce:animate-none")}
              />
            </span>
          </TooltipTrigger>
          <TooltipContent>{t("poll.now")}</TooltipContent>
        </Tooltip>
        {/* Every phrase sits unseen in the one cell of the grid, so the cell
            has the width of the longest, and the row does not move when the
            words change. */}
        <span className="inline-grid whitespace-nowrap tabular-nums">
          {widestPhrases(intervalMs).map((widest) => (
            <span key={widest.key} aria-hidden="true" className="invisible [grid-area:1/1]">
              {t(widest.key, widest.values)}
            </span>
          ))}
          <span className={cn("[grid-area:1/1]", phrase?.key === "poll.paused" && "text-ochre")}>
            {phrase === null ? null : t(phrase.key, phrase.values)}
          </span>
        </span>
      </div>
      {lastReadAt === null ? null : (
        <span className="whitespace-nowrap tabular-nums">
          <Trans
            i18nKey="poll.readAt"
            components={{ time: <RollingNumber value={formatClock(lastReadAt)} order={lastReadAt} /> }}
          />
        </span>
      )}
      {failure ? (
        <span role="alert" className="text-crimson">
          {t("poll.failed", { message: problemMessage(failure, t).title })}
        </span>
      ) : null}
      {paused ? (
        <Button variant="outline" size="sm" onClick={resume}>
          <RiPlayLine aria-hidden="true" data-icon="inline-start" />
          {t("poll.resume")}
        </Button>
      ) : (
        <Button variant="outline" size="sm" onClick={pause}>
          <RiPauseLine aria-hidden="true" data-icon="inline-start" />
          {t("poll.pause")}
        </Button>
      )}
    </div>
  )
}

// Whether the read in flight has run for READ_HOLD_MS. Each read has its own
// id, the end of the read before it, so the answer of one read never carries
// over to the next.
function useReadLasted(reading: boolean, lastReadAt: number | null): boolean {
  const readId = reading ? (lastReadAt ?? 0) : null
  const [lasted, setLasted] = useState<number | null>(null)
  useEffect(() => {
    if (readId === null) return
    const timer = setTimeout(() => setLasted(readId), READ_HOLD_MS)
    return () => clearTimeout(timer)
  }, [readId])
  return readId !== null && lasted === readId
}

// The ring around the icon: a faint track, and over it the arc of the time
// left while a read is planned. The bar mounts the ring again for each
// planned read, by its key, and the animation of the arc starts at the time
// that has already gone (ringTiming). A hidden tab plans no read, so the arc
// mounts again when the tab shows, at the true time left. Under reduced
// motion, the arc does not show, and the text alone counts down.
function Ring({ nextReadAt, intervalMs }: { nextReadAt: number | null; intervalMs: number }) {
  // The content security policy refuses a style attribute, but a script may
  // set a style through the DOM (ADR-017). So the timing goes through a ref.
  const timed = useCallback(
    (element: SVGCircleElement | null) => {
      if (element === null || nextReadAt === null) return
      const { durationMs, delayMs } = ringTiming(nextReadAt - Date.now(), intervalMs)
      element.style.animationDuration = `${durationMs}ms`
      element.style.animationDelay = `${delayMs}ms`
    },
    [nextReadAt, intervalMs],
  )

  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className="absolute inset-0 size-6 -rotate-90">
      <circle cx="12" cy="12" r="10.5" fill="none" strokeWidth="1.5" className="stroke-border" />
      {nextReadAt === null ? null : (
        <circle
          ref={timed}
          cx="12"
          cy="12"
          r="10.5"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
          pathLength={1}
          strokeDasharray="1"
          className="animate-[poll-ring_linear_forwards] motion-reduce:hidden"
        />
      )}
    </svg>
  )
}
