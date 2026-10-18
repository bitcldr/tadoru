"use client"

import { RiPauseLine, RiPlayLine, RiRefreshLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import type { Polling } from "@/hooks/use-polling"
import type { Problem } from "@/lib/api/problem"
import { problemMessage } from "@/lib/feedback/problem-message"
import { formatClock } from "@/lib/format"

type PollBarProps = {
  polling: Polling
  // The problem of the last poll, when it failed. The page keeps its last
  // data on the screen, and the bar names the failure.
  failure?: Problem | null
}

// Shows the time of the last read, and lets the user pause the reads or
// read at once.
export function PollBar({ polling, failure }: PollBarProps) {
  const { t } = useTranslation()
  const { lastReadAt, reading, paused, pause, resume, readNow } = polling

  return (
    <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-2 text-sm">
      {lastReadAt === null ? null : (
        <span className="tabular-nums">{t("poll.readAt", { time: formatClock(lastReadAt) })}</span>
      )}
      {paused ? <span className="text-ochre font-medium">{t("poll.paused")}</span> : null}
      {failure ? (
        <span role="alert" className="text-crimson">
          {t("poll.failed", { message: problemMessage(failure, t).title })}
        </span>
      ) : null}
      <div className="flex items-center gap-2">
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
        <Button variant="outline" size="sm" onClick={readNow} disabled={reading}>
          <RiRefreshLine aria-hidden="true" data-icon="inline-start" />
          {t("poll.now")}
        </Button>
      </div>
    </div>
  )
}
