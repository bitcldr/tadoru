"use client"

import { useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { BlocklistTable } from "@/components/blocklists/table"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { readBlocklists, type SourceReport } from "@/lib/api/blocklists"
import { isNotRunning, totalsOf } from "@/lib/blocklists/view"
import { problemMessage } from "@/lib/feedback/problem-message"
import { formatBytes } from "@/lib/format"
import { EMPTY_PANEL, nextPanel, type Panel } from "@/lib/polling/panel"

// The blocklists page: the header line with the totals, "Read again", and
// the table of the sources. The design is a draft in
// docs/03-filter/02-blocklists.md. The page does not poll (ADR-009). It
// reads on open and on "Read again".
export function Blocklists() {
  const { t } = useTranslation()
  // A failed read keeps the sources that the page had, with its problem.
  const [panel, setPanel] = useState<Panel<SourceReport[]>>(EMPTY_PANEL)
  const [reading, setReading] = useState(true)

  // "Read again" counts up, and each count reads the sources once. A new
  // read and an unmount stop the read before.
  const [round, setRound] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    void readBlocklists(controller.signal).then((result) => {
      if (controller.signal.aborted) return
      setPanel((old) => nextPanel(old, result))
      setReading(false)
    })
    return () => controller.abort()
  }, [round])

  const readAgain = () => {
    setReading(true)
    setRound((count) => count + 1)
  }

  const { data: sources, problem } = panel
  let body: React.ReactNode
  if (sources === null) {
    if (problem && !reading) {
      // A server that keeps no blocklists answers 503. That is not an error
      // of the page, so it gets the empty state with the words of the server.
      if (isNotRunning(problem)) {
        const message = problemMessage(problem, t)
        body = <Empty title={t("blocklists.notRunning")} description={message.detail ?? message.title} />
      } else {
        body = <Failure problem={problem} onRetry={readAgain} />
      }
    } else {
      body = <Loading rows={4} className="h-12" />
    }
  } else if (sources.length === 0) {
    body = <Empty title={t("blocklists.empty")} />
  } else {
    body = (
      <>
        {problem ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {problemMessage(problem, t).title}
          </p>
        ) : null}
        <BlocklistTable sources={sources} />
      </>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h1 className="text-2xl font-semibold">{t("blocklists.title")}</h1>
          {sources && sources.length > 0 ? <Totals sources={sources} /> : null}
        </div>
        <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
          {t("blocklists.readAgain")}
        </Button>
      </div>
      {body}
    </div>
  )
}

// "3 lists, 224,572 rules, 5.2 MB". A rule in two lists counts twice, as on
// the overview card.
function Totals({ sources }: { sources: SourceReport[] }) {
  const { t, i18n } = useTranslation()
  const totals = totalsOf(sources)
  return (
    <p className="text-muted-foreground flex flex-wrap gap-x-3 tabular-nums">
      <span>{t("blocklists.totalLists", { count: totals.lists })}</span>
      <span>{t("blocklists.totalRules", { count: totals.rules })}</span>
      <span>{formatBytes(totals.bytes, i18n.language)}</span>
    </p>
  )
}
