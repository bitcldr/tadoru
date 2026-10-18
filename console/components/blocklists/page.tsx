"use client"

import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { RefreshAll, RowActions } from "@/components/blocklists/actions"
import { BlocklistTable } from "@/components/blocklists/table"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { type PassAnswer, readBlocklists, type SourceReport } from "@/lib/api/blocklists"
import type { Result } from "@/lib/api/client"
import { afterPass, isNotRunning, totalsOf } from "@/lib/blocklists/view"
import { problemMessage } from "@/lib/feedback/problem-message"
import { formatBytes } from "@/lib/format"
import { EMPTY_PANEL, nextPanel, type Panel } from "@/lib/polling/panel"
import { canWrite } from "@/lib/session/store"

// The blocklists page: the header line with the totals, "Read again", and
// the table of the sources. The design is a draft in
// docs/03-filter/02-blocklists.md. The page does not poll (ADR-009). It
// reads on open, on "Read again", and after each refresh or accept. Only an
// operator and an admin see "Refresh", "Refresh all" and "Accept this copy".
export function Blocklists() {
  const { t } = useTranslation()
  const session = useSession()
  // A failed read keeps the sources that the page had, with its problem.
  const [panel, setPanel] = useState<Panel<SourceReport[]>>(EMPTY_PANEL)
  const [reading, setReading] = useState(true)
  // The server runs one pass at a time, and answers a second one with a 409.
  // So while "Refresh all" or the pass of one row runs, the other actions
  // wait for it. Each holds the id of the source that its pass refreshes. A
  // read and a pass never run at once either, so an older read never
  // overwrites the row of a newer pass.
  const [allRunning, setAllRunning] = useState<string | null>(null)
  const [rowRunning, setRowRunning] = useState<string | null>(null)
  const passing = allRunning !== null || rowRunning !== null
  // The rows when a pass ends. The answer comes after the render that
  // started the pass, so it reads the rows here.
  const latest = useRef(panel.data)
  useEffect(() => {
    latest.current = panel.data
  }, [panel.data])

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

  // A done answer replaces its row at once. A failure or a 202 reads the
  // whole list again, because the state on the server can differ.
  const onPass = (result: Result<PassAnswer>) => {
    const next = latest.current ? afterPass(latest.current, result) : null
    if (next) setPanel({ data: next, problem: null })
    else readAgain()
  }

  const changer = session !== null && canWrite(session.identity.role)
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
        <BlocklistTable
          sources={sources}
          busy={rowRunning ?? allRunning}
          actions={
            changer
              ? (source) => (
                  <RowActions
                    source={source}
                    waiting={reading || allRunning !== null || (rowRunning !== null && rowRunning !== source.id)}
                    onRunning={setRowRunning}
                    onPass={onPass}
                  />
                )
              : undefined
          }
        />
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
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={reading || passing} onClick={readAgain}>
            {t("blocklists.readAgain")}
          </Button>
          {changer && sources && sources.length > 0 ? (
            <RefreshAll
              ids={sources.map((source) => source.id)}
              waiting={reading || rowRunning !== null}
              onRunning={setAllRunning}
              onDone={readAgain}
            />
          ) : null}
        </div>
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
