import { useMutation } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { SourceReport } from "@/lib/api/blocklists"
import { type Pass, passChange, runChange } from "@/features/blocklists/reads"
import { refreshAllSummary } from "@/features/blocklists/refresh-run"
import { acceptOf, acceptQuestion, type PassToast, passPhrase } from "@/features/blocklists/view"
import type { Translate } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"
import { failed, info, saved, stopped } from "@/lib/feedback/toast"

type RefreshAllProps = {
  // The sources of the page, whose last passes the run compares.
  sources: SourceReport[]
  // A pass of one row or a read of the list runs. The server runs one pass
  // at a time.
  waiting: boolean
  // Gets true while the run goes on, and false at its end, also when the
  // button has gone.
  onRunning: (running: boolean) => void
}

// "Refresh all": one request that reads every source on the server.
// A run that goes on after 20 seconds gives a toast, and the page reads the
// list every 5 seconds until each source shows a newer pass. The button then
// counts the run, such as "Refreshing 2 of 3". Each list that the run reads
// fills the table. At the end, one toast says what the run did, and the page
// reads the list again (runChange). Leaving the page stops the reads, with no
// toast. The run goes on on the server.
export function RefreshAll({ sources, waiting, onRunning }: RefreshAllProps) {
  const { t } = useTranslation()
  const [progress, setProgress] = useState<{ current: number; total: number } | null>(null)
  const alive = useUnmountSignal()
  // The page clears its wait even when this button has gone, so no other
  // button stays disabled.
  const { mutate, isPending: running } = useMutation(
    runChange((outcome) => {
      onRunning(false)
      setProgress(null)
      const summary = refreshAllSummary(outcome)
      if (summary?.toast === "problem") failed(summary.problem, t)
      else if (summary) showToast(summary, t)
    }),
  )

  const run = () => {
    onRunning(true)
    mutate({
      sources,
      signal: alive(),
      onGoesOn: () => info(t("blocklists.runGoesOn")),
      onProgress: (refreshed, total) => setProgress({ current: Math.min(refreshed + 1, total), total }),
    })
  }

  let label = t("blocklists.refreshAll")
  if (progress) label = t("blocklists.refreshing", { ...progress })
  else if (running) label = t("blocklists.refreshingAll")
  return (
    <Button variant="outline" size="sm" disabled={waiting || running} onClick={run}>
      <span aria-live="polite">{label}</span>
    </Button>
  )
}

type RowActionsProps = {
  source: SourceReport
  // "Refresh all", the pass of another row or a read of the list runs.
  waiting: boolean
  onRunning: (id: string | null) => void
}

// "Refresh" of one row, and "Accept this copy" of a source whose last pass
// holds the checksum of a refused body. A refused pass with no checksum
// shows a line in place of the button. The accept asks first, because the
// server skips four of its checks for that copy. After the pass, the toast
// of passPhrase, or the words of the server for a failure. A done answer
// replaces its row, and the page reads the list again (passChange).
export function RowActions({ source, waiting, onRunning }: RowActionsProps) {
  const { t } = useTranslation()
  // The words of a failure follow the role (failureLines). Only a writer has the row actions.
  const role = useSession()?.identity.role ?? "viewer"
  const [asked, setAsked] = useState(false)
  const accept = acceptOf(source)
  // The question of the accept, only for a row that offers it.
  const words = accept?.kind === "accept" ? acceptQuestion(source) : null

  // The pass runs to its end after the page closed. Its toast still says
  // what the server did. The page clears its wait in every case, also when
  // this row has gone, so no button stays disabled.
  const { mutate, isPending: running } = useMutation(
    passChange(
      (result) => {
        if (result.ok) showToast(passPhrase(source.id, result.data, role), t)
        else failed(result.problem, t)
      },
      () => onRunning(null),
    ),
  )
  const run = (pass: Pass) => {
    onRunning(source.id)
    mutate(pass)
  }

  const disabled = waiting || running
  return (
    <div className="flex flex-col items-start gap-2 md:items-end">
      <div className="flex flex-wrap gap-2 md:justify-end">
        <Button variant="outline" size="sm" disabled={disabled} onClick={() => run({ id: source.id })}>
          {t("blocklists.refresh")}
        </Button>
        {accept?.kind === "accept" ? (
          <Button variant="outline" size="sm" disabled={disabled} onClick={() => setAsked(true)}>
            {t("blocklists.accept")}
          </Button>
        ) : null}
      </div>
      {accept?.kind === "no-checksum" ? (
        <p className="text-muted-foreground max-w-xs text-sm md:text-right">{t("blocklists.noChecksum")}</p>
      ) : null}
      {accept?.kind === "accept" && words ? (
        <Ask
          open={asked}
          onOpenChange={setAsked}
          question={t(words.question.key, words.question.values)}
          description={t(words.detail.key, words.detail.values)}
          action={t("blocklists.askAcceptButton")}
          onConfirm={() => run({ id: source.id, checksum: accept.checksum })}
        />
      ) : null}
    </div>
  )
}

// Shows the toast of a pass or of a run of "Refresh all". A problem gives
// the `failed` toast with its words. A detail goes on the second line.
function showToast(phrase: PassToast, t: Translate): void {
  const message = t(phrase.key, phrase.values)
  if (phrase.toast === "saved") saved(message)
  else if (phrase.problem) stopped(message, phrase.problem, t)
  else {
    const { detail } = phrase
    const lines = detail === null ? [] : Array.isArray(detail) ? detail : [detail]
    const words = lines.map((line: Phrase | string) => (typeof line === "string" ? line : t(line.key, line.values)))
    info(message, words.length > 0 ? words.join(" ") : undefined)
  }
}
