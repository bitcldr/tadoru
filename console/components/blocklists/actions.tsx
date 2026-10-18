"use client"

import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { acceptBlocklist, type PassAnswer, refreshBlocklist, type SourceReport } from "@/lib/api/blocklists"
import type { Result } from "@/lib/api/client"
import { refreshAll, type RefreshAllOutcome, refreshAllSummary } from "@/lib/blocklists/refresh-all"
import { acceptOf, acceptQuestion, type PassToast, passPhrase } from "@/lib/blocklists/view"
import type { Translate } from "@/lib/feedback/problem-message"
import { failed, info, saved, stopped } from "@/lib/feedback/toast"

type RefreshAllProps = {
  // The ids of the sources, in the order of the page.
  ids: string[]
  // A pass of one row or a read of the list runs. The server runs one pass
  // at a time.
  waiting: boolean
  // Gets the id of the source that the run refreshes now, and null at the
  // end of the run, also when the button has gone.
  onRunning: (id: string | null) => void
  // Reads the whole list again at the end of the run.
  onDone: () => void
}

// "Refresh all": one refresh after the other, in the order of the page
// (ADR-021). The button counts the run, such as "Refreshing 2 of 3". At the
// end, one toast says what the run did, and the page reads the list again.
// Leaving the page stops the run before the next source, with no toast.
export function RefreshAll({ ids, waiting, onRunning, onDone }: RefreshAllProps) {
  const { t } = useTranslation()
  const [progress, setProgress] = useState<{ current: number; total: number } | null>(null)
  const alive = useUnmountSignal()

  const run = async () => {
    const signal = alive()
    let outcome: RefreshAllOutcome
    try {
      outcome = await refreshAll(
        ids,
        (id) => refreshBlocklist(id),
        signal,
        (id, current, total) => {
          setProgress({ current, total })
          onRunning(id)
        },
      )
    } finally {
      // The page clears its wait even when this button has gone, so no
      // other button stays disabled.
      onRunning(null)
      if (!signal.aborted) setProgress(null)
    }
    if (signal.aborted) return
    const summary = refreshAllSummary(outcome, ids.length)
    if (summary) showToast(summary, t)
    onDone()
  }

  return (
    <Button variant="outline" size="sm" disabled={waiting || progress !== null} onClick={() => void run()}>
      <span aria-live="polite">
        {progress ? t("blocklists.refreshing", { ...progress }) : t("blocklists.refreshAll")}
      </span>
    </Button>
  )
}

type RowActionsProps = {
  source: SourceReport
  // "Refresh all", the pass of another row or a read of the list runs.
  waiting: boolean
  onRunning: (id: string | null) => void
  // The page takes the report of the answer, or reads the list again.
  onPass: (result: Result<PassAnswer>) => void
}

// "Refresh" of one row, and "Accept this copy" of a source whose last pass
// holds the checksum of a refused body. A refused pass with no checksum
// shows a line in place of the button. The accept asks first, because the
// server skips four of its checks for that copy. After the pass, the toast
// of passPhrase, or the words of the server for a failure.
export function RowActions({ source, waiting, onRunning, onPass }: RowActionsProps) {
  const { t } = useTranslation()
  const [running, setRunning] = useState(false)
  const [asked, setAsked] = useState(false)
  const alive = useUnmountSignal()
  const accept = acceptOf(source)
  // The question of the accept, only for a row that offers it.
  const words = accept?.kind === "accept" ? acceptQuestion(source) : null

  // The pass gets no signal, so it runs to its end after the page closed.
  // Its toast still says what the server did. The page clears its wait in
  // every case, also when this row has gone, so no button stays disabled.
  const run = async (send: () => Promise<Result<PassAnswer>>) => {
    const signal = alive()
    setRunning(true)
    onRunning(source.id)
    let result: Result<PassAnswer>
    try {
      result = await send()
      if (result.ok) {
        showToast(passPhrase(source.id, result.data), t)
      } else {
        failed(result.problem, t)
      }
    } finally {
      onRunning(null)
      if (!signal.aborted) setRunning(false)
    }
    if (signal.aborted) return
    onPass(result)
  }

  const disabled = waiting || running
  return (
    <div className="flex flex-col items-start gap-2 md:items-end">
      <div className="flex flex-wrap gap-2 md:justify-end">
        <Button
          variant="outline"
          size="sm"
          disabled={disabled}
          onClick={() => void run(() => refreshBlocklist(source.id))}
        >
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
          onConfirm={() => void run(() => acceptBlocklist(source.id, accept.checksum))}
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
    info(message, typeof detail === "string" ? detail : detail ? t(detail.key, detail.values) : undefined)
  }
}
