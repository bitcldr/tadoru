import { useMutation } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { SourceReport } from "@/lib/api/blocklists"
import { type Pass, passChange, runChange } from "@/features/blocklists/reads"
import { refreshAllSummary } from "@/features/blocklists/refresh-run"
import { acceptOf, acceptQuestion, type PassToast, passPhrase } from "@/features/blocklists/view"
import type { Translate } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"
import { failed, info, saved, stopped } from "@/lib/feedback/toast"
import type { Role } from "@/lib/session/store"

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

type AcceptQuestionProps = {
  // The source whose refused copy the question is about, or null while it is closed.
  source: SourceReport | null
  onClose: () => void
  onAccept: (pass: Pass) => void
  finalFocus: () => HTMLElement | boolean | null
}

// The question of "Accept this copy", because the server skips four of its checks for that copy. It
// keeps its last source while it closes, so its words do not change during the animation.
export function AcceptQuestion({ source, onClose, onAccept, finalFocus }: AcceptQuestionProps) {
  const { t } = useTranslation()
  const shown = useKept(source)
  if (shown === null) return null
  const { question, detail } = acceptQuestion(shown)
  return (
    <Ask
      open={source !== null}
      onOpenChange={(open) => (open ? undefined : onClose())}
      question={t(question.key, question.values)}
      description={t(detail.key, detail.values)}
      action={t("blocklists.askAcceptButton")}
      onConfirm={() => {
        const accept = acceptOf(shown)
        if (accept?.kind === "accept") onAccept({ id: shown.id, checksum: accept.checksum })
      }}
      finalFocus={finalFocus}
    />
  )
}

// The pass of one row, "Refresh" or an accept with its checksum. After it, the toast of passPhrase, or
// the words of the server for a failure. A done answer replaces its row, and the page reads the list
// again (passChange). The pass runs to its end after the page closed, and its toast still says what the
// server did. `onRunning` gets the id of the source, and null at the end.
export function useRowPass(role: Role, onRunning: (id: string | null) => void): (pass: Pass) => void {
  const { t } = useTranslation()
  const { mutate } = useMutation(
    passChange(
      (result, pass) => {
        if (result.ok) showToast(passPhrase(pass.id, result.data, role), t)
        else failed(result.problem, t)
      },
      () => onRunning(null),
    ),
  )
  return (pass) => {
    onRunning(pass.id)
    mutate(pass)
  }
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
