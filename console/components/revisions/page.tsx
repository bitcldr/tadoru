"use client"

import { useSearchParams } from "next/navigation"
import { useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading } from "@/components/feedback/states"
import { rowId, RevisionTable } from "@/components/revisions/table"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { readRevisions, rollBack } from "@/lib/api/revisions"
import { problemMessage } from "@/lib/feedback/problem-message"
import { failed, info, saved } from "@/lib/feedback/toast"
import {
  canRollBack,
  ifMatchOf,
  markedRevision,
  notInListPhrase,
  type PendingRollBack,
  revisionRows,
  rollBackKey,
  rollBackPendingAfter,
  rollBackQuestion,
  rolledBackPhrase,
  runningRevision,
  stalePhrase,
} from "@/lib/revisions/view"
import { stillStoredPhrase } from "@/lib/settings/form"
import { saveSettings } from "@/lib/settings/save"

// The History page: every revision of the settings files, newest first,
// and "Roll back to this" for an operator and an admin. The design is a
// draft in docs/04-server/04-history.md. The page does not poll (ADR-009).
// It reads on open, on "Read again", and after each rollback. ?revision=
// marks a row, which the toast of a save links to. The page that holds
// this component gives the Suspense boundary that useSearchParams needs.
export function History() {
  const { t } = useTranslation()
  const session = useSession()
  const role = session?.identity.role ?? null
  const marked = markedRevision(useSearchParams().get("revision"))
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading, readAgain } = useRead(readRevisions)
  const revisions = panel.data
  const rows = useMemo(() => (revisions ? revisionRows(revisions) : null), [revisions])

  // The revision that the question asks about, and the one whose rollback
  // runs.
  const [asked, setAsked] = useState<number | null>(null)
  const [asking, setAsking] = useState(false)
  const [rolling, setRolling] = useState<number | null>(null)
  // The rollback that waits for its outcome. A second "Roll back" of the
  // same revision sends its key again (ADR-026).
  const pending = useRef<PendingRollBack | null>(null)
  const alive = useUnmountSignal()

  // The marked row comes into view once, when the rows first hold it.
  const scrolled = useRef<number | null>(null)
  useEffect(() => {
    if (marked === null || scrolled.current === marked) return
    if (!rows?.some((row) => row.revision === marked)) return
    scrolled.current = marked
    document.getElementById(rowId(marked))?.scrollIntoView({ block: "center" })
  }, [marked, rows])

  // The rollback sends the running revision of the list in If-Match, so the
  // user rolls back from the list that they see. It uses the resend rule
  // and the outcomes of a save of a form (ADR-023). Leaving the page stops
  // it, and the key stays for nothing then, because the page has gone.
  const run = async (target: number) => {
    const running = revisions ? runningRevision(revisions) : null
    if (running === null) return
    const sent = { revision: target, key: rollBackKey(pending.current, target) }
    pending.current = sent
    setRolling(target)
    const signal = alive()
    const outcome = await saveSettings(
      (_body, guard) => rollBack(target, guard),
      {},
      ifMatchOf(running.revision),
      sent.key,
      { signal },
    )
    if (outcome.kind === "aborted") return
    pending.current = rollBackPendingAfter(outcome, sent)
    setRolling(null)
    switch (outcome.kind) {
      case "saved": {
        const phrase = rolledBackPhrase(target, outcome.revision)
        saved(t(phrase.key, phrase.values))
        for (const entry of outcome.stillStored) {
          const words = stillStoredPhrase(entry)
          info(t(words.key, words.values))
        }
        break
      }
      case "conflict": {
        const phrase = stalePhrase()
        info(t(phrase.key, phrase.values))
        break
      }
      case "refused":
      case "unknown":
      case "failed":
        failed(outcome.problem, t)
        break
    }
    readAgain()
  }

  let body: React.ReactNode
  if (rows === null || revisions === null) {
    body =
      panel.problem && !reading ? (
        <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={6} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("revisions.empty")} />
  } else {
    // The line when the marked revision is not in the newest 200.
    const missing = marked !== null && !rows.some((row) => row.revision === marked) ? notInListPhrase(marked) : null
    const byNumber = new Map(revisions.map((revision) => [revision.revision, revision]))
    body = (
      <>
        {panel.problem ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {problemMessage(panel.problem, t).title}
          </p>
        ) : null}
        {missing !== null ? (
          <p role="status" className="text-muted-foreground text-sm">
            {t(missing.key, missing.values)}
          </p>
        ) : null}
        <RevisionTable
          rows={rows}
          marked={marked}
          actions={(row, describedBy) => {
            const revision = byNumber.get(row.revision)
            if (role === null || revision === undefined || !canRollBack(revision, revisions, role)) return null
            return (
              <Button
                variant="outline"
                size="sm"
                className="shrink-0 self-start"
                aria-describedby={describedBy}
                disabled={reading || rolling !== null}
                onClick={() => {
                  setAsked(row.revision)
                  setAsking(true)
                }}
              >
                {t("revisions.rollBackTo")}
              </Button>
            )
          }}
        />
      </>
    )
  }

  const question = asked === null ? null : rollBackQuestion(asked)
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold">{t("revisions.title")}</h1>
          <p className="text-muted-foreground text-sm">{t("revisions.intro")}</p>
        </div>
        <Button variant="outline" size="sm" disabled={reading || rolling !== null} onClick={readAgain}>
          {t("revisions.readAgain")}
        </Button>
      </header>
      {body}
      {question !== null && asked !== null ? (
        <Ask
          open={asking}
          onOpenChange={setAsking}
          question={t(question.title.key, question.title.values)}
          description={t(question.description.key, question.description.values)}
          action={t(question.action.key, question.action.values)}
          onConfirm={() => void run(asked)}
        />
      ) : null}
    </div>
  )
}
