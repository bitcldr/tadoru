"use client"

import { useSearchParams } from "next/navigation"
import { useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { type Paging, useOlderPages } from "@/components/feedback/older-pages"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { RollBack } from "@/components/revisions/roll-back"
import { rowId, RevisionTable } from "@/components/revisions/table"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { readRevisions, type Revision, type RevisionsPage, rollBack } from "@/lib/api/revisions"
import { notify } from "@/lib/feedback/toast"
import { afterOlder, FIRST_PAGE, loaded, olderPage } from "@/lib/revisions/paging"
import { listedRunning } from "@/lib/revisions/preview"
import {
  afterRollBack,
  canRollBack,
  markedRevision,
  notInListPhrase,
  type PendingRollBack,
  revisionRows,
} from "@/lib/revisions/view"
import { keyFor } from "@/lib/settings/key"
import { sendGuarded } from "@/lib/settings/save"

// The first page of the list, the newest rows. It keeps its identity across
// renders, as useRead needs.
const readFirst = (signal: AbortSignal) => readRevisions(FIRST_PAGE, signal)

// The rules of the older pages, from lib/revisions/paging.ts.
const PAGING: Paging<Revision, RevisionsPage> = {
  loaded,
  next: olderPage,
  read: readRevisions,
  after: afterOlder,
}

// The History page: every revision of the settings files, newest first,
// and "Roll back to this" for an operator and an admin. The design is a
// draft in docs/04-server/04-history.md. The page does not poll (ADR-009).
// It reads the first page on open, on "Read again", and after each
// rollback. "Load older revisions" adds the page below. ?revision= marks a
// row, which the toast of a save links to. The page that holds this
// component gives the Suspense boundary that useSearchParams needs.
export function History() {
  const { t } = useTranslation()
  const session = useSession()
  const role = session?.identity.role ?? null
  const marked = markedRevision(useSearchParams().get("revision"))
  // A failed read keeps the rows that the page had, with its problem.
  const { panel, reading, readAgain } = useRead(readFirst)
  // "Load older revisions" adds the page below, until the end of the list.
  const { list, footer } = useOlderPages(panel.data, PAGING, {
    more: t("revisions.older"),
    end: t("revisions.oldest"),
  })
  const revisions = list?.rows ?? null
  const rows = useMemo(() => (revisions ? revisionRows(revisions) : null), [revisions])

  // The revision that the question asks about, and the one whose rollback
  // runs. Each question counts up, so it reads its own preview.
  const [asked, setAsked] = useState<number | null>(null)
  const [asking, setAsking] = useState(false)
  const [questions, setQuestions] = useState(0)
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

  // The rollback sends the tag of the running row of the list in If-Match,
  // so the user rolls back from the list that they see. The question gives
  // that tag only where the preview compared with the same tag (ADR-039,
  // ADR-029.5). It uses
  // the resend rule and the outcomes of a save of a form (ADR-023). Leaving
  // the page stops it, and the key stays for nothing then, because the page
  // has gone.
  const run = async (target: number, tag: string) => {
    const sent = { key: keyFor(pending.current, target), body: target }
    pending.current = sent
    setRolling(target)
    const signal = alive()
    const outcome = await sendGuarded((guard) => rollBack(target, guard), tag, sent.key, {
      signal,
    })
    if (outcome.kind === "aborted") return
    const after = afterRollBack(sent, outcome)
    pending.current = after.pending
    setRolling(null)
    notify(after.notices, t)
    readAgain()
  }

  let body: React.ReactNode
  if (rows === null || revisions === null || list === null) {
    body =
      panel.problem && !reading ? (
        <Failure problem={panel.problem} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={6} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("revisions.empty")} />
  } else {
    // The line when the marked revision is not in the rows loaded.
    const missing = marked !== null && !rows.some((row) => row.revision === marked) ? notInListPhrase(marked) : null
    const byNumber = new Map(revisions.map((revision) => [revision.revision, revision]))
    body = (
      <>
        <StaleProblem problem={panel.problem} />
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
                  setQuestions((count) => count + 1)
                  setAsking(true)
                }}
              >
                {t("revisions.rollBackTo")}
              </Button>
            )
          }}
        />
        {footer}
      </>
    )
  }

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
      {asked !== null ? (
        <RollBack
          key={questions}
          revision={asked}
          open={asking}
          onOpenChange={setAsking}
          listed={revisions ? listedRunning(revisions) : null}
          onConfirm={(tag) => void run(asked, tag)}
          onReadList={readAgain}
        />
      ) : null}
    </div>
  )
}
