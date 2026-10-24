"use client"

import { useSearchParams } from "next/navigation"
import { useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { rowId, RevisionTable } from "@/components/revisions/table"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useRead } from "@/hooks/use-read"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { readRevisions, rollBack } from "@/lib/api/revisions"
import { notify } from "@/lib/feedback/toast"
import { afterOlder, FIRST_PAGE, loaded, type Older, olderPage } from "@/lib/revisions/paging"
import {
  afterRollBack,
  canRollBack,
  markedRevision,
  notInListPhrase,
  type PendingRollBack,
  revisionRows,
  rollBackQuestion,
  rollBackTag,
} from "@/lib/revisions/view"
import { keyFor } from "@/lib/settings/key"
import { sendGuarded } from "@/lib/settings/save"

// The first page of the list, the newest rows. It keeps its identity across
// renders, as useRead needs.
const readFirst = (signal: AbortSignal) => readRevisions(FIRST_PAGE, signal)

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
  const first = panel.data
  // The older pages belong to the first page that they were loaded under. A
  // new read of the first page starts the list again at the top.
  const [older, setOlder] = useState<Older | null>(null)
  const [loadingOlder, setLoadingOlder] = useState(false)
  const list = useMemo(() => (first ? loaded(first, older) : null), [first, older])
  // When the button goes at the end of the list, the focus moves to the line
  // that says so, and a keyboard user does not lose it.
  const endLine = useRef<HTMLParagraphElement | null>(null)
  const focusEnd = useRef(false)
  const oldest = list?.oldest ?? false
  useEffect(() => {
    if (!oldest || !focusEnd.current) return
    focusEnd.current = false
    endLine.current?.focus()
  }, [oldest])
  const revisions = list?.revisions ?? null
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

  // The rollback sends the tag of the running row of the list in If-Match,
  // so the user rolls back from the list that they see (ADR-029). It uses
  // the resend rule and the outcomes of a save of a form (ADR-023). Leaving
  // the page stops it, and the key stays for nothing then, because the page
  // has gone.
  const run = async (target: number) => {
    const tag = revisions ? rollBackTag(revisions) : null
    if (tag === null) return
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

  // Adds the page below the smallest revision loaded. Leaving the page
  // stops the read.
  const loadOlder = async () => {
    const page = list ? olderPage(list.revisions) : null
    if (loadingOlder || first === null || list === null || page === null) return
    setLoadingOlder(true)
    const signal = alive()
    const result = await readRevisions(page, signal)
    if (signal.aborted) return
    const next = afterOlder(first, list, result)
    focusEnd.current = next.oldest
    setOlder(next)
    setLoadingOlder(false)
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
                  setAsking(true)
                }}
              >
                {t("revisions.rollBackTo")}
              </Button>
            )
          }}
        />
        <StaleProblem problem={list.problem} />
        {list.more ? (
          <div>
            {/* aria-disabled, not disabled: a disabled button drops the focus
                of a keyboard user while the page loads. */}
            <Button
              variant="outline"
              className="aria-disabled:opacity-50"
              aria-disabled={loadingOlder}
              onClick={() => void loadOlder()}
            >
              {t("revisions.older")}
            </Button>
          </div>
        ) : null}
        {list.oldest ? (
          <p ref={endLine} tabIndex={-1} className="text-muted-foreground text-sm">
            {t("revisions.oldest")}
          </p>
        ) : null}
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
