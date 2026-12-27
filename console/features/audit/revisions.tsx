import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useEffect, useMemo, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { useTranslation } from "react-i18next"

import { OlderFooter } from "@/components/feedback/older-pages"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { EntryMenu } from "@/components/forms/list-parts"
import { RevisionPanel } from "@/features/audit/revision-panel"
import { RollBack } from "@/features/audit/roll-back"
import { rowId, RevisionTable } from "@/features/audit/revision-table"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { useKept } from "@/hooks/use-kept"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys, restartPages } from "@/lib/api/keys"
import { notify } from "@/lib/feedback/toast"
import { pagesLoaded } from "@/lib/older-pages"
import { listedRunning } from "@/features/audit/preview"
import { revisionsQuery, rollBackChange } from "@/features/audit/revision-reads"
import {
  afterRollBack,
  canRollBack,
  markedRevision,
  marksRunning,
  notInListPhrase,
  type PendingRollBack,
  revisionRows,
} from "@/features/audit/revision-view"
import { keyFor } from "@/lib/drafts/key"
import { canRollBackSettings } from "@/lib/session/store"

// The tab "Revisions": every revision of the settings files, newest first, and
// "Roll back to this" for an operator and an admin. The tab does not poll.
// It reads the first page on open, on "Read again", and after each
// rollback, each time from the top, with no older page. "Load older
// revisions" adds the page below. ?revision= marks a row, which the toast of
// a save links to. `actions` is the place of the title row for "Read again".
export function Revisions({ actions }: { actions: HTMLElement | null }) {
  const { t } = useTranslation()
  const session = useSession()
  const may = canRollBackSettings(session)
  const marked = markedRevision(useSearch({ from: "/dashboard/settings/audit" }).revision ?? null)
  const client = useQueryClient()
  const query = useInfiniteQuery(revisionsQuery())
  const { data, error, isFetchNextPageError, isFetchingNextPage, isRefetchError, fetchNextPage } = query
  const reading = query.isFetching && !isFetchingNextPage
  // "Read again" stops the read in flight, then reads the first page again
  // with its rows on the screen, so no older page is read with an old cursor.
  const readAgain = () => void restartPages(client, { queryKey: keys.revisions, exact: true })
  // "Load older revisions" adds the page below, until the end of the list. A
  // failed older page keeps the rows loaded, with its problem.
  const list = useMemo(() => {
    if (data === undefined) return null
    const paged = marksRunning(data.pages[0] ?? [])
    return pagesLoaded(data.pages, (row) => row.revision, paged, isFetchNextPageError ? error : null)
  }, [data, error, isFetchNextPageError])
  const revisions = list?.rows ?? null
  const rows = useMemo(() => (revisions ? revisionRows(revisions) : null), [revisions])

  // The revision that the question asks about, and the one whose rollback
  // runs. Each question counts up, so it reads its own preview.
  const [asked, setAsked] = useState<number | null>(null)
  const [asking, setAsking] = useState(false)
  const [questions, setQuestions] = useState(0)
  // The rollback that waits for its outcome. A second "Roll back" of the
  // same revision sends its key again.
  const pending = useRef<PendingRollBack | null>(null)
  const alive = useUnmountSignal()
  const { mutate: sendRollBack, isPending: rolling } = useMutation(rollBackChange())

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
  // that tag only where the preview compared with the same tag. It uses the
  // resend rule and the outcomes of a save of a form. Leaving the page
  // stops it, and the key stays for nothing then, because the page has
  // gone. The mutation reads the list again after the outcome.
  const run = (target: number, tag: string) => {
    const sent = { key: keyFor(pending.current, target), body: target }
    pending.current = sent
    sendRollBack({
      target,
      tag,
      sent,
      signal: alive(),
      settle: (outcome) => {
        const after = afterRollBack(sent, outcome)
        pending.current = after.pending
        notify(after.notices, t)
      },
    })
  }

  // The revision whose panel is open. The panel closes before the question of a rollback opens, which
  // then takes the focus.
  const [opened, setOpened] = useState<number | null>(null)
  const last = useKept(opened)
  const asks = useRef(false)
  const busy = reading || rolling
  const numbered = (revision: number | null) => revisions?.find((row) => row.revision === revision) ?? null
  const offers = (revision: number) => {
    const row = numbered(revision)
    return row !== null && revisions !== null && canRollBack(row, revisions, may)
  }
  const rowControl = (revision: number | null) =>
    revision === null ? true : (document.querySelector<HTMLElement>(`#${rowId(revision)} [data-open-row]`) ?? true)
  const ask = (revision: number) => {
    asks.current = opened !== null
    setOpened(null)
    setAsked(revision)
    setQuestions((count) => count + 1)
    setAsking(true)
  }
  const inPanel = numbered(opened)

  let body: React.ReactNode
  if (rows === null || revisions === null || list === null) {
    body =
      error && !reading ? (
        <Failure problem={error} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={6} className="h-12" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("revisions.empty")} />
  } else {
    // The line when the marked revision is not in the rows loaded.
    const missing = marked !== null && !rows.some((row) => row.revision === marked) ? notInListPhrase(marked) : null
    // While the list reads again, its rows stay, and the actions wait. A
    // failed read again keeps the rows, with the problem above them.
    body = (
      <div aria-busy={reading} className="flex flex-col gap-6">
        <StaleProblem problem={isRefetchError ? error : null} />
        {missing !== null ? (
          <p role="status" className="text-muted-foreground text-sm">
            {t(missing.key, missing.values)}
          </p>
        ) : null}
        <RevisionTable
          rows={rows}
          marked={marked}
          onOpen={setOpened}
          actions={(row) =>
            offers(row.revision) ? (
              <EntryMenu
                label={t("revisions.rowActions", { revision: row.revision })}
                items={[{ label: t("revisions.rollBackTo"), disabled: busy, onClick: () => ask(row.revision) }]}
              />
            ) : null
          }
        />
        <OlderFooter
          list={list}
          loading={isFetchingNextPage || busy}
          onMore={() => void fetchNextPage({ cancelRefetch: false })}
          words={{ more: t("revisions.older"), end: t("revisions.oldest") }}
        />
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-6">
      {actions === null
        ? null
        : createPortal(
            <Button variant="outline" size="sm" disabled={reading || rolling} onClick={readAgain}>
              {t("revisions.readAgain")}
            </Button>,
            actions,
          )}
      <p className="text-muted-foreground max-w-prose text-sm">{t("revisions.intro")}</p>
      {body}
      {asked !== null ? (
        <RollBack
          key={questions}
          revision={asked}
          open={asking}
          onOpenChange={setAsking}
          listed={revisions ? listedRunning(revisions) : null}
          onConfirm={(tag) => run(asked, tag)}
          onReadList={readAgain}
          finalFocus={() => rowControl(asked)}
        />
      ) : null}
      <RevisionPanel
        row={rows?.find((row) => row.revision === opened) ?? null}
        kept={inPanel !== null && (inPanel.running || inPanel.restorable)}
        onRollBack={opened !== null && offers(opened) ? () => ask(opened) : null}
        busy={busy}
        onClose={() => setOpened(null)}
        finalFocus={() => {
          const leaves = asks.current
          asks.current = false
          return leaves ? false : rowControl(last)
        }}
      />
    </div>
  )
}
