"use client"

import { useEffect } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { problemMessage } from "@/lib/feedback/problem-message"
import type { saveBlock } from "@/features/zones/records-draft"
import type { ReviewRow } from "@/features/zones/review-rows"
import type { ReviewShown } from "@/features/zones/records-save"

const PROBLEM_ID = "records-review-problem"

type RecordsReviewProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  name: string
  rows: ReviewRow[]
  // Why the draft cannot save now, from saveBlock.
  block: ReturnType<typeof saveBlock>
  saving: boolean
  shown: ReviewShown
  // The last save gave no answer, and the same save sends the same key.
  unknown: boolean
  // The records whose edits a read again dropped, because another change
  // turned them off.
  dropped: string[]
  // A line for each new TTL whose set no record keeps, which blocks the save.
  empty: string[]
  onSave: () => void
}

// The review of the records draft: each change in plain words, with the
// record in the mono face. "Save changes" sends them as one change of the
// zone. A refusal that names a line shows the words of the server under that
// change, and any other one shows them above the list. Either takes the focus.
export function RecordsReview({
  open,
  onOpenChange,
  name,
  rows,
  block,
  saving,
  shown,
  unknown,
  dropped,
  empty,
  onSave,
}: RecordsReviewProps) {
  const { t } = useTranslation()
  const { problem, edit } = shown
  useEffect(() => {
    if (problem !== null) document.getElementById(PROBLEM_ID)?.focus()
  }, [problem])
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        showCloseButton={false}
        className="max-h-[calc(100dvh-2rem)] grid-rows-[auto_minmax(0,1fr)_auto] sm:max-w-xl"
      >
        <DialogHeader>
          <DialogTitle>{t("zones.edit.reviewTitle", { name })}</DialogTitle>
          <DialogDescription>{t("zones.edit.reviewHelp")}</DialogDescription>
        </DialogHeader>
        <div className="-mx-1 flex min-h-0 flex-col gap-3 overflow-y-auto px-1 py-1">
          {edit === null ? <ProblemLines problem={problem} id={PROBLEM_ID} /> : null}
          {unknown ? (
            <p role="alert" className="text-crimson text-sm font-medium">
              {t("zones.edit.unknown")}
            </p>
          ) : null}
          {dropped.map((line) => (
            <p key={line} className="text-ochre text-sm font-medium">
              {line}
            </p>
          ))}
          {empty.map((line) => (
            <p key={line} className="text-crimson text-sm font-medium">
              {line}
            </p>
          ))}
          {block === "noTag" || block === "tooMany" ? (
            <p className="text-ochre text-sm font-medium">
              {t(block === "noTag" ? "zones.edit.noTag" : "zones.edit.tooMany")}
            </p>
          ) : null}
          <ul className="divide-y rounded-lg border text-sm">
            {rows.map((row) => {
              const refused = problem !== null && row.id === edit
              return (
                <li key={row.id} className={`flex flex-col gap-1 px-3 py-2 ${refused ? "bg-crimson/5" : ""}`}>
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                    <span className="font-medium">{t(row.verb)}</span>
                    <span className="min-w-0 font-mono wrap-anywhere">{row.record}</span>
                  </div>
                  {row.data !== null ? (
                    <p className="text-muted-foreground">
                      {t("zones.edit.newData")}{" "}
                      <span className="text-foreground font-mono wrap-anywhere">{row.data}</span>
                    </p>
                  ) : null}
                  {row.ttl !== null ? (
                    <p className="text-muted-foreground">
                      {t("zones.edit.newTtl")} <span className="text-foreground font-mono tabular-nums">{row.ttl}</span>
                    </p>
                  ) : null}
                  {refused ? <Refusal problem={problem} /> : null}
                </li>
              )
            })}
          </ul>
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" disabled={saving} onClick={() => onOpenChange(false)}>
            {t("feedback.cancel")}
          </Button>
          <Button type="button" disabled={saving || block !== null} aria-busy={saving} onClick={onSave}>
            {saving ? t("settings.saving") : t("settings.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// The words of the server under the change that its line names.
function Refusal({ problem }: { problem: NonNullable<ReviewShown["problem"]> }) {
  const { t } = useTranslation()
  const { title, detail } = problemMessage(problem, t)
  return (
    <div id={PROBLEM_ID} tabIndex={-1} role="alert" className="flex flex-col gap-0.5 outline-none">
      <p className="text-crimson font-medium">{title}</p>
      {/* The server can give its title again as its detail. */}
      {detail && detail.toLowerCase() !== title.toLowerCase() ? (
        <p className="text-muted-foreground break-words">{detail}</p>
      ) : null}
    </div>
  )
}
