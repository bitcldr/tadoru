"use client"

import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { type CacheView, flushCache, type FlushTarget } from "@/lib/api/cache"
import { canFlush, flushedMessage, flushQuestion } from "@/lib/cache/view"
import { failed, saved } from "@/lib/feedback/toast"

type FlushProps = {
  view: CacheView
  // Reads the name again after the flush.
  onFlushed: () => void
}

// The three flush buttons: this name, this name with every name below it,
// and the whole cache. Only an operator and an admin see them, because the
// server refuses a flush from a viewer. Each button asks first with the
// words of flushQuestion. After the flush, a toast counts what went, and the
// page reads the name again.
export function Flush({ view, onFlushed }: FlushProps) {
  const { t, i18n } = useTranslation()
  const session = useSession()
  const [asked, setAsked] = useState<FlushTarget | null>(null)
  // The target of the last question, kept while the dialog closes, so its
  // words do not go blank during the close animation.
  const [shown, setShown] = useState<FlushTarget | null>(null)
  const [running, setRunning] = useState(false)

  if (!session || !canFlush(session.identity.role)) return null

  const ask = (target: FlushTarget) => {
    setShown(target)
    setAsked(target)
  }

  const run = async (target: FlushTarget) => {
    setRunning(true)
    const result = await flushCache(target)
    setRunning(false)
    if (result.ok) {
      saved(flushedMessage(result.data.flushed, t, i18n.language))
      onFlushed()
      return
    }
    // The words of the server say what happened: another flush runs (429),
    // the file on disk still holds what went (500), or the outcome is not
    // known (503).
    failed(result.problem, t)
    // A 429 changed nothing. After a 500 or a 503, the cache can differ.
    if (result.problem.status !== 429) onFlushed()
  }

  const words = shown ? flushQuestion(shown, view) : null

  return (
    <>
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" size="sm" disabled={running} onClick={() => ask({ kind: "name", name: view.name })}>
          {t("cache.flushName")}
        </Button>
        <Button variant="outline" size="sm" disabled={running} onClick={() => ask({ kind: "below", name: view.name })}>
          {t("cache.flushBelow")}
        </Button>
        <Button variant="destructive" size="sm" disabled={running} onClick={() => ask({ kind: "all" })}>
          {t("cache.flushAll")}
        </Button>
      </div>
      <Ask
        open={asked !== null}
        onOpenChange={(open) => {
          if (!open) setAsked(null)
        }}
        question={words ? t(words.question.key, words.question.values) : ""}
        action={words ? t(words.button.key, words.button.values) : ""}
        onConfirm={() => {
          if (asked) void run(asked)
        }}
      />
    </>
  )
}
