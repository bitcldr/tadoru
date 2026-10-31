import { useMutation } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import type { CacheView, FlushTarget } from "@/lib/api/cache"
import { flushChange } from "@/features/cache/reads"
import { flushedMessage, flushQuestion } from "@/features/cache/view"
import { failed, saved } from "@/lib/feedback/toast"
import { canWrite } from "@/lib/session/store"

type FlushProps = {
  view: CacheView
  // A read of the name runs. The server refuses a flush during a browse with
  // a 429, so the buttons wait for it.
  busy: boolean
}

// The three flush buttons: this name, this name with every name below it,
// and the whole cache. Only an operator and an admin see them, because the
// server refuses a flush from a viewer. Each button asks first with the
// words of flushQuestion. After the flush, a toast counts what went, and the
// page reads the name again (flushChange).
export function Flush({ view, busy }: FlushProps) {
  const { t, i18n } = useTranslation()
  const session = useSession()
  const [asked, setAsked] = useState<FlushTarget | null>(null)
  // The target of the last question, kept while the dialog closes, so its
  // words do not go blank during the close animation.
  const [shown, setShown] = useState<FlushTarget | null>(null)
  // The words of the server say what happened: another flush runs (429),
  // the file on disk still holds what went (500), or the outcome is not
  // known (503). The toast shows also after the page closed, because the
  // flush happened.
  const { mutate, isPending: running } = useMutation(
    flushChange((result) => {
      if (result.ok) saved(flushedMessage(result.data.flushed, t, i18n.language))
      else failed(result.problem, t)
    }),
  )

  if (!session || !canWrite(session.identity.role)) return null

  const ask = (target: FlushTarget) => {
    setShown(target)
    setAsked(target)
  }

  const words = shown ? flushQuestion(shown, view) : null

  return (
    <>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={running || busy}
          onClick={() => ask({ kind: "name", name: view.name })}
        >
          {t("cache.flushName")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={running || busy}
          onClick={() => ask({ kind: "below", name: view.name })}
        >
          {t("cache.flushBelow")}
        </Button>
        <Button variant="destructive" size="sm" disabled={running || busy} onClick={() => ask({ kind: "all" })}>
          {t("cache.flushAll")}
        </Button>
      </div>
      <Ask
        open={asked !== null}
        onOpenChange={(open) => {
          if (!open) setAsked(null)
        }}
        question={words ? t(words.question.key, words.question.values) : ""}
        action={words ? t(words.button) : ""}
        onConfirm={() => {
          if (asked) mutate(asked)
        }}
      />
    </>
  )
}
