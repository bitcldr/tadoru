import { useMutation } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import type { CacheView, FlushTarget } from "@/lib/api/cache"
import { flushChange } from "@/features/cache/reads"
import { flushedMessage, flushQuestion, type NameFlush } from "@/features/cache/view"
import { failed, saved } from "@/lib/feedback/toast"
import { canWrite } from "@/lib/session/store"

// The flushes of the page: the whole cache beside the title, and the open name
// with its two flushes. One flush runs at a time, so both parts share one state
// and one question. A flush does not wait for a read, because the server runs the
// two side by side.
export type Flushes = {
  // Only an operator and an admin see the buttons, because the server
  // refuses a flush from a viewer.
  allowed: boolean
  // A flush runs.
  running: boolean
  ask: (target: FlushTarget) => void
  // The question before the flush, drawn once by the page.
  question: React.ReactNode
}

// Each button asks first with the words of flushQuestion. After the flush, a
// toast counts what went, and the page reads the cache again (flushChange).
// The question of "Flush all" counts the names of `view`, so it waits for
// the first read.
// `onNameFlushed` runs after a flush of a name: its buttons can go with what
// they removed, so the page gives the focus a new place.
export function useFlushes(view: CacheView | null, onNameFlushed: () => void): Flushes {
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
      if (!result.ok) {
        failed(result.problem, t)
        return
      }
      saved(flushedMessage(result.data.flushed, t, i18n.language))
      if (shown?.kind !== "all") onNameFlushed()
    }),
  )

  const ask = (target: FlushTarget) => {
    setShown(target)
    setAsked(target)
  }

  const words = shown && view ? flushQuestion(shown, view) : null

  return {
    allowed: session !== null && canWrite(session.identity.role),
    running,
    ask,
    question: (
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
    ),
  }
}

type FlushProps = { flushes: Flushes }

// "Flush all", in the red style, beside the title of the page.
export function FlushAll({ flushes }: FlushProps) {
  const { t } = useTranslation()
  if (!flushes.allowed) return null
  return (
    <Button variant="destructive" size="sm" disabled={flushes.running} onClick={() => flushes.ask({ kind: "all" })}>
      {t("cache.flushAll")}
    </Button>
  )
}

const NAME_FLUSH_KEYS: Readonly<Record<NameFlush, string>> = {
  name: "cache.flushName",
  below: "cache.flushBelow",
}

type NameFlushesProps = FlushProps & { name: string; kinds: readonly NameFlush[] }

// "Flush this name" and "Flush with names below", under the heading of the name,
// for each kind that nameFlushes gives.
export function NameFlushes({ flushes, name, kinds }: NameFlushesProps) {
  const { t } = useTranslation()
  if (!flushes.allowed) return null
  return (
    <div className="flex flex-wrap gap-2">
      {kinds.map((kind) => (
        <Button
          key={kind}
          variant="outline"
          size="sm"
          disabled={flushes.running}
          onClick={() => flushes.ask({ kind, name })}
        >
          {t(NAME_FLUSH_KEYS[kind])}
        </Button>
      ))}
    </div>
  )
}
