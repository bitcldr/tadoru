import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import type { RefreshLine } from "@/features/zones/refresh"
import { STATE_CLASS } from "@/features/zones/state-class"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"

// "Refresh now" of a panel, for an account and a zone that can ask: whether an
// ask is in flight, the line of the last answer, and the ask. `whole` is
// "Transfer the whole zone" of a secondary zone, with the name of the zone for
// its question, and the ask that the question sends.
export type RefreshControl = {
  asking: boolean
  line: RefreshLine | null
  onAsk: () => void
  whole?: { name: string; onAsk: () => void }
}

// The button at the end of the panel of a learned stub or a secondary zone,
// and the line of the last answer under it. It has no icon, so it does not
// look like "Read again". It is off only while its ask is in flight. The two
// kinds share the label, and the hook gives the line in the words of its kind.
// A secondary zone also has "Transfer the whole zone" beside it, which asks
// first, because the primary then sends every record again. Both buttons are
// off while either ask is in flight, and share the line.
export function RefreshNow({ refresh }: { refresh: RefreshControl }) {
  const { t } = useTranslation()
  const [asked, setAsked] = useState(false)
  const { whole } = refresh
  return (
    <div className="flex flex-col items-start gap-2">
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={refresh.asking}
          aria-busy={refresh.asking}
          onClick={refresh.onAsk}
        >
          {t("zones.stub.refreshNow.action")}
        </Button>
        {whole === undefined ? null : (
          <Button size="sm" variant="outline" disabled={refresh.asking} onClick={() => setAsked(true)}>
            {t("zones.secondary.wholeNow.action")}
          </Button>
        )}
      </div>
      <RefreshWords line={refresh.line} />
      {whole === undefined ? null : (
        <Ask
          open={asked}
          onOpenChange={setAsked}
          question={t("zones.secondary.wholeNow.question", { name: whole.name })}
          description={t("zones.secondary.wholeNow.description")}
          action={t("zones.secondary.wholeNow.action")}
          onConfirm={whole.onAsk}
        />
      )}
    </div>
  )
}

// The line of the last answer, in its color, in a live region that is there
// before the answer, so a screen reader reads it.
function RefreshWords({ line }: { line: RefreshLine | null }) {
  const { t } = useTranslation()
  const text = line === null ? null : "problem" in line ? problemText(line.problem, t) : textOf(line.phrase, t)
  return (
    <p role="status" className={`text-sm ${line === null ? "" : STATE_CLASS[line.tone]}`}>
      {text}
    </p>
  )
}
