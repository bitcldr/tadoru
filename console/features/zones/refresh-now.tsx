import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import type { RefreshLine } from "@/features/zones/refresh"
import { STATE_CLASS } from "@/features/zones/state-class"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"

// "Refresh now" of a panel, for a role and a zone that can ask: whether an
// ask is in flight, the line of the last answer, and the ask.
export type RefreshControl = { asking: boolean; line: RefreshLine | null; onAsk: () => void }

// The button at the end of the panel of a learned stub or a secondary zone,
// and the line of the last answer under it. It has no icon, so it does not
// look like "Read again". It is off only while its ask is in flight. The two
// kinds share the label, and the hook gives the line in the words of its kind.
export function RefreshNow({ refresh }: { refresh: RefreshControl }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col items-start gap-2">
      <Button size="sm" variant="outline" disabled={refresh.asking} aria-busy={refresh.asking} onClick={refresh.onAsk}>
        {t("zones.stub.refreshNow.action")}
      </Button>
      <RefreshWords line={refresh.line} />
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
