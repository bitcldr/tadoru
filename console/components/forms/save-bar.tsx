import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"
import { pickFirstPhrase } from "@/lib/drafts/conflicts"

type SaveBarProps = {
  // Each edit of the draft, also one that does not parse yet.
  count: number
  // The settings in conflict that wait for a pick of the user.
  waiting: number
  onDiscard: () => void
  // A line under the count, such as the line of a save with no answer.
  line?: { text: string; tone: "ochre" | "crimson" }
  // "Review and save" with its dialog, from the form, or null for an account that lost the right to save.
  review: React.ReactNode
}

// The bar at the bottom of a form while the draft has changes: "2 changes",
// "Discard" and "Review and save". "Discard" asks first, because it drops
// the work of the user. While a conflict waits for a pick, the bar says
// "Pick a value for 1 setting first", and "Review and save" waits. If the account loses the right to change the
// form, the bar stays with "Discard" alone, because the leave guard still counts the changes.
export function SaveBar({ count, waiting, onDiscard, line, review }: SaveBarProps) {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)
  const pickFirst = pickFirstPhrase(waiting)
  return (
    <div className="bg-background sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 md:-mx-8 md:px-8">
      <div role="status" className="flex flex-col gap-0.5 text-sm tabular-nums">
        <p>{t("settings.changes", { count })}</p>
        {pickFirst ? <p className="text-ochre">{t(pickFirst.key, pickFirst.values)}</p> : null}
        {line ? <p className={line.tone === "ochre" ? "text-ochre" : "text-crimson"}>{line.text}</p> : null}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button variant="outline" onClick={() => setAsking(true)}>
          {t("settings.discard")}
        </Button>
        {review}
      </div>
      <Ask
        open={asking}
        onOpenChange={setAsking}
        question={t("settings.discardAsk", { count })}
        description={t("settings.discardDescription")}
        action={t("settings.discard")}
        onConfirm={onDiscard}
      />
    </div>
  )
}
