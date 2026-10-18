"use client"

import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Button } from "@/components/ui/button"

type SaveBarProps = {
  // Each edit of the draft, also one that does not parse yet.
  count: number
  onDiscard: () => void
  // "Review and save". The form gives it once the review dialog exists.
  review?: React.ReactNode
}

// The bar at the bottom of a form while the draft has changes: "2 changes",
// "Discard" and "Review and save". "Discard" asks first, because it drops
// the work of the user.
export function SaveBar({ count, onDiscard, review }: SaveBarProps) {
  const { t } = useTranslation()
  const [asking, setAsking] = useState(false)
  return (
    <div className="bg-background sticky bottom-0 z-10 -mx-4 flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 md:-mx-8 md:px-8">
      <p role="status" className="text-sm font-medium tabular-nums">
        {t("settings.changes", { count })}
      </p>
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
