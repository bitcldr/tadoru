"use client"

import { useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { type Change, restartPhrase } from "@/lib/settings/draft"
import type { SettingsFile } from "@/lib/settings/fields"
import { reviewShape } from "@/lib/settings/form"

type ReviewProps = {
  file: SettingsFile
  changes: Change[]
  // A field holds a value that does not parse, or a conflict waits for a
  // pick. The button and the save then wait.
  blocked: boolean
  // The read gave a revision to send in If-Match. Without it the dialog
  // opens, says so, and cannot save.
  tagged: boolean
  saving: boolean
  // Runs the save. The dialog closes when the save gives an outcome.
  onSave: () => Promise<unknown>
}

// "Review and save" and its dialog: one row for each change, with the label
// of the setting, the old value and the new value. A setting that applies
// only after a restart says so in its row, and the line of restartPhrase is
// above the list. "Save changes" sends one PATCH (ADR-016). While it runs,
// the dialog says "Saving", and it does not close.
export function Review({ file, changes, blocked, tagged, saving, onSave }: ReviewProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const reviewable = changes.length > 0 && !blocked
  const restart = restartPhrase(changes)

  async function save() {
    await onSave()
    setOpen(false)
  }

  return (
    <>
      <Button disabled={!reviewable} onClick={() => setOpen(true)}>
        {t("settings.review")}
      </Button>
      <Dialog open={open} onOpenChange={(next) => (saving ? undefined : setOpen(next))}>
        <DialogContent className="sm:max-w-2xl" showCloseButton={!saving}>
          <DialogHeader>
            <DialogTitle>{t("settings.reviewTitle")}</DialogTitle>
            <DialogDescription>{t("settings.changes", { count: changes.length })}</DialogDescription>
          </DialogHeader>
          {restart ? <p className="text-sm font-medium">{t(restart.key, restart.values)}</p> : null}
          <div className="max-h-[60vh] overflow-auto rounded-lg border">
            <table className="w-full text-sm">
              <thead className="bg-muted/50 text-left">
                <tr>
                  <th scope="col" className="px-3 py-1.5 font-medium">
                    {t("settings.reviewSetting")}
                  </th>
                  <th scope="col" className="px-3 py-1.5 font-medium">
                    {t("settings.reviewOld")}
                  </th>
                  <th scope="col" className="px-3 py-1.5 font-medium">
                    {t("settings.reviewNew")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {changes.map((change) => (
                  <tr key={change.key} className="border-t align-top">
                    <th scope="row" className="px-3 py-2 text-left font-normal">
                      <span className="block">{t(`settingsFields.${file}.${change.key}.label`)}</span>
                      {change.restart ? (
                        <span className="text-muted-foreground block text-xs">{t("settings.restartRow")}</span>
                      ) : null}
                    </th>
                    <td className="px-3 py-2">
                      <Value value={change.old} />
                    </td>
                    <td className="px-3 py-2">
                      <Value value={change.new} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {tagged ? null : (
            <p role="alert" className="text-crimson text-sm font-medium">
              {t("settings.noRevision")}
            </p>
          )}
          <DialogFooter>
            <DialogClose render={<Button variant="outline" disabled={saving} />}>{t("feedback.cancel")}</DialogClose>
            <Button disabled={saving || !reviewable || !tagged} onClick={() => void save()}>
              {saving ? t("settings.saving") : t("settings.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

// A value of the review list, in the shape of reviewShape. A list shows
// its entries, one on each line, in the mono face.
function Value({ value }: { value: unknown }) {
  const { t } = useTranslation()
  const shape = reviewShape(value)
  switch (shape.kind) {
    case "switch":
      return <span>{t(shape.on ? "settings.on" : "settings.off")}</span>
    case "notSet":
      return <span className="text-muted-foreground">{t("settings.notSet")}</span>
    case "list":
      return (
        <ul className="flex flex-col font-mono break-all">
          {shape.entries.map((entry, index) => (
            <li key={index}>{entry}</li>
          ))}
        </ul>
      )
    case "text":
      return <span className="font-mono break-all">{shape.text}</span>
  }
}
