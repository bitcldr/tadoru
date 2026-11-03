import {
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiLoader4Line,
  RiTimeFill,
  type RemixiconComponentType,
} from "@remixicon/react"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { ValueView } from "@/features/settings/value"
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
import { problemMessage, problemText } from "@/lib/feedback/problem-message"
import { type Check, checkLines, type CheckTone, restartLine, shownProblem, waitsForRestart } from "@/lib/drafts/check"
import type { Change } from "@/lib/drafts/draft"
import { fieldsOf, type SettingsFile } from "@/lib/drafts/fields"

type ReviewProps = {
  file: SettingsFile
  changes: Change[]
  // A field holds a value that does not parse, or a conflict waits for a
  // pick. The button and the save then wait.
  blocked: boolean
  // The draft holds the tag of a read to send in If-Match. Without it, after
  // a save until the read again and after a read with no ETag, the dialog
  // opens, says so, and cannot save.
  tagged: boolean
  saving: boolean
  // The dry run of the review (ADR-036), or null where the form cannot save.
  check: Check | null
  // Sends the dry run as the dialog opens.
  onOpen: () => void
  // The dialog closed with no save.
  onClose: () => void
  // Runs the save. The dialog closes when the save gives an outcome.
  onSave: () => Promise<void>
}

const TONES: Record<CheckTone, { icon: RemixiconComponentType; color: string }> = {
  busy: { icon: RiLoader4Line, color: "text-muted-foreground animate-spin motion-reduce:animate-none" },
  pine: { icon: RiCheckboxCircleFill, color: "text-pine" },
  crimson: { icon: RiErrorWarningFill, color: "text-crimson" },
  ochre: { icon: RiTimeFill, color: "text-ochre" },
}

// "Review and save" and its dialog: one row for each change, with the label
// of the setting, the old value and the new value. A setting that applies
// only after a restart says so in its row, and the line of restartPhrase is
// above the list. As it opens, the dialog sends the dry run of the server,
// and shows its answer above the list: a refused setting shows the words of
// the server in its row. The answer never locks "Save changes", which sends
// one PATCH (ADR-016, ADR-036). While it runs, the dialog says "Saving", and
// it does not close.
export function Review(props: ReviewProps) {
  const { file, changes, blocked, tagged, saving, check, onOpen, onClose, onSave } = props
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const reviewable = changes.length > 0 && !blocked
  const restart = restartLine(file, check, changes)
  const lines = checkLines(check, changes.length)
  const refused = check?.kind === "refused" ? check : null
  // A refusal with no row of this list, and a failed check, show the words
  // of the server above the list.
  const shown = shownProblem(check, changes)
  // An unsettled check names its cause under its line: the words of the
  // server, or the words of the console for a network problem.
  const cause = check?.kind === "unsettled" ? problemMessage(check.problem, t) : null

  // The form can unmount the review while the dialog is open: a read that
  // leaves no change, or a new role. The run of the check then closes too.
  const closing = useRef({ open, onClose })
  useEffect(() => {
    closing.current = { open, onClose }
  })
  useEffect(
    () => () => {
      if (closing.current.open) closing.current.onClose()
    },
    [],
  )

  function show(next: boolean) {
    if (saving) return
    setOpen(next)
    if (next) onOpen()
    else onClose()
  }

  async function save() {
    await onSave()
    setOpen(false)
  }

  return (
    <>
      <Button disabled={!reviewable} onClick={() => show(true)}>
        {t("settings.review")}
      </Button>
      <Dialog open={open} onOpenChange={show}>
        <DialogContent className="sm:max-w-2xl" showCloseButton={!saving}>
          <DialogHeader>
            <DialogTitle>{t("settings.reviewTitle")}</DialogTitle>
            <DialogDescription>{t("settings.changes", { count: changes.length })}</DialogDescription>
          </DialogHeader>
          {/* The answer of the check, read out when it changes. */}
          <div role="status" aria-live="polite" className="flex flex-col gap-1.5 empty:hidden">
            {lines.map((line) => {
              const { icon: Icon, color } = TONES[line.tone]
              return (
                <p key={line.phrase.key} data-check={line.tone} className="flex items-start gap-2 text-sm font-medium">
                  <Icon aria-hidden="true" className={`mt-0.5 size-4 shrink-0 ${color}`} />
                  <span>{t(line.phrase.key, line.phrase.values)}</span>
                </p>
              )
            })}
            {cause ? (
              <div className="text-muted-foreground flex flex-col gap-0.5 pl-6 text-sm break-words">
                <p>{cause.title}</p>
                {cause.detail ? <p>{cause.detail}</p> : null}
              </div>
            ) : null}
          </div>
          {shown ? <ProblemLines problem={shown} /> : null}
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
                      {waitsForRestart(file, check, change) ? (
                        <span className="text-muted-foreground block text-xs">{t("settings.restartRow")}</span>
                      ) : null}
                    </th>
                    <td className="px-3 py-2">
                      <ValueView value={change.old} field={tableOf(file, change.key)} />
                    </td>
                    <td className="px-3 py-2">
                      <ValueView value={change.new} field={tableOf(file, change.key)} sent />
                      {refused?.field === change.key ? (
                        <p className="text-crimson mt-1 text-xs font-medium break-words">
                          {problemText(refused.problem, t)}
                        </p>
                      ) : null}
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

// The field of a change that is a list of tables, so its entries show in the
// words of the field, such as "The rule from 192.0.2.53". The review shows
// every other value as the server holds it, with no unit.
function tableOf(file: SettingsFile, key: string) {
  return fieldsOf(file).find((field) => field.key === key && field.kind === "table")
}
