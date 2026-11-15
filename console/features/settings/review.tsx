import {
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiLoader4Line,
  RiTimeFill,
  type RemixiconComponentType,
} from "@remixicon/react"
import { Fragment, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { ValueView } from "@/features/settings/value"
import { Button } from "@/components/ui/button"
import { problemMessage, problemText } from "@/lib/feedback/problem-message"
import {
  type Check,
  checkLines,
  type CheckTone,
  labeledProblem,
  restartLine,
  waitsForRestart,
} from "@/lib/drafts/check"
import type { Change } from "@/lib/drafts/draft"
import { fieldsOf, type SettingsFile } from "@/lib/drafts/fields"
import { reviewFooter, takesDone } from "@/lib/form-close"

type ReviewProps = {
  file: SettingsFile
  changes: Change[]
  // A field holds a value that does not parse, or a conflict waits for a
  // pick. The button and the save then wait.
  blocked: boolean
  // The draft holds the tag of a read to send in If-Match. Without it, after
  // a save until the read again and after a read with no ETag, the review
  // opens, says so, and cannot save.
  tagged: boolean
  saving: boolean
  // The dry run of the review (ADR-036), or null where the form cannot save.
  check: Check | null
  // Sends the dry run as the review opens.
  onOpen: () => void
  // The review closed with no save.
  onClose: () => void
  // Runs the save. The review closes when the save gives an outcome.
  onSave: () => Promise<void>
}

// Each entry of a list in the review, with a hanging indent: the lines of an
// entry that wraps start further in, so they do not look like the next entry.
const ENTRY = "pl-[2ch] -indent-[2ch]"

const TONES: Record<CheckTone, { icon: RemixiconComponentType; color: string }> = {
  busy: { icon: RiLoader4Line, color: "text-muted-foreground animate-spin motion-reduce:animate-none" },
  pine: { icon: RiCheckboxCircleFill, color: "text-pine" },
  crimson: { icon: RiErrorWarningFill, color: "text-crimson" },
  ochre: { icon: RiTimeFill, color: "text-ochre" },
}

// "Review and save" and its review in the form drawer (ADR-049): one row for
// each change, with the label of the setting, the old value and the new
// value. A setting that applies only after a restart says so in its row, and
// the line of restartPhrase is above the list. As it opens, the review sends
// the dry run of the server, and shows its answer above the list: a refused
// setting shows the words of the server under its row. The answer never locks
// "Save changes", which sends one PATCH (ADR-016, ADR-036). The review opens
// from the save bar, not from a form, so "Back" closes the drawer and the
// draft stays on the page. While the save runs, the review says "Saving",
// nothing closes the drawer, and "Back" is off.
export function Review(props: ReviewProps) {
  const { file, changes, blocked, tagged, saving, check, onOpen, onClose, onSave } = props
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const reviewable = changes.length > 0 && !blocked
  const restart = restartLine(file, check, changes)
  const lines = checkLines(check, changes.length)
  const refused = check?.kind === "refused" ? check : null
  // A refusal with no row of this list, and a failed check, show the words
  // of the server above the list. A refused field with no row gives its label
  // before them.
  const shown = labeledProblem(file, check, changes, t)
  // An unsettled check names its cause under its line: the words of the
  // server, or the words of the console for a network problem.
  const cause = check?.kind === "unsettled" ? problemMessage(check.problem, t) : null

  // The form can unmount the review while the drawer is open: a read that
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
    // A click while the drawer slides out sends nothing.
    if (!takesDone(open)) return
    await onSave()
    setOpen(false)
  }

  return (
    <>
      <Button disabled={!reviewable} onClick={() => show(true)}>
        {t("settings.review")}
      </Button>
      <FormDrawer
        open={open}
        title={t("settings.reviewTitle")}
        description={t("settings.changes", { count: changes.length })}
        onClose={() => show(false)}
      >
        <div className="flex min-h-0 flex-1 flex-col">
          <FormDrawerBody className="gap-3">
            {/* The answer of the check, read out when it changes. */}
            <div role="status" aria-live="polite" className="flex flex-col gap-1.5 empty:hidden">
              {lines.map((line) => {
                const { icon: Icon, color } = TONES[line.tone]
                return (
                  <p key={line.phrase.key} data-check={line.tone} className="flex items-start gap-2 text-sm">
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
            {/* Why "Save changes" waits, above the list, so it is in view. */}
            {tagged ? null : (
              <p role="alert" className="text-crimson text-sm">
                {t("settings.noRevision")}
              </p>
            )}
            {restart ? <p className="text-sm">{t(restart.key, restart.values)}</p> : null}
            {/* Each column takes a third of the table, whatever the others
                hold. A value breaks at any letter, so with an automatic
                layout a long list or refusal squeezed a short value to one
                letter, such as "24/5" and "6" (RF-A-004). On a phone, the
                label takes its own line over the two values, so each value
                has half of the drawer. A refusal takes its own row under its
                change, as wide as the table. */}
            <div className="overflow-x-auto rounded-lg border">
              <table className="w-full table-fixed text-sm max-md:block">
                <thead className="bg-muted/50 text-left max-md:block">
                  <tr className="max-md:grid max-md:grid-cols-2">
                    <th scope="col" className="px-3 py-1.5 font-normal max-md:sr-only">
                      {t("settings.reviewSetting")}
                    </th>
                    <th scope="col" className="px-3 py-1.5 font-normal">
                      {t("settings.reviewOld")}
                    </th>
                    <th scope="col" className="px-3 py-1.5 font-normal">
                      {t("settings.reviewNew")}
                    </th>
                  </tr>
                </thead>
                <tbody className="max-md:block">
                  {changes.map((change) => (
                    <Fragment key={change.key}>
                      <tr className="border-t align-top max-md:grid max-md:grid-cols-2">
                        <th
                          scope="row"
                          className="px-3 py-2 text-left font-normal break-words max-md:col-span-2 max-md:pb-0"
                        >
                          <span className="block">{t(`settingsFields.${file}.${change.key}.label`)}</span>
                          {waitsForRestart(file, check, change) ? (
                            <span className="text-muted-foreground block text-xs">{t("settings.restartRow")}</span>
                          ) : null}
                        </th>
                        <td className="px-3 py-2">
                          <ValueView value={change.old} field={tableOf(file, change.key)} entry={ENTRY} />
                        </td>
                        <td className="px-3 py-2">
                          <ValueView value={change.new} field={tableOf(file, change.key)} entry={ENTRY} sent />
                        </td>
                      </tr>
                      {refused?.field === change.key ? (
                        <tr className="max-md:block">
                          <td colSpan={3} className="text-crimson px-3 pb-2 text-xs break-words max-md:block">
                            {problemText(refused.problem, t)}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          </FormDrawerBody>
          <FormDrawerFooter {...reviewFooter(saving)}>
            <FormDrawerCancel word="back" />
            <Button
              type="button"
              disabled={saving || !reviewable || !tagged}
              aria-busy={saving}
              onClick={() => void save()}
            >
              {saving ? t("settings.saving") : t("settings.save")}
            </Button>
          </FormDrawerFooter>
        </div>
      </FormDrawer>
    </>
  )
}

// The field of a change that is a list of tables or an access list, so its
// entries show in the words of the field, such as "The rule from
// 192.0.2.53" or "Deny 10.1.0.0/16". The review shows every other value as
// the server holds it, with no unit.
function tableOf(file: SettingsFile, key: string) {
  return fieldsOf(file).find((field) => field.key === key && (field.kind === "table" || field.kind === "access"))
}
