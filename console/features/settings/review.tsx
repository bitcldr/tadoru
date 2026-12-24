import {
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiLoader4Line,
  RiTimeFill,
  type RemixiconComponentType,
} from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { CheckWarnings, WarningCount } from "@/components/forms/check-warnings"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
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
import type { Field, SettingsFile } from "@/lib/drafts/fields"
import { reviewField } from "@/lib/drafts/values"
import { reviewFooter, takesDone } from "@/lib/form-close"

type ReviewProps = {
  file: SettingsFile
  // The fields of the form with their rules, so the words of a set show in
  // the order of the schema (reviewField of lib/drafts/values.ts).
  fields: readonly Field[]
  changes: Change[]
  // A field holds a value that does not parse, or a conflict waits for a
  // pick. The button and the save then wait.
  blocked: boolean
  // The draft holds the tag of a read to send in If-Match. Without it, after
  // a save until the read again and after a read with no ETag, the review
  // opens, says so, and cannot save.
  tagged: boolean
  saving: boolean
  // The dry run of the review, or null where the form cannot save.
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

// "Review and save" and its review in the form drawer: one row for
// each change, with the label of the setting, the old value and the new
// value. A setting that applies only after a restart says so in its row, and
// the line of restartPhrase is above the list. As it opens, the review sends
// the dry run of the server, and shows its answer above the list: a refused
// setting shows the words of the server under its row. An accepted change shows
// what the server warns of in the file below the list, and a line above the list
// counts it. The answer never locks
// "Save changes", which sends one PATCH. The review opens
// from the save bar, not from a form, so "Back" closes the drawer and the
// draft stays on the page. While the save runs, the review says "Saving",
// nothing closes the drawer, and "Back" is off.
export function Review(props: ReviewProps) {
  const { file, fields, changes, blocked, tagged, saving, check, onOpen, onClose, onSave } = props
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const reviewable = changes.length > 0 && !blocked
  const restart = restartLine(file, check, changes)
  const lines = checkLines(check, changes.length)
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
              {check?.kind === "accepted" ? <WarningCount warnings={check.warnings} /> : null}
            </div>
            {shown ? <ProblemLines problem={shown} /> : null}
            {/* Why "Save changes" waits, above the list, so it is in view. */}
            {tagged ? null : (
              <p role="alert" className="text-crimson text-sm">
                {t("settings.noRevision")}
              </p>
            )}
            {restart ? <p className="text-sm">{t(restart.key, restart.values)}</p> : null}
            <ReviewTable file={file} fields={fields} changes={changes} check={check} />
            {check?.kind === "accepted" ? <CheckWarnings warnings={check.warnings} /> : null}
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

type ColumnId = "setting" | "old" | "new"

// Each column takes a third of the table, whatever the others hold. A value breaks at any letter,
// so with an automatic layout a long list or refusal squeezed a short value to one letter, such as
// "24/5" and "6". On a phone, the label takes its own line over the two values, so each value has
// half of the drawer, and the head "Setting" is for a screen reader alone.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  setting: { head: "px-3 max-md:sr-only", cell: "px-3 py-2 break-words max-md:col-span-2 max-md:pb-0" },
  old: { head: "px-3", cell: "px-3 py-2" },
  new: { head: "px-3", cell: "px-3 py-2" },
}

const GRID = "max-md:grid max-md:grid-cols-2"

// On a phone the header is a block, so its background is under the line of its row. The row then
// takes the background inside its line, and the line stays the color of the other lines.
const HEAD_ROW = `${GRID} max-md:bg-muted/50 max-md:bg-clip-padding`

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, Change>()

// What the cells take from the review. The answer of the check comes after the review opens, so
// the cells read it here, and the columns stay the same.
type ReviewParts = { file: SettingsFile; fields: readonly Field[]; check: Check | null }
const ReviewPartsOf = createContext<ReviewParts | null>(null)

function useReviewParts(): ReviewParts {
  const parts = useContext(ReviewPartsOf)
  if (parts === null) throw new Error("A cell of the review needs its ReviewTable.")
  return parts
}

// The changes, one row each: the label of the setting, the old value and the new value. A refusal
// takes its own row under its change, as wide as the table.
function ReviewTable({ file, fields, changes, check }: ReviewParts & { changes: Change[] }) {
  const { t } = useTranslation()
  const refused = check?.kind === "refused" ? check : null
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "setting" satisfies ColumnId,
          header: t("settings.reviewSetting"),
          cell: ({ row }) => <SettingCell change={row.original} />,
        }),
        helper.display({
          id: "old" satisfies ColumnId,
          header: t("settings.reviewOld"),
          cell: ({ row }) => <ValueCell change={row.original} side="old" />,
        }),
        helper.display({
          id: "new" satisfies ColumnId,
          header: t("settings.reviewNew"),
          cell: ({ row }) => <ValueCell change={row.original} side="new" />,
        }),
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: changes, getRowId: (change) => change.key })
  return (
    <ReviewPartsOf value={{ file, fields, check }}>
      <DataTable
        table={table}
        label={t("settings.reviewTitle")}
        phone="keep"
        size="list"
        columns={COLUMN_CLASS}
        rowHeader={"setting" satisfies ColumnId}
        box="overflow-x-auto rounded-lg border"
        tableClass="table-fixed max-md:block"
        headClass="bg-muted/50 text-foreground max-md:block max-md:bg-transparent"
        headRowClass={HEAD_ROW}
        rowClass={GRID}
        group={(row) => ({
          className: "max-md:block",
          after:
            refused?.field === row.original.key ? (
              <tr className="max-md:block">
                <td colSpan={3} className="text-crimson px-3 pb-2 text-xs break-words max-md:block">
                  {problemText(refused.problem, t)}
                </td>
              </tr>
            ) : null,
        })}
      />
    </ReviewPartsOf>
  )
}

function SettingCell({ change }: { change: Change }) {
  const { t } = useTranslation()
  const { file, check } = useReviewParts()
  return (
    <>
      <span className="block">{t(`settingsFields.${file}.${change.key}.label`)}</span>
      {waitsForRestart(file, check, change) ? (
        <span className="text-muted-foreground block text-xs">{t("settings.restartRow")}</span>
      ) : null}
    </>
  )
}

function ValueCell({ change, side }: { change: Change; side: "old" | "new" }) {
  const { fields } = useReviewParts()
  const field = reviewField(fields, change.key)
  return side === "old" ? (
    <ValueView value={change.old} field={field} entry={ENTRY} />
  ) : (
    <ValueView value={change.new} field={field} entry={ENTRY} sent />
  )
}
