import { useEffect } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { problemMessage } from "@/lib/feedback/problem-message"
import { formatHourOfDate } from "@/lib/format"
import { reviewFooter } from "@/lib/form-close"
import { LabeledRecord } from "@/components/records/labeled-record"
import type { saveBlock } from "@/features/zones/records/records-draft"
import type { ReviewRow } from "@/features/zones/records/review-rows"
import type { ReviewShown } from "@/features/zones/records/records-save"
import type { RecordParts } from "@/lib/record-line"

const PROBLEM_ID = "records-review-problem"

// A line about one record or one set, with the record in labeled parts
// under it, and an instruction after the record where the line asks for one.
export type RecordNote = { text: string; record: RecordParts; after?: string }

type RecordsReviewProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  name: string
  // The key of the help under the title (reviewHelpKey).
  help: string
  rows: ReviewRow[]
  // Why the draft cannot save now, from saveBlock.
  block: ReturnType<typeof saveBlock>
  saving: boolean
  shown: ReviewShown
  // The last save gave no answer, and the same save sends the same key.
  unknown: boolean
  // The records whose edits a read again dropped, because another change
  // turned them off, and the sets whose new TTL it dropped.
  dropped: RecordNote[]
  // A line for each new TTL whose set no record keeps, which blocks the save.
  empty: RecordNote[]
  onSave: () => void
}

// The review of the records draft, in the form drawer beside the records:
// each change in plain words, with the record in labeled parts.
// "Save changes" sends them as one change of the zone. A refusal that names a
// line shows the words of the server under that change, and any other one
// shows them above the list. Either takes the focus. The review opens from
// the save bar, not from a form, so "Back" closes the drawer and the draft
// stays on the page. The review holds no change of its own, so each close is
// at once. While the save sends, nothing closes the drawer, and "Back" is off.
export function RecordsReview({
  open,
  onOpenChange,
  name,
  help,
  rows,
  block,
  saving,
  shown,
  unknown,
  dropped,
  empty,
  onSave,
}: RecordsReviewProps) {
  const { t } = useTranslation()
  const { problem, edit } = shown
  useEffect(() => {
    if (problem !== null) document.getElementById(PROBLEM_ID)?.focus()
  }, [problem])
  return (
    <FormDrawer
      open={open}
      title={t("zones.edit.reviewTitle", { name })}
      description={t(help)}
      onClose={() => onOpenChange(false)}
    >
      <div className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {edit === null ? <ProblemLines problem={problem} id={PROBLEM_ID} /> : null}
          {unknown ? (
            <p role="alert" className="text-crimson text-sm">
              {t("zones.edit.unknown")}
            </p>
          ) : null}
          {dropped.map((note, index) => (
            <Note key={index} note={note} className="text-ochre" />
          ))}
          {empty.map((note, index) => (
            <Note key={index} note={note} className="text-crimson" />
          ))}
          {block === "noTag" || block === "tooMany" ? (
            <p className="text-ochre text-sm">{t(block === "noTag" ? "zones.edit.noTag" : "zones.edit.tooMany")}</p>
          ) : null}
          <ul className="divide-y rounded-lg border text-sm">
            {rows.map((row) => {
              const refused = problem !== null && row.id === edit
              return (
                <li key={row.id} className={`flex flex-col gap-1 px-3 py-2 ${refused ? "bg-crimson/5" : ""}`}>
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                    <span>{t(row.verb)}</span>
                    <LabeledRecord record={row.record} ttlInfo={t("zones.ttlInfo")} />
                  </div>
                  {row.data !== null ? (
                    <p className="text-muted-foreground">
                      {t("zones.edit.newData")}{" "}
                      <span className="text-foreground font-mono wrap-anywhere">{row.data}</span>
                    </p>
                  ) : null}
                  {row.ttl !== null ? (
                    <p className="text-muted-foreground">
                      {t("zones.edit.newTtl")} <span className="text-foreground font-mono tabular-nums">{row.ttl}</span>
                    </p>
                  ) : null}
                  {row.notes ? <NewNotes notes={row.notes} /> : null}
                  {row.replace ? <Leaves replace={row.replace} /> : null}
                  {refused ? <Refusal problem={problem} /> : null}
                </li>
              )
            })}
          </ul>
        </FormDrawerBody>
        <FormDrawerFooter {...reviewFooter(saving)}>
          <FormDrawerCancel word="back" />
          <Button type="button" disabled={saving || block !== null} aria-busy={saving} onClick={onSave}>
            {saving ? t("settings.saving") : t("settings.save")}
          </Button>
        </FormDrawerFooter>
      </div>
    </FormDrawer>
  )
}

// A line about a record in the color of its state, the record under it, and
// its instruction.
function Note({ note, className }: { note: RecordNote; className: string }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-0.5 text-sm">
      <p className={className}>{note.text}</p>
      <LabeledRecord record={note.record} ttlInfo={t("zones.ttlInfo")} />
      {note.after ? <p className={className}>{note.after}</p> : null}
    </div>
  )
}

// The comment and the expiry time that a change gives its record, where they
// change: the new value, or the words of a clear.
function NewNotes({ notes }: { notes: NonNullable<ReviewRow["notes"]> }) {
  const { t } = useTranslation()
  return (
    <>
      {notes.comment === undefined ? null : (
        <p className="text-muted-foreground">
          {notes.comment === null ? (
            t("zones.notes.noComment")
          ) : (
            <>
              {t("zones.notes.newComment")} <span className="text-foreground wrap-anywhere">{notes.comment}</span>
            </>
          )}
        </p>
      )}
      {notes.expiresAt === undefined ? null : (
        <p className="text-muted-foreground">
          {notes.expiresAt === null ? (
            t("zones.notes.noExpiry")
          ) : (
            <>
              {t("zones.notes.newExpiry")}{" "}
              <span className="text-foreground font-mono tabular-nums">{formatHourOfDate(notes.expiresAt * 1000)}</span>
            </>
          )}
        </p>
      )}
    </>
  )
}

// The records that a replace removes, each in labeled parts, and the line
// that says whether more of the set can leave.
function Leaves({ replace }: { replace: NonNullable<ReviewRow["replace"]> }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-0.5">
      {replace.leaves.length > 0 ? (
        <>
          <p className="text-muted-foreground">{t("zones.replaceSet.leave")}</p>
          <ul className="flex flex-col gap-0.5">
            {replace.leaves.map((record, index) => (
              <li key={index}>
                <LabeledRecord record={record} ttlInfo={t("zones.ttlInfo")} />
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {replace.note === "none" ? <p className="text-muted-foreground">{t("zones.replaceSet.noneLeave")}</p> : null}
      {replace.note === "noneLoaded" ? (
        <p className="text-muted-foreground">{t("zones.replaceSet.noneLoaded")}</p>
      ) : null}
      {replace.more ? <p className="text-muted-foreground">{t("zones.replaceSet.morePages")}</p> : null}
    </div>
  )
}

// The words of the server under the change that its line names.
function Refusal({ problem }: { problem: NonNullable<ReviewShown["problem"]> }) {
  const { t } = useTranslation()
  const { title, detail } = problemMessage(problem, t)
  // The server can give its title again as its detail, and then the detail
  // does not show. A title is a heading only while its detail shows.
  const shown = detail && detail.toLowerCase() !== title.toLowerCase() ? detail : null
  return (
    <div id={PROBLEM_ID} tabIndex={-1} role="alert" className="flex flex-col gap-0.5 outline-none">
      <p className={shown ? "text-crimson font-semibold" : "text-crimson"}>{title}</p>
      {shown ? <p className="text-muted-foreground break-words">{shown}</p> : null}
    </div>
  )
}
