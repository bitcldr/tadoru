import { useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { SwitchField } from "@/components/forms/switch-field"
import { Button } from "@/components/ui/button"
import { FieldError } from "@/components/ui/field"
import { useSession } from "@/contexts/session"
import type { Problem } from "@/lib/api/problem"
import type { ZoneRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import {
  type RecordExpiryBody,
  recordExpiryBody,
  recordExpiryOf,
  recordExpiryReview,
  type RecordExpiryStep,
  recordExpiryStep,
  refusalWords,
  switchLine,
  switchWord,
} from "@/features/zones/record-expiry"
import { transfersEdit } from "@/features/zones/transfers/transfers"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useThawFocus } from "@/features/zones/use-thaw-focus"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"

const SWITCH_ID = "record-expiry-switch"
const PROBLEM_ID = "record-expiry-problem"
const MOVED_ID = "record-expiry-moved"
const UNKNOWN_ID = "record-expiry-unknown"
const REVIEW_ID = "record-expiry-review"
const REVIEW_BUTTON_ID = "record-expiry-review-button"
const ERROR_ID = "record-expiry-error"

// The panel "Expiry times" of a primary zone: whether its records take an expiry time, as
// `record_expiry` of its zone.toml. Other kinds of zone have no panel. An `operator` or an `admin`
// gets "Edit", as in the panel "Zone defaults", and a writer of a frozen zone the line "Thaw the zone
// first."
export function RecordExpiryPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  const read = recordExpiryOf(zone)
  if (read === null) return null
  return <Panel zone={zone} read={read} tag={tag} />
}

function Panel({ zone, read, tag }: { zone: ZoneRow; read: boolean; tag: string | undefined }) {
  const { t } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const edit = transfersEdit(zone, role)
  const [open, setOpen] = useState(false)
  const name = withoutFinalDot(zone.name)
  const save = useZoneSettingsSave<RecordExpiryBody, RecordExpiryStep>({
    id: zone.id,
    name,
    open,
    step: recordExpiryStep,
  })
  const { thaw, editButton, focusThaw, finalFocus } = useThawFocus(edit)
  return (
    <PanelSection
      title={t("zones.recordExpiry.title")}
      aside={
        edit === "edit" ? (
          <Button ref={editButton} size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t("zones.edit.edit")}
          </Button>
        ) : edit === "thawFirst" ? (
          <p ref={thaw} tabIndex={-1} className="text-muted-foreground outline-none">
            {t("zones.thawFirst")}
          </p>
        ) : null
      }
      className="gap-4 text-sm"
    >
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted-foreground">
          <CodeTip info={t("zones.recordExpiry.help")} className="text-left">
            {t("zones.recordExpiry.label")}
          </CodeTip>
        </dt>
        <dd className="flex min-w-0 flex-col items-start gap-1">
          <span>{textOf(switchWord(read), t)}</span>
          <span className="text-muted-foreground">{textOf(switchLine(read), t)}</span>
        </dd>
      </dl>
      {/* The drawer stays while a read freezes the zone, so a save then gets the answer of the
          server. */}
      {edit !== "none" ? (
        <FormDrawer
          open={open}
          title={t("zones.recordExpiry.titleOf", { name })}
          onClose={() => setOpen(false)}
          onClosed={() => {
            if (edit === "thawFirst") focusThaw()
          }}
          finalFocus={finalFocus}
        >
          <RecordExpiryForm
            onClose={() => setOpen(false)}
            read={read}
            tag={tag}
            saving={save.saving}
            onSave={save.save}
          />
        </FormDrawer>
      ) : null}
    </PanelSection>
  )
}

// What the drawer shows after a save, as in the drawer "Zone defaults".
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; onField: boolean }
  | { kind: "unknown"; body: RecordExpiryBody; problem: Problem }

type FormProps = {
  onClose: () => void
  // The latest read of the zone. After a 409 the switch stays over it.
  read: boolean
  tag: string | undefined
  saving: boolean
  onSave: (body: RecordExpiryBody, tag: string | undefined) => Promise<RecordExpiryStep | null>
}

// The switch, then its review in the same drawer. The form lives inside the drawer, so each open
// starts from the read.
function RecordExpiryForm({ onClose, read, tag, saving, onSave }: FormProps) {
  const { t } = useTranslation()
  const [on, setOn] = useState(read)
  // The read that the switch stands on. A new read, such as the read after a 409, sets the switch
  // to its value. An untouched switch so takes the change of another user. A moved switch differs
  // from the read that it opened on, so a read that differs from that one holds its value already. So
  // the switch always stands on the newest read, and the save takes its tag.
  const [opened, setOpened] = useState(read)
  if (opened !== read) {
    setOpened(read)
    setOn(read)
  }
  const [view, setView] = useState<"form" | "review">("form")
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  const edited = on !== read
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = recordExpiryBody(read, on, sent)
  const change = recordExpiryReview(read, body)
  // The words of the server under the switch go with the next move of it, and so does the line of
  // an unknown outcome, which holds for the body sent.
  function turn(next: boolean) {
    setOn(next)
    if ((shown.kind === "refused" && shown.onField) || shown.kind === "unknown") setShown({ kind: "none" })
  }

  async function save() {
    const step = await onSave(body, tag)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "moved":
        setShown({ kind: "moved", revision: step.revision })
        setView("form")
        return focusOn(MOVED_ID)
      case "form":
        setShown({ kind: "refused", problem: step.problem, onField: step.onField })
        setView("form")
        return focusOn(step.onField ? SWITCH_ID : PROBLEM_ID)
      case "unknown":
        setShown({ kind: "unknown", body, problem: step.problem })
        return focusOn(UNKNOWN_ID)
      case "aborted":
        return
    }
  }

  const movedRevision = shown.kind === "moved" ? Math.max(shown.revision ?? 0, revisionOf(tag) ?? 0) : 0
  const movedLine =
    movedRevision > 0 ? (
      <p id={MOVED_ID} tabIndex={-1} role="status" className="text-ochre text-sm outline-none">
        {t("zones.transfers.moved", { revision: movedRevision })}
      </p>
    ) : null

  // Each view has its own key, so a change of view mounts a new footer.
  if (view === "review") {
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {movedLine}
          {shown.kind === "unknown" ? (
            <UnknownLines id={UNKNOWN_ID} words={t("zones.edit.unknown")} problem={shown.problem} />
          ) : null}
          {change !== null ? (
            <div
              id={REVIEW_ID}
              tabIndex={-1}
              className="flex flex-col gap-2 rounded-lg border px-3 py-2 text-sm outline-none"
            >
              <h3 className="font-semibold">{t("zones.recordExpiry.label")}</h3>
              <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[7rem_1fr]">
                <dt className="text-muted-foreground">{t("settings.reviewOld")}</dt>
                <dd>{textOf(switchWord(change.old), t)}</dd>
                <dt className="text-muted-foreground">{t("settings.reviewNew")}</dt>
                <dd>{textOf(switchWord(change.new), t)}</dd>
              </dl>
            </div>
          ) : null}
        </FormDrawerBody>
        <FormDrawerFooter edited={edited} sending={saving}>
          <FormDrawerCancel />
          <Button
            type="button"
            variant="outline"
            disabled={saving}
            onClick={() => {
              setView("form")
              focusOn(REVIEW_BUTTON_ID)
            }}
          >
            {t("feedback.back")}
          </Button>
          <Button
            type="button"
            disabled={saving || (change === null && sent === null)}
            aria-busy={saving}
            onClick={() => void save()}
          >
            {saving ? t("settings.saving") : t("settings.save")}
          </Button>
        </FormDrawerFooter>
      </div>
    )
  }

  const refusal = shown.kind === "refused" ? shown : null
  const onField = refusal !== null && refusal.onField ? refusal.problem : null
  const own = onField === null ? null : refusalWords(onField)
  return (
    <form
      key={view}
      onSubmit={(event) => {
        event.preventDefault()
        setView("review")
        focusOn(REVIEW_ID)
      }}
      noValidate
      className="flex min-h-0 flex-1 flex-col"
    >
      <FormDrawerBody className="gap-6">
        {refusal !== null && !refusal.onField ? <ProblemLines problem={refusal.problem} id={PROBLEM_ID} /> : null}
        {movedLine}
        <div className="flex flex-col gap-2">
          <SwitchField
            id={SWITCH_ID}
            label={t("zones.recordExpiry.label")}
            help={t("zones.recordExpiry.help")}
            checked={on}
            onCheckedChange={turn}
            errorId={onField === null ? undefined : ERROR_ID}
          />
          {onField === null ? null : (
            // The words of the console for the two refusals that it knows, then the detail of the
            // server, which names the records. Any other refusal of the switch has the words of the
            // server alone. FieldError is the one alert.
            <FieldError id={ERROR_ID} className="flex flex-col gap-1">
              <span>{own === null ? problemText(onField, t) : textOf(own, t)}</span>
              {own !== null && onField.detail ? (
                <span className="text-muted-foreground break-words">{onField.detail}</span>
              ) : null}
            </FieldError>
          )}
        </div>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={saving}>
        <FormDrawerCancel />
        <Button id={REVIEW_BUTTON_ID} type="submit" disabled={!edited}>
          {t("zones.transfers.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
