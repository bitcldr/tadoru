import { type FormEvent, useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { CheckWarnings } from "@/components/forms/check-warnings"
import { FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import type { Problem } from "@/lib/api/problem"
import type { UpdateRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { isZoneFrozen } from "@/features/zones/transfers/transfers"
import { updatesView } from "@/features/zones/updates/updates"
import {
  type AgingFields,
  overNewRead,
  type RuleField,
  type RuleForm,
  type UpdatesBody,
  updatesBody,
  updatesEdited,
  updatesErrors,
  type UpdatesInputs,
  updatesInputs,
  updatesPlace,
  type UpdatesPlace,
  type UpdatesStep,
} from "@/features/zones/updates/updates-edit"
import {
  ADD_RULE_ID,
  AGING_ID,
  AgingSet,
  agingFieldId,
  ruleFocus,
  RuleSets,
} from "@/features/zones/updates/updates-fields"
import { updatesReview } from "@/features/zones/updates/updates-review"
import { UpdatesReviewList } from "@/features/zones/updates/updates-review-list"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useZoneCheck } from "@/features/zones/use-zone-check"
import type { ZoneRequests } from "@/features/zones/use-zone-settings-save"
import { ZoneCheckLines } from "@/features/zones/zone-check-lines"

const PROBLEM_ID = "updates-problem"
const MOVED_ID = "updates-moved"
const UNKNOWN_ID = "updates-unknown"
const FROZEN_ID = "updates-frozen"
const REVIEW_ID = "updates-review"
const REVIEW_BUTTON_ID = "updates-review-button"

// What the form shows after a save, as in the drawer of the transfers. `body` is the body of an outcome
// that is not known, which goes again as it was.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; place: UpdatesPlace }
  | { kind: "unknown"; body: UpdatesBody; problem: Problem }

// A read of the rules with its tag. The save of a form goes with the tag of the read that it stands on.
export type UpdatesBase = { update: UpdateRow; tag: string | undefined }

type UpdatesFormProps = {
  id: string
  // The drawer shows. The form stays while it slides out.
  open: boolean
  onClose: () => void
  // The name of the zone, which says whether a rule covers the zone itself.
  zoneName: string
  // The rules of the read that the form opens on, with its tag.
  first: UpdatesBase
  // The rules of the latest read, or undefined where the server did not read them.
  read: UpdateRow | undefined
  // The tag of the latest read.
  tag: string | undefined
  // Another change froze the zone, so nothing can go until the user thaws it.
  frozen: boolean
  saving: boolean
  // The request of the dry run of the review (useZoneCheck).
  requests: ZoneRequests
  onSave: (body: UpdatesBody, tag: string | undefined) => Promise<UpdatesStep | null>
}

// The form of who can update a zone, then its review in the same drawer. The form lives inside the
// drawer, so each open starts from the read.
//
// A new read moves each part that the user did not change (overNewRead). Where another change took the
// part that the user changed, nothing can go: the form keeps the text, and the one way on is the
// current rules. The form takes the tag of a new read only with its rules, so a save over an older read
// goes with the older tag, and the server refuses it. The answer of a save comes before a read that
// arrives while it sends, because only the answer says whose change the read holds.
//
// "Save changes" waits for the dry run, because its warning can be the one sign that a client loses its
// access. A check that fails or gives no answer lets the save go.
export function UpdatesForm(props: UpdatesFormProps) {
  const { id, open, onClose, zoneName, first, read, tag, frozen, saving, requests, onSave } = props
  const { t } = useTranslation()
  const [inputs, setInputs] = useState(() => updatesInputs(first.update))
  const [base, setBase] = useState(first)
  const opened = base.update
  const [view, setView] = useState<"form" | "review">("form")
  // After the first "Review", the checks follow each change of the inputs.
  const [checked, setChecked] = useState(false)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  // A save of this form had an unknown outcome, so a change of the rules can be its own.
  const [unsure, setUnsure] = useState(false)
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])
  const [wasFrozen, setWasFrozen] = useState(frozen)
  if (frozen !== wasFrozen) {
    setWasFrozen(frozen)
    if (frozen) focusOn(FROZEN_ID)
  }
  // The line of a frozen zone says what the refusal of the save says, and it goes with the thaw.
  if (frozen && shown.kind === "refused" && isZoneFrozen(shown.problem)) {
    setShown({ kind: "none" })
    focusOn(FROZEN_ID)
  }

  // The body of an outcome that is not known goes again as it was, also over a new read.
  const sent = shown.kind === "unknown" ? shown.body : null
  const holds = sent !== null || saving || !open
  const over = read === opened || holds ? null : overNewRead(opened, read, inputs)
  if (over?.kind === "fresh" && read !== undefined) {
    setBase({ update: read, tag })
    setInputs(over.inputs)
    // The user reviewed the change over the older rules, and over these it can need another one.
    if (view === "review") showErrors(read, over.inputs)
  } else if (read === opened && base.tag !== tag && !saving) {
    // The same rules under a new tag, after a change of something else.
    setBase({ update: read, tag })
  }
  const blocked = over === null || over.kind === "fresh" ? null : over.kind
  if (blocked !== null && view === "review") {
    setView("form")
    focusOn(MOVED_ID)
  }

  const errors = checked ? updatesErrors(opened, inputs) : {}
  const edited = updatesEdited(opened, inputs)
  const body = sent ?? updatesBody(opened, inputs)
  const empty = Object.keys(body).length === 0
  // Goes to the first error of the form. Gives false where the form has none.
  function showErrors(over: UpdateRow, next: UpdatesInputs): boolean {
    const [found] = Object.keys(updatesErrors(over, next))
    if (found === undefined) return false
    setChecked(true)
    setView("form")
    focusOn(errorFocus(found))
    return true
  }
  function onMoved(revision: number | null) {
    settle()
    setShown({ kind: "moved", revision })
    setView("form")
    focusOn(MOVED_ID)
  }
  // An answer to the request of an unknown outcome settles it. One to a later change does not.
  function settle() {
    if (sent !== null) setUnsure(false)
  }
  // The dry run of the review, with the body that the save sends.
  const active = open && view === "review" && blocked === null && !saving && !frozen
  const check = useZoneCheck({ id, active, body, tag: base.tag, requests, primaries: [], onMoved, readsFrozen: true })
  const checkProblem = check?.kind === "refused" ? check.problem : null
  const checkPlace = checkProblem === null ? null : updatesPlace(checkProblem.setting, inputs)
  // A refusal of the check goes to its field, as a refusal of the save does. One with no field stays
  // above the list, and so does one of a change that can have landed: the save asks for its answer.
  if (checkProblem !== null && checkPlace !== null && checkPlace.kind !== "above" && sent === null) {
    refuse(checkProblem, checkPlace)
  }
  function refuse(problem: Problem, place: UpdatesPlace) {
    setShown({ kind: "refused", problem, place })
    setView("form")
    focusOn(placeFocus(place))
  }
  // The words of the server at a field go with the next edit, and so does the line of an outcome that
  // is not known, which holds for the body that went.
  function edit(next: UpdatesInputs) {
    setInputs(next)
    const placed = shown.kind === "refused" && shown.place.kind !== "above"
    if (placed || shown.kind === "unknown") setShown({ kind: "none" })
  }

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (blocked !== null || frozen || showErrors(opened, inputs)) return
    setChecked(true)
    if (shown.kind === "refused") setShown({ kind: "none" })
    setView("review")
    focusOn(REVIEW_ID)
  }

  // The words of a refusal with no field go along, above the form.
  function back() {
    if (checkProblem !== null && checkPlace !== null && sent === null) return refuse(checkProblem, checkPlace)
    setView("form")
    focusOn(REVIEW_BUTTON_ID)
  }

  function startAgain() {
    if (read === undefined) return
    setBase({ update: read, tag })
    setInputs(updatesInputs(read))
    setShown({ kind: "none" })
    setUnsure(false)
    setChecked(false)
    focusOn(ADD_RULE_ID)
  }

  async function save() {
    if (blocked !== null || frozen || empty) return
    const step = await onSave(body, base.tag)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "moved":
        return onMoved(step.revision)
      case "form":
        settle()
        return refuse(step.problem, updatesPlace(step.setting, inputs))
      case "unknown":
        setUnsure(true)
        setShown({ kind: "unknown", body, problem: step.problem })
        // A read of the time of the save can have brought the form back.
        setView("review")
        return focusOn(UNKNOWN_ID)
      case "aborted":
        return
    }
  }

  const refusal = shown.kind === "refused" ? shown : null
  const refused = refusal === null ? null : problemText(refusal.problem, t)
  const place = refusal?.place

  const frozenLine = frozen ? (
    <p id={FROZEN_ID} tabIndex={-1} role="status" className="text-ochre text-sm outline-none">
      {t("zones.thawFirst")}
    </p>
  ) : null

  if (view === "review") {
    const review = updatesReview({ name: zoneName, update: opened }, inputs, body)
    const count = review.blocks.filter(({ word }) => word !== "same").length + (review.aging === null ? 0 : 1)
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {frozenLine}
          {shown.kind === "unknown" ? (
            <UnknownLines id={UNKNOWN_ID} words={t("zones.edit.unknown")} problem={shown.problem} />
          ) : null}
          <ZoneCheckLines check={check} count={count} above={checkProblem} />
          <UpdatesReviewList id={REVIEW_ID} review={review} />
          {check?.kind === "accepted" ? <CheckWarnings warnings={check.warnings} /> : null}
        </FormDrawerBody>
        <FormDrawerFooter edited={edited} sending={saving}>
          <FormDrawerCancel />
          <Button type="button" variant="outline" disabled={saving} onClick={back}>
            {t("feedback.back")}
          </Button>
          <Button
            type="button"
            disabled={saving || frozen || empty || check?.kind === "checking"}
            aria-busy={saving}
            onClick={() => void save()}
          >
            {saving ? t("settings.saving") : t("settings.save")}
          </Button>
        </FormDrawerFooter>
      </div>
    )
  }

  const errorAt = (key: string) => {
    const found = errors[key]
    return found === undefined ? null : textOf(found, t)
  }
  const ruleError = (id: string, field: RuleField | null) => {
    const found = field === null ? null : errorAt(`${id}.${field}`)
    return found ?? (place?.kind === "rule" && place.id === id && place.field === field ? refused : null)
  }
  const lineOf = ({ at }: RuleForm) => {
    const panel = updatesView({ kind: "primary", name: zoneName, update: opened })
    return panel?.kind === "read" && at !== null ? (panel.rules[at] ?? null) : null
  }
  const movedRevision = shown.kind === "moved" ? Math.max(shown.revision ?? 0, revisionOf(tag) ?? 0) : 0
  return (
    <form key={view} onSubmit={onReview} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {frozenLine}
        {shown.kind === "unknown" ? (
          <UnknownLines words={t("zones.edit.unknownShort")} problem={shown.problem} />
        ) : null}
        {refusal !== null && place?.kind === "above" ? (
          <ProblemLines problem={refusal.problem} id={PROBLEM_ID} />
        ) : null}
        {blocked !== null ? (
          <div
            id={MOVED_ID}
            tabIndex={-1}
            role="alert"
            className="flex flex-col items-start gap-3 text-sm outline-none"
          >
            <p className="text-crimson">
              {t(`zones.updates.${blocked === "unread" ? "noEdit" : unsure ? "movedUnsure" : "moved"}`)}
            </p>
            {blocked === "moved" ? (
              <Button type="button" variant="outline" size="sm" onClick={startAgain}>
                {t("zones.updates.startAgain")}
              </Button>
            ) : null}
          </div>
        ) : movedRevision > 0 ? (
          <p id={MOVED_ID} tabIndex={-1} role="status" className="text-ochre text-sm outline-none">
            {t("zones.transfers.moved", { revision: movedRevision })}
          </p>
        ) : null}
        <RuleSets
          rules={inputs.rules}
          onChange={(rules) => edit({ ...inputs, rules })}
          line={lineOf}
          error={ruleError}
        />
        <AgingSet
          aging={inputs.aging}
          onChange={(change: Partial<AgingFields>) => edit({ ...inputs, aging: { ...inputs.aging, ...change } })}
          switchError={errorAt("aging")}
          error={(field) =>
            errorAt(`aging.${field}`) ?? (place?.kind === "aging" && place.field === field ? refused : null)
          }
        />
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={saving}>
        <FormDrawerCancel />
        <Button id={REVIEW_BUTTON_ID} type="submit" disabled={blocked !== null || frozen || (!edited && sent === null)}>
          {t("zones.transfers.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// What takes the focus for the first error of the checks: "rule-0.networks", "aging" or "aging.noRefresh".
function errorFocus(key: string): string {
  if (key === "aging") return `${AGING_ID}-error`
  const at = key.lastIndexOf(".")
  const [owner, field] = [key.slice(0, at), key.slice(at + 1)]
  if (owner === "aging") return agingFieldId(field === "refresh" ? "refresh" : "noRefresh")
  return ruleFocus(owner, field as RuleField)
}

// What takes the focus for the words of the server at a place.
function placeFocus(place: UpdatesPlace): string {
  switch (place.kind) {
    case "rule":
      return ruleFocus(place.id, place.field)
    case "aging":
      return agingFieldId(place.field)
    case "above":
      return PROBLEM_ID
  }
}
