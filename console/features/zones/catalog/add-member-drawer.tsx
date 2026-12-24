import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { type WriteNotice, type WriteRefusal, WriteReview } from "@/components/forms/write-review"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Skeleton } from "@/components/ui/skeleton"
import { Textarea } from "@/components/ui/textarea"
import type { Problem } from "@/lib/api/problem"
import type { MemberChange, ZoneRow } from "@/lib/api/zones"
import { problemText } from "@/lib/feedback/problem-message"
import { type Phrase, textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import {
  freeZones,
  groupsOf,
  joinBody,
  type MemberPlace,
  type MemberStep,
  type OtherCatalogs,
} from "@/features/zones/catalog/catalog"
import { hasWords } from "@/features/zones/unknown-outcome"
import { useDraftTag } from "@/features/zones/use-draft-tag"

const PROBLEM_ID = "add-member-problem"

type AddMemberDrawerProps = {
  open: boolean
  onClose: () => void
  catalog: ZoneRow
  // The rows of the list, and the state of the reads of the other catalog
  // zones, which say which zones are free.
  list: readonly ZoneRow[] | undefined
  others: OtherCatalogs
  onRetry: () => void
  retrying: boolean
  // The tag of the read of the catalog.
  tag: string | undefined
  saving: boolean
  // The save of the zone that the review shows, with its body and the tag of
  // the read that the choice stands on.
  onSave: (zone: ZoneRow, body: MemberChange, tag: string | undefined) => Promise<MemberStep | null>
}

// "Add a member to catalog.invalid": the form drawer of a new member, then
// its review in the same drawer. The form lives inside the drawer, so each
// open starts empty.
export function AddMemberDrawer({ open, onClose, catalog, ...rest }: AddMemberDrawerProps) {
  const { t } = useTranslation()
  const name = withoutFinalDot(catalog.name)
  const [reviewing, setReviewing] = useState(false)
  return (
    <FormDrawer
      open={open}
      title={reviewing ? t("settings.reviewTitle") : t("zones.catalog.addTitle", { name })}
      onClose={onClose}
    >
      <AddMemberForm
        open={open}
        onClose={onClose}
        catalog={catalog}
        catalogName={name}
        onReview={setReviewing}
        {...rest}
      />
    </FormDrawer>
  )
}

type FormProps = AddMemberDrawerProps & { catalogName: string; onReview: (review: boolean) => void }

// What the drawer shows after a save: a refusal at its place, the words of
// the server on the review, or the line of a stale read or of an unknown
// outcome there.
type Shown =
  | { kind: "none" }
  | { kind: "form"; text: Problem | Phrase; place: MemberPlace }
  | { kind: "review"; problem: Problem }
  | { kind: "moved" }
  | { kind: "unknown"; problem: Problem }

function AddMemberForm(props: FormProps) {
  const { open, onClose, catalog, catalogName, list, others, onRetry, retrying, tag, saving } = props
  const { onSave, onReview } = props
  const { t } = useTranslation()
  const ids = { zone: useId(), groups: useId() }
  const [zone, setZone] = useState("")
  const [groups, setGroups] = useState("")
  const [view, setView] = useState<"form" | "review">("form")
  // The row of the last "Review and save", which the review keeps while the
  // reads of the free zones are not ready.
  const [reviewed, setReviewed] = useState<ZoneRow | undefined>(undefined)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  const [missing, setMissing] = useState(false)
  // The element that takes the focus after a step, and a count that moves
  // it again when the same element comes twice.
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  // A pick stands on the read of the catalog that the page had then, until a
  // 409 names another change.
  const draft = useDraftTag({ read: catalog, tag, clashes: () => zone !== "" })
  const free = others.kind === "ready" && list !== undefined ? freeZones(list, catalog) : []
  const chosenRow = free.find((row) => row.id === zone)
  const edited = zone !== "" || groups.trim() !== ""
  // With no zone to pick, the line of no free zone takes the focus alone.
  const unpicked = missing && chosenRow === undefined && others.kind === "ready" && free.length > 0
  // A zone that left the free zones during the review takes the drawer back
  // to the form, with the focus on the field. The next pick then needs its
  // own review. A save with an unknown outcome keeps the review, because the
  // zone also leaves where that save landed. Only ready
  // reads tell that: while a read of another catalog zone has no answer yet,
  // or failed, the review stays on the zone that the user picked, and "Add
  // member" waits for the reads.
  const ready = others.kind === "ready" && list !== undefined
  const unknown = shown.kind === "unknown"
  if (view === "review" && ready && chosenRow === undefined && !unknown && !saving) {
    setView("form")
    setZone("")
    setShown({ kind: "none" })
    focusOn(ids.zone)
  }
  const reviewRow = chosenRow ?? (ready && !unknown && !saving ? undefined : reviewed)
  const reviewing = view === "review" && reviewRow !== undefined
  useEffect(() => onReview(reviewing), [reviewing, onReview])

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (chosenRow === undefined) {
      setMissing(true)
      return focusOn(ids.zone)
    }
    setReviewed(chosenRow)
    setShown({ kind: "none" })
    setView("review")
  }

  async function save(row: ZoneRow) {
    const step = await onSave(row, joinBody(catalog.id, groups), draft.tag)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "form":
        setShown({ kind: "form", text: step.text, place: step.place })
        setView("form")
        return focusOn(step.place === "groups" ? ids.groups : PROBLEM_ID)
      case "moved":
        draft.onConflict(step.revision)
        return setShown({ kind: "moved" })
      case "review":
        return setShown({ kind: "review", problem: step.problem })
      case "unknown":
        return setShown({ kind: "unknown", problem: step.problem })
      case "aborted":
        return
    }
  }

  if (reviewing) {
    const reviewName = withoutFinalDot(reviewRow.name)
    const values = groupsOf(groups)
    const blocked: Phrase | null = ready
      ? null
      : others.kind === "failed"
        ? { key: "zones.catalog.reviewFailed", values: { name: reviewName } }
        : { key: "zones.catalog.reviewLoading", values: {} }
    const refusal: WriteRefusal | null =
      shown.kind === "review" || (shown.kind === "unknown" && hasWords(shown.problem))
        ? { problem: shown.problem, field: false, phrase: null }
        : null
    const notice: WriteNotice | null =
      shown.kind === "moved"
        ? { phrase: { key: "zones.catalog.moved", values: {} } }
        : shown.kind === "unknown"
          ? { phrase: { key: "zones.catalog.unknown", values: {} }, first: true }
          : null
    return (
      <WriteReview
        from={{ kind: "form", open, onBack: () => setView("form") }}
        line={{ key: "zones.catalog.joinLine", values: { name: reviewName, catalog: catalogName } }}
        facts={[
          { label: { key: "zones.catalog.zone", values: {} }, value: reviewName, mono: true },
          { label: { key: "zones.catalog.catalog", values: {} }, value: catalogName, mono: true },
          {
            label: { key: "zones.catalog.groups", values: {} },
            value: values.length === 0 ? "–" : values.join(", "),
            mono: values.length > 0,
          },
        ]}
        notes={[{ key: "zones.catalog.joinNote", values: { name: reviewName } }]}
        action="zones.catalog.add"
        sending={saving}
        blocked={blocked}
        refusal={refusal}
        notice={notice}
        onSend={() => void save(reviewRow)}
      />
    )
  }

  const refusal = shown.kind === "form" ? shown : null
  const refusalText = (text: Problem | Phrase) => ("key" in text ? textOf(text, t) : problemText(text, t))
  return (
    <form onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {refusal?.place === "above" ? (
          "key" in refusal.text ? (
            <p id={PROBLEM_ID} tabIndex={-1} role="alert" className="text-crimson text-sm outline-none">
              {textOf(refusal.text, t)}
            </p>
          ) : (
            <ProblemLines problem={refusal.text} id={PROBLEM_ID} />
          )
        ) : null}
        <Field data-invalid={unpicked ? true : undefined}>
          <FieldLabel htmlFor={ids.zone}>{t("zones.catalog.zone")}</FieldLabel>
          <ZoneField
            id={ids.zone}
            others={others}
            listed={list !== undefined}
            choices={free}
            value={zone}
            invalid={unpicked}
            onChange={(next) => {
              setZone(next)
              setMissing(false)
              if (refusal !== null) setShown({ kind: "none" })
            }}
            onRetry={onRetry}
            retrying={retrying}
          />
          {unpicked ? <FieldError id={`${ids.zone}-error`}>{t("zones.catalog.pickZone")}</FieldError> : null}
        </Field>
        <Field data-invalid={refusal?.place === "groups" ? true : undefined}>
          <FieldLabel htmlFor={ids.groups}>{t("zones.catalog.groups")}</FieldLabel>
          <Textarea
            id={ids.groups}
            value={groups}
            onChange={(event) => {
              setGroups(event.target.value)
              if (refusal?.place === "groups") setShown({ kind: "none" })
            }}
            rows={3}
            spellCheck={false}
            autoComplete="off"
            className="font-mono"
            aria-invalid={refusal?.place === "groups" ? true : undefined}
            aria-describedby={[
              `${ids.groups}-help`,
              ...(refusal?.place === "groups" ? [`${ids.groups}-error`] : []),
            ].join(" ")}
          />
          <FieldDescription id={`${ids.groups}-help`}>{t("zones.catalog.groupsHelp")}</FieldDescription>
          {refusal?.place === "groups" ? (
            <FieldError id={`${ids.groups}-error`}>{refusalText(refusal.text)}</FieldError>
          ) : null}
        </Field>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={saving}>
        <FormDrawerCancel />
        <Button type="submit">{t("settings.review")}</Button>
      </FormDrawerFooter>
    </form>
  )
}

type ZoneFieldProps = {
  id: string
  others: OtherCatalogs
  listed: boolean
  choices: readonly ZoneRow[]
  value: string
  invalid: boolean
  onChange: (zone: string) => void
  onRetry: () => void
  retrying: boolean
}

// The field Zone: gray rows while the reads run, the problem of a read that
// failed with "Try again", the line of no free zone, or the box of the free
// zones by name. It waits for the reads of the other catalog zones, as the
// rows of the panel do.
function ZoneField({ id, others, listed, choices, value, invalid, onChange, onRetry, retrying }: ZoneFieldProps) {
  const { t } = useTranslation()
  if (others.kind === "failed") {
    return (
      <div className="flex flex-col items-start gap-2">
        <ProblemLines problem={others.problem} />
        <Button type="button" variant="outline" size="sm" disabled={retrying} onClick={onRetry}>
          {t("feedback.tryAgain")}
        </Button>
      </div>
    )
  }
  if (others.kind === "loading" || !listed) {
    return (
      <div role="status" aria-live="polite" className="w-full">
        <span className="sr-only">{t("feedback.loading")}</span>
        <Skeleton className="h-9" />
      </div>
    )
  }
  if (choices.length === 0) {
    return (
      <p id={id} tabIndex={-1} className="text-muted-foreground text-sm outline-none">
        {t("zones.catalog.noFree")}
      </p>
    )
  }
  return (
    <ChoiceBox
      id={id}
      className="w-full"
      value={value}
      placeholder={t("zones.catalog.pickZone")}
      choices={choices.map((row) => ({ value: row.id, label: withoutFinalDot(row.name), mono: true }))}
      onValueChange={onChange}
      aria-invalid={invalid || undefined}
      aria-describedby={invalid ? `${id}-error` : undefined}
    />
  )
}
