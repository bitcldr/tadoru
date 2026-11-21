import { type FormEvent, useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { Loading, PanelSection, ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useApi } from "@/contexts/api"
import { useSession } from "@/contexts/session"
import type { Problem } from "@/lib/api/problem"
import type { NsTtlRow, ZoneRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import {
  inForceLine,
  type NsTtlBody,
  nsTtlEdited,
  nsTtlError,
  nsTtlInput,
  type NsTtlLimits,
  nsTtlLimits,
  nsTtlRebase,
  nsTtlReview,
  nsTtlRow,
  nsTtlSaveBody,
  type NsTtlStep,
  nsTtlStep,
  nsTtlValue,
} from "@/features/zones/ns-ttl"
import { transfersEdit } from "@/features/zones/transfers"
import { useThawFocus } from "@/features/zones/use-thaw-focus"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"

const INPUT_ID = "ns-ttl-input"
const PROBLEM_ID = "ns-ttl-problem"
const MOVED_ID = "ns-ttl-moved"
const UNKNOWN_ID = "ns-ttl-unknown"
const REVIEW_ID = "ns-ttl-review"
const REVIEW_BUTTON_ID = "ns-ttl-review-button"

// The panel "NS records" of a primary zone: the lifetime of a new NS set of
// the zone, as `ns_ttl` of its zone.toml or "Not set", with the value in
// force under it. A stub has no panel. The range of the field comes from the
// OpenAPI document, so the panel waits for it. An `operator` or an `admin` gets "Edit",
// as in the panel "Transfers and NOTIFY", and a writer of a frozen zone the
// line "Thaw the zone first." The design is in docs/06-serve/01-zones.md,
// under "The NS records of a zone".
export function NsTtlPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  const api = useApi()
  if (api.kind === "error") return null
  if (api.kind === "loading") return <Loading rows={1} className="h-10" />
  const row = nsTtlRow(zone)
  if (row === null) return null
  return <Panel zone={zone} row={row} tag={tag} limits={nsTtlLimits(api.spec)} />
}

type PanelProps = { zone: ZoneRow; row: NsTtlRow; tag: string | undefined; limits: NsTtlLimits }

function Panel({ zone, row, tag, limits }: PanelProps) {
  const { t } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const edit = transfersEdit(zone, role)
  const [open, setOpen] = useState(false)
  const name = withoutFinalDot(zone.name)
  const save = useZoneSettingsSave<NsTtlBody, NsTtlStep>({ id: zone.id, name, tag, step: nsTtlStep })
  const { thaw, editButton, focusThaw, finalFocus } = useThawFocus(edit)
  return (
    <PanelSection
      title={<CodeTip info={t("zones.nsTtl.titleInfo")}>{t("zones.nsTtl.title")}</CodeTip>}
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
          <CodeTip info={t("zones.nsTtl.help")} className="text-left">
            {t("zones.nsTtl.label")}
          </CodeTip>
        </dt>
        <dd className="flex min-w-0 flex-col items-start gap-1">
          <span className="tabular-nums">{textOf(nsTtlValue(row.set), t)}</span>
          <span className="text-muted-foreground tabular-nums">{textOf(inForceLine(row), t)}</span>
          {row.set === null ? (
            <NavLink to="/settings/dns/" search={{ tab: "zones" }} className="underline underline-offset-4">
              {t("zones.transfers.dnsSettings")}
            </NavLink>
          ) : null}
        </dd>
      </dl>
      {/* The drawer stays while a read freezes the zone, so a save then gets
          the answer of the server. */}
      {edit !== "none" ? (
        <FormDrawer
          open={open}
          title={t("zones.nsTtl.titleOf", { name })}
          onClose={() => setOpen(false)}
          onClosed={() => {
            if (edit === "thawFirst") focusThaw()
          }}
          finalFocus={finalFocus}
        >
          <NsTtlForm
            onClose={() => setOpen(false)}
            read={row}
            tag={tag}
            limits={limits}
            saving={save.saving}
            onSave={save.save}
          />
        </FormDrawer>
      ) : null}
    </PanelSection>
  )
}

// What the drawer shows after a save, as in the drawer of the transfers.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; onField: boolean }
  | { kind: "unknown"; body: NsTtlBody }

type FormProps = {
  onClose: () => void
  // The latest read of the zone. After a 409 the text stays over it.
  read: NsTtlRow
  tag: string | undefined
  limits: NsTtlLimits
  saving: boolean
  onSave: (body: NsTtlBody) => Promise<NsTtlStep | null>
}

// The form of the lifetime, then its review in the same drawer (ADR-049,
// ADR-051). The form lives inside the drawer, so each open starts from the
// read.
function NsTtlForm({ onClose, read, tag, limits, saving, onSave }: FormProps) {
  const { t } = useTranslation()
  const [input, setInput] = useState(() => nsTtlInput(read.set))
  // The read that the text stands on. A new read moves a field that the
  // user did not change onto it (nsTtlRebase).
  const [opened, setOpened] = useState(read)
  if (opened !== read) {
    setOpened(read)
    setInput(nsTtlRebase(opened, read, input))
  }
  const [view, setView] = useState<"form" | "review">("form")
  // After the first "Review", the check follows each change of the text.
  const [checked, setChecked] = useState(false)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  const error = checked ? nsTtlError(input, limits) : null
  const edited = nsTtlEdited(read, input)
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = nsTtlSaveBody(read, input, sent)
  const change = nsTtlReview(read, body)
  // The words of the server under the field go with the next edit, and so
  // does the line of an unknown outcome, which holds for the body sent.
  function edit(next: string) {
    setInput(next)
    if ((shown.kind === "refused" && shown.onField) || shown.kind === "unknown") setShown({ kind: "none" })
  }

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setChecked(true)
    if (nsTtlError(input, limits) !== null) return focusOn(INPUT_ID)
    setView("review")
    focusOn(REVIEW_ID)
  }

  async function save() {
    const step = await onSave(body)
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
        return focusOn(step.onField ? INPUT_ID : PROBLEM_ID)
      case "unknown":
        setShown({ kind: "unknown", body })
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

  // Each view has its own key, so a change of view mounts a new footer
  // (ADR-052).
  if (view === "review") {
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {movedLine}
          {shown.kind === "unknown" ? (
            <p id={UNKNOWN_ID} tabIndex={-1} role="alert" className="text-crimson text-sm outline-none">
              {t("zones.edit.unknown")}
            </p>
          ) : null}
          {change !== null ? (
            <div
              id={REVIEW_ID}
              tabIndex={-1}
              className="flex flex-col gap-2 rounded-lg border px-3 py-2 text-sm outline-none"
            >
              <h3 className="font-semibold">{t("zones.nsTtl.label")}</h3>
              <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[7rem_1fr]">
                <dt className="text-muted-foreground">{t("settings.reviewOld")}</dt>
                <dd className="tabular-nums">{textOf(nsTtlValue(change.old), t)}</dd>
                <dt className="text-muted-foreground">{t("settings.reviewNew")}</dt>
                <dd className="tabular-nums">{textOf(nsTtlValue(change.new), t)}</dd>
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
  const fieldError = error ? textOf(error, t) : refusal?.onField ? problemText(refusal.problem, t) : null
  const empty = input.trim() === ""
  const { least, most } = limits
  const describedBy = ["ns-ttl-in-force", "ns-ttl-help", fieldError ? "ns-ttl-error" : ""].filter(Boolean).join(" ")
  return (
    <form key={view} onSubmit={onReview} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {refusal !== null && !refusal.onField ? <ProblemLines problem={refusal.problem} id={PROBLEM_ID} /> : null}
        {movedLine}
        <Field data-invalid={fieldError ? true : undefined}>
          <FieldLabel htmlFor={INPUT_ID}>{t("zones.nsTtl.label")}</FieldLabel>
          <Input
            id={INPUT_ID}
            value={input}
            onChange={(event) => edit(event.target.value)}
            inputMode="numeric"
            autoComplete="off"
            spellCheck={false}
            placeholder={empty ? t("settings.notSet") : undefined}
            className="max-w-48 tabular-nums"
            aria-invalid={fieldError ? true : undefined}
            aria-describedby={describedBy}
          />
          <p id="ns-ttl-in-force" className="text-muted-foreground text-sm tabular-nums">
            {textOf(inForceLine(read), t)}
          </p>
          {empty && read.set !== null ? (
            <p className="text-muted-foreground text-sm">{t("zones.nsTtl.goesToInherited")}</p>
          ) : null}
          {!empty ? (
            // A child of a field takes its whole width, so the link sits in a
            // box of its own and stays at the start of the line.
            <div>
              <Button
                type="button"
                variant="link"
                size="sm"
                className="text-muted-foreground h-auto p-0"
                onClick={() => {
                  edit("")
                  focusOn(INPUT_ID)
                }}
              >
                {t("zones.nsTtl.useInherited")}
              </Button>
            </div>
          ) : null}
          <div id="ns-ttl-help" className="flex flex-col gap-0.5">
            <FieldDescription>{t("zones.nsTtl.help")}</FieldDescription>
            {least !== undefined && most !== undefined ? (
              <FieldDescription>
                {t("settings.limits.rangeUnit", { least, most, unit: t("settings.unit.seconds") })}
              </FieldDescription>
            ) : null}
          </div>
          {fieldError ? <FieldError id="ns-ttl-error">{fieldError}</FieldError> : null}
        </Field>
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
