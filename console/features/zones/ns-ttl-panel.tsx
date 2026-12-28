import { useQuery } from "@tanstack/react-query"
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
import { useCan } from "@/hooks/use-can"
import { useZoneRights } from "@/hooks/use-zone-rights"
import type { Problem } from "@/lib/api/problem"
import { settingsQuery } from "@/lib/api/settings"
import type { ZoneRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import {
  DEFAULTS_HELP,
  DEFAULTS_LABELS,
  type DefaultsBody,
  defaultsClash,
  defaultsEdited,
  defaultsErrors,
  type DefaultsInputs,
  defaultsInputs,
  type DefaultsKey,
  defaultsKeys,
  type DefaultsLimits,
  defaultsLimits,
  type DefaultsRead,
  defaultsRebase,
  defaultsReview,
  defaultsSaveBody,
  defaultsValue,
  inForceLine,
  type NsTtlStep,
  nsTtlStep,
  schemeMoves,
  setOf,
  type TtlKey,
  type TtlLimits,
} from "@/features/zones/ns-ttl"
import { SchemeChoice } from "@/features/zones/scheme-choice"
import { transfersEdit } from "@/features/zones/transfers/transfers"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useDraftTag } from "@/features/zones/use-draft-tag"
import { useThawFocus } from "@/features/zones/use-thaw-focus"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"

const PROBLEM_ID = "zone-defaults-problem"
const MOVED_ID = "zone-defaults-moved"
const UNKNOWN_ID = "zone-defaults-unknown"
const REVIEW_ID = "zone-defaults-review"
const REVIEW_BUTTON_ID = "zone-defaults-review-button"
const SERIAL_ERROR_ID = "zone-defaults-serial-error"
const inputId = (key: TtlKey) => `zone-defaults-${key}`

// The panel "Zone defaults" of a primary zone: the lifetime of a new record,
// the lifetime of a new NS set, and how the serial moves, each as its key of
// zone.toml or "Not set", with the value in force under it. Another kind of
// zone has no panel. The ranges of the fields come from the OpenAPI document,
// so the panel waits for it. An account that can change the settings gets "Edit", as in
// the panel "Transfers and NOTIFY", and a writer of a frozen zone the line
// "Thaw the zone first."
export function NsTtlPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  const api = useApi()
  if (api.kind === "error") return null
  if (api.kind === "loading") return <Loading rows={1} className="h-10" />
  const keys = defaultsKeys(zone)
  if (keys.length === 0) return null
  return <Panel zone={zone} keys={keys} tag={tag} limits={defaultsLimits(api.spec)} />
}

type PanelProps = {
  zone: ZoneRow
  keys: readonly DefaultsKey[]
  tag: string | undefined
  limits: DefaultsLimits
}

function Panel({ zone, keys, tag, limits }: PanelProps) {
  const { t } = useTranslation()
  const edit = transfersEdit(zone, useZoneRights(zone.name))
  const seesDns = useCan("resolver", "view")
  const [open, setOpen] = useState(false)
  const name = withoutFinalDot(zone.name)
  const save = useZoneSettingsSave<DefaultsBody, NsTtlStep>({ id: zone.id, name, open, step: nsTtlStep })
  const { thaw, editButton, focusThaw, finalFocus } = useThawFocus(edit)
  return (
    <PanelSection
      title={<CodeTip info={t("zones.defaults.titleInfo")}>{t("zones.defaults.title")}</CodeTip>}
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
        {keys.map((key) => (
          <Row key={key} read={zone} setting={key} />
        ))}
      </dl>
      {seesDns && keys.some((key) => setOf(zone, key) === null) ? (
        <NavLink to="/settings/dns/" search={{ tab: "zones" }} className="self-start underline underline-offset-4">
          {t("zones.transfers.dnsSettings")}
        </NavLink>
      ) : null}
      {/* The drawer stays while a read freezes the zone, so a save then gets
          the answer of the server. */}
      {edit !== "none" ? (
        <FormDrawer
          open={open}
          title={t("zones.defaults.titleOf", { name })}
          onClose={() => setOpen(false)}
          onClosed={() => {
            if (edit === "thawFirst") focusThaw()
          }}
          finalFocus={finalFocus}
        >
          <DefaultsForm
            onClose={() => setOpen(false)}
            read={zone}
            keys={keys}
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

// One setting: its label with its help, its value, and the value in force.
function Row({ read, setting }: { read: DefaultsRead; setting: DefaultsKey }) {
  const { t } = useTranslation()
  const inForce = inForceLine(read, setting)
  return (
    <>
      <dt className="text-muted-foreground">
        <CodeTip info={t(DEFAULTS_HELP[setting])} className="text-left">
          {t(DEFAULTS_LABELS[setting])}
        </CodeTip>
      </dt>
      <dd className="flex min-w-0 flex-col items-start gap-1">
        <span className="tabular-nums">{textOf(defaultsValue(setOf(read, setting)), t)}</span>
        {inForce === null ? null : <span className="text-muted-foreground tabular-nums">{textOf(inForce, t)}</span>}
      </dd>
    </>
  )
}

// What the drawer shows after a save, as in the drawer of the transfers.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; field: DefaultsKey | null }
  | { kind: "unknown"; body: DefaultsBody; problem: Problem }

type FormProps = {
  onClose: () => void
  // The latest read of the zone. After a 409 the changed inputs stay over it.
  read: DefaultsRead
  // The settings that the read carries.
  keys: readonly DefaultsKey[]
  tag: string | undefined
  limits: DefaultsLimits
  saving: boolean
  onSave: (body: DefaultsBody, tag: string | undefined) => Promise<NsTtlStep | null>
}

// The form of the defaults, then its review in the same drawer. The
// form lives inside the drawer, so each open starts from the read.
function DefaultsForm({ onClose, read, keys, tag, limits, saving, onSave }: FormProps) {
  const { t } = useTranslation()
  const [inputs, setInputs] = useState(() => defaultsInputs(read))
  // The tag that the save sends, before the inputs move onto a new read.
  const clashes = (before: DefaultsRead, now: DefaultsRead) => defaultsClash(before, now, inputs)
  const draft = useDraftTag({ read, tag, clashes })
  // The read that the inputs stand on. A new read moves each field that the
  // user did not change onto it (defaultsRebase).
  const [opened, setOpened] = useState(read)
  if (opened !== read) {
    setOpened(read)
    setInputs(defaultsRebase(opened, read, inputs))
  }
  const [view, setView] = useState<"form" | "review">("form")
  // After the first "Review", the check follows each change of the inputs.
  const [checked, setChecked] = useState(false)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  const errors = checked ? defaultsErrors(inputs, limits) : {}
  const edited = defaultsEdited(read, inputs)
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = defaultsSaveBody(read, inputs, sent)
  const changes = defaultsReview(read, body)
  // The read of a zone with a scheme of its own does not say the one of the DNS settings, so the form
  // reads it where the zone goes back to it. The DNS page shares the query.
  const seesDns = useCan("resolver", "view")
  const dns = useQuery({ ...settingsQuery("server"), enabled: seesDns && body.serial === null })
  const moves = schemeMoves(read, body, dns.data?.settings.zones?.serial)
  // The words of the server under the field go with the next edit, and so
  // does the line of an unknown outcome, which holds for the body sent.
  function edit(next: Partial<DefaultsInputs>) {
    setInputs((current) => ({ ...current, ...next }))
    if ((shown.kind === "refused" && shown.field !== null) || shown.kind === "unknown") setShown({ kind: "none" })
  }

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setChecked(true)
    const found = defaultsErrors(inputs, limits)
    const first = (["default_ttl", "ns_ttl"] as const).find((key) => found[key] !== undefined)
    if (first !== undefined) return focusOn(inputId(first))
    setView("review")
    focusOn(REVIEW_ID)
  }

  async function save() {
    const step = await onSave(body, draft.tag)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "moved":
        draft.onConflict(step.revision)
        setShown({ kind: "moved", revision: step.revision })
        setView("form")
        return focusOn(MOVED_ID)
      case "form":
        setShown({ kind: "refused", problem: step.problem, field: step.field ?? null })
        setView("form")
        return focusOn(fieldFocus(step.field ?? null))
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
          {changes.length > 0 ? (
            <ul id={REVIEW_ID} tabIndex={-1} className="divide-y rounded-lg border text-sm outline-none">
              {changes.map((change) => (
                <li key={change.key} className="flex flex-col gap-2 px-3 py-2">
                  <h3 className="font-semibold">{t(DEFAULTS_LABELS[change.key])}</h3>
                  <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[7rem_1fr]">
                    <dt className="text-muted-foreground">{t("settings.reviewOld")}</dt>
                    <dd className="tabular-nums">{textOf(change.old, t)}</dd>
                    <dt className="text-muted-foreground">{t("settings.reviewNew")}</dt>
                    <dd className="tabular-nums">{textOf(change.new, t)}</dd>
                  </dl>
                  {change.key === "serial" && moves ? (
                    <p className="text-ochre">{t("zones.defaults.schemeMoves")}</p>
                  ) : null}
                </li>
              ))}
            </ul>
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
            disabled={saving || (changes.length === 0 && sent === null)}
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
  const refusedAt = (key: DefaultsKey) => (refusal?.field === key ? problemText(refusal.problem, t) : null)
  return (
    <form key={view} onSubmit={onReview} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {refusal !== null && refusal.field === null ? <ProblemLines problem={refusal.problem} id={PROBLEM_ID} /> : null}
        {movedLine}
        {keys.map((key) => {
          if (key === "serial") {
            return (
              <SchemeChoice
                key={key}
                value={inputs.serial}
                onChange={(serial) => edit({ serial })}
                error={refusedAt(key)}
                errorId={SERIAL_ERROR_ID}
              />
            )
          }
          const error = errors[key]
          return (
            <TtlField
              key={key}
              setting={key}
              read={read}
              limits={limits[key]}
              value={inputs[key]}
              onChange={(text) => edit({ [key]: text })}
              onInherit={() => {
                edit({ [key]: "" })
                focusOn(inputId(key))
              }}
              error={error ? textOf(error, t) : refusedAt(key)}
            />
          )
        })}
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

// What takes the focus for a refusal: the field of its setting, or the words of
// the server above the fields.
function fieldFocus(field: DefaultsKey | null): string {
  if (field === null) return PROBLEM_ID
  return field === "serial" ? SERIAL_ERROR_ID : inputId(field)
}

type TtlFieldProps = {
  setting: TtlKey
  read: DefaultsRead
  limits: TtlLimits
  value: string
  onChange: (text: string) => void
  // "Use the inherited value" empties the field.
  onInherit: () => void
  error: string | null
}

// The field of one lifetime in seconds, with the lifetime in force under it.
function TtlField({ setting, read, limits, value, onChange, onInherit, error }: TtlFieldProps) {
  const { t } = useTranslation()
  const id = inputId(setting)
  const inForce = inForceLine(read, setting)
  const empty = value.trim() === ""
  const { least, most } = limits
  const describedBy = [`${id}-in-force`, `${id}-help`, error ? `${id}-error` : ""].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel id={`${id}-label`} htmlFor={id}>
        {t(DEFAULTS_LABELS[setting])}
      </FieldLabel>
      <Input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        inputMode="numeric"
        autoComplete="off"
        spellCheck={false}
        placeholder={empty ? t("settings.notSet") : undefined}
        className="max-w-48 tabular-nums"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
      />
      <p id={`${id}-in-force`} className="text-muted-foreground text-sm tabular-nums">
        {inForce === null ? null : textOf(inForce, t)}
      </p>
      {empty && setOf(read, setting) !== null ? (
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
            aria-describedby={`${id}-label`}
            onClick={onInherit}
          >
            {t("zones.nsTtl.useInherited")}
          </Button>
        </div>
      ) : null}
      <div id={`${id}-help`} className="flex flex-col gap-0.5">
        <FieldDescription>{t(DEFAULTS_HELP[setting])}</FieldDescription>
        {least !== undefined && most !== undefined ? (
          <FieldDescription>
            {t("settings.limits.rangeUnit", { least, most, unit: t("settings.unit.seconds") })}
          </FieldDescription>
        ) : null}
      </div>
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
