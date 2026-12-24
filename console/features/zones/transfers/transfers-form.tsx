import { RiAddLine } from "@remixicon/react"
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { CheckWarnings } from "@/components/forms/check-warnings"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { RuleWords } from "@/components/forms/rule-words"
import { SwitchField } from "@/components/forms/switch-field"
import { Button } from "@/components/ui/button"
import { FieldError, FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { Problem } from "@/lib/api/problem"
import type { ReplicationRow } from "@/lib/api/zones"
import { revisionOf } from "@/lib/drafts/draft"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { ListField } from "@/features/zones/list-field"
import { ListDiffRows } from "@/features/zones/list-diff-rows"
import { UnknownLines } from "@/features/zones/unknown-lines"
import { useDraftTag } from "@/features/zones/use-draft-tag"
import { useZoneCheck } from "@/features/zones/use-zone-check"
import type { ZoneRequests } from "@/features/zones/use-zone-settings-save"
import { ZoneCheckLines } from "@/features/zones/zone-check-lines"
import {
  CHOICE_WORDS,
  type Choice,
  EMPTY_RULE,
  ROW_LABELS,
  rowOfPlace,
  type RuleInput,
  type TransfersBody,
  transfersClash,
  type TransfersEntry,
  transfersEdited,
  transfersErrors,
  type TransfersInputs,
  transfersInputs,
  type TransfersLimits,
  type TransfersLine,
  type TransfersPlace,
  transfersPlace,
  transfersRebase,
  transfersReview,
  transfersSaveBody,
  type TransfersRow,
  type TransfersStep,
} from "@/features/zones/transfers/transfers"

const PROBLEM_ID = "transfers-problem"
const MOVED_ID = "transfers-moved"
const UNKNOWN_ID = "transfers-unknown"
const REVIEW_ID = "transfers-review"
const REVIEW_BUTTON_ID = "transfers-review-button"
const RULES_ERROR_ID = "transfers-rules-error"
const SERVERS_ID = "transfers-servers"
const ruleId = (index: number) => `transfers-rule-${index}`
const keysId = (index: number) => `transfers-rule-${index}-keys`
const pinsId = (index: number) => `transfers-rule-${index}-pins`
const encryptedId = (index: number) => `transfers-rule-${index}-encrypted`

type TransfersDrawerProps = {
  open: boolean
  onClose: () => void
  // The drawer has slid out.
  onClosed: () => void
  // Where the focus goes as the drawer closes (FormDrawer).
  finalFocus: () => HTMLElement | boolean | null
  // The name of the zone without its final dot.
  name: string
  // The rows of the panel that the drawer edits.
  rows: readonly TransfersRow[]
  // The latest read of the zone. After a 409 the inputs stay over it.
  replication: ReplicationRow
  tag: string | undefined
  limits: TransfersLimits
  saving: boolean
  // The id of the zone, its primaries where it has some, and the key of the
  // dry run of the review (useZoneCheck).
  id: string
  primaries: readonly string[]
  requests: ZoneRequests
  onSave: (body: TransfersBody, tag: string | undefined) => Promise<TransfersStep | null>
}

// "Transfers and NOTIFY of home.arpa": the form drawer of the settings of
// zone.toml that the panel shows, then its review in the same drawer.
// The form lives inside the drawer, so each open starts from the read.
export function TransfersDrawer({ open, onClose, onClosed, finalFocus, name, ...rest }: TransfersDrawerProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer
      open={open}
      title={t("zones.transfers.titleOf", { name })}
      onClose={onClose}
      onClosed={onClosed}
      finalFocus={finalFocus}
    >
      <TransfersForm open={open} onClose={onClose} {...rest} />
    </FormDrawer>
  )
}

// What the drawer shows after a save: the line of a 409, the words of the
// server at their place, or the line of an unknown outcome, with the body
// that went, so "Save changes" sends it again.
type Shown =
  | { kind: "none" }
  | { kind: "moved"; revision: number | null }
  | { kind: "refused"; problem: Problem; place: TransfersPlace }
  | { kind: "unknown"; body: TransfersBody; problem: Problem }

type FormProps = Omit<TransfersDrawerProps, "onClosed" | "finalFocus" | "name">

function TransfersForm(props: FormProps) {
  const { open, onClose, rows, replication, tag, limits, saving, id, primaries, requests, onSave } = props
  const { t } = useTranslation()
  const [inputs, setInputs] = useState(() => transfersInputs(replication))
  // The tag that the save sends, before the inputs move onto a new read.
  const clashes = (before: ReplicationRow, now: ReplicationRow) => transfersClash(before, now, inputs)
  const draft = useDraftTag({ read: replication, tag, clashes })
  // The read that the inputs stand on. A new read, such as the read after a
  // 409, moves each setting that the user did not change onto it
  // (transfersRebase).
  const [opened, setOpened] = useState(replication)
  if (opened !== replication) {
    setOpened(replication)
    setInputs(transfersRebase(opened, replication, inputs))
  }
  const [view, setView] = useState<"form" | "review">("form")
  // After the first "Review", the checks follow each change of the inputs.
  const [checked, setChecked] = useState(false)
  const [shown, setShown] = useState<Shown>({ kind: "none" })
  // The element that takes the focus after a step, and a count that moves
  // it again when the same element comes twice.
  const [focus, setFocus] = useState<{ id: string; count: number } | null>(null)
  const focusOn = (id: string) => setFocus((current) => ({ id, count: (current?.count ?? 0) + 1 }))
  useEffect(() => {
    if (focus !== null) document.getElementById(focus.id)?.focus()
  }, [focus])

  const errors = checked ? transfersErrors(inputs, limits) : {}
  const edited = transfersEdited(replication, inputs)
  const changes = transfersReview(rows, replication, inputs)
  const sent = shown.kind === "unknown" ? shown.body : null
  const body = transfersSaveBody(rows, replication, inputs, sent)
  function onMoved(revision: number | null) {
    draft.onConflict(revision)
    setShown({ kind: "moved", revision })
    setView("form")
    focusOn(MOVED_ID)
  }
  // The form stays while the drawer slides out, so a closed drawer asks nothing.
  const active = open && view === "review" && !saving
  const check = useZoneCheck({ id, active, body, tag: draft.tag, requests, primaries, onMoved })
  const refused = check?.kind === "refused" ? check.problem : null
  const refusedPlace = refused === null ? null : shownPlace(transfersPlace(refused), inputs)
  const refusedRow = refusedPlace === null ? null : rowOfPlace(refusedPlace)
  const underRow = changes.some((change) => change.new.row === refusedRow)
  // The words of the server under a field go with the next edit, because the
  // place may no longer hold. So does the line of an unknown outcome, which
  // holds for the body that was sent.
  function edit(next: TransfersInputs) {
    setInputs(next)
    const placed = shown.kind === "refused" && shown.place.kind !== "above"
    if (placed || shown.kind === "unknown") setShown({ kind: "none" })
  }

  function onReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setChecked(true)
    const found = Object.keys(transfersErrors(inputs, limits))
    const first = found[0]
    if (first !== undefined) {
      focusOn(errorFocus(first))
      return
    }
    // The check of the review gives the words of the server for this body.
    if (shown.kind === "refused") setShown({ kind: "none" })
    setView("review")
    focusOn(REVIEW_ID)
  }

  // A refusal of the check goes with the user to its place in the form, as a
  // refusal of the save does.
  function back() {
    setView("form")
    if (refused === null || refusedPlace === null) return focusOn(REVIEW_BUTTON_ID)
    setShown({ kind: "refused", problem: refused, place: refusedPlace })
    focusOn(placeFocus(refusedPlace))
  }

  async function save() {
    const step = await onSave(body, draft.tag)
    if (step === null) return
    switch (step.kind) {
      case "close":
        return onClose()
      case "moved":
        return onMoved(step.revision)
      case "form": {
        const place = shownPlace(step.place, inputs)
        setShown({ kind: "refused", problem: step.problem, place })
        setView("form")
        return focusOn(placeFocus(place))
      }
      case "unknown":
        setShown({ kind: "unknown", body, problem: step.problem })
        return focusOn(UNKNOWN_ID)
      case "aborted":
        return
    }
  }

  // The newest revision that the line can name: that of the 409, or that of
  // the read that came after it.
  const movedRevision = shown.kind === "moved" ? Math.max(shown.revision ?? 0, revisionOf(tag) ?? 0) : 0
  const movedLine =
    movedRevision > 0 ? (
      <p id={MOVED_ID} tabIndex={-1} role="status" className="text-ochre text-sm outline-none">
        {t("zones.transfers.moved", { revision: movedRevision })}
      </p>
    ) : null
  const refusal = shown.kind === "refused" ? shown : null
  const refusedAt = (place: TransfersPlace["kind"], index?: number) =>
    refusal !== null && refusal.place.kind === place && (!("index" in refusal.place) || refusal.place.index === index)
      ? problemText(refusal.problem, t)
      : null

  // Each view has its own key, so a change of view always mounts a new
  // footer, and the Cancel that goes ends the arm.
  if (view === "review") {
    return (
      <div key={view} className="flex min-h-0 flex-1 flex-col">
        <FormDrawerBody className="gap-3">
          {movedLine}
          {shown.kind === "unknown" ? (
            <UnknownLines id={UNKNOWN_ID} words={t("zones.edit.unknown")} problem={shown.problem} />
          ) : null}
          <ZoneCheckLines check={check} count={changes.length} above={underRow ? null : refused} />
          {changes.length > 0 ? (
            <ul id={REVIEW_ID} tabIndex={-1} className="divide-y rounded-lg border text-sm outline-none">
              {changes.map((change) => (
                <li key={change.new.row} className="flex flex-col gap-2 px-3 py-2">
                  <h3 className="font-semibold">{t(ROW_LABELS[change.new.row])}</h3>
                  <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[7rem_1fr]">
                    <dt className="text-muted-foreground">{t("settings.reviewOld")}</dt>
                    <dd className="min-w-0">
                      <Value line={change.old} />
                    </dd>
                    <dt className="text-muted-foreground">{t("settings.reviewNew")}</dt>
                    <dd className="min-w-0">
                      <Value line={change.new} />
                    </dd>
                    {/* The rules of the DNS settings are no list of this zone. */}
                    {change.old.choice !== "dns" && change.new.choice !== "dns" ? (
                      <ListDiffRows
                        old={change.old.entries}
                        next={change.new.entries}
                        draw={(entries) => <Entries entries={entries} />}
                      />
                    ) : null}
                  </dl>
                  {refused !== null && change.new.row === refusedRow ? (
                    <p className="text-crimson text-xs break-words">{problemText(refused, t)}</p>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : null}
          {check?.kind === "accepted" ? <CheckWarnings warnings={check.warnings} /> : null}
        </FormDrawerBody>
        {/* Cancel stays in the review, so a close that it arms shows on it.
            The arm ends when the focus moves to Back, and when
            the view changes. */}
        <FormDrawerFooter edited={edited} sending={saving}>
          <FormDrawerCancel />
          <Button type="button" variant="outline" disabled={saving} onClick={back}>
            {t("feedback.back")}
          </Button>
          <Button
            type="button"
            // After an unknown outcome, the same body goes again, also
            // where the new read already holds it.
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

  const { transfer, notify } = inputs
  return (
    <form key={view} onSubmit={onReview} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-6">
        {refusal?.place.kind === "above" ? <ProblemLines problem={refusal.problem} id={PROBLEM_ID} /> : null}
        {movedLine}
        {rows.includes("transfer") ? (
          <ChoiceSet
            legend="zones.transfers.whoThisZone"
            row="transfer"
            value={transfer.choice}
            onChange={(choice) =>
              edit({
                ...inputs,
                // "Only these rules" starts with one empty rule.
                transfer: {
                  choice,
                  rules: choice === "these" && transfer.rules.length === 0 ? [EMPTY_RULE] : transfer.rules,
                },
              })
            }
          >
            {transfer.choice === "these" ? (
              <Rules
                inputs={inputs}
                onChange={edit}
                most={limits.rules}
                error={(index) => {
                  const found = errors[`rules.${index}`]
                  return found ? textOf(found, t) : refusedAt("rule", index)
                }}
                keysError={(index) => {
                  const found = errors[`rules.${index}.keys`]
                  return found ? textOf(found, t) : refusedAt("keys", index)
                }}
                pinsError={(index) => {
                  const found = errors[`rules.${index}.pins`]
                  return found ? textOf(found, t) : refusedAt("pins", index)
                }}
                listError={errors.rules ? textOf(errors.rules, t) : null}
              />
            ) : null}
          </ChoiceSet>
        ) : null}
        {rows.includes("notify") ? (
          <ChoiceSet
            legend="zones.transfers.notify"
            row="notify"
            value={notify.choice}
            onChange={(choice) => edit({ ...inputs, notify: { ...notify, choice } })}
          >
            {notify.choice === "these" ? (
              <ListField
                id={SERVERS_ID}
                label="zones.transfers.servers"
                help="zones.transfers.serversHelp"
                value={notify.servers}
                onChange={(servers) => edit({ ...inputs, notify: { ...notify, servers } })}
                error={errors.servers ? textOf(errors.servers, t) : refusedAt("servers")}
              />
            ) : null}
          </ChoiceSet>
        ) : null}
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

// The field that takes the focus for the first error of the checks.
function errorFocus(field: string): string {
  const keys = /^rules\.(\d+)\.keys$/.exec(field)
  if (keys) return keysId(Number(keys[1]))
  const pins = /^rules\.(\d+)\.pins$/.exec(field)
  if (pins) return pinsId(Number(pins[1]))
  const rule = /^rules\.(\d+)$/.exec(field)
  if (rule) return ruleId(Number(rule[1]))
  return field === "servers" ? SERVERS_ID : RULES_ERROR_ID
}

// The field that takes the focus for the words of the server at a place.
function placeFocus(place: TransfersPlace): string {
  switch (place.kind) {
    case "rule":
      return ruleId(place.index)
    case "keys":
      return keysId(place.index)
    case "pins":
      return pinsId(place.index)
    case "servers":
      return SERVERS_ID
    case "above":
      return PROBLEM_ID
  }
}

// Where the words of a refusal show. A place that the form does not show,
// such as a rule that is not there, gives the place above the fields.
function shownPlace(place: TransfersPlace, inputs: TransfersInputs): TransfersPlace {
  const { transfer, notify } = inputs
  const ruleShown = (index: number) => transfer.choice === "these" && index < transfer.rules.length
  if ((place.kind === "rule" || place.kind === "keys" || place.kind === "pins") && ruleShown(place.index)) return place
  if (place.kind === "servers" && notify.choice === "these") return place
  return { kind: "above" }
}

// One setting: its legend, its three choices, and the fields of "Only these
// rules" or "Only these servers" under them. Tab reaches the group, and the
// arrow keys move between the choices.
function ChoiceSet({
  legend,
  row,
  value,
  onChange,
  children,
}: {
  legend: string
  row: TransfersLine["row"]
  value: Choice
  onChange: (choice: Choice) => void
  children: ReactNode
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <FieldSet className="gap-3">
      <FieldLegend id={id} variant="label">
        {t(legend)}
      </FieldLegend>
      <RadioGroup
        aria-labelledby={id}
        value={value}
        onValueChange={(next) => onChange(next === "nobody" || next === "these" ? next : "dns")}
        className="gap-2"
      >
        {(["dns", "nobody", "these"] as const).map((choice) => (
          <Label key={choice}>
            <RadioGroupItem value={choice} />
            {t(CHOICE_WORDS[row][choice])}
          </Label>
        ))}
      </RadioGroup>
      {children}
    </FieldSet>
  )
}

// The rules of "Only these rules", each with its Networks, its Keys, its
// pins, its switch "Only over TLS or QUIC" and "Remove rule", and "Add a
// rule" until the limit of the schema. After an add or a removal, the focus
// goes to the Networks of a rule, or to "Add a rule".
function Rules({
  inputs,
  onChange,
  most,
  error,
  keysError,
  pinsError,
  listError,
}: {
  inputs: TransfersInputs
  onChange: (inputs: TransfersInputs) => void
  most: number | undefined
  error: (index: number) => string | null
  keysError: (index: number) => string | null
  pinsError: (index: number) => string | null
  listError: string | null
}) {
  const { t } = useTranslation()
  const { rules } = inputs.transfer
  const addId = useId()
  const focusNext = useRef<string | null>(null)
  useEffect(() => {
    if (focusNext.current === null) return
    document.getElementById(focusNext.current)?.focus()
    focusNext.current = null
  }, [rules.length])
  const withRules = (next: TransfersInputs["transfer"]["rules"]) =>
    onChange({ ...inputs, transfer: { ...inputs.transfer, rules: next } })
  const withRule = (index: number, change: Partial<RuleInput>) =>
    withRules(rules.map((one, at) => (at === index ? { ...one, ...change } : one)))
  return (
    <div className="border-muted flex flex-col gap-4 border-l-2 pl-4">
      {rules.map((rule, index) => {
        const number = index + 1
        const titleId = `${ruleId(index)}-title`
        return (
          <div key={index} role="group" aria-labelledby={titleId} className="flex flex-col gap-2">
            <p id={titleId} className="text-sm font-semibold">
              {t("zones.transfers.rule", { number })}
            </p>
            <ListField
              id={ruleId(index)}
              label="zones.transfers.networks"
              help="zones.transfers.networksHelp"
              value={rule.networks}
              onChange={(networks) => withRule(index, { networks })}
              error={error(index)}
            />
            <ListField
              id={keysId(index)}
              label="settingsTableMembers.zones.transfer.allow.key.label"
              help="settingsTableMembers.zones.transfer.allow.key.help"
              value={rule.keys}
              onChange={(keys) => withRule(index, { keys })}
              error={keysError(index)}
            />
            <ListField
              id={pinsId(index)}
              label="settingsTableMembers.zones.transfer.allow.client_certificate.label"
              help="settingsTableMembers.zones.transfer.allow.client_certificate.help"
              value={rule.pins}
              onChange={(pins) => withRule(index, { pins })}
              error={pinsError(index)}
              note={Object.keys(rule.others).length > 0 ? t("zones.transfers.moreConditions") : null}
            />
            <SwitchField
              id={encryptedId(index)}
              label={t("settingsTableMembers.zones.transfer.allow.encrypted.label")}
              help={t("settingsTableMembers.zones.transfer.allow.encrypted.help")}
              checked={rule.encrypted}
              onCheckedChange={(encrypted) => withRule(index, { encrypted })}
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="self-start"
              aria-describedby={titleId}
              onClick={() => {
                focusNext.current = rules.length > 1 ? ruleId(Math.min(index, rules.length - 2)) : addId
                withRules(rules.filter((_, at) => at !== index))
              }}
            >
              {t("zones.transfers.removeRule")}
            </Button>
          </div>
        )
      })}
      {most === undefined || rules.length < most ? (
        <Button
          id={addId}
          type="button"
          variant="outline"
          size="sm"
          className="self-start"
          onClick={() => {
            focusNext.current = ruleId(rules.length)
            withRules([...rules, EMPTY_RULE])
          }}
        >
          <RiAddLine aria-hidden data-icon="inline-start" />
          {t("zones.transfers.addRule")}
        </Button>
      ) : null}
      {listError ? (
        <FieldError id={RULES_ERROR_ID} tabIndex={-1} className="outline-none">
          {listError}
        </FieldError>
      ) : null}
    </div>
  )
}

// The value of one side of a change in the review: the word of the choice,
// then its rules or its servers.
function Value({ line }: { line: TransfersLine }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col items-start gap-1">
      <span>{t(CHOICE_WORDS[line.row][line.choice])}</span>
      {line.choice === "these" ? <Entries entries={line.entries} /> : null}
    </div>
  )
}

// The rules or the servers, one on each line, with the networks, the keys,
// the pins and the addresses in the mono face. No entry is "Nobody". The
// panel and the review show them the same way.
export function Entries({ entries }: { entries: readonly TransfersEntry[] }) {
  const { t } = useTranslation()
  if (entries.length === 0) return <span className="text-muted-foreground">{t("zones.transfers.nobody")}</span>
  return (
    <ul className="flex flex-col gap-1">
      {entries.map((entry, index) =>
        typeof entry !== "string" ? (
          <li key={index} className="break-words">
            <RuleWords words={entry} />
          </li>
        ) : (
          <li key={index} className="font-mono wrap-anywhere tabular-nums">
            {entry}
          </li>
        ),
      )}
    </ul>
  )
}
