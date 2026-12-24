import { RiAddLine } from "@remixicon/react"
import { useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { SwitchField } from "@/components/forms/switch-field"
import { TextField } from "@/components/forms/text-field"
import { Button } from "@/components/ui/button"
import { FieldError, FieldLegend, FieldSet } from "@/components/ui/field"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { ListField } from "@/features/zones/list-field"
import type { UpdateLine } from "@/features/zones/updates/updates"
import {
  type AgingFields,
  lostUdp,
  type RuleField,
  type RuleFields,
  type RuleForm,
  SENDER_CHOICES,
  type SenderChoice,
  TYPES_CHOICES,
  withFields,
  withNewRule,
  withoutRule,
} from "@/features/zones/updates/updates-edit"
import { RuleDetails } from "@/features/zones/updates/updates-parts"

export const ADD_RULE_ID = "updates-add-rule"
export const AGING_ID = "updates-aging"

// The fields that can hold words and take the focus for them. A choice and a switch give the focus to
// their words, because a choice has several parts.
const WORDS_FIRST: ReadonlySet<string> = new Set(["sender", "types", "udp"])

export function fieldId(rule: string, field: RuleField): string {
  return `updates-${rule}-${field}`
}

// What takes the focus for the words at a field of a rule, or at its top.
export function ruleFocus(rule: string, field: RuleField | null): string {
  if (field === null) return `updates-${rule}-error`
  return WORDS_FIRST.has(field) ? `${fieldId(rule, field)}-error` : fieldId(rule, field)
}

export const agingFieldId = (field: "noRefresh" | "refresh") => `updates-aging-${field}`

// The rules of the form, each with its fields and "Remove rule", and "Add a rule". `line` gives a rule
// as the panel draws it, for one that has no fields. `error` gives the words at a field, and at the
// top of a rule for a null field. After an add or a removal, the focus goes to a rule, or to "Add a
// rule".
export function RuleSets({
  rules,
  onChange,
  line,
  error,
}: {
  rules: readonly RuleForm[]
  onChange: (rules: RuleForm[]) => void
  line: (rule: RuleForm) => UpdateLine | null
  error: (rule: string, field: RuleField | null) => string | null
}) {
  const { t } = useTranslation()
  const focusNext = useRef<string | null>(null)
  useEffect(() => {
    if (focusNext.current === null) return
    document.getElementById(focusNext.current)?.focus()
    focusNext.current = null
  }, [rules.length])
  const titleOf = (id: string) => `updates-${id}-title`
  return (
    <div className="flex flex-col gap-6">
      {rules.map((rule, index) => (
        <div key={rule.id} role="group" aria-labelledby={titleOf(rule.id)} className="flex flex-col gap-4">
          <h3 id={titleOf(rule.id)} tabIndex={-1} className="text-sm font-semibold outline-none">
            {t("zones.updates.rule", { number: index + 1 })}
          </h3>
          <Words id={ruleFocus(rule.id, null)} text={error(rule.id, null)} />
          {rule.fields === null ? (
            <WholeRule line={line(rule)} />
          ) : (
            <Fields
              rule={rule}
              fields={rule.fields}
              onChange={(change) => onChange(withFields(rules, rule.id, change))}
              error={(field) => error(rule.id, field)}
            />
          )}
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="self-start"
            aria-describedby={titleOf(rule.id)}
            onClick={() => {
              const next = rules[index + 1] ?? rules[index - 1]
              focusNext.current = next === undefined ? ADD_RULE_ID : titleOf(next.id)
              onChange(withoutRule(rules, rule.id))
            }}
          >
            {t("zones.updates.removeRule")}
          </Button>
        </div>
      ))}
      <Button
        id={ADD_RULE_ID}
        type="button"
        variant="outline"
        size="sm"
        className="self-start"
        onClick={() => {
          const next = withNewRule(rules)
          focusNext.current = titleOf(next.at(-1)?.id ?? "")
          onChange(next)
        }}
      >
        <RiAddLine aria-hidden data-icon="inline-start" />
        {t("zones.updates.addRule")}
      </Button>
    </div>
  )
}

// A rule that the form cannot hold: it shows as the panel shows it, to keep or to remove.
function WholeRule({ line }: { line: UpdateLine | null }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2 text-sm">
      <p className="text-ochre">{t("zones.updates.wholeRule")}</p>
      {line === null ? null : <RuleDetails rule={line} />}
    </div>
  )
}

type FieldsProps = {
  rule: RuleForm
  fields: RuleFields
  onChange: (change: Partial<RuleFields>) => void
  error: (field: RuleField) => string | null
}

function Fields({ rule, fields, onChange, error }: FieldsProps) {
  const { t } = useTranslation()
  const { sender, types } = fields
  const id = (field: RuleField) => fieldId(rule.id, field)
  const udpError = error("udp")
  const udpErrorId = ruleFocus(rule.id, "udp")
  return (
    <>
      <ChoiceField<SenderChoice>
        legend="zones.updates.who"
        words="zones.updates.sender"
        choices={SENDER_CHOICES}
        value={sender}
        onChange={(next) => onChange({ sender: next })}
        error={error("sender")}
        errorId={ruleFocus(rule.id, "sender")}
      />
      {sender === "networks" || sender === "both" ? (
        <ListField
          id={id("networks")}
          label="zones.updates.networks"
          help="zones.updates.networksHelp"
          value={fields.networks}
          onChange={(networks) => onChange({ networks })}
          error={error("networks")}
        />
      ) : null}
      {sender === "keys" || sender === "both" ? (
        <ListField
          id={id("keys")}
          label="zones.updates.keys"
          help="zones.updates.keysHelp"
          value={fields.keys}
          onChange={(keys) => onChange({ keys })}
          error={error("keys")}
        />
      ) : null}
      <ListField
        id={id("names")}
        label="zones.updates.names"
        help="zones.updates.namesFieldHelp"
        value={fields.names}
        onChange={(names) => onChange({ names })}
        error={error("names")}
      />
      <ChoiceField
        legend="zones.updates.types"
        words="zones.updates.typesChoice"
        choices={TYPES_CHOICES}
        value={types}
        onChange={(next) => onChange({ types: next })}
        error={error("types")}
        errorId={ruleFocus(rule.id, "types")}
      />
      {types === "these" ? (
        <ListField
          id={id("typeList")}
          label="zones.updates.typeList"
          help="zones.updates.typeListHelp"
          value={fields.typeList}
          onChange={(typeList) => onChange({ typeList })}
          error={error("typeList")}
        />
      ) : null}
      <div className="flex flex-col gap-1.5">
        <SwitchField
          id={id("udp")}
          label={t("zones.updates.udpField")}
          help={t("zones.updates.udpHelp")}
          checked={fields.udp}
          onCheckedChange={(udp) => onChange({ udp })}
          {...(udpError === null ? {} : { errorId: udpErrorId })}
        />
        {lostUdp(rule) ? (
          <p role="status" className="text-ochre text-sm">
            {t("zones.updates.udpLost")}
          </p>
        ) : null}
        <Words id={udpErrorId} text={udpError} />
      </div>
    </>
  )
}

// Words under a choice or at the top of a rule, which can take the focus.
function Words({ id, text }: { id: string; text: string | null }) {
  if (text === null) return null
  return (
    <FieldError id={id} tabIndex={-1} className="outline-none">
      {text}
    </FieldError>
  )
}

// One choice of a rule. No choice is on until the user or the read makes one.
function ChoiceField<Choice extends string>({
  legend,
  words,
  choices,
  value,
  onChange,
  error,
  errorId,
}: {
  legend: string
  words: string
  choices: readonly Choice[]
  value: Choice | null
  onChange: (choice: Choice) => void
  error: string | null
  errorId: string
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
        aria-describedby={error === null ? undefined : errorId}
        aria-invalid={error === null ? undefined : true}
        value={value}
        onValueChange={(next) => {
          const found = choices.find((choice) => choice === next)
          if (found !== undefined) onChange(found)
        }}
        className="gap-2"
      >
        {choices.map((choice: string) => (
          <Label key={choice}>
            <RadioGroupItem value={choice} />
            {t(`${words}.${choice}`)}
          </Label>
        ))}
      </RadioGroup>
      <Words id={errorId} text={error} />
    </FieldSet>
  )
}

// The aging of the zone: its switch, and its two times while it is on.
export function AgingSet({
  aging,
  onChange,
  switchError,
  error,
}: {
  aging: AgingFields
  onChange: (change: Partial<AgingFields>) => void
  switchError: string | null
  error: (field: "noRefresh" | "refresh") => string | null
}) {
  const { t } = useTranslation()
  const errorId = `${AGING_ID}-error`
  return (
    <div className="flex flex-col gap-4 border-t pt-6">
      <div className="flex flex-col gap-1.5">
        <SwitchField
          id={AGING_ID}
          label={t("zones.updates.agingField")}
          help={t("zones.updates.agingFieldHelp")}
          checked={aging.on}
          onCheckedChange={(on) => onChange({ on })}
          {...(switchError === null ? {} : { errorId })}
        />
        <Words id={errorId} text={switchError} />
      </div>
      {aging.on
        ? (["noRefresh", "refresh"] as const).map((field) => (
            <TextField
              key={field}
              inputId={agingFieldId(field)}
              label={`zones.updates.${field}`}
              help={`zones.updates.${field}Help`}
              value={aging[field]}
              onChange={(text) => onChange({ [field]: text })}
              autoComplete="off"
              error={error(field)}
            />
          ))
        : null}
    </div>
  )
}
