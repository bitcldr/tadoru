import { useTranslation } from "react-i18next"

import { ConflictChoice, conflictId } from "@/features/settings/conflict"
import { settingId, settingRowId } from "@/features/settings/find"
import { TableField, tableInput } from "@/features/settings/table-field"
import { Unit, ValueView } from "@/features/settings/value"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input as TextInput } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import type { Translate } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"
import type { Choice, Conflict } from "@/lib/drafts/conflicts"
import { type Field as SettingField, limitsPhrase } from "@/lib/drafts/fields"
import { canReset, type Input, inputOf, resetLine, shownInput, showsNotSet } from "@/lib/drafts/values"
import { cn } from "@/lib/utils"

type SettingProps = {
  field: SettingField
  // The value of the server, from the base of the draft.
  value: unknown
  // The input of the form: the edit of the user, or the input of the value.
  input: Input
  changed: boolean
  error: Phrase | undefined
  // The words of the server after it refused the value of this field.
  refusal?: string
  // Both the user and a newer revision changed this setting.
  conflict?: Conflict
  // Only an operator and an admin get inputs. A viewer sees the value as
  // text (ADR-007).
  writer: boolean
  onInput: (key: string, input: Input) => void
  onPick?: (key: string, pick: Choice) => void
}

// One setting of a form. It shows its label, its input, its help, the line
// of its limits and its error, in that order (03-design-system.md). When the
// form is 56rem wide or more, the row is a grid (ADR-025, ADR-065): the label
// on the left and the input on the right, and under both the help, the
// limits and the error across the row. A grid puts each part in its place,
// so the order of the page stays the same. A changed field has a mark at the
// left edge of the row in the color primary, and "Changed" for screen
// readers. A field in conflict shows both values above its input, and its
// mark is ochre until the user picks one.
export function Setting(props: SettingProps) {
  const { field, value, input, changed, error, refusal, conflict, writer, onInput, onPick } = props
  const { t } = useTranslation()
  const id = settingId(field)
  const names = `settingsFields.${field.file}.${field.key}`
  const limits = limitsText(field, t)
  const editable = writer && !field.readOnly
  const describedBy = `${id}-help`
  const waits = conflict !== undefined && conflict.pick === null
  const mark = waits ? "border-l-ochre" : changed ? "border-l-primary" : "border-l-transparent"
  return (
    // The row takes the focus where the search box opens a setting with no
    // input (features/settings/use-find.ts), and its mark. Its label names it.
    <Field id={settingRowId(field)} aria-labelledby={`${id}-label`} className={cn(ROW, mark)}>
      <FieldLabel
        id={`${id}-label`}
        htmlFor={editable && field.kind !== "table" ? id : undefined}
        className={cn(LABEL, editable && field.kind !== "switch" && LABEL_BESIDE_INPUT)}
      >
        {t(`${names}.label`)}
        {changed ? <span className="sr-only">{`, ${t("settings.changed")}`}</span> : null}
      </FieldLabel>
      <div className={CONTROL}>
        {editable && conflict !== undefined && onPick !== undefined ? (
          <ConflictChoice id={conflictId(id)} field={field} conflict={conflict} theirs={value} onPick={onPick} />
        ) : null}
        {field.kind === "table" ? (
          <TableField
            id={id}
            field={field}
            value={value}
            input={tableInput(field, value, shownInput(field, input))}
            writer={editable}
            onInput={onInput}
          />
        ) : editable ? (
          <>
            <SettingInput
              id={id}
              field={field}
              value={value}
              input={input}
              invalid={error !== undefined || refusal !== undefined}
              describedBy={describedBy}
              onInput={onInput}
            />
            <UseDefault field={field} value={value} input={input} onInput={onInput} />
          </>
        ) : (
          // The value of a field for a viewer and of a read-only field.
          <p className="text-sm">
            <ValueView value={value} field={field} />
          </p>
        )}
      </div>
      <div className={TEXT}>
        <div id={describedBy} className="flex flex-col gap-0.5">
          <FieldDescription>{t(`${names}.help`)}</FieldDescription>
          {limits ? <FieldDescription>{limits}</FieldDescription> : null}
        </div>
        {error ? (
          <FieldError>{t(error.key, error.values)}</FieldError>
        ) : refusal ? (
          <FieldError>{refusal}</FieldError>
        ) : null}
      </div>
    </Field>
  )
}

// "Use the default" under the input, when the value differs from the
// default of the server (C6). After a click, the input shows the default, and
// a line says that the save puts the setting back, or that a field with no
// default goes back to not set. "Keep the value" undoes the click. A new
// input of the user replaces it.
function UseDefault({ field, value, input, onInput }: Pick<SettingProps, "field" | "value" | "input" | "onInput">) {
  const { t } = useTranslation()
  if (input === null) {
    return (
      <p className="text-muted-foreground flex flex-wrap items-center gap-x-2 text-sm">
        {t(resetLine(field))}
        <Button
          variant="link"
          size="sm"
          className="h-auto p-0"
          onClick={() => onInput(field.key, inputOf(field, value))}
        >
          {t("settings.keepValue")}
        </Button>
      </p>
    )
  }
  if (!canReset(field, value)) return null
  return (
    <Button
      variant="link"
      size="sm"
      className="text-muted-foreground h-auto p-0"
      onClick={() => onInput(field.key, null)}
    >
      {t("settings.useDefault")}
    </Button>
  )
}

// The classes of the row. Under 56rem of form (@4xl), the row is one
// column, as wide as a line of text. From 56rem, the first line holds the
// label in a column of 26rem and the input in the rest. The help, the limits
// and the error go under both, across the row. They stop at 64rem, about 160
// characters, so that a line of a very wide screen stays easy to follow back
// to its start (ADR-065).
// A thin line under each row leads the eye from the label to its input.
const ROW =
  "max-w-3xl border-l-2 pl-3 @4xl:grid @4xl:max-w-none @4xl:grid-cols-[minmax(0,26rem)_minmax(0,1fr)] @4xl:gap-x-8 @4xl:gap-y-2 @4xl:border-b @4xl:pb-6 @4xl:last:border-b-0 @4xl:last:pb-0"
// A label beside an input starts lower, so that its line meets the middle
// of the input. Beside a tall input, the label stays at the top.
const LABEL = "@4xl:col-start-1 @4xl:row-start-1 @4xl:self-start"
const LABEL_BESIDE_INPUT = "@4xl:pt-1.5"
const CONTROL = "flex min-w-0 flex-col items-start gap-2 @4xl:col-start-2 @4xl:row-start-1"
const TEXT = "flex flex-col gap-2 @4xl:col-span-2 @4xl:col-start-1 @4xl:row-start-2 @4xl:max-w-5xl"

type SettingInputProps = {
  id: string
  field: SettingField
  value: unknown
  // The input of the form. A null shows the default (shownInput).
  input: Input
  invalid: boolean
  describedBy: string
  onInput: (key: string, input: Input) => void
}

// The input of each kind: a switch, a select of the closed words, a text
// area with one entry on each line, or a line of text.
function SettingInput({ id, field, value, input, invalid, describedBy, onInput }: SettingInputProps) {
  const { t } = useTranslation()
  const common = { id, "aria-invalid": invalid || undefined, "aria-describedby": describedBy }
  // A field whose value the file leaves out says "Not set", and so does a
  // field with no default after "Use the default".
  const placeholder = showsNotSet(field, value, input) ? t("settings.notSet") : undefined
  const shown = shownInput(field, input)
  const text = String(shown)
  switch (field.kind) {
    case "switch":
      return <Switch {...common} checked={shown === true} onCheckedChange={(checked) => onInput(field.key, checked)} />
    case "choice": {
      // A word that a newer server added stays as one more choice. A field
      // with no value starts on "Not set", so the first word is a real pick
      // and not a value that seems set.
      const words = [...(field.choices ?? [])]
      for (const word of [text, String(value ?? "")]) if (word !== "" && !words.includes(word)) words.push(word)
      return (
        <NativeSelect
          {...common}
          className="@4xl:w-full"
          value={text}
          onChange={(event) => onInput(field.key, event.target.value)}
        >
          {text === "" ? <NativeSelectOption value="">{t("settings.notSet")}</NativeSelectOption> : null}
          {words.map((word) => (
            <NativeSelectOption key={word} value={word}>
              {word}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      )
    }
    case "list":
    case "ports":
      return (
        <Textarea
          {...common}
          className="max-w-xl font-mono @4xl:max-w-none"
          rows={Math.max(3, text.split("\n").length + 1)}
          placeholder={placeholder}
          spellCheck={false}
          value={text}
          onChange={(event) => onInput(field.key, event.target.value)}
        />
      )
    case "whole":
      return (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <TextInput
            {...common}
            className="w-40 tabular-nums"
            inputMode="numeric"
            placeholder={placeholder}
            value={text}
            onChange={(event) => onInput(field.key, event.target.value)}
          />
          <Unit field={field} input={shown} />
        </div>
      )
    default:
      return (
        <TextInput
          {...common}
          className="max-w-xl font-mono @4xl:max-w-none"
          placeholder={placeholder}
          spellCheck={false}
          value={text}
          onChange={(event) => onInput(field.key, event.target.value)}
        />
      )
  }
}

// "From 1 to 300 seconds. Default: 60." The unit of a part is its id, and
// the words come from settings.unit.
function limitsText(field: SettingField, t: Translate): string {
  return limitsPhrase(field)
    .map(({ key, values }) =>
      t(key, typeof values.unit === "string" ? { ...values, unit: t(`settings.unit.${values.unit}`) } : values),
    )
    .join(" ")
}
