import { useTranslation } from "react-i18next"

import { AccessField } from "@/features/settings/access-field"
import { offersPicker } from "@/features/settings/catalog"
import { ConflictChoice, conflictId } from "@/features/settings/conflict"
import { settingId, settingRowId } from "@/features/settings/find"
import { ForwarderButton } from "@/features/settings/forwarder-picker"
import { SetField } from "@/features/settings/set-field"
import { SharedKeyField } from "@/features/settings/shared-key-field"
import { TableField, tableInput } from "@/features/settings/table-field"
import { choiceWords, Unit, ValueView } from "@/features/settings/value"
import { ChoiceBox } from "@/components/forms/choice-box"
import { HelpTip } from "@/components/forms/help-tip"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input as TextInput } from "@/components/ui/input"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import type { Translate } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"
import { invalidRows } from "@/lib/drafts/access"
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
  // The setting that the refusal names, such as allow_recursion[1], so an
  // access list marks the refused row.
  refusedAt?: string
  // Both the user and a newer revision changed this setting.
  conflict?: Conflict
  // The value that the setting takes from another setting while it has
  // none, from inheritedPhrase of lib/drafts/values.ts.
  inherited?: Phrase | null
  // The shown input of "Resolution mode" in the draft, for the picker of Forwarders alone.
  resolution?: string
  // Only an account that can change the settings gets inputs. A viewer sees the value as
  // text.
  writer: boolean
  // An admin alone gets the input of a field with adminOnly. An operator sees
  // its value, and a line that an admin can change it.
  admin?: boolean
  // Shows the name of the setting in the file in gray beside its label, and the word of the file beside the
  // words of a closed value. A page whose settings change in the file alone needs both.
  fileNames?: boolean
  onInput: (key: string, input: Input) => void
  onPick?: (key: string, pick: Choice) => void
}

// One setting of a form. It shows its label with the button of its help,
// its input, its short text, the line of its limits and its error, in that
// order. A setting that takes the value of another
// setting while it has none names that value under its limits. When the
// form is 56rem wide or more, the row has two columns:
// the label, the short text, the limits and the error on the left, and the
// input on the right. A grid puts each part in its column, so the order of
// the page stays the same. The whole help opens from the button beside the
// label. A changed field has a mark at the left edge of the row in the
// color primary, and "Changed" for screen readers. A field in conflict shows
// both values above its input, and its mark is ochre until the user picks
// one.
export function Setting(props: SettingProps) {
  const { field, value, input, changed, error, refusal, refusedAt, conflict, inherited, writer, onInput, onPick } =
    props
  const { t } = useTranslation()
  const id = settingId(field)
  const names = `settingsFields.${field.file}.${field.key}`
  const label = t(`${names}.label`)
  const short = t(`${names}.short`)
  const help = t(`${names}.help`)
  const limits = limitsText(field, t)
  const needsAdmin = field.adminOnly === true && props.admin !== true
  const editable = writer && !field.readOnly && !needsAdmin
  // "Add a public forwarder" of Forwarders (offersPicker).
  const picker = offersPicker("forwarders", field, writer)
  const describedBy = `${id}-help`
  const waits = conflict !== undefined && conflict.pick === null
  const mark = waits ? "border-l-ochre" : changed ? "border-l-primary" : "border-l-transparent"
  // The JSON text of the entries of a table or of the rows of an access list.
  const rows = tableInput(field, value, shownInput(field, input))
  return (
    // The row takes the focus where the search box opens a setting with no
    // input (features/settings/use-find.ts), and its mark. Its label names it.
    <Field id={settingRowId(field)} aria-labelledby={`${id}-label`} className={cn(ROW, mark)}>
      {/* The button stays out of the label, so a click on the label still
          focuses the input. Where the help is the short text alone, the row
          has no button. */}
      <div
        className={cn(LABEL, props.fileNames && "flex-wrap", editable && field.kind !== "switch" && LABEL_BESIDE_INPUT)}
      >
        <FieldLabel id={`${id}-label`} htmlFor={editable && !GROUPS.includes(field.kind) ? id : undefined}>
          {label}
          {changed ? <span className="sr-only">{`, ${t("settings.changed")}`}</span> : null}
        </FieldLabel>
        {help !== short ? <HelpTip label={label} help={help} about={t("settings.about", { label })} /> : null}
        {props.fileNames ? (
          <span className="text-muted-foreground font-mono text-sm break-all">{field.key}</span>
        ) : null}
      </div>
      <div className={cn(CONTROL, editable && field.kind === "switch" && SWITCH_BESIDE_LABEL)}>
        {editable && conflict !== undefined && onPick !== undefined ? (
          <ConflictChoice id={conflictId(id)} field={field} conflict={conflict} theirs={value} onPick={onPick} />
        ) : null}
        {field.kind === "table" ? (
          <TableField id={id} field={field} value={value} input={rows} writer={editable} onInput={onInput} />
        ) : editable && field.kind === "access" ? (
          <>
            <AccessField
              id={id}
              fieldKey={field.key}
              input={rows}
              invalid={invalidRows(rows, refusal !== undefined, refusedAt)}
              onInput={onInput}
            />
            <UseDefault field={field} value={value} input={input} onInput={onInput} />
          </>
        ) : editable && field.kind === "set" ? (
          <>
            <SetField
              id={id}
              field={field}
              value={value}
              input={String(shownInput(field, input))}
              invalid={error !== undefined || refusal !== undefined}
              onInput={onInput}
            />
            <UseDefault field={field} value={value} input={input} onInput={onInput} />
          </>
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
            {picker ? (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                <ForwarderButton
                  shown={String(shownInput(field, input))}
                  resolution={props.resolution}
                  onPick={onInput}
                />
                <UseDefault field={field} value={value} input={input} onInput={onInput} />
              </div>
            ) : (
              <UseDefault field={field} value={value} input={input} onInput={onInput} />
            )}
          </>
        ) : (
          // The value of a field for a viewer and of a read-only field.
          <p className="text-sm">
            <ValueView value={value} field={field} />
            {props.fileNames && field.kind === "choice" && typeof value === "string" ? (
              <span className="text-muted-foreground font-mono"> {value}</span>
            ) : null}
          </p>
        )}
        {writer && needsAdmin ? <p className="text-muted-foreground text-sm">{t("settings.adminOnly")}</p> : null}
      </div>
      <div className={TEXT}>
        <div id={describedBy} className="flex flex-col gap-0.5">
          <FieldDescription>{short}</FieldDescription>
          {limits ? <FieldDescription>{limits}</FieldDescription> : null}
          {inherited ? <FieldDescription>{inheritedText(inherited, t)}</FieldDescription> : null}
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
// default of the server. After a click, the input shows the default, and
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
// column, as wide as a line of text. From 56rem, the left column is
// about 60 characters of the short text, and the input fills the rest.
// A thin line under each row leads the eye from the label to its input.
export const ROW =
  "max-w-3xl border-l-2 pl-3 @4xl:grid @4xl:max-w-none @4xl:grid-cols-[minmax(0,26rem)_minmax(0,1fr)] @4xl:grid-rows-[auto_1fr] @4xl:gap-x-8 @4xl:gap-y-1 @4xl:border-b @4xl:pb-6 @4xl:last:border-b-0 @4xl:last:pb-0"
// The label and its button share a line as high as the button. Beside an
// input, the line starts lower, so that it meets the middle of the input.
// Beside a tall input, the label stays at the top.
export const LABEL = "flex min-h-6 items-center gap-1 @4xl:col-start-1 @4xl:row-start-1 @4xl:self-start"
const LABEL_BESIDE_INPUT = "@4xl:pt-1"
// The kinds whose input is a group of parts, named by the label of the row.
const GROUPS: readonly SettingField["kind"][] = ["table", "access", "set"]
export const CONTROL = "flex min-w-0 flex-col items-start gap-2 @4xl:col-start-2 @4xl:row-span-2 @4xl:row-start-1"
// A switch is 18 px high, and the line of the label 24 px. The switch starts
// 3 px lower, so the middles of the two meet.
const SWITCH_BESIDE_LABEL = "@4xl:pt-0.75"
export const TEXT = "flex flex-col gap-2 @4xl:col-start-1 @4xl:row-start-2"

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

// The input of each kind: a switch, a choice box of the closed words or of the
// shared keys, a text area with one entry on each line, or a line of text.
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
        <ChoiceBox
          {...common}
          className="@4xl:w-full"
          value={text}
          placeholder={t("settings.notSet")}
          choices={words.map((word) => ({ value: word, label: word }))}
          onValueChange={(word) => onInput(field.key, word)}
        />
      )
    }
    case "sharedKey":
      return <SharedKeyField {...common} value={value} input={text} onInput={(name) => onInput(field.key, name)} />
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

// "Not set, so it takes the value of "Wait for one upstream": 800
// milliseconds." The phrase gives the key of the label and the id of the
// unit, and the words come from common.json.
function inheritedText({ key, values }: Phrase, t: Translate): string {
  const label = t(String(values.label))
  const unit = typeof values.unit === "string" ? { unit: t(`settings.unit.${values.unit}`) } : {}
  return t(key, { ...values, label, ...unit })
}

// "From 1 to 300 seconds. Default: 60." The unit of a part is its id, and
// the words come from settings.unit. A default that is a closed word reads as
// the value does.
function limitsText(field: SettingField, t: Translate): string {
  return limitsPhrase(field)
    .map(({ key, values }) =>
      t(key, {
        ...values,
        ...(typeof values.unit === "string" ? { unit: t(`settings.unit.${values.unit}`) } : {}),
        ...(typeof values.value === "string"
          ? { value: t(choiceWords(field, values.value), { defaultValue: values.value }) }
          : {}),
      }),
    )
    .join(" ")
}
