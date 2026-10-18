"use client"

import { useTranslation } from "react-i18next"

import { ConflictChoice, conflictId } from "@/components/settings/conflict"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input as TextInput } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import type { Translate } from "@/lib/feedback/problem-message"
import { formatBytes } from "@/lib/format"
import type { Conflict, Choice } from "@/lib/settings/conflicts"
import type { Phrase } from "@/lib/phrase"
import { type Field as SettingField, limitsPhrase } from "@/lib/settings/fields"
import { type Input, valueOf } from "@/lib/settings/values"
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

// The id of the input of a setting, also for the scroll to a refused field.
export function settingId(field: Pick<SettingField, "file" | "key">): string {
  return `setting-${field.file}-${field.key.replace(".", "-")}`
}

// One setting of a form. It shows its label, its input, its help, the line
// of its limits and its error, in that order (03-design-system.md). When the
// form is 56rem wide or more, the row has two columns (ADR-025): the label,
// the help, the limits and the error on the left, and the input on the
// right. A grid puts each part in its column, so the order of the page stays
// the same. A changed field has a mark at the left edge of the row in the
// color primary, and "Changed" for screen readers. A field in conflict shows
// both values above its input, and its mark is ochre until the user picks
// one.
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
    <Field className={cn(ROW, mark)}>
      <FieldLabel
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
          <TableValue value={value} file={field.file} />
        ) : editable ? (
          <SettingInput
            id={id}
            field={field}
            value={value}
            input={input}
            invalid={error !== undefined || refusal !== undefined}
            describedBy={describedBy}
            onInput={onInput}
          />
        ) : (
          <SettingText field={field} value={value} />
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

// The classes of the row. Under 56rem of form (@4xl), the row is one
// column, as wide as a line of text. From 56rem, the left column is about 60
// characters of help text, and the input fills the rest. A thin line under
// each row leads the eye from the label to its input.
const ROW =
  "max-w-3xl border-l-2 pl-3 @4xl:grid @4xl:max-w-none @4xl:grid-cols-[minmax(0,26rem)_minmax(0,1fr)] @4xl:grid-rows-[auto_1fr] @4xl:gap-x-8 @4xl:gap-y-1 @4xl:border-b @4xl:pb-6 @4xl:last:border-b-0 @4xl:last:pb-0"
// A label beside an input starts lower, so that its line meets the middle
// of the input.
const LABEL = "@4xl:col-start-1 @4xl:row-start-1"
const LABEL_BESIDE_INPUT = "@4xl:pt-1.5"
const CONTROL = "flex min-w-0 flex-col items-start gap-2 @4xl:col-start-2 @4xl:row-span-2 @4xl:row-start-1"
const TEXT = "flex flex-col gap-2 @4xl:col-start-1 @4xl:row-start-2"

type SettingInputProps = {
  id: string
  field: SettingField
  value: unknown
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
  // A field whose value the file leaves out says "Not set".
  const placeholder = value === null || value === undefined ? t("settings.notSet") : undefined
  const text = String(input)
  switch (field.kind) {
    case "switch":
      return <Switch {...common} checked={input === true} onCheckedChange={(checked) => onInput(field.key, checked)} />
    case "choice": {
      // A word that a newer server added stays as one more choice.
      const words = [...(field.choices ?? [])]
      for (const word of [text, String(value ?? "")]) if (word !== "" && !words.includes(word)) words.push(word)
      return (
        <NativeSelect
          {...common}
          className="@4xl:w-full"
          value={text}
          onChange={(event) => onInput(field.key, event.target.value)}
        >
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
          <Unit field={field} input={input} />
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

// The value of a field as text, for a viewer and for a read-only field.
function SettingText({ field, value }: { field: SettingField; value: unknown }) {
  const { t } = useTranslation()
  if (field.kind === "switch") return <p className="text-sm">{t(value === true ? "settings.on" : "settings.off")}</p>
  if (value === null || value === undefined || (Array.isArray(value) && value.length === 0)) {
    return <p className="text-muted-foreground text-sm">{t("settings.notSet")}</p>
  }
  if (Array.isArray(value)) {
    return (
      <ul className="flex flex-col font-mono text-sm break-all">
        {value.map((entry, index) => (
          <li key={index}>{String(entry)}</li>
        ))}
      </ul>
    )
  }
  if (field.kind === "whole") {
    return (
      <p className="flex flex-wrap gap-x-3 text-sm tabular-nums">
        <span>{String(value)}</span>
        <Unit field={field} input={String(value)} />
      </p>
    )
  }
  return <p className={cn("text-sm break-all", field.kind === "text" && "font-mono")}>{String(value)}</p>
}

// The unit after a whole number, and the size in words for a size in bytes,
// such as "64 MiB".
function Unit({ field, input }: { field: SettingField; input: Input }) {
  const { t, i18n } = useTranslation()
  if (field.unit === undefined) return null
  const parsed = valueOf(field, input)
  const bytes =
    field.unit === "bytes" && parsed.ok && typeof parsed.value === "number"
      ? formatBytes(parsed.value, i18n.language)
      : null
  return (
    <span className="text-muted-foreground flex gap-x-3 text-sm">
      <span>{t(`settings.unit.${field.unit}`)}</span>
      {bytes ? <span>{bytes}</span> : null}
    </span>
  )
}

// An array of tables in a small read-only table, one column for each key
// of its entries. The PATCH route refuses an array of tables (C3, ADR-008),
// so a line says where to edit them.
function TableValue({ value, file }: { value: unknown; file: SettingField["file"] }) {
  const { t } = useTranslation()
  const rows = Array.isArray(value)
    ? value.filter((row): row is Record<string, unknown> => typeof row === "object" && row !== null)
    : []
  const columns = [...new Set(rows.flatMap((row) => Object.keys(row)))]
  return (
    <div className="flex w-full flex-col gap-2">
      {rows.length === 0 ? (
        <p className="text-muted-foreground text-sm">{t("settings.notSet")}</p>
      ) : (
        <div className="max-w-full overflow-x-auto rounded-lg border">
          <table className="w-full text-sm">
            <thead className="bg-muted/50 text-left">
              <tr>
                {columns.map((column) => (
                  <th key={column} scope="col" className="px-3 py-1.5 font-mono font-medium">
                    {column}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, index) => (
                <tr key={index} className="border-t">
                  {columns.map((column) => (
                    <td key={column} className="px-3 py-1.5 align-top font-mono break-all">
                      {cellText(row[column])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="text-muted-foreground text-sm">{t("settings.tableReadOnly", { file: `${file}.toml` })}</p>
    </div>
  )
}

function cellText(value: unknown): string {
  if (value === null || value === undefined) return ""
  if (Array.isArray(value)) return value.map(String).join(", ")
  if (typeof value === "object") return JSON.stringify(value)
  return String(value)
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
