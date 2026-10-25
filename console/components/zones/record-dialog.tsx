"use client"

import { type FormEvent, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { RecordLine } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import {
  dataExample,
  holdsName,
  nameHint,
  newRecordLine,
  RECORD_TYPES,
  type RecordsDraft,
  type RecordFieldErrors,
  type RecordFields,
  recordFieldErrors,
  withEdit,
} from "@/lib/zones/records-draft"

// What the dialog does: add a new record, or edit the data and the TTL of a
// record of the zone.
// An edit starts from `fields`: the change that the draft holds for the row,
// or the line of the server (editFields).
export type RecordDialogMode = { kind: "add" } | { kind: "edit"; line: RecordLine; fields: RecordFields }

type RecordDialogProps = {
  mode: RecordDialogMode | null
  apex: string
  onClose: () => void
  // The draft after "Add to changes". Nothing is sent: the review sends the
  // draft.
  onChange: (change: (draft: RecordsDraft) => RecordsDraft) => void
  // The Edit dialog of a row: its new data and the TTL of its set.
  onRowEdit: (row: RecordLine, data: string, ttl: string) => void
  // The new TTL that the draft gives the set of a name and a type, for an add.
  ttlOf: (name: string, type: string) => number | undefined
}

// "Add record" and "Edit": one column of fields. "Add to changes" puts the
// record in the draft of the page. Edit fixes the name and the type, because
// a new name or type is a removal and an add. The form lives inside the
// dialog, so closing it drops what the user typed.
export function RecordDialog({ mode, ...rest }: RecordDialogProps) {
  const { t } = useTranslation()
  return (
    <Dialog open={mode !== null} onOpenChange={(open) => (open ? undefined : rest.onClose())}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-lg">
        {mode === null ? null : (
          <>
            <DialogHeader>
              <DialogTitle>{mode.kind === "add" ? t("zones.form.addTitle") : t("zones.form.editTitle")}</DialogTitle>
              {mode.kind === "edit" ? <DialogDescription>{t("zones.form.fixed")}</DialogDescription> : null}
            </DialogHeader>
            <RecordForm mode={mode} {...rest} />
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

function RecordForm({
  mode,
  apex,
  onClose,
  onChange,
  onRowEdit,
  ttlOf,
}: Omit<RecordDialogProps, "mode"> & { mode: RecordDialogMode }) {
  const { t } = useTranslation()
  const [fields, setFields] = useState<RecordFields>(() => {
    return mode.kind === "add" ? { name: "", type: "A", ttl: "", data: "" } : mode.fields
  })
  const [errors, setErrors] = useState<RecordFieldErrors>({})
  const editing = mode.kind === "edit"
  const set = (key: keyof RecordFields) => (value: string) => {
    setFields({ ...fields, [key]: value })
    setErrors({ ...errors, [key]: undefined })
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const found = recordFieldErrors(fields, !editing, editing ? undefined : ttlOf(fields.name, fields.type))
    if (Object.values(found).some(Boolean)) {
      setErrors(found)
      // The first field with an error takes the focus.
      const first = (["name", "ttl", "data"] as const).find((key) => found[key])
      document.querySelector<HTMLElement>(`[data-record-field="${first}"]`)?.focus()
      return
    }
    const line = mode.kind === "add" ? newRecordLine(fields, apex) : null
    if (mode.kind === "add" && line !== null) onChange((draft) => withEdit(draft, { kind: "add", line }))
    // The data is a change of the row, and the TTL an entry of its set.
    if (mode.kind === "edit") onRowEdit(mode.line, fields.data, fields.ttl)
    onClose()
  }

  const hint = editing ? null : nameHint(fields.name, apex)
  const example = dataExample(fields.type, apex)
  const dataHelp = (
    <>
      {t("zones.form.dataHelp")}
      {holdsName(fields.type) ? ` ${t("zones.form.dataNameHelp")}` : ""}
      {example === null ? null : (
        <>
          {` ${t("zones.form.example")} `}
          <span className="text-foreground font-mono">{example}</span>
        </>
      )}
    </>
  )
  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4">
      {editing ? (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted-foreground">{t("zones.owner")}</dt>
          <dd className="font-mono wrap-anywhere">{fields.name}</dd>
          <dt className="text-muted-foreground">{t("zones.type")}</dt>
          <dd className="font-mono">{fields.type}</dd>
        </dl>
      ) : (
        <>
          <TextInput
            field="name"
            label={t("zones.owner")}
            help={t("zones.form.nameHelp")}
            hint={hint ? t(hint.key, hint.values) : null}
            value={fields.name}
            onChange={set("name")}
            error={errors.name ? textOf(errors.name, t) : null}
          />
          <TypeSelect value={fields.type} onChange={set("type")} />
        </>
      )}
      <TextInput
        field="ttl"
        label={t("zones.ttl")}
        help={editing ? t("zones.form.ttlSetHelp") : t("zones.form.ttlHelp")}
        value={fields.ttl}
        onChange={set("ttl")}
        error={errors.ttl ? textOf(errors.ttl, t) : null}
        numeric
      />
      <TextInput
        field="data"
        label={t("zones.data")}
        help={dataHelp}
        value={fields.data}
        onChange={set("data")}
        error={errors.data ? textOf(errors.data, t) : null}
      />
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit">{t("zones.form.addToChanges")}</Button>
      </DialogFooter>
    </form>
  )
}

type TextInputProps = {
  field: keyof RecordFields
  label: string
  help: React.ReactNode
  value: string
  onChange: (value: string) => void
  error: string | null
  // A note under the help, such as the name that the server would get.
  hint?: string | null
  numeric?: boolean
}

// A field in the mono face, because names and record data use it.
function TextInput({ field, label, help, value, onChange, error, hint = null, numeric = false }: TextInputProps) {
  const id = useId()
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        data-record-field={field}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        inputMode={numeric ? "numeric" : undefined}
        autoComplete="off"
        spellCheck={false}
        className="font-mono"
        aria-invalid={error ? true : undefined}
        aria-describedby={`${id}-help${error ? ` ${id}-error` : ""}`}
      />
      <FieldDescription id={`${id}-help`}>{help}</FieldDescription>
      {hint ? (
        <p role="status" className="text-ochre text-sm font-medium">
          {hint}
        </p>
      ) : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}

function TypeSelect({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{t("zones.type")}</FieldLabel>
      <NativeSelect id={id} value={value} onChange={(event) => onChange(event.target.value)} className="font-mono">
        {RECORD_TYPES.map((type) => (
          <NativeSelectOption key={type} value={type}>
            {type}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </Field>
  )
}
