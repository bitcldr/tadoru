"use client"

import { type FormEvent, useId, useRef, useState } from "react"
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
import { Switch } from "@/components/ui/switch"
import {
  gateHelp,
  GATES,
  SOURCE_MEMBERS,
  type SourceInputs,
  sourceInputs,
  sourceOf,
  type Where,
} from "@/features/blocklists/sources"
import type { Phrase } from "@/lib/phrase"
import type { Entry } from "@/lib/drafts/list-changes"

type SourceDialogProps = {
  // The source to edit, or none for a new one.
  entry: Entry | undefined
  // The source was added in this draft, so it has no read to equal.
  added: boolean
  // The ids of the other sources of the draft.
  taken: readonly string[]
  onClose: () => void
  onDone: (entry: Entry) => void
}

// One source of blocking.toml in a dialog. "Done" puts it in the draft, and
// "Save changes" sends it. The id of a source of the read does not change
// (ADR-040.5), so only a new source has "Name".
export function SourceDialog({ entry, added, taken, onClose, onDone }: SourceDialogProps) {
  const { t } = useTranslation()
  const id = useId()
  const [inputs, setInputs] = useState<SourceInputs>(() => sourceInputs(entry))
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const set = (key: string, value: string | boolean) => setInputs((old) => ({ ...old, [key]: value }))
  const where: Where = inputs.where === "path" ? "path" : "url"
  const say = (phrase: Phrase | undefined) => (phrase ? t(phrase.key, phrase.values) : undefined)

  const form = useRef<HTMLFormElement>(null)
  // The help of an input, and its error where it has one.
  const describe = (key: string) => `${id}-${key}-help${errors[key] ? ` ${id}-${key}-error` : ""}`

  // A failed "Done" moves the focus to the first input with an error.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const built = sourceOf(inputs, taken, entry, added)
    if (built.ok) {
      onDone(built.entry)
      return
    }
    setErrors(built.errors)
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus())
  }

  const text = (key: string, mono = true) => (
    <Input
      id={`${id}-${key}`}
      className={mono ? "font-mono" : undefined}
      spellCheck={false}
      aria-invalid={errors[key] ? true : undefined}
      aria-describedby={describe(key)}
      value={String(inputs[key] ?? "")}
      onChange={(event) => set(key, event.target.value)}
    />
  )
  const number = (key: string, label: string, help: Phrase) => (
    <Row key={key} id={`${id}-${key}`} label={label} help={say(help)} error={say(errors[key])}>
      <Input
        id={`${id}-${key}`}
        inputMode="numeric"
        className="w-40 tabular-nums"
        aria-invalid={errors[key] ? true : undefined}
        aria-describedby={describe(key)}
        value={String(inputs[key] ?? "")}
        onChange={(event) => set(key, event.target.value)}
      />
    </Row>
  )
  // The closed words of the schema, in its order. A word that a newer server
  // wrote stays as one more choice, by its own name.
  const choice = (key: string) => {
    const words = SOURCE_MEMBERS.find((member) => member.key === key)?.choices ?? []
    const value = String(inputs[key] ?? "")
    return (
      <NativeSelect
        id={`${id}-${key}`}
        aria-describedby={describe(key)}
        value={value}
        onChange={(event) => set(key, event.target.value)}
      >
        {words.map((word) => (
          <NativeSelectOption key={word} value={word}>
            {t(`blocklists.dialog.${key}Of.${word}`)}
          </NativeSelectOption>
        ))}
        {value !== "" && !words.includes(value) ? <NativeSelectOption value={value}>{value}</NativeSelectOption> : null}
      </NativeSelect>
    )
  }

  return (
    <Dialog open onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <form ref={form} onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
          <DialogHeader>
            <DialogTitle>
              {entry
                ? t("blocklists.dialog.editTitle", { id: String(entry.id ?? "") })
                : t("blocklists.dialog.newTitle")}
            </DialogTitle>
            <DialogDescription>{t("blocklists.dialog.about")}</DialogDescription>
          </DialogHeader>
          {entry === undefined ? (
            <Row
              id={`${id}-id`}
              label={t("blocklists.dialog.id")}
              help={t("blocklists.dialog.help.id")}
              error={say(errors.id)}
            >
              {text("id")}
            </Row>
          ) : null}
          <Row id={`${id}-where`} label={t("blocklists.dialog.where")}>
            <NativeSelect id={`${id}-where`} value={where} onChange={(event) => set("where", event.target.value)}>
              <NativeSelectOption value="url">{t("blocklists.dialog.url")}</NativeSelectOption>
              <NativeSelectOption value="path">{t("blocklists.dialog.path")}</NativeSelectOption>
            </NativeSelect>
          </Row>
          <Row
            id={`${id}-origin`}
            label={t(where === "url" ? "blocklists.dialog.urlLabel" : "blocklists.dialog.pathLabel")}
            help={t(`blocklists.dialog.help.${where}`)}
            error={say(errors.origin)}
          >
            {text("origin")}
          </Row>
          <Row id={`${id}-format`} label={t("blocklists.dialog.format")} help={t("blocklists.dialog.help.format")}>
            {choice("format")}
          </Row>
          <Row
            id={`${id}-exceptions`}
            label={t("blocklists.dialog.exceptions")}
            help={t("blocklists.dialog.help.exceptions")}
          >
            {choice("exceptions")}
          </Row>
          <Field orientation="horizontal">
            <Switch
              id={`${id}-subtree`}
              checked={inputs.subtree === true}
              aria-describedby={`${id}-subtree-help`}
              onCheckedChange={(on) => set("subtree", on)}
            />
            <div className="flex flex-col gap-1">
              <FieldLabel htmlFor={`${id}-subtree`}>{t("blocklists.dialog.subtree")}</FieldLabel>
              <FieldDescription id={`${id}-subtree-help`}>{t("blocklists.dialog.help.subtree")}</FieldDescription>
            </div>
          </Field>
          {number("refresh_hours", t("blocklists.dialog.refresh"), {
            key: "blocklists.dialog.help.refresh_hours",
            values: {},
          })}
          <details className="flex flex-col gap-4 text-sm" open={GATES.some((gate) => errors[gate] !== undefined)}>
            <summary className="focus-visible:ring-ring/50 w-fit cursor-pointer rounded-sm font-medium outline-none focus-visible:ring-[3px]">
              {t("blocklists.dialog.checks")}
            </summary>
            <div className="flex flex-col gap-4 pt-3">
              {GATES.map((gate) => number(gate, t(`blocklists.dialog.gate.${gate}`), gateHelp(gate, where)))}
            </div>
          </details>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t("feedback.cancel")}
            </Button>
            <Button type="submit">{t("settings.table.done")}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

type RowProps = { id: string; label: string; help?: string; error?: string; children: React.ReactNode }

// One input of the dialog: its label, the input, its help and its error.
function Row({ id, label, help, error, children }: RowProps) {
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {children}
      {help ? <FieldDescription id={`${id}-help`}>{help}</FieldDescription> : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
