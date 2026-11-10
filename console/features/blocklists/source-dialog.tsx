import { type FormEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel, FieldTitle } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Switch } from "@/components/ui/switch"
import { useApi } from "@/contexts/api"
import { BACK_WORDS } from "@/features/blocklists/catalog"
import {
  type Action,
  actionOf,
  actionWords,
  gateHelp,
  GATES,
  offersAction,
  placesOf,
  SOURCE_MEMBERS,
  type SourceInputs,
  sourceInputs,
  sourceOf,
  type Where,
} from "@/features/blocklists/sources"
import { inputsEdited } from "@/lib/form-close"
import type { Phrase } from "@/lib/phrase"
import type { Entry } from "@/lib/drafts/list-changes"

type SourceDialogProps = {
  // False closes the drawer. The page keeps the other props while the drawer
  // slides out, so its title does not change during the slide.
  open: boolean
  // The source to edit, or none for a new one.
  entry: Entry | undefined
  // The source was added in this draft, so it has no read to equal.
  added: boolean
  // The entry of the read for this source, or none for a new source and for
  // a source that the draft added.
  base: Entry | undefined
  // The ids of the other sources of the draft.
  taken: readonly string[]
  onClose: () => void
  onDone: (entry: Entry) => void
}

// One source of blocking.toml in the form drawer (ADR-049). "Done" puts it
// in the draft, and "Save changes" sends it. The id of a source of the read
// does not change (ADR-040.5), so only a new source has "Name". The line
// under the title follows what the list does, so the dialog keeps the action
// that the form picked. Each open starts from the action of the entry.
export function SourceDialog({ open, onClose, ...rest }: SourceDialogProps) {
  const { t } = useTranslation()
  const { entry } = rest
  const api = useApi()
  const [picked, setPicked] = useState<Action | null>(null)
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) setPicked(null)
  }
  const action = picked ?? actionOf(entry?.action)
  return (
    <FormDrawer
      open={open}
      title={entry ? t("blocklists.dialog.editTitle", { id: String(entry.id ?? "") }) : t("blocklists.dialog.newTitle")}
      description={t(actionWords(action).about)}
      onClose={onClose}
    >
      <SourceForm {...rest} offered={api.kind === "ready" && offersAction(api.spec)} onAction={setPicked} />
    </FormDrawer>
  )
}

type SourceFormProps = Omit<SourceDialogProps, "open" | "onClose"> & {
  // The server knows `action`, so the form offers "What the list does".
  offered: boolean
  onAction: (action: Action) => void
  // The values that a new source starts with, such as those of a known list.
  start?: Entry
  // The places that "Where the list is" offers.
  places?: readonly Where[]
  // The form shows second in its drawer, after the picker of a known list.
  // Its "Back" goes back to the picker, and loses the inputs (ADR-070.3).
  back?: { onBack: () => void }
}

// The fields of a source and its footer. The drawer of a known list shows it
// as its second view (catalog-drawer.tsx).
export function SourceForm({
  entry,
  added,
  base,
  taken,
  offered,
  onDone,
  onAction,
  start,
  places = placesOf(false),
  back,
}: SourceFormProps) {
  const { t } = useTranslation()
  const id = useId()
  // What the form opened with, so a close asks only after a change.
  const [opened] = useState<SourceInputs>(() => sourceInputs(start ?? entry, base))
  const [inputs, setInputs] = useState<SourceInputs>(opened)
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const set = (key: string, value: string | boolean) => {
    setInputs((old) => ({ ...old, [key]: value }))
    if (key === "action") onAction(actionOf(value))
  }
  const where: Where = inputs.where === "path" ? "path" : "url"
  // An allow list takes no "Its allow rules cancel", and some words follow
  // the action (actionWords).
  const action = actionOf(inputs.action)
  const actionKeys = actionWords(action)
  const say = (phrase: Phrase | undefined) => (phrase ? t(phrase.key, phrase.values) : undefined)

  const form = useRef<HTMLFormElement>(null)
  // The help of an input, and its error where it has one.
  const describe = (key: string) => `${id}-${key}-help${errors[key] ? ` ${id}-${key}-error` : ""}`

  // A failed "Done" moves the focus to the first input with an error.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const built = sourceOf(inputs, taken, entry, added, base)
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
    <form ref={form} onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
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
        {places.length === 1 ? (
          // One place is no choice, so the form names it as text.
          <Field>
            <FieldTitle>{t("blocklists.dialog.where")}</FieldTitle>
            <p className="text-sm">{t(`blocklists.dialog.${where}`)}</p>
          </Field>
        ) : (
          <Row id={`${id}-where`} label={t("blocklists.dialog.where")}>
            <NativeSelect id={`${id}-where`} value={where} onChange={(event) => set("where", event.target.value)}>
              {places.map((place) => (
                <NativeSelectOption key={place} value={place}>
                  {t(`blocklists.dialog.${place}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Row>
        )}
        <Row
          id={`${id}-origin`}
          label={t(where === "url" ? "blocklists.dialog.urlLabel" : "blocklists.dialog.pathLabel")}
          help={t(`blocklists.dialog.help.${where}`)}
          error={say(errors.origin)}
        >
          {text("origin")}
        </Row>
        {offered ? (
          <Row id={`${id}-action`} label={t("blocklists.dialog.action")} help={t("blocklists.dialog.help.action")}>
            {choice("action")}
          </Row>
        ) : null}
        <Row id={`${id}-format`} label={t("blocklists.dialog.format")} help={t("blocklists.dialog.help.format")}>
          {choice("format")}
        </Row>
        {action === "allow" ? null : (
          <Row
            id={`${id}-exceptions`}
            label={t("blocklists.dialog.exceptions")}
            help={t("blocklists.dialog.help.exceptions")}
          >
            {choice("exceptions")}
          </Row>
        )}
        <Field orientation="horizontal">
          <Switch
            id={`${id}-subtree`}
            checked={inputs.subtree === true}
            aria-describedby={`${id}-subtree-help`}
            onCheckedChange={(on) => set("subtree", on)}
          />
          <div className="flex flex-col gap-1">
            <FieldLabel htmlFor={`${id}-subtree`}>{t(actionKeys.subtree)}</FieldLabel>
            <FieldDescription id={`${id}-subtree-help`}>{t(actionKeys.subtreeHelp)}</FieldDescription>
          </div>
        </Field>
        {number("refresh_hours", t("blocklists.dialog.refresh"), {
          key: "blocklists.dialog.help.refresh_hours",
          values: {},
        })}
        <details className="flex flex-col gap-4 text-sm" open={GATES.some((gate) => errors[gate] !== undefined)}>
          <summary className="focus-visible:ring-ring/50 w-fit cursor-pointer rounded-sm outline-none focus-visible:ring-[3px]">
            {t("blocklists.dialog.checks")}
          </summary>
          <div className="flex flex-col gap-4 pt-3">
            {GATES.map((gate) => number(gate, t(`blocklists.dialog.gate.${gate}`), gateHelp(gate, where)))}
          </div>
        </details>
      </FormDrawerBody>
      {back ? (
        <FormDrawerFooter edited={inputsEdited(opened, inputs)} onBack={back.onBack} backLoses armed={BACK_WORDS}>
          <FormDrawerCancel word="back" />
          <Button type="submit">{t("settings.table.done")}</Button>
        </FormDrawerFooter>
      ) : (
        <FormDrawerFooter edited={inputsEdited(opened, inputs)}>
          <FormDrawerCancel />
          <Button type="submit">{t("settings.table.done")}</Button>
        </FormDrawerFooter>
      )}
    </form>
  )
}

type RowProps = { id: string; label: string; help?: string; error?: string; children: React.ReactNode }

// One input of the form: its label, the input, its help and its error.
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
