import { useQuery } from "@tanstack/react-query"
import { type FormEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { EditTitle } from "@/components/forms/edit-title"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import {
  type GroupInputs,
  groupEdited,
  groupInputs,
  groupOf,
  MODES,
  sourceChoices,
  toggleSource,
  withMode,
} from "@/features/devices/entries"
import { settingsQuery } from "@/lib/api/settings"
import type { Entry } from "@/lib/drafts/list-changes"
import { problemText } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"

type GroupFormProps = {
  // False closes the drawer. The page keeps the other props while the drawer
  // slides out, so its title does not change during the slide.
  open: boolean
  // The group to edit, or none for a new one.
  entry: Entry | undefined
  // The names of the other groups of the draft.
  taken: readonly string[]
  onClose: () => void
  // Where the focus goes as the drawer closes, such as the menu of the row.
  finalFocus?: () => HTMLElement | boolean | null
  // `edited` is false where the inputs equal those that the form opened with.
  onDone: (entry: Entry, edited: boolean) => void
}

// One [[group]] of clients.toml in the form drawer (ADR-049). "Done" puts it
// in the draft, and "Save changes" sends it. The name of a group does not
// change after its add (decision 156), so only a new group has an input for
// it. The ids of the lists come from GET /api/blocking as the form opens.
// The own names of the group are two text areas, one name on each line
// (decision 158). The design is in docs/03-filter/03-devices.md, under "The
// form of a group".
export function GroupForm({ open, onClose, finalFocus, ...rest }: GroupFormProps) {
  const { t } = useTranslation()
  const { entry } = rest
  return (
    <FormDrawer
      open={open}
      title={
        <span className="leading-snug break-all">
          {entry ? <EditTitle text={String(entry.name ?? "")} title="devices.editTitle" /> : t("devices.addGroup")}
        </span>
      }
      onClose={onClose}
      finalFocus={finalFocus}
    >
      <GroupFields {...rest} />
    </FormDrawer>
  )
}

// The choices of each part of "More of the answer", after "As blocking.toml
// says".
const MORE = [
  { key: "cname_blocking", label: "devices.form.cname", choices: ["yes", "no"] },
  { key: "canary", label: "devices.form.canary", choices: ["yes", "no"] },
  { key: "private_relay", label: "devices.form.relay", choices: ["block", "allow"] },
] as const

function GroupFields({ entry, taken, onDone }: Omit<GroupFormProps, "open" | "onClose">) {
  const { t } = useTranslation()
  const id = useId()
  // What the form opened with, so a close asks only after a change. An id
  // that the entry named stays in the list when the user checks it off.
  const [opened] = useState<GroupInputs>(() => groupInputs(entry))
  const [inputs, setInputs] = useState<GroupInputs>(opened)
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const blocking = useQuery(settingsQuery("blocking"))
  const read = blocking.data ? (blocking.data.settings.source ?? []).map((source) => source.id) : null
  const choices = sourceChoices(read, opened.named)
  const form = useRef<HTMLFormElement>(null)
  const set = <K extends keyof GroupInputs>(key: K, value: GroupInputs[K]) =>
    setInputs((old) => ({ ...old, [key]: value }))
  const say = (phrase: Phrase | undefined) => (phrase ? t(phrase.key, phrase.values) : undefined)
  // The help of an input, and its error where it has one.
  const describe = (key: string, help = `${id}-${key}-help`) => `${help}${errors[key] ? ` ${id}-${key}-error` : ""}`

  // A failed "Done" moves the focus to the first input with an error.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const built = groupOf(inputs, taken, entry)
    if (built.ok) {
      onDone(built.entry, groupEdited(opened, inputs))
      return
    }
    setErrors(built.errors)
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus())
  }

  // The help of the names shows once, under "Blocked names", and both fields
  // point to it.
  const names = (key: "block" | "allow", label: string) => (
    <Row
      id={`${id}-${key}`}
      label={label}
      help={key === "block" ? t("devices.form.namesHelp") : undefined}
      helpId={`${id}-names-help`}
      error={say(errors[key])}
    >
      <Textarea
        id={`${id}-${key}`}
        className="font-mono"
        rows={3}
        spellCheck={false}
        aria-invalid={errors[key] ? true : undefined}
        aria-describedby={describe(key, `${id}-names-help`)}
        value={inputs[key]}
        onChange={(event) => set(key, event.target.value)}
      />
    </Row>
  )
  const address = (key: "block_v4" | "block_v6") => (
    <Row id={`${id}-${key}`} label={t(`devices.form.${key}`)} error={say(errors[key])}>
      <Input
        id={`${id}-${key}`}
        className="font-mono"
        spellCheck={false}
        aria-invalid={errors[key] ? true : undefined}
        aria-describedby={errors[key] ? `${id}-${key}-error` : undefined}
        value={inputs[key]}
        onChange={(event) => set(key, event.target.value)}
      />
    </Row>
  )
  // The words of a later server stay as one more choice, by their own name.
  const known = (value: string, words: readonly string[]) => value === "" || words.includes(value)

  return (
    <form ref={form} onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {entry === undefined ? (
          <Row id={`${id}-name`} label={t("devices.form.name")} error={say(errors.name)}>
            <Input
              id={`${id}-name`}
              className="font-mono"
              spellCheck={false}
              autoCapitalize="none"
              aria-invalid={errors.name ? true : undefined}
              aria-describedby={errors.name ? `${id}-name-error` : undefined}
              value={inputs.name}
              onChange={(event) => set("name", event.target.value)}
            />
          </Row>
        ) : null}
        <Field orientation="horizontal">
          <Switch
            id={`${id}-blocking`}
            checked={inputs.blocking}
            aria-describedby={inputs.blocking ? undefined : `${id}-blocking-help`}
            onCheckedChange={(on) => set("blocking", on)}
          />
          <div className="flex flex-col gap-1">
            <FieldLabel htmlFor={`${id}-blocking`}>{t("devices.form.blocking")}</FieldLabel>
            {inputs.blocking ? null : (
              <FieldDescription id={`${id}-blocking-help`}>{t("devices.form.blockingOff")}</FieldDescription>
            )}
          </div>
        </Field>
        <FieldSet>
          <FieldLegend variant="label">{t("devices.form.lists")}</FieldLegend>
          {/* A word of a later server checks neither choice until the user picks one. */}
          <RadioGroup
            value={inputs.sources === "other" ? "" : inputs.sources}
            onValueChange={(value) => set("sources", value === "named" ? "named" : "all")}
          >
            {(["all", "named"] as const).map((choice) => (
              <Label key={choice} className="flex items-start gap-3">
                <RadioGroupItem value={choice} className="mt-0.5" />
                {t(choice === "all" ? "devices.form.allLists" : "devices.form.namedLists")}
              </Label>
            ))}
          </RadioGroup>
          {inputs.sources === "named" ? (
            <div className="flex flex-col gap-2 pl-7">
              {blocking.isPending ? <Loading rows={1} className="h-5 w-40" /> : null}
              {blocking.error ? (
                <p role="alert" className="text-crimson text-sm">
                  {t("devices.form.listsFailed")} {problemText(blocking.error, t)}
                </p>
              ) : null}
              {choices.map((source) => (
                <Field key={source} orientation="horizontal">
                  <Checkbox
                    id={`${id}-source-${source}`}
                    checked={inputs.named.includes(source)}
                    onCheckedChange={(on) => set("named", toggleSource(inputs.named, source, on === true))}
                  />
                  <FieldLabel htmlFor={`${id}-source-${source}`} className="font-mono">
                    {source}
                  </FieldLabel>
                </Field>
              ))}
              {inputs.named.length === 0 ? (
                <p className="text-muted-foreground text-sm">{t("devices.form.noLists")}</p>
              ) : null}
            </div>
          ) : null}
        </FieldSet>
        {names("block", t("devices.form.blocked"))}
        {names("allow", t("devices.form.allowed"))}
        <Row id={`${id}-mode`} label={t("devices.form.answer")}>
          <NativeSelect
            id={`${id}-mode`}
            value={inputs.mode}
            onChange={(event) => setInputs((old) => withMode(old, event.target.value))}
          >
            <NativeSelectOption value="">{t("devices.form.answerFile")}</NativeSelectOption>
            {MODES.map((mode) => (
              <NativeSelectOption key={mode} value={mode}>
                {t(`devices.answer.${mode}`)}
              </NativeSelectOption>
            ))}
            {known(inputs.mode, MODES) ? null : (
              <NativeSelectOption value={inputs.mode}>{inputs.mode}</NativeSelectOption>
            )}
          </NativeSelect>
        </Row>
        {inputs.mode === "address" ? (
          <div className="flex flex-col gap-2">
            {address("block_v4")}
            {address("block_v6")}
          </div>
        ) : null}
        <details className="flex flex-col gap-4 text-sm" open={MORE.some((part) => opened[part.key] !== "")}>
          <summary className="focus-visible:ring-ring/50 w-fit cursor-pointer rounded-sm outline-none focus-visible:ring-[3px]">
            {t("devices.form.more")}
          </summary>
          <div className="flex flex-col gap-4 pt-3">
            {MORE.map((part) => (
              <Row key={part.key} id={`${id}-${part.key}`} label={t(part.label)}>
                <NativeSelect
                  id={`${id}-${part.key}`}
                  value={inputs[part.key]}
                  onChange={(event) => set(part.key, event.target.value)}
                >
                  <NativeSelectOption value="">{t("devices.form.asFile")}</NativeSelectOption>
                  {part.choices.map((choice) => (
                    <NativeSelectOption key={choice} value={choice}>
                      {t(`devices.form.choice.${choice}`)}
                    </NativeSelectOption>
                  ))}
                  {known(inputs[part.key], part.choices) ? null : (
                    <NativeSelectOption value={inputs[part.key]}>{inputs[part.key]}</NativeSelectOption>
                  )}
                </NativeSelect>
              </Row>
            ))}
          </div>
        </details>
      </FormDrawerBody>
      <FormDrawerFooter edited={groupEdited(opened, inputs)}>
        <FormDrawerCancel />
        <Button type="submit">{t("settings.table.done")}</Button>
      </FormDrawerFooter>
    </form>
  )
}

type RowProps = {
  id: string
  label: string
  help?: string
  helpId?: string
  error?: string
  children: React.ReactNode
}

// One input of the form: its label, the input, its help and its error.
function Row({ id, label, help, helpId = `${id}-help`, error, children }: RowProps) {
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {children}
      {help ? <FieldDescription id={helpId}>{help}</FieldDescription> : null}
      {error ? <FieldError id={`${id}-error`}>{error}</FieldError> : null}
    </Field>
  )
}
