import { type FormEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { EditTitle } from "@/components/forms/edit-title"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Textarea } from "@/components/ui/textarea"
import { type DeviceInputs, deviceEdited, deviceInputs, deviceOf } from "@/features/devices/entries"
import type { GroupChoice } from "@/features/devices/view"
import type { Entry } from "@/lib/drafts/list-changes"
import type { Phrase } from "@/lib/phrase"

type DeviceFormProps = {
  // False closes the drawer. The page keeps the other props while the drawer
  // slides out, so its title does not change during the slide.
  open: boolean
  // The device to edit, or none for a new one.
  entry: Entry | undefined
  // The names of the other devices of the draft.
  taken: readonly string[]
  // The choices of "Group" (groupChoices).
  groups: (current: string) => GroupChoice[]
  onClose: () => void
  // Where the focus goes as the drawer closes, such as the row of a new
  // device. Without it, the focus goes back to the button that opened it.
  finalFocus?: () => HTMLElement | boolean | null
  onDone: (entry: Entry) => void
}

// One [[client]] of clients.toml in the form drawer (ADR-049). "Done" puts
// it in the draft, and "Save changes" sends it. The server checks each
// address and each subnet, so the form does not parse them, and the words
// of the server show on a refusal. The design is in
// docs/03-filter/03-devices.md, under "The form of a device".
export function DeviceForm({ open, onClose, finalFocus, ...rest }: DeviceFormProps) {
  const { t } = useTranslation()
  const { entry } = rest
  return (
    <FormDrawer
      open={open}
      title={
        <span className="leading-snug break-all">
          {entry ? <EditTitle text={String(entry.name ?? "")} title="devices.editTitle" /> : t("devices.addDevice")}
        </span>
      }
      onClose={onClose}
      finalFocus={finalFocus}
    >
      <DeviceFields {...rest} />
    </FormDrawer>
  )
}

const LISTS = ["addresses", "subnets"] as const

function DeviceFields({ entry, taken, groups, onDone }: Omit<DeviceFormProps, "open" | "onClose" | "finalFocus">) {
  const { t } = useTranslation()
  const id = useId()
  // What the form opened with, so a close asks only after a change.
  const [opened] = useState<DeviceInputs>(() => deviceInputs(entry))
  const [inputs, setInputs] = useState<DeviceInputs>(opened)
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const form = useRef<HTMLFormElement>(null)
  const set = (key: keyof DeviceInputs, value: string) => setInputs((old) => ({ ...old, [key]: value }))
  const say = (phrase: Phrase | undefined) => (phrase ? t(phrase.key, phrase.values) : undefined)
  // The help of an input, and its error where it has one.
  const describe = (key: string) => `${id}-${key}-help${errors[key] ? ` ${id}-${key}-error` : ""}`

  // A failed "Done" moves the focus to the first input with an error.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const built = deviceOf(inputs, taken, entry)
    if (built.ok) {
      onDone(built.entry)
      return
    }
    setErrors(built.errors)
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus())
  }

  const lines = (key: keyof DeviceInputs) => (
    <Textarea
      id={`${id}-${key}`}
      className="font-mono"
      rows={2}
      spellCheck={false}
      aria-invalid={errors[key] ? true : undefined}
      aria-describedby={describe(key)}
      value={inputs[key]}
      onChange={(event) => set(key, event.target.value)}
    />
  )

  return (
    <form ref={form} onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <Row id={`${id}-name`} label={t("devices.form.name")} error={say(errors.name)}>
          <Input
            id={`${id}-name`}
            className="font-mono"
            spellCheck={false}
            autoCapitalize="none"
            aria-invalid={errors.name ? true : undefined}
            aria-describedby={`${describe("name")}${entry ? ` ${id}-rename-help` : ""}`}
            value={inputs.name}
            onChange={(event) => set("name", event.target.value)}
          />
          <FieldDescription id={`${id}-name-help`}>{t("devices.form.nameHelp")}</FieldDescription>
          {/* A rename of a device of the read: the query log keeps the old name. */}
          {entry ? <FieldDescription id={`${id}-rename-help`}>{t("devices.form.renameHelp")}</FieldDescription> : null}
        </Row>
        <Row id={`${id}-group`} label={t("devices.group")}>
          <NativeSelect
            id={`${id}-group`}
            className="font-mono"
            value={inputs.group}
            onChange={(event) => set("group", event.target.value)}
          >
            {groups(opened.group).map((choice) => (
              <NativeSelectOption key={choice.name} value={choice.name}>
                {choice.inFile ? choice.name : t("devices.form.notInFile", { name: choice.name })}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Row>
        {LISTS.map((key) => (
          <Row
            key={key}
            id={`${id}-${key}`}
            label={t(`devices.form.${key}`)}
            help={t(`devices.form.${key}Help`)}
            error={say(errors[key])}
          >
            {lines(key)}
          </Row>
        ))}
        <details className="flex flex-col gap-4 text-sm" open={opened.arrived_on !== ""}>
          <summary className="focus-visible:ring-ring/50 w-fit cursor-pointer rounded-sm outline-none focus-visible:ring-[3px]">
            {t("devices.form.arrivedOn")}
          </summary>
          {/* The summary names the field, so its label is for a screen reader only. */}
          <div className="pt-3">
            <Field>
              <FieldLabel htmlFor={`${id}-arrived_on`} className="sr-only">
                {t("devices.form.arrivedOn")}
              </FieldLabel>
              {lines("arrived_on")}
              <FieldDescription id={`${id}-arrived_on-help`}>{t("devices.form.arrivedOnHelp")}</FieldDescription>
            </Field>
          </div>
        </details>
      </FormDrawerBody>
      <FormDrawerFooter edited={deviceEdited(opened, inputs)}>
        <FormDrawerCancel />
        <Button type="submit">{t("settings.table.done")}</Button>
      </FormDrawerFooter>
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
