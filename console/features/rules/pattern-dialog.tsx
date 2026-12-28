import { useQuery } from "@tanstack/react-query"
import { type FormEvent, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { EditTitle } from "@/components/forms/edit-title"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { ChoiceBox } from "@/components/forms/choice-box"
import { SwitchField } from "@/components/forms/switch-field"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { devicesQuery } from "@/lib/api/devices"
import { problemText } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"
import {
  groupChoices,
  MODES,
  patternChoices,
  shownGroups,
  type PatternInputs,
  patternEdited,
  patternInputs,
  patternOf,
  toggleGroup,
  withAction,
  withMode,
} from "@/features/rules/entries"
import type { Entry } from "@/lib/drafts/list-changes"
import { useCan } from "@/hooks/use-can"

type PatternDialogProps = {
  // False closes the drawer. The page keeps the other props while the drawer
  // slides out, so its title does not change during the slide.
  open: boolean
  // The pattern to edit, or none for a new one.
  entry: Entry | undefined
  // The pattern was added in this draft, so it has no read to equal.
  added: boolean
  onClose: () => void
  onDone: (entry: Entry) => void
}

// One [[regex]] pattern in the form drawer. "Done" puts it in the
// draft, and "Save changes" sends it. "Allow" grays out the answer and the
// addresses in place, and a mode other than `address` hides the addresses.
// The inputs keep them, and patternOf leaves them out of the
// entry, because the server refuses them there. The groups come from GET /api/clients as the form
// opens, through the query of devicesQuery. Where that read fails, the form
// shows only the groups that the pattern names, with the words of the
// server. The server checks the query types.
export function PatternDialog({ open, onClose, ...rest }: PatternDialogProps) {
  const { t } = useTranslation()
  const { entry } = rest
  return (
    <FormDrawer
      open={open}
      // A long pattern breaks anywhere, so the title fits a phone.
      title={
        <span className="leading-snug break-all">
          {entry ? <EditTitle text={String(entry.pattern ?? "")} /> : t("rules.addRegex")}
        </span>
      }
      description={t("rules.dialog.about")}
      onClose={onClose}
    >
      <PatternForm {...rest} />
    </FormDrawer>
  )
}

function PatternForm({ entry, added, onDone }: Omit<PatternDialogProps, "open" | "onClose">) {
  const { t } = useTranslation()
  const id = useId()
  // What the form opened with, so a close asks only after a change. The
  // groups that the pattern named stay in the list when the user checks
  // them off, even where the read lacks them.
  const [opened] = useState<PatternInputs>(() => patternInputs(entry))
  const [inputs, setInputs] = useState<PatternInputs>(opened)
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const seesGroups = useCan("clients", "view")
  const devices = useQuery({ ...devicesQuery(), enabled: seesGroups })
  const groups = shownGroups(devices)
  const form = useRef<HTMLFormElement>(null)

  const set = <K extends keyof PatternInputs>(key: K, value: PatternInputs[K]) =>
    setInputs((old) => ({ ...old, [key]: value }))

  // A failed "Done" moves the focus to the first input with an error.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const built = patternOf(inputs, entry, added)
    if (built.ok) {
      onDone(built.entry)
      return
    }
    setErrors(built.errors)
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus())
  }

  const help = (key: string) => (
    <FieldDescription id={`${id}-${key}-help`}>{t(`rules.dialog.help.${key}`)}</FieldDescription>
  )
  // A disabled field names the help of the action too, which says why.
  const text = (key: "block_v4" | "block_v6" | "note", mono: boolean, helpKey?: string, disabled = false) => (
    <Field data-disabled={disabled || undefined}>
      <FieldLabel htmlFor={`${id}-${key}`}>{t(`rules.dialog.${key}`)}</FieldLabel>
      <Input
        id={`${id}-${key}`}
        disabled={disabled}
        className={mono ? "font-mono" : undefined}
        spellCheck={!mono}
        aria-describedby={
          [helpKey ? `${id}-${helpKey}-help` : null, disabled ? `${id}-action-help` : null]
            .filter((part) => part !== null)
            .join(" ") || undefined
        }
        value={inputs[key]}
        onChange={(event) => set(key, event.target.value)}
      />
    </Field>
  )
  // An allow rule takes no answer and no address, so they are disabled for one.
  const allow = inputs.action === "allow"
  const named = inputs.groups
  const choices = groupChoices(groups.kind === "read" ? groups.names : null, opened.groups)
  const toggle = (name: string, on: boolean) => set("groups", toggleGroup(choices, named, name, on))
  const patternError = errors.pattern

  return (
    <form ref={form} onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <Field data-invalid={patternError ? true : undefined}>
          <FieldLabel htmlFor={`${id}-pattern`}>{t("rules.dialog.pattern")}</FieldLabel>
          <Input
            id={`${id}-pattern`}
            className="font-mono"
            spellCheck={false}
            aria-invalid={patternError ? true : undefined}
            aria-describedby={`${id}-pattern-help${patternError ? ` ${id}-pattern-error` : ""}`}
            value={inputs.pattern}
            onChange={(event) => set("pattern", event.target.value)}
          />
          {help("pattern")}
          {patternError ? (
            <FieldError id={`${id}-pattern-error`}>{t(patternError.key, patternError.values)}</FieldError>
          ) : null}
        </Field>
        <Field>
          <FieldLabel htmlFor={`${id}-action`}>{t("rules.dialog.action")}</FieldLabel>
          <ChoiceBox
            id={`${id}-action`}
            value={inputs.action}
            choices={patternChoices(["block", "allow"], inputs.action).map((word) => ({
              value: word.value,
              label: word.known ? t(`rules.dialog.actionOf.${word.value}`) : word.value,
            }))}
            onValueChange={(word) => setInputs((old) => withAction(old, word))}
            aria-describedby={`${id}-action-help`}
          />
          {help("action")}
        </Field>
        {/* An allow rule takes no answer and no address, so they stand under the
            action and are disabled for one, in place of a hide, so no field
            moves. The inputs keep them, and patternOf sends none for
            an allow rule. */}
        <Field data-disabled={allow || undefined}>
          <FieldLabel htmlFor={`${id}-mode`}>{t("rules.dialog.answer")}</FieldLabel>
          <ChoiceBox
            id={`${id}-mode`}
            value={inputs.mode}
            disabled={allow}
            aria-describedby={allow ? `${id}-answer-help ${id}-action-help` : `${id}-answer-help`}
            choices={[
              { value: "", label: t("rules.dialog.groupAnswer") },
              ...patternChoices(MODES, inputs.mode).map((mode) => ({
                value: mode.value,
                label: mode.known ? t(`rules.dialog.modeOf.${mode.value}`) : mode.value,
              })),
            ]}
            onValueChange={(mode) => setInputs((old) => withMode(old, mode))}
          />
          {help("answer")}
        </Field>
        {inputs.mode === "address" ? (
          <div className="flex flex-col gap-2">
            {text("block_v4", true, "address", allow)}
            {text("block_v6", true, "address", allow)}
            {help("address")}
          </div>
        ) : null}
        <SwitchField
          id={`${id}-invert`}
          label={t("rules.dialog.invert")}
          help={t("rules.dialog.help.invert")}
          checked={inputs.invert}
          onCheckedChange={(on) => set("invert", on)}
        />
        <Field>
          <FieldLabel htmlFor={`${id}-qtype`}>{t("rules.dialog.types")}</FieldLabel>
          <Textarea
            id={`${id}-qtype`}
            className="font-mono"
            rows={3}
            spellCheck={false}
            aria-describedby={`${id}-types-help`}
            value={inputs.qtype}
            onChange={(event) => set("qtype", event.target.value)}
          />
          {help("types")}
        </Field>
        <FieldSet>
          <FieldLegend variant="label">{t("rules.dialog.groups")}</FieldLegend>
          {help("groups")}
          {seesGroups ? null : <p className="text-muted-foreground text-sm">{t("feedback.closedList")}</p>}
          {seesGroups && groups.kind === "loading" ? <Loading rows={1} className="h-5 w-40" /> : null}
          {groups.kind === "failed" ? (
            <p role="alert" className="text-crimson text-sm">
              {t("rules.dialog.groupsUnread")} {problemText(groups.problem, t)}
            </p>
          ) : null}
          <div className="flex flex-col gap-2">
            {choices.map((name) => (
              <Field key={name} orientation="horizontal">
                <Checkbox
                  id={`${id}-group-${name}`}
                  checked={named.includes(name)}
                  onCheckedChange={(on) => toggle(name, on === true)}
                />
                <FieldLabel htmlFor={`${id}-group-${name}`} className="font-mono">
                  {name}
                </FieldLabel>
              </Field>
            ))}
          </div>
        </FieldSet>
        {text("note", false)}
      </FormDrawerBody>
      <FormDrawerFooter edited={patternEdited(opened, inputs)}>
        <FormDrawerCancel />
        <Button type="submit">{t("settings.table.done")}</Button>
      </FormDrawerFooter>
    </form>
  )
}
