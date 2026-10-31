"use client"

import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { EditTitle } from "@/features/rules/edit-title"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { readDevices } from "@/lib/api/devices"
import type { Problem } from "@/lib/api/problem"
import { problemText } from "@/lib/feedback/problem-message"
import type { Phrase } from "@/lib/phrase"
import {
  groupChoices,
  MODES,
  type PatternInputs,
  patternInputs,
  patternOf,
  toggleGroup,
  withAction,
  withMode,
} from "@/features/rules/entries"
import type { Entry } from "@/lib/drafts/list-changes"

type PatternDialogProps = {
  // The pattern to edit, or none for a new one.
  entry: Entry | undefined
  // The pattern was added in this draft, so it has no read to equal.
  added: boolean
  onClose: () => void
  onDone: (entry: Entry) => void
}

// The groups of GET /api/clients: loading, their names, or the problem of the
// read.
type Groups = { kind: "loading" } | { kind: "read"; names: string[] } | { kind: "failed"; problem: Problem }

// One [[regex]] pattern in a dialog. "Done" puts it in the draft, and "Save
// changes" sends it. "Allow" hides the answer and the addresses, and a mode
// other than `address` hides the addresses. The inputs keep them, and
// patternOf leaves them out of the entry, because the server refuses them
// there. The groups come from GET /api/clients as the dialog
// opens. Where that read fails, the dialog shows only the groups that the
// pattern names, with the words of the server. The server checks the query
// types.
export function PatternDialog({ entry, added, onClose, onDone }: PatternDialogProps) {
  const { t } = useTranslation()
  const id = useId()
  const [inputs, setInputs] = useState<PatternInputs>(() => patternInputs(entry))
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const [groups, setGroups] = useState<Groups>({ kind: "loading" })
  // The groups that the pattern named as the dialog opened. They stay in
  // the list when the user checks them off, even where the read lacks them.
  const [opened] = useState(() => patternInputs(entry).groups)
  const form = useRef<HTMLFormElement>(null)
  useEffect(() => {
    const controller = new AbortController()
    void readDevices(controller.signal).then((result) => {
      if (controller.signal.aborted) return
      setGroups(
        result.ok
          ? { kind: "read", names: result.data.groups.map((group) => group.name) }
          : { kind: "failed", problem: result.problem },
      )
    })
    return () => controller.abort()
  }, [])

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
  const text = (key: "block_v4" | "block_v6" | "note", mono: boolean, helpKey?: string) => (
    <Field>
      <FieldLabel htmlFor={`${id}-${key}`}>{t(`rules.dialog.${key}`)}</FieldLabel>
      <Input
        id={`${id}-${key}`}
        className={mono ? "font-mono" : undefined}
        spellCheck={!mono}
        aria-describedby={helpKey ? `${id}-${helpKey}-help` : undefined}
        value={inputs[key]}
        onChange={(event) => set(key, event.target.value)}
      />
    </Field>
  )
  const block = inputs.action !== "allow"
  const named = inputs.groups
  const choices = groupChoices(groups.kind === "read" ? groups.names : null, opened)
  const toggle = (name: string, on: boolean) => set("groups", toggleGroup(choices, named, name, on))
  const patternError = errors.pattern

  return (
    <Dialog open onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <form ref={form} onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
          <DialogHeader>
            {/* A long pattern breaks anywhere, so the title fits a phone. */}
            <DialogTitle className="pr-6 leading-snug break-all">
              {entry ? <EditTitle text={String(entry.pattern ?? "")} /> : t("rules.addRegex")}
            </DialogTitle>
            <DialogDescription>{t("rules.dialog.about")}</DialogDescription>
          </DialogHeader>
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
            <NativeSelect
              id={`${id}-action`}
              value={inputs.action}
              onChange={(event) => setInputs((old) => withAction(old, event.target.value))}
            >
              {["block", "allow"].map((word) => (
                <NativeSelectOption key={word} value={word}>
                  {t(`rules.dialog.actionOf.${word}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Field orientation="horizontal">
            <Switch
              id={`${id}-invert`}
              checked={inputs.invert}
              aria-describedby={`${id}-invert-help`}
              onCheckedChange={(on) => set("invert", on)}
            />
            <div className="flex flex-col gap-1">
              <FieldLabel htmlFor={`${id}-invert`}>{t("rules.dialog.invert")}</FieldLabel>
              {help("invert")}
            </div>
          </Field>
          {block ? (
            <Field>
              <FieldLabel htmlFor={`${id}-mode`}>{t("rules.dialog.answer")}</FieldLabel>
              <NativeSelect
                id={`${id}-mode`}
                value={inputs.mode}
                aria-describedby={`${id}-answer-help`}
                onChange={(event) => setInputs((old) => withMode(old, event.target.value))}
              >
                <NativeSelectOption value="">{t("rules.dialog.groupAnswer")}</NativeSelectOption>
                {MODES.map((mode) => (
                  <NativeSelectOption key={mode} value={mode}>
                    {t(`rules.dialog.modeOf.${mode}`)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              {help("answer")}
            </Field>
          ) : null}
          {block && inputs.mode === "address" ? (
            <div className="flex flex-col gap-2">
              {text("block_v4", true, "address")}
              {text("block_v6", true, "address")}
              {help("address")}
            </div>
          ) : null}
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
            {groups.kind === "loading" ? <Loading rows={1} className="h-5 w-40" /> : null}
            {groups.kind === "failed" ? (
              <p role="alert" className="text-crimson text-sm font-medium">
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
                  <FieldLabel htmlFor={`${id}-group-${name}`} className="font-mono font-normal">
                    {name}
                  </FieldLabel>
                </Field>
              ))}
            </div>
          </FieldSet>
          {text("note", false)}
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
