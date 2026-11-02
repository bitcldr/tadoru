import { type FormEvent, type ReactNode, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { EditTitle } from "@/components/forms/edit-title"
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
import type { Phrase } from "@/lib/phrase"
import { nameEntryOf, nameInputs, otherListLine } from "@/lib/blocking/names"
import type { Entry } from "@/lib/drafts/list-changes"

type NameDialogProps = {
  list: "block" | "allow"
  // The name to edit, or none for a new one.
  entry: Entry | undefined
  // The other names of its list, and the names of the other list.
  taken: readonly string[]
  // The names of its list that the draft struck out.
  removed: readonly string[]
  other: readonly string[]
  onClose: () => void
  onDone: (entry: Entry) => void
  // A dialog that saves at once, as in the query log, gives its own words:
  // the name that it starts with, its title, its line under the title and
  // its button. `busy` holds the button while a read or a save runs, and
  // `lines` are the lines of the read and the save above the buttons.
  start?: string
  words?: { title: string; about: string; done: string }
  busy?: boolean
  lines?: ReactNode
}

// One blocked or allowed name in a dialog: "Name" and "Note". On the Rules
// page, "Done" puts it in the draft, and "Save changes" sends it. A name that
// the other list holds gets a line that says which one wins, as the user
// types.
export function NameDialog(props: NameDialogProps) {
  const { list, entry, taken, removed, other, onClose, onDone, start, words, busy = false, lines } = props
  const { t } = useTranslation()
  const id = useId()
  const [inputs, setInputs] = useState(() => nameInputs(entry ?? (start === undefined ? undefined : { name: start })))
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const form = useRef<HTMLFormElement>(null)
  const both = otherListLine(list, inputs.name, other)

  // A failed "Done" moves the focus to the first input with an error.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const built = nameEntryOf(inputs, taken, entry, removed)
    if (built.ok) {
      onDone(built.entry)
      return
    }
    setErrors(built.errors)
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus())
  }

  const field = (key: "name" | "note", mono: boolean) => {
    const error = errors[key]
    const line = key === "name" && both ? `${id}-both` : ""
    return (
      <Field data-invalid={error ? true : undefined}>
        <FieldLabel htmlFor={`${id}-${key}`}>{t(`rules.dialog.${key}`)}</FieldLabel>
        <Input
          id={`${id}-${key}`}
          className={mono ? "font-mono" : undefined}
          spellCheck={!mono}
          aria-invalid={error ? true : undefined}
          aria-describedby={`${id}-${key}-help ${error ? `${id}-${key}-error` : ""} ${line}`.trim()}
          value={inputs[key]}
          onChange={(event) => setInputs((old) => ({ ...old, [key]: event.target.value }))}
        />
        <FieldDescription id={`${id}-${key}-help`}>{t(`rules.dialog.help.${key}`)}</FieldDescription>
        {error ? <FieldError id={`${id}-${key}-error`}>{t(error.key, error.values)}</FieldError> : null}
        {/* The line comes and goes as the user types, so a screen reader reads it. */}
        {key === "name" ? (
          <div aria-live="polite">
            {both ? (
              <p
                id={line}
                className={`text-sm font-medium ${list === "block" ? "text-ochre" : "text-muted-foreground"}`}
              >
                {t(both.key, both.values)}
              </p>
            ) : null}
          </div>
        ) : null}
      </Field>
    )
  }

  const title = words ? (
    words.title
  ) : entry ? (
    <EditTitle text={String(entry.name ?? "")} />
  ) : (
    t(list === "block" ? "rules.addBlock" : "rules.addAllow")
  )
  return (
    <Dialog open onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent className="sm:max-w-lg">
        <form ref={form} onSubmit={onSubmit} className="flex flex-col gap-4" noValidate>
          <DialogHeader>
            {/* A long name breaks anywhere, so the title fits a phone. */}
            <DialogTitle className="pr-6 leading-snug break-all">{title}</DialogTitle>
            <DialogDescription>{words?.about ?? t("rules.dialog.about")}</DialogDescription>
          </DialogHeader>
          {field("name", true)}
          {field("note", false)}
          {lines}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t("feedback.cancel")}
            </Button>
            <Button type="submit" disabled={busy} aria-busy={busy}>
              {words?.done ?? t("settings.table.done")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
