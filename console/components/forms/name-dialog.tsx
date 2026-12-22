import { type FormEvent, type ReactNode, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { EditTitle } from "@/components/forms/edit-title"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import type { Phrase } from "@/lib/phrase"
import { nameEdited, nameEntryOf, nameOpened, otherListLine } from "@/lib/blocking/names"
import type { Entry } from "@/lib/drafts/list-changes"

type NameDialogProps = {
  // False closes the drawer. The page keeps the other props while the drawer
  // slides out, so its words do not change during the slide.
  open: boolean
  // The form has slid out. The panel that it replaced, such as the path of
  // an answer, comes back then (FormDrawer).
  onClosed?: () => void
  // Where the focus goes as the drawer closes, as in FormDrawer.
  finalFocus?: () => HTMLElement | boolean | null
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
  // A form that saves at once, as in the query log, gives its own words:
  // the name that it starts with, its title, its line under the title and
  // its button. `busy` holds the button while a read or a save runs.
  // `sending` holds the drawer while a save runs, so nothing closes it.
  // `lines` are the lines of the read and the save above the buttons.
  start?: string
  words?: { title: string; about: string; done: string }
  busy?: boolean
  sending?: boolean
  lines?: ReactNode
}

type FormProps = Omit<NameDialogProps, "open" | "onClosed" | "finalFocus" | "words" | "onClose"> & { done: string }

// One blocked or allowed name in the form drawer: "Name" and
// "Note". On the Rules page, "Done" puts it in the draft, and "Save changes"
// sends it. A name that the other list holds gets a line that says which one
// wins, as the user types. The query log opens it from the path panel, and
// there it shows alone: the panel hides until the form is gone, and the focus
// goes back to the button that opened it.
export function NameDialog({ open, onClosed, finalFocus, words, onClose, ...rest }: NameDialogProps) {
  const { t } = useTranslation()
  const { list, entry } = rest
  const title = words ? (
    words.title
  ) : entry ? (
    <EditTitle text={String(entry.name ?? "")} />
  ) : (
    t(list === "block" ? "rules.addBlock" : "rules.addAllow")
  )
  return (
    <FormDrawer
      open={open}
      onClosed={onClosed}
      finalFocus={finalFocus}
      // A long name breaks anywhere, so the title fits a phone.
      title={<span className="leading-snug break-all">{title}</span>}
      description={words?.about ?? t("rules.dialog.about")}
      onClose={onClose}
    >
      <NameForm {...rest} done={words?.done ?? t("settings.table.done")} />
    </FormDrawer>
  )
}

function NameForm(props: FormProps) {
  const { list, entry, taken, removed, other, onDone, start, done, busy = false, sending = false, lines } = props
  const { t } = useTranslation()
  const id = useId()
  // What the form opened with, so a close asks only after a change.
  const [opened] = useState(() => nameOpened(entry, start))
  const [inputs, setInputs] = useState(opened)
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
              <p id={line} className={`text-sm ${list === "block" ? "text-ochre" : "text-muted-foreground"}`}>
                {t(both.key, both.values)}
              </p>
            ) : null}
          </div>
        ) : null}
      </Field>
    )
  }

  return (
    <form ref={form} onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {field("name", true)}
        {field("note", false)}
        {lines}
      </FormDrawerBody>
      <FormDrawerFooter edited={nameEdited(opened, inputs)} sending={sending}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {done}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
