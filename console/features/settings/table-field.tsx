import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { RuleWords } from "@/components/forms/rule-words"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { SwitchField } from "@/components/forms/switch-field"
import { OPEN_ROW_CLASS, pressRow } from "@/components/tables/press-row"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input as TextInput } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { afterUse, offersPicker, type PickerEvent, type PickerView, pickerView } from "@/features/settings/catalog"
import { ForwarderPicker } from "@/features/settings/forwarder-picker"
import { useShown } from "@/hooks/use-kept"
import { takesDone } from "@/lib/form-close"
import type { Phrase } from "@/lib/phrase"
import type { Field as SettingField } from "@/lib/drafts/fields"
import {
  type Entry,
  type EntryInputs,
  entriesOf,
  entryInputs,
  entryEdited,
  entryName,
  entryOf,
  entrySummary,
  entryTitle,
  hidesNote,
  isTableKey,
  type Member,
  ruleWords,
  TABLE_MEMBERS,
  type TableKey,
} from "@/lib/drafts/tables"
import { inputOf } from "@/lib/drafts/values"

// The open entry form: the place of the entry that it edits, or "new", and
// the entry as it opened. The drawer keeps it while it slides out, so its
// title does not change.
type Opened = { place: number | "new"; entry?: Entry }

type TableFieldProps = {
  // The id of the setting, which a refusal scrolls to, and of its label
  // and help.
  id: string
  field: SettingField
  // The value of the server, for a viewer.
  value: unknown
  // The JSON text of the entries in the form, for a writer.
  input: string
  writer: boolean
  onInput: (key: string, input: string) => void
}

// A list of tables, such as the forwards of a suffix. Each entry is a
// row with its name in the mono face and one line that says what it does. A
// rule of who can transfer a zone is one line: "From" and its networks, its
// keys, its pins, or more than one, and whether it asks for TLS or QUIC. A
// writer edits an entry in the form drawer, removes it, or adds one. The
// change goes into the draft as the whole list, and "Review and save" sends
// it.
export function TableField({ id, field, value, input, writer, onInput }: TableFieldProps) {
  const { t } = useTranslation()
  const [open, setOpen] = useState<Opened | null>(null)
  // The drawer keeps its last form while it slides out.
  const shown = useShown(open)
  if (!isTableKey(field.key)) return null
  const table = field.key
  const entries = writer ? entriesOf(parse(input)) : entriesOf(value)
  const put = (list: readonly Entry[]) => onInput(field.key, JSON.stringify(list))
  // "Done" puts the entry in the list only while the form is open (takesDone).
  function done(entry: Entry) {
    const form = takesDone(open !== null) ? open : null
    if (form === null) return
    put(form.place === "new" ? [...entries, entry] : entries.map((old, place) => (place === form.place ? entry : old)))
    setOpen(null)
  }

  return (
    <div
      id={id}
      tabIndex={-1}
      role="group"
      aria-labelledby={`${id}-label`}
      aria-describedby={`${id}-help`}
      className="flex w-full max-w-xl flex-col items-start gap-3 outline-none @4xl:max-w-none"
    >
      {entries.length === 0 ? (
        // A table can say what no entry means, such as "Nobody can transfer
        // a zone." Another table says "No entries."
        <p className="text-muted-foreground text-sm">
          {t([`settings.table.emptyOf.${table}`, "settings.table.empty"])}
        </p>
      ) : (
        <ul className="w-full divide-y rounded-lg border">
          {entries.map((entry, index) => {
            const name = entryName(table, entry)
            const summary = entrySummary(table, entry)
            return (
              // The keyboard opens the entry through its button "Edit".
              // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions
              <li
                key={`${name}-${index}`}
                onClick={writer ? pressRow : undefined}
                className={`flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2 ${writer ? OPEN_ROW_CLASS : ""}`}
              >
                <span className="flex min-w-0 flex-1 flex-col">
                  {summary === null ? (
                    <RuleLine rule={entry} />
                  ) : (
                    <>
                      <span className="font-mono text-sm break-all">{name}</span>
                      <span className="text-muted-foreground text-sm break-words">
                        {t(summary.key, summary.values)}
                      </span>
                    </>
                  )}
                </span>
                {writer ? (
                  <span className="flex gap-1">
                    <Button
                      variant="ghost"
                      size="sm"
                      data-open-row=""
                      aria-label={t("settings.table.editLabel", { suffix: name })}
                      onClick={() => setOpen({ place: index, entry })}
                    >
                      {t("settings.table.edit")}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-label={t("settings.table.removeLabel", { suffix: name })}
                      onClick={() => put(entries.filter((_, other) => other !== index))}
                    >
                      {t("settings.table.remove")}
                    </Button>
                  </span>
                ) : null}
              </li>
            )
          })}
        </ul>
      )}
      {writer ? (
        <Button variant="outline" size="sm" onClick={() => setOpen({ place: "new" })}>
          {t(`settings.table.add.${table}`)}
        </Button>
      ) : null}
      {shown === null ? null : (
        <EntryDialog
          open={open !== null}
          table={table}
          entry={shown.item.entry}
          onClose={() => setOpen(null)}
          onDone={done}
        />
      )}
    </div>
  )
}

// "From 192.0.2.53, 2001:db8::53", "Signed with the key xfr.example", a
// pin, or more than one, with the networks, the keys and the pins in the
// mono face.
function RuleLine({ rule }: { rule: Entry }) {
  return (
    <span className="text-sm break-words">
      <RuleWords words={ruleWords(rule)} />
    </span>
  )
}

// The input of a table field: the JSON text of the draft, or of the value.
export function tableInput(field: SettingField, value: unknown, input: string | boolean): string {
  return typeof input === "string" ? input : String(inputOf(field, value))
}

type EntryDialogProps = {
  // False closes the drawer.
  open: boolean
  table: TableKey
  // The entry to edit, or none for a new entry.
  entry: Entry | undefined
  onClose: () => void
  onDone: (entry: Entry) => void
}

// One entry of a list of tables, in the form drawer. "Done" puts it
// in the list of the form, and the save of the form sends it.
function EntryDialog({ open, table, entry, onClose, onDone }: EntryDialogProps) {
  const { t } = useTranslation()
  const title = entry ? entryTitle(table, entry) : null
  return (
    <FormDrawer
      open={open}
      title={
        <span className="leading-snug break-all">
          {title ? <RuleWords words={title} /> : t(`settings.table.add.${table}`)}
        </span>
      }
      description={t(`settings.table.about.${table}`)}
      onClose={onClose}
    >
      <EntryForm open={open} table={table} entry={entry} onDone={onDone} />
    </FormDrawer>
  )
}

// The form of an entry. A forward also offers "Pick a public forwarder" under
// "Servers" (offersPicker). The picker then takes the place of the <form>
// element, as the second view of the drawer, so the inputs stay and Enter in
// its search sends nothing. "Back", "Use this forwarder" and each close by the
// user show the form again, with the focus on the button.
function EntryForm({ open, table, entry, onDone }: Pick<EntryDialogProps, "open" | "table" | "entry" | "onDone">) {
  const id = useId()
  const { t } = useTranslation()
  // What the form opened with, so a close asks only after a change.
  const [opened] = useState<EntryInputs>(() => entryInputs(table, entry))
  const [inputs, setInputs] = useState<EntryInputs>(opened)
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const set = (key: string, input: string | boolean) => setInputs((old) => ({ ...old, [key]: input }))
  const edited = entryEdited(table, opened, inputs)
  // The entry form only opens for a writer of a list that is not read-only.
  const picker = offersPicker("forward", { table, key: "to" }, true)
  const [view, setView] = useState<PickerView>("form")
  // Each return to the form from the picker, after which the button takes the focus.
  const [returns, setReturns] = useState(0)
  const pickButton = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (returns > 0) pickButton.current?.focus()
  }, [returns])
  function go(event: Exclude<PickerEvent, "close">) {
    const next = pickerView(view, event)
    setView(next)
    if (next === "form") setReturns((count) => count + 1)
  }
  // A note of a forward does not go with an entry that is validated. A word
  // of a newer server keeps the note.
  const noNote = hidesNote(table, inputs)
  const shown = TABLE_MEMBERS[table].filter((member) => !(noNote && member.key === "note"))

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const sent = noNote ? { ...inputs, note: "" } : inputs
    const built = entryOf(table, sent, entry)
    if (built.ok) onDone(built.entry)
    else setErrors(built.errors)
  }

  return view === "picker" ? (
    <ForwarderPicker
      key="picker"
      open={open}
      target="forward"
      list={String(inputs.to ?? "")}
      back={{ onBack: () => go("back"), edited }}
      onUse={(changes) => {
        setInputs((old) => afterUse(old, changes))
        go("use")
      }}
    />
  ) : (
    <form key="form" onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {shown.map((member) => (
          <MemberField
            key={member.key}
            id={`${id}-${member.key}`}
            table={table}
            member={member}
            input={inputs[member.key] ?? ""}
            error={errors[member.key]}
            onInput={set}
            action={
              picker && member.key === "to" ? (
                // In a div, because a field gives each child the whole width.
                <div>
                  <Button
                    ref={pickButton}
                    type="button"
                    variant="link"
                    size="sm"
                    className="h-auto p-0"
                    onClick={() => go("pick")}
                  >
                    {t("settings.catalog.openForward")}
                  </Button>
                </div>
              ) : undefined
            }
          />
        ))}
      </FormDrawerBody>
      <FormDrawerFooter edited={edited}>
        <FormDrawerCancel />
        <Button type="submit">{t("settings.table.done")}</Button>
      </FormDrawerFooter>
    </form>
  )
}

type MemberFieldProps = {
  id: string
  table: TableKey
  member: Member
  input: string | boolean
  error: Phrase | undefined
  onInput: (key: string, input: string | boolean) => void
  // A button under the control, such as "Pick a public forwarder" under "Servers".
  action?: ReactNode
}

function MemberField({ id, table, member, input, error, onInput, action }: MemberFieldProps) {
  const { t } = useTranslation()
  const names = `settingsTableMembers.${table}.${member.key}`
  const help = `${id}-help`
  const common = { id, "aria-invalid": error ? true : undefined, "aria-describedby": help }
  const text = String(input)
  // A switch has its label and its help beside it, as each switch of a form.
  if (member.kind === "switch") {
    return (
      <SwitchField
        id={id}
        label={t(`${names}.label`)}
        help={t(`${names}.help`)}
        checked={input === true}
        onCheckedChange={(on) => onInput(member.key, on)}
      />
    )
  }
  let control: React.ReactNode
  switch (member.kind) {
    case "choice":
      control = (
        <ChoiceBox
          {...common}
          value={text}
          placeholder={t("settings.notSet")}
          // A word of a newer server stays as one more choice.
          choices={[...(member.choices ?? []), ...(member.choices?.includes(text) || text === "" ? [] : [text])].map(
            (word) => ({ value: word, label: word }),
          )}
          onValueChange={(word) => onInput(member.key, word)}
        />
      )
      break
    case "list":
      control = (
        <Textarea
          {...common}
          className="font-mono"
          rows={Math.max(3, text.split("\n").length + 1)}
          spellCheck={false}
          value={text}
          onChange={(event) => onInput(member.key, event.target.value)}
        />
      )
      break
    case "time":
      control = (
        <TextInput
          {...common}
          type="datetime-local"
          step={1}
          className="w-fit"
          value={text}
          onChange={(event) => onInput(member.key, event.target.value)}
        />
      )
      break
    default:
      control = (
        <TextInput
          {...common}
          className={member.key === "note" ? undefined : "font-mono"}
          spellCheck={member.key === "note"}
          value={text}
          onChange={(event) => onInput(member.key, event.target.value)}
        />
      )
  }
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(`${names}.label`)}</FieldLabel>
      {control}
      {action}
      <FieldDescription id={help}>{t(`${names}.help`)}</FieldDescription>
      {error ? <FieldError>{t(error.key, error.values)}</FieldError> : null}
    </Field>
  )
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return []
  }
}
