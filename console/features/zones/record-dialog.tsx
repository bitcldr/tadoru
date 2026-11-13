import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldContent, FieldDescription, FieldLabel } from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { RecordInput } from "@/features/zones/fields/parts"
import { LabeledRecord } from "@/components/records/labeled-record"
import { RecordFormFields } from "@/features/zones/record-fields"
import { NotesFields } from "@/features/zones/notes-fields"
import {
  type NoteErrors,
  type NoteFields,
  noteChange,
  noteErrors,
  notesOfLine,
  takesNotes,
} from "@/features/zones/notes"
import type { RecordLine } from "@/lib/api/zones"
import { sameValue } from "@/lib/drafts/values"
import { nextShown, type Shown } from "@/lib/form-close"
import { splitRecord } from "@/lib/record-line"
import { textOf } from "@/lib/phrase"
import {
  type Entry,
  entryAfterSwitch,
  entryAfterType,
  entryOnOpen,
  type FormErrors,
  formData,
  formEdited,
  formErrors,
  formWaits,
  hasForm,
  type RecordForm,
} from "@/features/zones/record-forms"
import {
  absoluteName,
  dataExample,
  editOfRow,
  holdsName,
  nameHint,
  newRecordLine,
  newRecordParts,
  RECORD_TYPES,
  type RecordsDraft,
  type RecordFieldErrors,
  type RecordFields,
  recordFieldErrors,
  withEdit,
  withReplace,
} from "@/features/zones/records-draft"

// The help of Name for a type whose name has a form of its own.
const NAME_HELP: Readonly<Record<string, string>> = {
  SRV: "zones.fields.nameSrv",
  TLSA: "zones.fields.nameTlsa",
  SVCB: "zones.fields.nameSvcb",
  HTTPS: "zones.fields.nameSvcb",
  DS: "zones.fields.nameDs",
}

// What the dialog does: add a new record, or edit the data and the TTL of a
// record of the zone.
// An edit starts from `fields`: the change that the draft holds for the row,
// or the line of the server (editFields).
// `notes` are the comment and the expiry time that it opens with (noteFields).
// `leaves` is a row that leaves with a replace of its set: it takes no
// comment.
// `comment` is "Edit comment" of a row that is off: its notes alone.
export type RecordDialogMode =
  | { kind: "add" }
  | { kind: "edit"; line: RecordLine; fields: RecordFields; notes: NoteFields; leaves: boolean }
  | { kind: "comment"; line: RecordLine; notes: NoteFields }

type RecordDialogProps = {
  mode: RecordDialogMode | null
  apex: string
  onClose: () => void
  // The draft after "Add to changes". Nothing is sent: the review sends the
  // draft.
  onChange: (change: (draft: RecordsDraft) => RecordsDraft) => void
  // The Edit dialog of a row: its new data, the TTL of its set, and its
  // comment and expiry time, or null where the dialog shows none.
  onRowEdit: (row: RecordLine, data: string, ttl: string, notes: NoteFields | null) => void
  // "Edit comment" of a row: its notes alone, never its data or its TTL.
  onRowNotes: (row: RecordLine, notes: NoteFields) => void
  // The TTL that the TTL `ttl` of the dialog must have for the set of a name
  // and a type, or undefined where any TTL goes (ttlCheck). `row` is the line
  // of the Edit dialog, and null in "Add record".
  ttlOf: (name: string, type: string, row: string | null, ttl: string) => number | undefined
  // True where the draft replaces the records of the name and the type.
  replaces: (name: string, type: string) => boolean
  // The zone takes expiry times (`record_expiry`), so the dialog offers the
  // field of an expiry time.
  recordExpiry: boolean
}

// "Add record" and "Edit": one column of fields, in the form drawer beside
// the table (ADR-049). "Add to changes" puts the record in the draft of the
// page. Edit fixes the name and the type, because a new name or type is a
// removal and an add. The form lives inside the drawer, so closing it drops
// what the user typed. With a change, the first Cancel asks for a second
// click (ADR-049).
export function RecordDialog({ mode, ...rest }: RecordDialogProps) {
  const { t } = useTranslation()
  // The last mode stays while the drawer slides out (nextShown).
  const [shown, setShown] = useState<Shown<RecordDialogMode>>(() => nextShown(null, mode))
  const next = nextShown(shown, mode)
  if (next !== shown) setShown(next)
  const kind = shown?.item.kind
  const commentTitle = rest.recordExpiry ? "zones.notes.editBothTitle" : "zones.notes.editTitle"
  const title = kind === "comment" ? commentTitle : kind === "edit" ? "zones.form.editTitle" : "zones.form.addTitle"
  return (
    <FormDrawer
      open={mode !== null}
      title={t(title)}
      description={kind === "edit" ? t("zones.form.fixed") : undefined}
      onClose={rest.onClose}
    >
      {shown === null ? null : shown.item.kind === "comment" ? (
        <CommentForm
          key={shown.opens}
          mode={shown.item}
          open={mode !== null}
          apex={rest.apex}
          onClose={rest.onClose}
          onRowNotes={rest.onRowNotes}
          recordExpiry={rest.recordExpiry}
        />
      ) : (
        <DialogForm key={shown.opens} mode={shown.item} open={mode !== null} {...rest} />
      )}
    </FormDrawer>
  )
}

// The fields with a half-typed expiry time where the browser holds one: the
// input gives no text for it, and the user must finish or clear it (review
// RN7-A-002).
function halfTyped(notes: NoteFields): NoteFields {
  const input = document.querySelector<HTMLInputElement>('[data-record-field="expiry"]')
  return input?.validity.badInput === true ? { ...notes, expiry: { kind: "set", text: "" } } : notes
}

// "Edit comment" of a row that is off: the record as text that the user
// cannot change, and its notes alone (ADR-074 point 6). "Add to changes" puts
// the change of its notes in the draft.
function CommentForm({
  mode,
  open,
  apex,
  onClose,
  onRowNotes,
  recordExpiry,
}: {
  mode: Extract<RecordDialogMode, { kind: "comment" }>
  open: boolean
  apex: string
  onClose: () => void
  onRowNotes: RecordDialogProps["onRowNotes"]
  recordExpiry: boolean
}) {
  const { t } = useTranslation()
  const read = notesOfLine(mode.line)
  const [notes, setNotes] = useState<NoteFields>(mode.notes)
  const [errors, setErrors] = useState<NoteErrors>({})
  const [openedAt] = useState(() => Math.floor(Date.now() / 1000))
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!open) return
    const found = noteErrors(read, halfTyped(notes), false, Math.floor(Date.now() / 1000))
    if (Object.values(found).some(Boolean)) {
      setErrors(found)
      document.querySelector<HTMLElement>(`[data-record-field="${found.comment ? "comment" : "expiry"}"]`)?.focus()
      return
    }
    onRowNotes(mode.line, notes)
    onClose()
  }
  return (
    <form onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <LabeledRecord record={splitRecord(mode.line.record, apex)} ttlInfo={t("zones.ttlInfo")} />
        <NotesFields
          read={read}
          fields={notes}
          onChange={(next) => {
            setNotes(next)
            setErrors({})
          }}
          errors={errors}
          full={false}
          now={openedAt}
          expiry={recordExpiry}
        />
      </FormDrawerBody>
      <FormDrawerFooter edited={!sameValue(mode.notes, notes)}>
        <FormDrawerCancel />
        <Button type="submit">{t("zones.form.addToChanges")}</Button>
      </FormDrawerFooter>
    </form>
  )
}

function DialogForm({
  mode,
  open,
  apex,
  onClose,
  onChange,
  onRowEdit,
  ttlOf,
  replaces,
  recordExpiry,
}: Omit<RecordDialogProps, "mode"> & {
  mode: Exclude<RecordDialogMode, { kind: "comment" }>
  // False while the drawer slides out: the form then adds nothing.
  open: boolean
}) {
  const { t } = useTranslation()
  const editing = mode.kind === "edit"
  const [fields, setFields] = useState<RecordFields>(() => {
    return mode.kind === "add" ? { name: "", type: "A", ttl: "", data: "" } : mode.fields
  })
  const [{ entry, note }, setEntry] = useState<Entry>(() => entryOnOpen(fields.type, fields.data, apex, editing))
  // The comment and the expiry time. A new record has none in the read.
  const read = notesOfLine(mode.kind === "edit" ? mode.line : undefined)
  const [notes, setNotes] = useState<NoteFields>(() =>
    mode.kind === "edit" ? mode.notes : { comment: "", expiry: { kind: "keep" } },
  )
  const [noteErrorsFound, setNoteErrors] = useState<NoteErrors>({})
  // The clock of the browser when the dialog opened, for an expiry time of
  // the record that is in the past. "Add to changes" reads the clock again.
  const [openedAt] = useState(() => Math.floor(Date.now() / 1000))
  const leaves = mode.kind === "edit" && mode.leaves
  // What the form opened with, so a close asks only after a change.
  const [opened] = useState(() => ({ fields, entry, notes }))
  const [errors, setErrors] = useState<RecordFieldErrors>({})
  // "Replace the records of this name and type", in "Add record" alone
  // (ADR-074 point 1). Where the draft replaces the set already, a line
  // takes the place of the box.
  const [replace, setReplace] = useState(false)
  const replaced = !editing && fields.name.trim() !== "" && replaces(fields.name, fields.type)
  const replacing = !editing && (replace || replaced)
  const boxId = useId()
  const [formErrorsFound, setFormErrors] = useState<FormErrors>({})
  // The field that takes the focus after a switch between the fields and the
  // text. Set in the click, read in the effect, so the effect sets no state.
  const focusAfterSwitch = useRef<string | null>(null)
  useEffect(() => {
    if (focusAfterSwitch.current === null) return
    document.querySelector<HTMLElement>(`[data-record-field^="${focusAfterSwitch.current}"]`)?.focus()
    focusAfterSwitch.current = null
  }, [entry.kind])
  const formElement = useRef<HTMLFormElement>(null)
  // Set by "Add to changes" while the data of PEM text is still to come.
  const submitWhenMade = useRef(false)

  const set = (key: keyof RecordFields) => (value: string) => {
    setFields({ ...fields, [key]: value })
    setErrors({ ...errors, [key]: undefined })
    if (key === "data" && note === "cannotHold") setEntry({ entry, note: null })
  }
  const setType = (type: string) => {
    submitWhenMade.current = false
    const next = entryAfterType({ entry, note }, fields.type, type, fields.data)
    setFields({ ...fields, type, data: next.data })
    setErrors({ ...errors, data: undefined })
    setFormErrors({})
    setEntry(next.entry)
  }
  const setForm = (form: RecordForm) => {
    submitWhenMade.current = false
    setEntry({ entry: { kind: "fields", form }, note: null })
    setFormErrors({})
  }
  // A change that comes later, such as the data of PEM text. It reads the
  // form of the moment, not the form of the click that started it.
  const setLater = (update: (form: RecordForm) => RecordForm | null) =>
    setEntry((current) => {
      if (current.entry.kind !== "fields") return current
      const form = update(current.entry.form)
      return form === null ? current : { entry: { kind: "fields", form }, note: current.note }
    })
  // "Add to changes" while the data of PEM text is still to come: the
  // dialog adds the record when the data comes. Only `setLater` changes the
  // entry with the wait kept, because a change of the user drops it.
  useEffect(() => {
    if (!submitWhenMade.current || (entry.kind === "fields" && formWaits(entry.form))) return
    submitWhenMade.current = false
    formElement.current?.requestSubmit()
  }, [entry])
  const data = entry.kind === "fields" ? formData(entry.form, apex) : fields.data
  // An add and an edit of data send each note of the new line (`full`). A row
  // that leaves with a replace takes notes only with new data, which an add
  // names (takesNotes).
  const full = mode.kind === "add" || (mode.kind === "edit" && editOfRow(mode.line.record, data) !== null)
  const withNotes = takesNotes(leaves, full)

  function onSwitch() {
    submitWhenMade.current = false
    const next = entryAfterSwitch({ entry, note }, fields.type, fields.data, apex)
    setFields({ ...fields, data: next.data })
    setErrors({ ...errors, data: undefined })
    setFormErrors({})
    if (next.entry.entry.kind !== entry.kind)
      focusAfterSwitch.current = next.entry.entry.kind === "text" ? "data" : "form."
    setEntry(next.entry)
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    // A form that closes adds nothing, also when its PEM data comes late.
    if (!open) return
    if (entry.kind === "fields" && formWaits(entry.form)) {
      submitWhenMade.current = true
      return
    }
    const row = mode.kind === "edit" ? mode.line.record : null
    const found = recordFieldErrors({ ...fields, data }, !editing, ttlOf(fields.name, fields.type, row, fields.ttl))
    // Each value that the change sends is judged, also a carried one.
    const foundInNotes = withNotes ? noteErrors(read, halfTyped(notes), full, Math.floor(Date.now() / 1000)) : {}
    // In the fields, the form checks the data, and a name of the data goes
    // under the zone.
    if (entry.kind === "fields") found.data = undefined
    const foundInForm = entry.kind === "fields" ? formErrors(entry.form) : {}
    if (
      Object.values(found).some(Boolean) ||
      Object.values(foundInForm).some(Boolean) ||
      Object.values(foundInNotes).some(Boolean)
    ) {
      setErrors(found)
      setFormErrors(foundInForm)
      setNoteErrors(foundInNotes)
      // The first field with an error takes the focus.
      const first = [
        ...(["name", "ttl", "data"] as const).filter((key) => found[key]),
        ...Object.keys(foundInForm).map((key) => `form.${key}`),
        ...(["comment", "expiry"] as const).filter((key) => foundInNotes[key]),
      ][0]
      document.querySelector<HTMLElement>(`[data-record-field="${first}"]`)?.focus()
      return
    }
    const line = mode.kind === "add" ? newRecordLine({ ...fields, data }, apex) : null
    // With the box, the add and then the replace of its set.
    if (mode.kind === "add" && line !== null) {
      const owner = absoluteName(fields.name, apex)
      const addedNotes = noteChange(read, notes, true)
      onChange((draft) => {
        const added = withEdit(
          draft,
          addedNotes === undefined ? { kind: "add", line } : { kind: "add", line, notes: addedNotes },
        )
        return replace ? withReplace(added, owner, fields.type) : added
      })
    }
    // The data is a change of the row, and the TTL an entry of its set.
    if (mode.kind === "edit") onRowEdit(mode.line, data, fields.ttl, withNotes ? notes : null)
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
  // The comment and the expiry time, under the data and above the line of the
  // record. A row that leaves with a replace takes no comment.
  const notesBlock = !withNotes ? (
    <p className="text-muted-foreground text-sm">{t("zones.replaceSet.noComment")}</p>
  ) : (
    <NotesFields
      read={read}
      fields={notes}
      onChange={(next) => {
        setNotes(next)
        setNoteErrors({})
      }}
      errors={noteErrorsFound}
      full={full}
      now={openedAt}
      expiry={recordExpiry}
    />
  )
  // The line that the draft gets, with a label on each part. An edit keeps
  // the TTL of its set, so its line has none.
  const preview =
    fields.name.trim() === "" ? null : newRecordParts({ ...fields, data, ttl: editing ? "" : fields.ttl }, apex)
  return (
    <form ref={formElement} onSubmit={onSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {editing ? (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted-foreground">{t("zones.owner")}</dt>
            <dd className="font-mono wrap-anywhere">{fields.name}</dd>
            <dt className="text-muted-foreground">{t("zones.type")}</dt>
            <dd className="font-mono">{fields.type}</dd>
          </dl>
        ) : (
          <>
            <RecordInput
              field="name"
              label={t("zones.owner")}
              help={t(NAME_HELP[fields.type] ?? "zones.form.nameHelp")}
              hint={hint ? t(hint.key, hint.values) : null}
              value={fields.name}
              onChange={set("name")}
              error={errors.name ? textOf(errors.name, t) : null}
            />
            <TypeSelect value={fields.type} onChange={setType} />
          </>
        )}
        <RecordInput
          field="ttl"
          label={t("zones.ttl")}
          help={t(editing ? "zones.form.ttlSetHelp" : replacing ? "zones.replaceSet.ttlHelp" : "zones.form.ttlHelp")}
          value={fields.ttl}
          onChange={set("ttl")}
          error={errors.ttl ? textOf(errors.ttl, t) : null}
          numeric
        />
        {editing ? null : (
          <>
            {replaced ? null : (
              <Field orientation="horizontal">
                <Checkbox
                  id={boxId}
                  checked={replace}
                  onCheckedChange={(next) => setReplace(next === true)}
                  aria-describedby={`${boxId}-help`}
                />
                <FieldContent>
                  <FieldLabel htmlFor={boxId}>{t("zones.replaceSet.box")}</FieldLabel>
                  <FieldDescription id={`${boxId}-help`}>{t("zones.replaceSet.help")}</FieldDescription>
                </FieldContent>
              </Field>
            )}
            {/* The status stays mounted, so a screen reader reads the line when it comes. */}
            <p role="status" className="text-muted-foreground text-sm empty:sr-only">
              {replaced ? t("zones.replaceSet.already") : null}
            </p>
          </>
        )}
        {entry.kind === "fields" ? (
          <>
            <RecordFormFields
              form={entry.form}
              apex={apex}
              errors={formErrorsFound}
              onChange={setForm}
              onLater={setLater}
            />
            {notesBlock}
            {preview === null ? null : (
              <div className="flex flex-col gap-1 text-sm">
                <p className="text-muted-foreground">{t("zones.fields.line")}</p>
                <LabeledRecord record={preview} ttlInfo={t("zones.ttlInfo")} />
              </div>
            )}
          </>
        ) : (
          <RecordInput
            field="data"
            label={t("zones.data")}
            help={dataHelp}
            value={fields.data}
            onChange={set("data")}
            error={errors.data ? textOf(errors.data, t) : null}
          />
        )}
        {entry.kind === "text" ? notesBlock : null}
        {hasForm(fields.type) ? (
          <div className="flex flex-col items-start gap-2">
            <Button type="button" variant="outline" size="sm" onClick={onSwitch}>
              {entry.kind === "fields" ? t("zones.fields.asText") : t("zones.fields.asFields")}
            </Button>
            {/* The status stays mounted, so a screen reader reads each new note. */}
            <p role="status" className="text-muted-foreground text-sm empty:sr-only">
              {note === "cannotHold" ? t("zones.fields.cannotHold") : null}
              {note === "openedAsText" ? t("zones.fields.openedAsText") : null}
            </p>
          </div>
        ) : null}
      </FormDrawerBody>
      <FormDrawerFooter
        edited={
          formEdited({ fields: opened.fields, entry: opened.entry }, { fields, entry }) ||
          !sameValue(opened.notes, notes) ||
          replace
        }
        // A close that the user asks for drops a waiting "Add to changes".
        onCloseAsked={() => {
          submitWhenMade.current = false
        }}
      >
        <FormDrawerCancel />
        <Button type="submit">{t("zones.form.addToChanges")}</Button>
      </FormDrawerFooter>
    </form>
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
