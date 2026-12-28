import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { ChoiceBox } from "@/components/forms/choice-box"
import { SwitchField } from "@/components/forms/switch-field"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldTitle } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useSession } from "@/contexts/session"
import { BACK_WORDS } from "@/features/blocklists/catalog"
import { Row } from "@/features/blocklists/form-row"
import {
  type Action,
  actionOf,
  actionWords,
  type GateDefaults,
  gateHelp,
  gateNote,
  GATES,
  type Place,
  placesOf,
  privateField,
  SOURCE_MEMBERS,
  type SourceInputs,
  sourceInputs,
  sourceOf,
  type Where,
} from "@/features/blocklists/sources"
import { UploadForm, type UploadLink } from "@/features/blocklists/upload-form"
import { inputsEdited } from "@/lib/form-close"
import type { Phrase } from "@/lib/phrase"
import type { Entry } from "@/lib/drafts/list-changes"
import { isAdmin } from "@/lib/session/store"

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
  // Where the focus goes as the drawer closes.
  finalFocus?: () => HTMLElement | boolean | null
  onDone: (entry: Entry) => void
  // The numbers that the empty gates take, from the read of blocking.toml.
  gates?: GateDefaults
  // The upload of "A file from this computer", for a new list on a server
  // with the route. Without it, the form offers no third place.
  upload?: UploadLink
  // "Upload a new version" of an uploaded row: the form of the upload, with
  // the name of the row fixed and its action picked.
  version?: boolean
}

// One source of blocking.toml in the form drawer. "Done" puts it
// in the draft, and "Save changes" sends it. The id of a source of the read
// does not change, so only a new source has "Name". The line under the title
// follows what the list does, so the dialog keeps the action that the form
// picked. Each open starts from the action of the entry. The review of an
// upload takes the place of the form, with its own title.
export function SourceDialog({ open, onClose, finalFocus, ...rest }: SourceDialogProps) {
  const { t } = useTranslation()
  const { entry } = rest
  const [picked, setPicked] = useState<Action | null>(null)
  const [reviewing, setReviewing] = useState(false)
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setPicked(null)
      setReviewing(false)
    }
  }
  const action = picked ?? actionOf(entry?.action)
  let title = entry ? t("blocklists.dialog.editTitle", { id: String(entry.id ?? "") }) : t("blocklists.dialog.newTitle")
  if (rest.version) title = t("blocklists.uploadNew")
  if (reviewing) title = t("settings.reviewTitle")
  return (
    <FormDrawer
      open={open}
      title={title}
      description={reviewing ? undefined : t(actionWords(action).about)}
      onClose={onClose}
      finalFocus={finalFocus}
    >
      <SourceForm {...rest} open={open} onAction={setPicked} onReview={setReviewing} onUploaded={onClose} />
    </FormDrawer>
  )
}

type SourceFormProps = Omit<SourceDialogProps, "onClose" | "finalFocus"> & {
  onAction: (action: Action) => void
  // The values that a new source starts with, such as those of a known list.
  start?: Entry
  // The places that "Where the list is" offers.
  places?: readonly Place[]
  // The form shows second in its drawer, after the picker of a known list. Its
  // "Back" goes back to the picker, and loses the inputs.
  back?: { onBack: () => void }
  onReview?: (reviewing: boolean) => void
  onUploaded?: () => void
}

// The fields of a source and its footer. The drawer of a known list shows it
// as its second view (catalog-drawer.tsx).
export function SourceForm({
  entry,
  added,
  base,
  taken,
  onDone,
  onAction,
  start,
  open,
  gates,
  upload,
  version = false,
  places = version ? ["upload"] : placesOf(false, entry === undefined && upload !== undefined),
  back,
  onReview = () => undefined,
  onUploaded = () => undefined,
}: SourceFormProps) {
  const { t } = useTranslation()
  const id = useId()
  const session = useSession()
  // What the form opened with, so a close asks only after a change.
  const [opened] = useState<SourceInputs>(() => {
    const first = sourceInputs(start ?? entry, base)
    return version ? { ...first, where: "upload" } : first
  })
  const [inputs, setInputs] = useState<SourceInputs>(opened)
  const [errors, setErrors] = useState<Record<string, Phrase>>({})
  const set = (key: string, value: string | boolean) => {
    setInputs((old) => ({ ...old, [key]: value }))
    if (key === "action") onAction(actionOf(value))
    if (key === "where") placeMoved.current = true
  }
  const place: Place = places.find((item) => item === inputs.where) ?? "url"
  // A move to or from "A file from this computer" draws other fields, and a
  // new choice box of the place with them. The drawer moves the focus off the
  // box that went, so after that the focus goes to the new one.
  const placeMoved = useRef(false)
  useEffect(() => {
    if (!placeMoved.current) return
    placeMoved.current = false
    requestAnimationFrame(() => document.getElementById(`${id}-where`)?.focus())
  }, [place, id])
  const where: Where = place === "upload" ? "url" : place
  // An allow list takes no "Its allow rules cancel", and some words follow
  // the action (actionWords).
  const action = actionOf(inputs.action)
  const actionKeys = actionWords(action)
  const say = (phrase: Phrase | undefined) => (phrase ? t(phrase.key, phrase.values) : undefined)

  const form = useRef<HTMLFormElement>(null)
  // The help of an input, and its error where it has one.
  const describe = (key: string, note = false) =>
    `${id}-${key}-help${note ? ` ${id}-${key}-note` : ""}${errors[key] ? ` ${id}-${key}-error` : ""}`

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
  const number = (key: string, label: string, help: Phrase, note?: Phrase) => (
    <Row key={key} id={`${id}-${key}`} label={label} help={say(help)} note={say(note)} error={say(errors[key])}>
      <Input
        id={`${id}-${key}`}
        inputMode="numeric"
        className="w-40 tabular-nums"
        aria-invalid={errors[key] ? true : undefined}
        aria-describedby={describe(key, note !== undefined)}
        value={String(inputs[key] ?? "")}
        onChange={(event) => set(key, event.target.value)}
      />
    </Row>
  )
  // The closed words of the schema, in its order. A word that a newer server
  // wrote stays as one more choice, by its own name. A disabled choice names
  // the help of the action too, which says why.
  const choice = (key: string, disabled = false) => {
    const words = SOURCE_MEMBERS.find((member) => member.key === key)?.choices ?? []
    const value = String(inputs[key] ?? "")
    return (
      <ChoiceBox
        id={`${id}-${key}`}
        disabled={disabled}
        aria-describedby={disabled ? `${describe(key)} ${id}-action-help` : describe(key)}
        value={value}
        choices={[
          ...words.map((word) => ({ value: word, label: t(`blocklists.dialog.${key}Of.${word}`) })),
          ...(value !== "" && !words.includes(value) ? [{ value, label: value }] : []),
        ]}
        onValueChange={(word) => set(key, word)}
      />
    )
  }

  // The place and the path of an uploaded list stay as they are, so its edit
  // never leaves its file behind.
  const fixed = inputs.fixedOrigin === true && !version
  // "Reach an address inside your network" stands under the web address.
  const privateShown = session === null ? null : privateField(isAdmin(session), place)
  // The help of the place says why a file takes no reach inside the network.
  const whereHelp = t("blocklists.dialog.help.where")
  const placeField =
    places.length === 1 || fixed ? (
      // One place is no choice, so the form names it as text.
      <Field>
        <FieldTitle>{t("blocklists.dialog.where")}</FieldTitle>
        <p className="text-sm">{t(`blocklists.dialog.${place}`)}</p>
        {place === "path" ? <FieldDescription id={`${id}-where-help`}>{whereHelp}</FieldDescription> : null}
      </Field>
    ) : (
      <Row id={`${id}-where`} label={t("blocklists.dialog.where")} help={whereHelp}>
        <ChoiceBox
          id={`${id}-where`}
          value={place}
          choices={places.map((item) => ({ value: item, label: t(`blocklists.dialog.${item}`) }))}
          onValueChange={(item) => set("where", item)}
        />
      </Row>
    )
  const actionField = (
    <Row id={`${id}-action`} label={t("blocklists.dialog.action")} help={t("blocklists.dialog.help.action")}>
      {choice("action")}
    </Row>
  )

  // "A file from this computer" uploads the file after its own review, and
  // writes only the name, the file and the action (upload-form.tsx).
  if (place === "upload" && upload !== undefined) {
    return (
      <UploadForm
        open={open}
        kind={version ? "version" : "add"}
        before={version ? (base ?? null) : null}
        edited={inputsEdited(opened, inputs)}
        inputs={inputs}
        set={set}
        place={placeField}
        action={actionField}
        link={upload}
        onReview={onReview}
        onUploaded={onUploaded}
      />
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
        {placeField}
        {fixed ? (
          <Field>
            <FieldTitle>{t("blocklists.dialog.pathLabel")}</FieldTitle>
            <p className="font-mono text-sm break-all">{String(inputs.origin)}</p>
          </Field>
        ) : (
          <Row
            id={`${id}-origin`}
            label={t(where === "url" ? "blocklists.dialog.urlLabel" : "blocklists.dialog.pathLabel")}
            // Where the form offers an upload, the help of a path says so.
            help={t(`blocklists.dialog.help.${where}${where === "path" && places.includes("upload") ? "Upload" : ""}`)}
            error={say(errors.origin)}
          >
            {text("origin")}
          </Row>
        )}
        {privateShown === "switch" || privateShown === "disabled" ? (
          // A path takes no reach, so the switch stays in place, disabled, and the inputs keep
          // its value for a move back to a web address. sourceOf sends none for a path.
          <SwitchField
            id={`${id}-private`}
            label={t("blocklists.dialog.private")}
            help={t("blocklists.dialog.help.private")}
            checked={inputs.private === true}
            onCheckedChange={(on) => set("private", on)}
            disabled={privateShown === "disabled"}
            ruledBy={`${id}-where-help`}
          />
        ) : null}
        {privateShown === "text" ? (
          // Only an admin may set it, so another role reads its value.
          <Field>
            <FieldTitle>{t("blocklists.dialog.private")}</FieldTitle>
            <p className="text-sm">
              {t(`blocklists.dialog.privateValue.${inputs.private === true && where === "url" ? "on" : "off"}`)}
            </p>
            <FieldDescription>{t("blocklists.dialog.help.private")}</FieldDescription>
          </Field>
        ) : null}
        {actionField}
        {/* An allowlist takes no "Its allow rules cancel", so the field stands
            under the action and is disabled for one, in place of a hide, so no
            field moves. The inputs keep its value, and sourceOf sends
            none for an allowlist. */}
        <Row
          id={`${id}-exceptions`}
          label={t("blocklists.dialog.exceptions")}
          help={t("blocklists.dialog.help.exceptions")}
          disabled={action === "allow"}
        >
          {choice("exceptions", action === "allow")}
        </Row>
        <Row id={`${id}-format`} label={t("blocklists.dialog.format")} help={t("blocklists.dialog.help.format")}>
          {choice("format")}
        </Row>
        <SwitchField
          id={`${id}-subtree`}
          label={t(actionKeys.subtree)}
          help={t(actionKeys.subtreeHelp)}
          checked={inputs.subtree === true}
          onCheckedChange={(on) => set("subtree", on)}
        />
        {number("refresh_hours", t("blocklists.dialog.refresh"), {
          key: "blocklists.dialog.help.refresh_hours",
          values: {},
        })}
        <details className="flex flex-col gap-4 text-sm" open={GATES.some((gate) => errors[gate] !== undefined)}>
          <summary className="focus-visible:ring-ring/50 w-fit cursor-pointer rounded-sm outline-none focus-visible:ring-[3px]">
            {t("blocklists.dialog.checks")}
          </summary>
          <div className="flex flex-col gap-4 pt-3">
            {GATES.map((gate) =>
              number(gate, t(`blocklists.dialog.gate.${gate}`), gateHelp(gate, where), gateNote(gates?.[where][gate])),
            )}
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
