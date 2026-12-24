import { useMutation } from "@tanstack/react-query"
import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FileField } from "@/components/forms/file-field"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { TextField } from "@/components/forms/text-field"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"
import { CatalogScopeFields } from "@/features/zones/catalog-scope-fields"
import { KindBar } from "@/features/zones/kind-bar"
import { RecordsChoice } from "@/features/zones/records-choice"
import { SchemeChoice } from "@/features/zones/scheme-choice"
import { addressesIdOf, refusedIdOf, type ServerRefusal } from "@/features/zones/stub/stub-servers"
import { SecondarySource, secondaryFieldId } from "@/features/zones/secondary-source"
import { StubSource } from "@/features/zones/stub/stub-source"
import type { Problem } from "@/lib/api/problem"
import { addZone, importZone, type NewZoneKind } from "@/lib/api/zones"
import { sendKeyed } from "@/lib/drafts/save"
import { type FileError, fileTooLarge } from "@/lib/file-text"
import type { Phrase } from "@/lib/phrase"
import {
  type AddDraft,
  addBody,
  addEdited,
  badMaxMembers,
  EMPTY_ADD,
  importBody,
  importQuery,
  lines,
  dropPending,
  pendingAfterSend,
  missingAddress,
  sentFor,
  startPending,
  withFile,
  withId,
  withKind,
  withName,
  zoneWarnings,
  type ZonePending,
} from "@/features/zones/add"
import { fileProblem, IMPORT_LIMIT, importProblem, importText } from "@/features/zones/import/import"
import { fieldRefusal, refusedRow, showsField, type ZoneField, zoneOutcome } from "@/features/zones/outcome"
import { changeOf, runZoneChange, zoneChange } from "@/features/zones/reads"
import { needsAddresses } from "@/features/zones/view"

const PROBLEM_ID = "add-zone-problem"
const SERVER_ID = "add-zone-server"
const SECONDARY_ID = "add-zone-secondary"

// The help of Name, for a kind whose name needs one.
const NAME_HELP: Partial<Record<NewZoneKind, string>> = {
  catalog: "zones.catalog.nameHelp",
  secondary_catalog: "zones.newSecondaryCatalog.nameHelp",
}

type AddZoneProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  // The pending change of the page, so a resend after "unknown" keeps its key.
  pendingRef: React.RefObject<ZonePending>
  // Shows the toast of an added zone, with what the server warns of in it.
  onAdded: (name: string, revision: number, warnings: Phrase[]) => void
  signal: () => AbortSignal
}

// "Add zone": the kind, the name, the id and, for a primary, the name server
// and, where the server needs them, its addresses, or a zone file, and the
// serial scheme. A stub takes its primaries or the servers that the user
// lists. A secondary takes its primaries, their shared key, its ZONEMD check, the pins of the
// primaries and the client certificate. A secondary catalog takes the same, the names of its
// members and the most that it makes. A local root takes the name of the root zone and, where the user
// writes them, its sources. The form opens in the form drawer beside the
// list, and lives inside it, so closing it drops what the user typed. With a change,
// the first Cancel asks for a second click. While the add is in flight,
// nothing closes the drawer. An unknown outcome keeps the drawer and the key.
//
// The add in flight belongs to this part, which stays on the page, and not
// to the form, which goes with each close. The back gesture of a phone
// closes the drawer even during a send. The add then still runs to its
// outcome, and a saved zone still shows its toast. A drawer that opens
// again in that time waits for the outcome before it sends.
export function AddZoneDialog({ open, onOpenChange, pendingRef, ...rest }: AddZoneProps) {
  const { t } = useTranslation()
  const [sending, setSending] = useState(false)
  // `on` while an add is in flight, and `closed` once its drawer closed.
  const flight = useRef({ on: false, closed: false })
  // A closed drawer drops its pending add, and with it the text of a file.
  function close() {
    pendingRef.current = dropPending(pendingRef.current, "add", "")
    flight.current.closed = true
    onOpenChange(false)
  }
  const add: Flight = {
    sending,
    begin: () => {
      if (flight.current.on) return false
      flight.current = { on: true, closed: false }
      setSending(true)
      return true
    },
    end: () => {
      flight.current.on = false
      setSending(false)
    },
    closed: () => flight.current.closed,
  }
  return (
    <FormDrawer open={open} title={t("zones.addTitle")} onClose={close}>
      <AddZoneForm onClose={close} pendingRef={pendingRef} flight={add} {...rest} />
    </FormDrawer>
  )
}

// The add in flight. `begin` is false while another add is in flight, and
// `closed` is true once the drawer of the add closed.
type Flight = { sending: boolean; begin: () => boolean; end: () => void; closed: () => boolean }

type FormProps = Omit<AddZoneProps, "open" | "onOpenChange"> & {
  onClose: () => void
  flight: Flight
}

function AddZoneForm({ onClose, pendingRef, onAdded, signal, flight }: FormProps) {
  const { t, i18n } = useTranslation()
  const busy = flight.sending
  const { mutateAsync, reset } = useMutation(zoneChange())
  const [draft, setDraftState] = useState(EMPTY_ADD)
  const [problem, setProblem] = useState<Problem | null>(null)
  // The words of the server under a field. `server` is the row and the field of a refused server.
  const [fieldError, setFieldError] = useState<{
    field: ZoneField
    text: string
    server?: Omit<ServerRefusal, "text">
  } | null>(null)
  const idError = fieldError?.field === "id" ? fieldError.text : null
  const nameError = fieldError?.field === "name" ? fieldError.text : null
  const nameServerError = fieldError?.field === "nameServer" ? fieldError.text : null
  const addressesError = fieldError?.field === "addresses" ? fieldError.text : null
  const serverError = fieldError?.server === undefined ? null : { ...fieldError.server, text: fieldError.text }
  const [unknown, setUnknown] = useState(false)
  // The row of the servers that has no address, until the user edits the form.
  const [missing, setMissing] = useState<number | null>(null)
  // Every edit of the form goes through here, and clears the refusal of a row of the servers: a row
  // that goes moves the rows after it, so the words would stand at another server.
  function setDraft(next: AddDraft) {
    setMissing(null)
    setFieldError((error) => (error?.server === undefined ? error : null))
    setDraftState(next)
  }
  const nameServerId = useId()
  const addressesId = useId()
  const rootId = useId()
  // A local root always takes the name of the root zone, so its form has no Name.
  const root = draft.kind === "local_root"
  const idRef = useRef<HTMLInputElement>(null)
  const nameRef = useRef<HTMLInputElement>(null)
  const [refused, setRefused] = useState(0)
  // The refusal of the zone file, and a count that moves the focus again.
  const [fileError, setFileError] = useState<FileError | null>(null)
  const [fileAttempt, setFileAttempt] = useState(0)
  const fromFile = draft.kind === "primary" && draft.records === "file"

  function refuseFile(error: FileError) {
    setFileError(error)
    setFileAttempt((count) => count + 1)
  }

  // A refusal moves the focus: to the field of its words, else to the lines
  // above the fields.
  useEffect(() => {
    if (refused === 0) return
    const target = () => {
      if (fieldError === null) return document.getElementById(PROBLEM_ID)
      switch (fieldError.field) {
        case "id":
          return idRef.current
        case "name":
          return nameRef.current
        case "nameServer":
          return document.getElementById(nameServerId)
        case "addresses":
          return document.getElementById(addressesId)
        case "server":
          return fieldError.server === undefined
            ? null
            : document.getElementById(refusedIdOf(SERVER_ID, fieldError.server))
        default:
          return document.getElementById(secondaryFieldId(SECONDARY_ID, fieldError.field))
      }
    }
    target()?.focus()
  }, [refused, fieldError, nameServerId, addressesId])

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    if (draft.kind === "stub" && draft.source === "listed") {
      const row = missingAddress(draft.servers, draft.name)
      if (row !== null) {
        setMissing(row)
        document.getElementById(addressesIdOf(SERVER_ID, row))?.focus()
        return
      }
    }
    if (badMaxMembers(draft)) {
      setProblem(null)
      setUnknown(false)
      setFieldError({ field: "maxMembers", text: t("zones.newSecondaryCatalog.maxMembersNumber") })
      setRefused((count) => count + 1)
      return
    }
    // The flight starts before the read, so Cancel and a second click do
    // nothing while the file is read. It ends whatever the outcome.
    if (!flight.begin()) return
    try {
      await sendAdd()
    } finally {
      flight.end()
    }
  }

  async function sendAdd() {
    let text = ""
    if (fromFile) {
      const read = await importText(draft.file)
      if (!read.ok) return refuseFile(read.error)
      text = read.text
    }
    const imported = fromFile ? importBody(draft, text) : null
    const body = imported ?? addBody(draft)
    const sent = sentFor(pendingRef.current, "add", "", body)
    pendingRef.current = startPending(pendingRef.current, "add", "", sent)
    setProblem(null)
    setFieldError(null)
    setUnknown(false)
    setFileError(null)
    // The add reads the list again after its outcome (zoneChange).
    const send = () =>
      sendKeyed(
        (guard) =>
          imported ? importZone(imported.id, importQuery(imported), text, guard) : addZone(addBody(draft), guard),
        undefined,
        sent.key,
        { signal: signal() },
      )
    const outcome = await runZoneChange(mutateAsync, changeOf("add", "", "list"), send, reset)
    const closed = flight.closed()
    pendingRef.current = pendingAfterSend(pendingRef.current, "add", "", sent, outcome, closed)
    if (outcome.kind === "saved") {
      // A drawer that closed during the send, and maybe opened again, stays
      // as it is.
      if (!closed) onClose()
      const { revision, warnings } = outcome.answer
      onAdded(body.name, revision, zoneWarnings(body.id, warnings, ("primaries" in body ? body.primaries : null) ?? []))
      return
    }
    const result = zoneOutcome("add", outcome, body.name)
    const above = (refusal: Problem) =>
      setProblem(fromFile && draft.file ? importProblem(refusal, draft.file.name) : refusal)
    switch (result.kind) {
      case "field": {
        // A refusal of a field or a row that the form does not show goes above the fields.
        const { field, problem: refusal } = result
        const server = refusedRow(refusal, draft.servers) ?? undefined
        if ((field === "server" && server === undefined) || !showsField(draft, field)) above(refusal)
        else setFieldError({ field, text: fieldRefusal(refusal, lines(draft.primaries), t), server })
        break
      }
      case "form":
        above(result.problem)
        break
      case "unknown":
        setProblem(result.problem)
        setUnknown(true)
        break
      default:
        // An add gives no other result: a failure shows as a form, and the
        // page aborts only on unmount.
        return
    }
    setRefused((count) => count + 1)
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={problem} id={PROBLEM_ID} />
        {unknown ? (
          <p role="alert" className="text-crimson text-sm">
            {t("zones.addUnknown")}
          </p>
        ) : null}
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <KindBar
            value={draft.kind}
            onChange={(kind) => {
              setFileError(null)
              setDraft(withKind(draft, kind))
            }}
          />
          {root ? null : (
            <TextField
              label="zones.name"
              help={NAME_HELP[draft.kind]}
              value={draft.name}
              onChange={(name) => setDraft(withName(draft, name))}
              autoComplete="off"
              required
              error={nameError}
              inputRef={nameRef}
            />
          )}
          <TextField
            label="zones.id"
            help="zones.idHelp"
            value={draft.id}
            onChange={(id) => setDraft(withId(draft, id))}
            autoComplete="off"
            required
            error={idError}
            inputRef={idRef}
          />
          {draft.kind === "catalog" ? null : draft.kind === "stub" ? (
            <StubSource draft={draft} onDraft={setDraft} missing={missing} refusal={serverError} idPrefix={SERVER_ID} />
          ) : draft.kind === "secondary" || draft.kind === "secondary_catalog" ? (
            <>
              {draft.kind === "secondary_catalog" ? (
                <CatalogScopeFields draft={draft} onDraft={setDraft} error={fieldError} idPrefix={SECONDARY_ID} />
              ) : null}
              <SecondarySource draft={draft} onDraft={setDraft} error={fieldError} idPrefix={SECONDARY_ID} />
            </>
          ) : root ? (
            <Field>
              <FieldLabel htmlFor={rootId}>{t("zones.localRoot.sources")}</FieldLabel>
              <Textarea
                id={rootId}
                value={draft.rootPrimaries}
                onChange={(event) => setDraft({ ...draft, rootPrimaries: event.target.value })}
                rows={3}
                spellCheck={false}
                autoComplete="off"
                className="font-mono"
                aria-describedby={`${rootId}-help`}
              />
              <FieldDescription id={`${rootId}-help`}>{t("zones.localRoot.sourcesHelp")}</FieldDescription>
            </Field>
          ) : (
            <>
              <RecordsChoice
                value={draft.records}
                onChange={(records) => {
                  setFileError(null)
                  setDraft({ ...draft, records })
                }}
              />
              {fromFile ? (
                <FileField
                  label="zones.file.label"
                  help="zones.file.help"
                  file={draft.file}
                  maxBytes={IMPORT_LIMIT}
                  error={fileError === null ? null : fileProblem(fileError, draft.file, i18n.language)}
                  attempt={fileAttempt}
                  onChange={(file) => {
                    setFileError(fileTooLarge(file.size, IMPORT_LIMIT) ? "tooLarge" : null)
                    setDraft(withFile(draft, file))
                  }}
                />
              ) : (
                <>
                  <TextField
                    label="zones.nameServer"
                    help="zones.nameServerHelp"
                    value={draft.nameServer}
                    onChange={(nameServer) => setDraft({ ...draft, nameServer })}
                    autoComplete="off"
                    error={nameServerError}
                    inputId={nameServerId}
                  />
                  {needsAddresses(draft.name, draft.nameServer) ? (
                    <Field data-invalid={addressesError === null ? undefined : true}>
                      <FieldLabel htmlFor={addressesId}>{t("zones.addresses")}</FieldLabel>
                      <Textarea
                        id={addressesId}
                        value={draft.addresses}
                        onChange={(event) => setDraft({ ...draft, addresses: event.target.value })}
                        rows={3}
                        spellCheck={false}
                        autoComplete="off"
                        className="font-mono"
                        aria-invalid={addressesError === null ? undefined : true}
                        aria-describedby={`${addressesId}-help${addressesError === null ? "" : ` ${addressesId}-error`}`}
                      />
                      <FieldDescription id={`${addressesId}-help`}>{t("zones.addressesHelp")}</FieldDescription>
                      {addressesError === null ? null : (
                        <FieldError id={`${addressesId}-error`}>{addressesError}</FieldError>
                      )}
                    </Field>
                  ) : null}
                </>
              )}
              <SchemeChoice value={draft.serial} onChange={(serial) => setDraft({ ...draft, serial })} />
            </>
          )}
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={addEdited(draft)} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("zones.add")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
