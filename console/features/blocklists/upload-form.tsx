import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FileField } from "@/components/forms/file-field"
import { FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { type WriteNotice, type WriteRefusal, WriteReview } from "@/components/forms/write-review"
import { Button } from "@/components/ui/button"
import { Field, FieldError, FieldTitle } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import type { Problem } from "@/lib/api/problem"
import { writeView, type WriteView } from "@/lib/drafts/write"
import { problemText } from "@/lib/feedback/problem-message"
import { takesDone } from "@/lib/form-close"
import { fileText, fileTooLarge } from "@/lib/file-text"
import type { Entry } from "@/lib/drafts/list-changes"
import { type Phrase, textOf } from "@/lib/phrase"
import { Row } from "@/features/blocklists/form-row"
import { actionOf, type SourceInputs } from "@/features/blocklists/sources"
import {
  acceptAfter,
  acceptOf,
  type Held,
  staleLine,
  UNKNOWN_LINE,
  UPLOAD_LIMIT,
  uploadCheck,
  type UploadForm as UploadInputs,
  type UploadRequest,
  uploadProblem,
  uploadReview,
} from "@/features/blocklists/upload"
import type { Uploads } from "@/features/blocklists/use-upload"

// What the page gives the upload: the entries of the read and of the draft,
// why the upload waits (writeWaits), the send and its pending key
// (use-upload.ts), and "Read again".
export type UploadLink = Uploads & { held: Held; waits: Phrase | null; onReadAgain: () => void }

type UploadFormProps = {
  open: boolean
  // `add` is "A file from this computer" of "Add a list". `version` is
  // "Upload a new version" of an uploaded row, whose name is fixed.
  kind: UploadKind
  // The entry of the read of the row of a new version, or null.
  before: Entry | null
  // The inputs of the form of a source differ from those it opened with.
  edited: boolean
  inputs: SourceInputs
  set: (key: string, value: string) => void
  // "Where the list is" and "What the list does" of the form of a source.
  place: ReactNode
  action: ReactNode
  link: UploadLink
  // The review takes the place of the form, so the drawer says so in its title.
  onReview: (reviewing: boolean) => void
  onUploaded: () => void
}

type UploadKind = UploadInputs["kind"]

type Errors = { id?: Phrase | string; file?: Phrase | string }

// What the review shows: the request and the file, and what the last send gave.
type Reviewed = { request: UploadRequest; file: { name: string; size: number } }
// A refusal keeps `accept`, the checksum of a 409 list-shrinks that "Upload
// it anyway" sends.
type Sent =
  | { kind: "refused"; refusal: WriteRefusal; field: "id" | "file" | null; accept?: string }
  | { kind: "stale" }
  | { kind: "unknown" }
  | { kind: "saved" }
  | null

// "A file from this computer" of "Add a list": the fields "Name", "File" and
// "What the list does", then the review of the upload in the same drawer.
// "Review and save" checks the name and the file before any request. "Upload
// and save" sends the file at once, as its own revision. The review goes back
// to the form with its inputs, and a refusal that names a field moves under
// that field. A 409 list-shrinks offers "Upload it anyway" under its words,
// which sends the file again with `accept`. "Upload a new version" of a row
// shows the same form with the name of the row as text, and its review names
// what the new version changes.
export function UploadForm({
  open,
  kind,
  before,
  edited,
  inputs,
  set,
  place,
  action,
  link,
  onReview,
  onUploaded,
}: UploadFormProps) {
  const { t, i18n } = useTranslation()
  const id = useId()
  const [file, setFile] = useState<File | null>(null)
  const [errors, setErrors] = useState<Errors>({})
  const [attempt, setAttempt] = useState(0)
  const [reading, setReading] = useState(false)
  const [view, setView] = useState<WriteView>({ kind: "form" })
  const [reviewed, setReviewed] = useState<Reviewed | null>(null)
  const [sent, setSent] = useState<Sent>(null)
  // The checksum that the user accepted with "Upload it anyway". Each send
  // of this review then carries it, also the resend after an unknown outcome.
  // A new review of the same file takes it from the pending upload
  // (acceptOf), and a 422 accept-mismatch drops it (acceptAfter).
  const [accept, setAccept] = useState<string | null>(null)
  // "Read again" of an unknown outcome looks for its command in the history.
  const [checking, setChecking] = useState(false)
  const nameInput = useRef<HTMLInputElement>(null)
  const fileButton = useRef<HTMLButtonElement>(null)
  const reviewButton = useRef<HTMLButtonElement>(null)
  // What takes the focus as the form comes back after "Back": the field that a
  // refusal names, else "Review and save", which opened the review.
  const focusAfter = useRef<"id" | "file" | "review" | null>(null)
  const name = String(inputs.id ?? "")
  const chosen = actionOf(inputs.action)

  useEffect(() => {
    const field = focusAfter.current
    if (view.kind !== "form" || field === null) return
    focusAfter.current = null
    const target = { id: nameInput, file: fileButton, review: reviewButton }[field]
    target.current?.focus()
  }, [view.kind])

  function go(next: WriteView) {
    setView(next)
    onReview(next.kind === "review")
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (reading || link.waits !== null) return
    setReading(true)
    const text = await fileText(file, UPLOAD_LIMIT)
    setReading(false)
    // The file of a pending "Upload it anyway" keeps its accept, so the
    // resend after an unknown outcome keeps its key, also after "Back".
    const kept = text.ok ? acceptOf(link.pending, { id: name.trim(), action: chosen, text: text.text }) : null
    const entered = {
      kind,
      id: name,
      action: chosen,
      file: text,
      ...(kept === null ? {} : { accept: kept }),
    }
    const check = uploadCheck(entered, link.held, link.pending)
    if (check.kind !== "ready" || file === null) {
      // A new version of a list that the read lost says so under "Name".
      setErrors(check.kind === "errors" ? check.errors : check.kind === "gone" ? { id: check.line } : {})
      setAttempt((count) => count + 1)
      if (check.kind === "errors" && check.errors.id) requestAnimationFrame(() => nameInput.current?.focus())
      return
    }
    setErrors({})
    setSent(null)
    setAccept(kept)
    setReviewed({ request: check.request, file: { name: file.name, size: file.size } })
    go(writeView(view, { kind: "review" }))
  }

  if (view.kind === "review" && reviewed !== null) {
    const { request } = reviewed
    // The read can change while the review shows, such as after a 409
    // stale-revision. The check runs again on it, so a name that another
    // change took is never sent: the upload would replace that list. After a
    // 200, the new read holds the list of this upload, so the check stops
    // while the drawer closes.
    const done = sent?.kind === "saved"
    const check = (accepted: string | null) =>
      uploadCheck(
        {
          kind,
          id: request.id,
          action: request.action,
          file: { ok: true, text: request.text },
          ...(accepted === null ? {} : { accept: accepted }),
        },
        link.held,
        link.pending,
      )
    const again = check(accept)
    const taken = !done && again.kind === "errors" ? (again.errors.id ?? null) : null
    // A new version of a list that another change deleted is never sent.
    const gone = !done && again.kind === "gone" ? again.line : null
    // A new version names what it changes against the newest read.
    const read = kind === "version" ? (link.held.read.find((entry) => entry.id === request.id) ?? before) : null
    const summary = uploadReview(request, reviewed.file, read, i18n.language, t)
    // "Read again" reads the page again, and looks for the command of the
    // upload in the history. A command that landed closes the review as a
    // 200 does, and the hook gives its toast. A refused one shows its reason
    // under the review. Else the line stays.
    const readAgain = () => {
      setChecking(true)
      const found = link.check()
      link.onReadAgain()
      void found.then((answer) => {
        setChecking(false)
        if (answer.kind === "landed") {
          setSent({ kind: "saved" })
          onUploaded()
        } else if (answer.kind === "refused") setSent(refusalOf(answer.problem, request, kind))
      })
    }
    const notice: WriteNotice | null =
      sent?.kind === "unknown"
        ? { phrase: UNKNOWN_LINE, onReadAgain: readAgain, busy: checking }
        : sent?.kind === "stale"
          ? noticeOf(staleLine(again))
          : null
    const back = () => {
      // A refusal of the name or of the file moves under its field, and the
      // field takes the focus.
      focusAfter.current = "review"
      if (taken !== null) {
        setErrors({ id: taken })
        focusAfter.current = "id"
      } else if (sent?.kind === "refused" && sent.field !== null) {
        const { problem, phrase } = sent.refusal
        setErrors({ [sent.field]: phrase ?? problemText(problem, t) })
        focusAfter.current = sent.field
      }
      go(writeView(view, { kind: "back" }))
    }
    const blocked = done ? null : (link.waits ?? taken ?? gone)
    const sendOf = (next: ReturnType<typeof uploadCheck>) => {
      if (link.sending || checking || done || next.kind !== "ready") return
      void link.send(next.request).then((outcome) => {
        if (outcome === null) return
        if (outcome.kind === "saved") {
          setSent({ kind: "saved" })
          onUploaded()
        } else if (outcome.kind === "conflict") setSent({ kind: "stale" })
        else if (outcome.kind === "unknown") setSent({ kind: "unknown" })
        else if (outcome.kind !== "aborted") {
          setSent(refusalOf(outcome.problem, request, kind))
          setAccept((current) => acceptAfter(current, outcome.problem))
        }
      })
    }
    // "Upload it anyway" under a 409 list-shrinks sends the same file again
    // with `accept`, which is a new request, so it takes a new key.
    const anyway = sent?.kind === "refused" ? (sent.accept ?? null) : null
    const refusal: WriteRefusal | null =
      sent?.kind !== "refused"
        ? null
        : anyway === null
          ? sent.refusal
          : {
              ...sent.refusal,
              action: (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="self-start"
                  disabled={link.sending || blocked !== null}
                  onClick={() => {
                    if (!takesDone(open)) return
                    setAccept(anyway)
                    sendOf(check(anyway))
                  }}
                >
                  {t("blocklists.upload.anyway")}
                </Button>
              ),
            }
    return (
      <WriteReview
        from={{ kind: "form", open, onBack: back }}
        line={summary.line}
        facts={summary.facts}
        action="blocklists.dialog.uploadButton"
        sending={link.sending}
        blocked={blocked}
        refusal={refusal}
        notice={notice}
        hold={checking}
        onSend={() => sendOf(again)}
      />
    )
  }

  const say = (error: Phrase | string | undefined) => (error === undefined ? undefined : textOf(error, t))
  const describe = `${id}-name-help${errors.id ? ` ${id}-name-error` : ""}`
  return (
    <form onSubmit={(event) => void onSubmit(event)} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {/* Why the upload waits, first, so it is in view also on a phone. */}
        {link.waits ? (
          <p role="status" className="text-ochre text-sm">
            {t(link.waits.key, link.waits.values)}
          </p>
        ) : null}
        {kind === "version" ? (
          // The name of a new version is the name of its row.
          <Field>
            <FieldTitle>{t("blocklists.dialog.id")}</FieldTitle>
            <p className="font-mono text-sm break-all">{name}</p>
            {errors.id ? <FieldError>{say(errors.id)}</FieldError> : null}
          </Field>
        ) : (
          <Row
            id={`${id}-name`}
            label={t("blocklists.dialog.id")}
            help={t("blocklists.dialog.help.id")}
            error={say(errors.id)}
          >
            <Input
              ref={nameInput}
              id={`${id}-name`}
              className="font-mono"
              spellCheck={false}
              aria-invalid={errors.id ? true : undefined}
              aria-describedby={describe}
              value={name}
              onChange={(event) => set("id", event.target.value)}
            />
          </Row>
        )}
        {place}
        <FileField
          label="blocklists.dialog.uploadFile"
          help="blocklists.dialog.help.upload"
          file={file}
          maxBytes={UPLOAD_LIMIT}
          error={errors.file ?? null}
          attempt={attempt}
          buttonRef={fileButton}
          onChange={(next) => {
            setFile(next)
            // A new file clears the error of the last one, and a file over
            // the bound says so at once.
            const large = fileTooLarge(next.size, UPLOAD_LIMIT)
            setErrors((old) => ({
              id: old.id,
              file: large ? { key: "blocklists.dialog.fileTooLarge", values: {} } : undefined,
            }))
          }}
        />
        {action}
        <p className="text-muted-foreground text-sm">{t("blocklists.dialog.uploadAbout")}</p>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited || file !== null} sending={reading}>
        <FormDrawerCancel />
        <Button ref={reviewButton} type="submit" disabled={reading || link.waits !== null} aria-busy={reading}>
          {t("settings.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

function noticeOf(phrase: Phrase | null): WriteNotice | null {
  return phrase === null ? null : { phrase }
}

// A refusal of the server, with its field and its words (uploadProblem).
function refusalOf(problem: Problem, request: UploadRequest, kind: UploadKind): Sent {
  const { field, phrase, lines, accept } = uploadProblem(problem, request.id, kind)
  const refused = { kind: "refused" as const, refusal: { problem, field: field !== null, phrase, lines }, field }
  return accept === undefined ? refused : { ...refused, accept }
}
