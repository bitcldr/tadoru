import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { FileField } from "@/components/forms/file-field"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { type WriteNotice, type WriteRefusal, WriteReview } from "@/components/forms/write-review"
import { Button } from "@/components/ui/button"
import { Field, FieldLabel } from "@/components/ui/field"
import type { ImportInto } from "@/lib/api/rules"
import type { ListsState } from "@/lib/drafts/lists-draft"
import { writeView, type WriteView } from "@/lib/drafts/write"
import { problemText } from "@/lib/feedback/problem-message"
import { fileText, fileTooLarge } from "@/lib/file-text"
import type { Phrase } from "@/lib/phrase"
import {
  IMPORT_LIMIT,
  importFileError,
  importHelp,
  importProblem,
  type ImportRequest,
  importReview,
  STALE_LINE,
  UNKNOWN_LINE,
} from "@/features/rules/import"
import type { Imports } from "@/features/rules/use-import"
import { RULE_TABS } from "@/features/rules/view"

// What the page gives the import: the send and its pending key
// (use-import.ts), why the import waits (importWaits), and "Read again".
export type ImportLink = Imports & { waits: Phrase | null; onReadAgain: () => void }

type ImportDrawerProps = {
  open: boolean
  // The list of the tab that shows, where "Into" starts.
  start: ImportInto
  // The draft of the page, for "Now in the list" of the review.
  state: ListsState
  link: ImportLink
  onClose: () => void
  // The import landed: the page opens the tab of its list.
  onImported: (into: ImportInto) => void
}

// "Import from a file" of the Rules page, in the form drawer: the fields "Into"
// and "File", then the review of the import in the same drawer.
export function ImportDrawer({ open, start, state, link, onClose, onImported }: ImportDrawerProps) {
  const { t } = useTranslation()
  const [reviewing, setReviewing] = useState(false)
  // Each open starts a new form (FormDrawer), so it starts with its title.
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) setReviewing(false)
  }
  return (
    <FormDrawer open={open} title={reviewing ? t("settings.reviewTitle") : t("rules.import.title")} onClose={onClose}>
      <ImportForm
        open={open}
        start={start}
        state={state}
        link={link}
        onReview={setReviewing}
        onImported={(into) => {
          onImported(into)
          onClose()
        }}
      />
    </FormDrawer>
  )
}

type ImportFormProps = Omit<ImportDrawerProps, "onClose"> & { onReview: (reviewing: boolean) => void }

// What the review shows: the request and the file.
type Reviewed = { request: ImportRequest; file: { name: string; size: number } }
type Sent =
  | { kind: "refused"; refusal: WriteRefusal; field: boolean }
  | { kind: "stale" }
  | { kind: "unknown" }
  | { kind: "saved" }
  | null

// "Review and save" reads the file and runs its checks before any request.
// "Import and save" sends it at once, as its own revision. "Back" goes back to
// the form with its inputs, and a refusal of the file moves under "File",
// with the words of the server, which name its line.
function ImportForm({ open, start, state, link, onReview, onImported }: ImportFormProps) {
  const { t, i18n } = useTranslation()
  const id = useId()
  const [into, setInto] = useState<ImportInto>(start)
  const [file, setFile] = useState<File | null>(null)
  const [error, setError] = useState<Phrase | string | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [reading, setReading] = useState(false)
  const [view, setView] = useState<WriteView>({ kind: "form" })
  const [reviewed, setReviewed] = useState<Reviewed | null>(null)
  const [sent, setSent] = useState<Sent>(null)
  // "Read again" of an unknown outcome looks for its command in the history.
  const [checking, setChecking] = useState(false)
  const fileButton = useRef<HTMLButtonElement>(null)
  const reviewButton = useRef<HTMLButtonElement>(null)
  // What takes the focus as the form comes back after "Back".
  const focusAfter = useRef<"file" | "review" | null>(null)

  useEffect(() => {
    const field = focusAfter.current
    if (view.kind !== "form" || field === null) return
    focusAfter.current = null
    ;(field === "file" ? fileButton : reviewButton).current?.focus()
  }, [view.kind])

  function go(next: WriteView) {
    setView(next)
    onReview(next.kind === "review")
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (reading || link.waits !== null) return
    setReading(true)
    const text = await fileText(file, IMPORT_LIMIT)
    setReading(false)
    const refused = importFileError(text)
    if (refused !== null || !text.ok || file === null) {
      setError(refused)
      setAttempt((count) => count + 1)
      return
    }
    setError(null)
    setSent(null)
    // The decoded text, never the file: the decoder drops a byte order mark,
    // which the server would read as a part of the first line.
    setReviewed({ request: { into, text: text.text }, file: { name: file.name, size: file.size } })
    go(writeView(view, { kind: "review" }))
  }

  if (view.kind === "review" && reviewed !== null) {
    const { request } = reviewed
    const done = sent?.kind === "saved"
    const summary = importReview(request.into, reviewed.file, request.text, state, i18n.language, t)
    // "Read again" reads the lists again, and looks for the command of the
    // import in the history. A command that landed closes the review as a 200
    // does, and the hook gives its toast. A refused one shows its reason
    // under the review. Else the line stays.
    const readAgain = () => {
      setChecking(true)
      const found = link.check()
      link.onReadAgain()
      void found.then((answer) => {
        setChecking(false)
        if (answer.kind === "landed") {
          setSent({ kind: "saved" })
          onImported(request.into)
        } else if (answer.kind === "refused") {
          setSent({ kind: "refused", refusal: { problem: answer.problem, field: false, phrase: null }, field: false })
        }
      })
    }
    const notice: WriteNotice | null =
      sent?.kind === "unknown"
        ? { phrase: UNKNOWN_LINE, onReadAgain: readAgain, busy: checking }
        : sent?.kind === "stale"
          ? { phrase: STALE_LINE }
          : null
    const back = () => {
      focusAfter.current = "review"
      if (sent?.kind === "refused" && sent.field) {
        setError(problemText(sent.refusal.problem, t))
        focusAfter.current = "file"
      }
      go(writeView(view, { kind: "back" }))
    }
    return (
      <WriteReview
        from={{ kind: "form", open, onBack: back }}
        line={summary.line}
        facts={summary.facts}
        notes={summary.notes}
        action="rules.import.button"
        sending={link.sending}
        blocked={done ? null : link.waits}
        refusal={sent?.kind === "refused" ? sent.refusal : null}
        notice={notice}
        hold={checking}
        onSend={() => {
          if (link.sending || checking || done) return
          void link.send(request).then((outcome) => {
            if (outcome === null) return
            if (outcome.kind === "saved") {
              setSent({ kind: "saved" })
              onImported(request.into)
            } else if (outcome.kind === "conflict") setSent({ kind: "stale" })
            else if (outcome.kind === "unknown") setSent({ kind: "unknown" })
            else if (outcome.kind !== "aborted") {
              const { field, place } = importProblem(outcome.problem)
              const refusal = { problem: outcome.problem, field: field !== null, phrase: null }
              setSent({
                kind: "refused",
                refusal: place === null ? refusal : { ...refusal, places: [place] },
                field: field !== null,
              })
            }
          })
        }}
      />
    )
  }

  const help = importHelp(into)
  return (
    <form onSubmit={(event) => void onSubmit(event)} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {/* Why the import waits, first, so it is in view also on a phone. */}
        {link.waits ? (
          <p role="status" className="text-ochre text-sm">
            {t(link.waits.key, link.waits.values)}
          </p>
        ) : null}
        <Field>
          <FieldLabel htmlFor={`${id}-into`}>{t("rules.import.into")}</FieldLabel>
          <ChoiceBox
            id={`${id}-into`}
            value={into}
            choices={RULE_TABS.map((tab) => ({ value: tab.id, label: t(`rules.import.intoOf.${tab.id}`) }))}
            onValueChange={(value) => {
              const next = RULE_TABS.find((tab) => tab.id === value)
              if (next) setInto(next.id)
            }}
          />
        </Field>
        <FileField
          label="rules.import.file"
          help={help.key}
          file={file}
          maxBytes={IMPORT_LIMIT}
          error={error}
          attempt={attempt}
          buttonRef={fileButton}
          onChange={(next) => {
            setFile(next)
            // A new file clears the error of the last one, and a file over
            // the bound says so at once.
            setError(fileTooLarge(next.size, IMPORT_LIMIT) ? { key: "rules.import.fileTooLarge", values: {} } : null)
          }}
        />
        <p className="text-muted-foreground text-sm">{t("rules.import.about")}</p>
      </FormDrawerBody>
      <FormDrawerFooter edited={file !== null || into !== start} sending={reading}>
        <FormDrawerCancel />
        <Button ref={reviewButton} type="submit" disabled={reading || link.waits !== null} aria-busy={reading}>
          {t("settings.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
