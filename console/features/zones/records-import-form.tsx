import { useInfiniteQuery } from "@tanstack/react-query"
import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FileField } from "@/components/forms/file-field"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { type WriteNotice, type WriteRefusal, WriteReview } from "@/components/forms/write-review"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldContent, FieldDescription, FieldLabel } from "@/components/ui/field"
import type { Problem } from "@/lib/api/problem"
import type { ZoneRow } from "@/lib/api/zones"
import { writeView, type WriteView } from "@/lib/drafts/write"
import { problemText } from "@/lib/feedback/problem-message"
import { type FileError, fileText, fileTooLarge } from "@/lib/file-text"
import { type Phrase } from "@/lib/phrase"
import { withoutFinalDot } from "@/lib/record-line"
import { fileProblem } from "@/features/zones/import"
import { recordsQuery, recordsView } from "@/features/zones/reads"
import {
  fileLine,
  importReview,
  type ImportStep,
  importWaits,
  RECORDS_FILE,
  RECORDS_IMPORT_LIMIT,
  type RecordsReadState,
  reviewWaits,
} from "@/features/zones/records-import"
import type { ImportAsk } from "@/features/zones/use-records-import"

type ImportProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  zone: ZoneRow
  // The changes of the draft of the records, and whether their save runs.
  count: number
  saving: boolean
  sending: boolean
  onSend: (ask: ImportAsk) => Promise<ImportStep | null>
  // "Read again" of the page, for a read of the records that failed.
  onReadAgain: () => void
  // "Download zone file" of the page, offered with the box on.
  download: ReactNode
}

// "Import records from a file", in the form drawer beside the records
// (ADR-049, ADR-075): the file and the box, then the review of the import in
// the same drawer (ADR-069.2). The review takes the place of the form, so the
// title says "Review your changes" then. The design is in
// docs/06-serve/02-zone-files-and-stubs.md, under "Import records into a
// zone".
export function RecordsImportDrawer({ open, onOpenChange, zone, ...rest }: ImportProps) {
  const { t } = useTranslation()
  const name = withoutFinalDot(zone.name)
  const [reviewing, setReviewing] = useState(false)
  // Each open starts with the form.
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) setReviewing(false)
  }
  return (
    <FormDrawer
      open={open}
      title={reviewing ? t("settings.reviewTitle") : t("zones.importRecords.title", { name })}
      description={reviewing ? undefined : t("zones.importRecords.description", { name })}
      onClose={() => onOpenChange(false)}
    >
      <ImportForm open={open} zone={zone} name={name} onReview={setReviewing} {...rest} />
    </FormDrawer>
  )
}

type FormProps = Omit<ImportProps, "onOpenChange"> & { name: string; onReview: (reviewing: boolean) => void }

// What the review shows, and what the last send gave.
type Reviewed = { text: string; file: { name: string; size: number } }
type Sent = { kind: "review"; problem: Problem; field: boolean } | { kind: "stale" } | { kind: "unknown" } | null

function ImportForm({ open, zone, name, count, saving, sending, onSend, onReadAgain, download, onReview }: FormProps) {
  const { t, i18n } = useTranslation()
  const id = useId()
  const [file, setFile] = useState<File | null>(null)
  const [replace, setReplace] = useState(false)
  const [fileError, setFileError] = useState<FileError | null>(null)
  // A refusal of the file that "Back" moved under the field.
  const [refused, setRefused] = useState<Problem | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [reading, setReading] = useState(false)
  const [view, setView] = useState<WriteView>({ kind: "form" })
  const [reviewed, setReviewed] = useState<Reviewed | null>(null)
  const [sent, setSent] = useState<Sent>(null)
  const fileButton = useRef<HTMLButtonElement>(null)
  const reviewButton = useRef<HTMLButtonElement>(null)
  const focusAfter = useRef<"file" | "review" | null>(null)

  // The state of the read of the records, from the query of the table. The
  // observer is off, so the drawer starts no read of its own.
  const records = useInfiniteQuery({ ...recordsQuery(zone.id), enabled: false })
  const state: RecordsReadState = records.isFetching
    ? "reading"
    : records.isError && !records.isFetchNextPageError
      ? "failed"
      : "ready"
  const tag = recordsView(records.data).etag
  const waits = importWaits(count, saving, state, tag)

  useEffect(() => {
    const target = focusAfter.current
    if (view.kind !== "form" || target === null) return
    focusAfter.current = null
    ;(target === "file" ? fileButton : reviewButton).current?.focus()
  }, [view.kind])

  function go(next: WriteView) {
    setView(next)
    onReview(next.kind === "review")
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (reading || waits !== null) return
    setReading(true)
    const read = await fileText(file, RECORDS_IMPORT_LIMIT)
    setReading(false)
    if (!read.ok || file === null) {
      setFileError(read.ok ? "needed" : read.error)
      setAttempt((tries) => tries + 1)
      return
    }
    setFileError(null)
    setRefused(null)
    setSent(null)
    setReviewed({ text: read.text, file: { name: file.name, size: file.size } })
    go(writeView(view, { kind: "review" }))
  }

  if (view.kind === "review" && reviewed !== null) {
    const summary = importReview(reviewed.file, replace, zone, i18n.language)
    const line: Phrase | null =
      sent?.kind === "stale"
        ? { key: "zones.importRecords.stale", values: { name } }
        : sent?.kind === "unknown"
          ? { key: "zones.importRecords.unknown", values: {} }
          : null
    const notice: WriteNotice | null =
      line === null ? null : { phrase: line, onReadAgain: state === "failed" ? onReadAgain : undefined }
    const refusal: WriteRefusal | null =
      sent?.kind === "review"
        ? { problem: sent.problem, field: sent.field, phrase: null, action: <FilePlace problem={sent.problem} small /> }
        : null
    const back = () => {
      focusAfter.current = "review"
      if (sent?.kind === "review" && sent.field) {
        setRefused(sent.problem)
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
        action="zones.importRecords.action"
        destructive={replace}
        sending={sending}
        blocked={reviewWaits(waits)}
        refusal={refusal}
        notice={notice}
        onSend={() => {
          if (sending || waits !== null || tag === undefined) return
          void onSend({ text: reviewed.text, replace, file: reviewed.file.name, tag }).then((step) => {
            if (step === null) return
            if (step.kind === "review") setSent({ kind: "review", problem: step.problem, field: step.field })
            else if (step.kind === "stale") setSent({ kind: "stale" })
            else if (step.kind === "unknown") setSent({ kind: "unknown" })
          })
        }}
      />
    )
  }

  const boxId = `${id}-replace`
  const error = refused
    ? problemText(refused, t)
    : fileError === null
      ? null
      : fileProblem(fileError, file, i18n.language, RECORDS_FILE)
  return (
    <form onSubmit={(event) => void onSubmit(event)} noValidate className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {/* Why the import waits, first, so it is in view also on a phone. */}
        {waits ? (
          <div className="flex flex-col items-start gap-2">
            <p role="status" className="text-ochre text-sm">
              {t(waits.key, waits.values)}
            </p>
            {state === "failed" ? (
              <Button type="button" variant="outline" size="sm" onClick={onReadAgain}>
                {t("settings.readAgain")}
              </Button>
            ) : null}
          </div>
        ) : null}
        <fieldset disabled={reading} className="flex flex-col gap-6">
          <div className="flex flex-col gap-2">
            <FileField
              label="zones.file.label"
              help="zones.importRecords.fileHelp"
              file={file}
              maxBytes={RECORDS_IMPORT_LIMIT}
              error={error}
              attempt={attempt}
              buttonRef={fileButton}
              onChange={(next) => {
                setFile(next)
                // A new file clears the refusal of the last one, and a file
                // over the bound says so at once.
                setRefused(null)
                setFileError(fileTooLarge(next.size, RECORDS_IMPORT_LIMIT) ? "tooLarge" : null)
              }}
            />
            {refused ? <FilePlace problem={refused} /> : null}
          </div>
          <Field orientation="horizontal">
            <Checkbox
              id={boxId}
              checked={replace}
              onCheckedChange={(next) => setReplace(next === true)}
              aria-describedby={`${boxId}-help`}
            />
            <FieldContent>
              <FieldLabel htmlFor={boxId}>{t("zones.importRecords.box")}</FieldLabel>
              <FieldDescription id={`${boxId}-help`}>{t("zones.importRecords.boxHelp")}</FieldDescription>
            </FieldContent>
          </Field>
          {replace ? (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              {download}
              <span className="text-muted-foreground text-sm">{t("zones.replaceCopy")}</span>
            </div>
          ) : null}
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={file !== null || replace} sending={reading}>
        <FormDrawerCancel />
        <Button ref={reviewButton} type="submit" disabled={reading || waits !== null} aria-busy={reading}>
          {t("settings.review")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// The line of the file that a refusal names, and its text in the mono face,
// where the server gives them. Under the change of the review, it takes the
// small size of the words of the refusal.
function FilePlace({ problem, small = false }: { problem: Problem; small?: boolean }) {
  const { t } = useTranslation()
  const place = fileLine(problem)
  if (place === null) return null
  return (
    <dl className={`grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 ${small ? "text-xs" : "text-sm"}`}>
      <div className="contents">
        <dt className="text-muted-foreground">{t("zones.importRecords.line")}</dt>
        <dd className="tabular-nums">{place.line}</dd>
      </div>
      {place.excerpt === null ? null : (
        <div className="contents">
          <dt className="text-muted-foreground">{t("zones.importRecords.excerpt")}</dt>
          <dd className="font-mono break-all">{place.excerpt}</dd>
        </div>
      )}
    </dl>
  )
}
