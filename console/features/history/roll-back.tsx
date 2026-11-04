import { useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { Line } from "@/features/history/what"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { readDifference } from "@/lib/api/revisions"
import { type Phrase, textOf } from "@/lib/phrase"
import {
  afterPage,
  comparedPhrase,
  type Listed,
  nextPage,
  type Preview,
  PREVIEW_PAGE,
  type PreviewFile,
  previewFiles,
  previewOf,
  previewTag,
  READING,
  staleList,
  type ValueText,
} from "@/features/history/preview"
import { rollBackQuestion } from "@/features/history/view"

type RollBackProps = {
  revision: number
  open: boolean
  onOpenChange: (open: boolean) => void
  // The running row of the list that the page shows, with its tag.
  listed: Listed | null
  // Runs the rollback with the tag in If-Match.
  onConfirm: (tag: string) => void
  // Reads the list again, after a preview of a newer running revision.
  onReadList: () => void
}

// The question of "Roll back to this", with what the rollback changes. It
// reads the preview as it opens. "Roll back" waits until the preview
// compared with the running revision of the list (ADR-039). The page gives a new key to each question, so each one starts
// with a new read. Closing the question stops the read.
export function RollBack({ revision, open, onOpenChange, listed, onConfirm, onReadList }: RollBackProps) {
  const { t } = useTranslation()
  const cancelRef = useRef<HTMLButtonElement>(null)
  const [preview, setPreview] = useState<Preview>(READING)
  // "Try again", and a preview that starts again, count up. Each count reads
  // the first page once.
  const [round, setRound] = useState(0)
  const [more, setMore] = useState(false)
  const stopMore = useRef<AbortController | null>(null)
  const headingId = useId()

  useEffect(() => {
    if (!open) return
    const controller = new AbortController()
    void readDifference(revision, PREVIEW_PAGE, controller.signal).then((result) => {
      if (!controller.signal.aborted) setPreview(previewOf(result))
    })
    return () => {
      controller.abort()
      stopMore.current?.abort()
    }
  }, [open, revision, round])

  const readFirst = () => {
    setPreview(READING)
    setRound((count) => count + 1)
  }

  const readMore = async (shown: Preview & { kind: "ready" }) => {
    const page = nextPage(shown)
    if (page === null) return
    const controller = new AbortController()
    stopMore.current = controller
    setMore(true)
    const result = await readDifference(revision, page, controller.signal)
    if (controller.signal.aborted) return
    setMore(false)
    const after = afterPage(shown, result)
    if (after.kind === "again") readFirst()
    else setPreview(after)
  }

  const tag = previewTag(preview, listed)
  const stale = staleList(preview, listed)
  const question = rollBackQuestion(revision)
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent
        initialFocus={cancelRef}
        className="max-h-[calc(100dvh-2rem)] grid-rows-[auto_minmax(0,1fr)_auto] data-[size=default]:sm:max-w-xl"
      >
        <AlertDialogHeader className="place-items-start text-left">
          <AlertDialogTitle className="font-semibold">{t(question.title.key, question.title.values)}</AlertDialogTitle>
          <AlertDialogDescription>{t(question.description.key, question.description.values)}</AlertDialogDescription>
        </AlertDialogHeader>
        <section
          aria-labelledby={headingId}
          aria-busy={preview.kind === "reading"}
          tabIndex={0}
          className="-mx-4 flex min-h-0 flex-col gap-3 overflow-y-auto border-t px-4 py-3 text-sm"
        >
          <Body
            headingId={headingId}
            preview={preview}
            stale={stale}
            onReadList={() => {
              onOpenChange(false)
              onReadList()
            }}
            more={more}
            onRetry={readFirst}
            onMore={(shown) => void readMore(shown)}
          />
        </section>
        <AlertDialogFooter>
          <AlertDialogCancel ref={cancelRef}>{t("feedback.cancel")}</AlertDialogCancel>
          <Button
            variant="destructive"
            disabled={tag === null}
            onClick={() => {
              if (tag === null) return
              onOpenChange(false)
              onConfirm(tag)
            }}
          >
            {t(question.action.key, question.action.values)}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

type BodyProps = {
  headingId: string
  preview: Preview
  // The line where the preview is newer than the list, or null.
  stale: Phrase | null
  onReadList: () => void
  more: boolean
  onRetry: () => void
  onMore: (shown: Preview & { kind: "ready" }) => void
}

// The preview in its states. One status element stays mounted in every
// state, and only its text changes, so a screen reader hears each change:
// "Loading", then the line of the running revision, or the line of a server
// that shows no preview.
function Body({ headingId, preview, stale, onReadList, more, onRetry, onMore }: BodyProps) {
  const { t } = useTranslation()
  const ready = preview.kind === "ready" ? preview : null
  const files = ready ? previewFiles(ready.files) : []
  const same = ready !== null && files.length === 0 && ready.next === null
  const compared = ready ? comparedPhrase(ready) : null
  return (
    <>
      <h3 id={headingId} className="font-semibold">
        {t("revisions.preview.title")}
      </h3>
      <div role="status" className="-mt-2 flex flex-col gap-3 empty:hidden">
        {preview.kind === "reading" ? <span className="sr-only">{t("feedback.loading")}</span> : null}
        {preview.kind === "unknown" ? (
          <>
            <p className="text-muted-foreground">{t("revisions.preview.unknown")}</p>
            {preview.detail ? <p className="text-muted-foreground break-words">{preview.detail}</p> : null}
          </>
        ) : null}
        {compared ? <p className="text-muted-foreground">{t(compared.key, compared.values)}</p> : null}
        {stale ? <p>{t(stale.key, stale.values)}</p> : null}
        {same ? <p>{t("revisions.preview.same")}</p> : null}
      </div>
      {preview.kind === "reading" ? (
        <div className="flex flex-col gap-2">
          {[0, 1, 2].map((index) => (
            <Skeleton key={index} className="h-6" />
          ))}
        </div>
      ) : null}
      {preview.kind === "failed" ? (
        <>
          <ProblemLines problem={preview.problem} />
          <Button variant="outline" size="sm" className="self-start" onClick={onRetry}>
            {t("feedback.tryAgain")}
          </Button>
        </>
      ) : null}
      {stale ? (
        <Button variant="outline" size="sm" className="self-start" onClick={onReadList}>
          {t("revisions.preview.readList")}
        </Button>
      ) : null}
      {ready ? (
        <>
          {same ? null : (
            <ul role="list" className="flex flex-col gap-3 [overflow-wrap:anywhere]">
              {files.map((file) => (
                <FileItem key={String(file.line.text.values.file)} file={file} />
              ))}
            </ul>
          )}
          <ProblemLines problem={ready.problem} />
          {ready.next !== null ? (
            <Button variant="outline" size="sm" className="self-start" disabled={more} onClick={() => onMore(ready)}>
              {t("revisions.preview.more")}
            </Button>
          ) : null}
          <p className="text-muted-foreground">{t("revisions.preview.note")}</p>
        </>
      ) : null}
    </>
  )
}

// A file, then each setting with the value that runs and the value that
// comes back, in two rows of a small grid. A value takes the mono face, as a
// setting name does, and breaks anywhere.
function FileItem({ file }: { file: PreviewFile }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-col gap-1.5">
      <span className="font-medium">
        <Line line={file.line} />
      </span>
      {file.settings && file.settings.length > 0 ? (
        <ul role="list" className="flex flex-col gap-2 border-l pl-3">
          {file.settings.map((setting) => (
            <li key={setting.setting} className="flex flex-col gap-0.5">
              <span className="font-mono text-[0.9em]">{setting.setting}</span>
              <dl className="text-muted-foreground grid grid-cols-[auto_minmax(0,1fr)] gap-x-3">
                <dt>{t("revisions.preview.now")}</dt>
                <dd>
                  <Value value={setting.now} />
                </dd>
                <dt>{t("revisions.preview.after")}</dt>
                <dd className="text-foreground">
                  <Value value={setting.after} />
                </dd>
              </dl>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  )
}

// A value as JSON in the mono face, or "Default" in the face of the text.
function Value({ value }: { value: ValueText }) {
  const { t } = useTranslation()
  if (typeof value !== "string") return <span>{textOf(value, t)}</span>
  return <span className="font-mono text-[0.9em]">{value}</span>
}
