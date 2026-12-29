import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query"
import { useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { Value } from "@/features/audit/file-list"
import { SettingName } from "@/features/audit/setting-name"
import { Line } from "@/features/audit/what"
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
import type { Phrase } from "@/lib/phrase"
import {
  comparedPhrase,
  type Listed,
  type Preview,
  type PreviewFile,
  previewFiles,
  previewOfPages,
  previewTag,
  READING,
  staleList,
} from "@/features/audit/preview"
import { closePreview, differenceQuery, restartPreview } from "@/features/audit/revision-reads"
import { rollBackQuestion } from "@/features/audit/revision-view"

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
  // Where the focus goes as the question closes.
  finalFocus: () => HTMLElement | boolean | null
}

// The question of "Roll back to this", with what the rollback changes. It
// reads the preview as it opens, through differenceQuery. "Roll back" waits
// until the preview compared with the running revision of the list.
// The page gives a new key to each question, so each one starts
// with a new read. Closing the question stops the read.
export function RollBack({ revision, open, onOpenChange, listed, onConfirm, onReadList, finalFocus }: RollBackProps) {
  const { t } = useTranslation()
  const cancelRef = useRef<HTMLButtonElement>(null)
  const headingId = useId()
  const client = useQueryClient()
  const read = useInfiniteQuery({ ...differenceQuery(revision), enabled: open })
  const { fetchNextPage, isFetchingNextPage: more } = read
  const shown = previewOfPages(read)
  const again = shown.kind === "again"
  const preview: Preview = again ? READING : shown

  // A change that landed between two pages: the preview reads its first page alone again.
  useEffect(() => {
    if (again) void restartPreview(client, revision)
  }, [again, client, revision])
  // Closing the question stops the read and drops its pages.
  useEffect(() => {
    if (!open) void closePreview(client, revision)
  }, [open, client, revision])

  const readFirst = () => void restartPreview(client, revision)
  const readMore = () => void fetchNextPage()

  const tag = previewTag(preview, listed)
  const stale = staleList(preview, listed)
  const question = rollBackQuestion(revision)
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent
        initialFocus={cancelRef}
        finalFocus={finalFocus}
        className="max-h-[calc(100dvh-2rem)] grid-rows-[auto_minmax(0,1fr)_auto] data-[size=default]:sm:max-w-xl"
      >
        <AlertDialogHeader className="place-items-start text-left">
          <AlertDialogTitle className="font-semibold">{t(question.title.key, question.title.values)}</AlertDialogTitle>
          <AlertDialogDescription>{t(question.description.key, question.description.values)}</AlertDialogDescription>
        </AlertDialogHeader>
        <div
          role="region"
          aria-labelledby={headingId}
          aria-busy={preview.kind === "reading"}
          tabIndex={0}
          className="relative -mx-4 flex min-h-0 flex-col gap-3 overflow-y-auto border-t px-4 py-3 text-sm"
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
            onMore={readMore}
          />
        </div>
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
  onMore: () => void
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
            <Button variant="outline" size="sm" className="self-start" disabled={more} onClick={onMore}>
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
      <span>
        <Line line={file.line} />
      </span>
      {file.settings && file.settings.length > 0 ? (
        <ul role="list" className="flex flex-col gap-2 border-l pl-3">
          {file.settings.map((setting) => (
            <li key={setting.setting} className="flex flex-col gap-0.5">
              <span>
                <SettingName file={String(file.line.text.values.file)} setting={setting.setting} withKey />
              </span>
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
