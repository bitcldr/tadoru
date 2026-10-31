"use client"

import { type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { ZoneFileField } from "@/features/zones/zone-file-field"
import type { ReplaceShown } from "@/features/zones/use-zone-change"
import { type FileError, fileTooLarge, importText } from "@/features/zones/import"

type ReplaceProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  name: string
  // True while a change of the page is in flight.
  busy: boolean
  // The words of the server or the line of the console, from the last send.
  shown: ReplaceShown
  // Sends the text of the file under its name, for the words of a refusal.
  onReplace: (text: string, fileName: string) => Promise<void>
  // "Download zone file" of the page, offered before the destructive action.
  download: ReactNode
}

// "Replace records from a file": the question names what goes, the page's
// download comes first, then the file field and the destructive action. The
// form lives inside the dialog, so closing it drops the file. A refusal keeps
// the dialog and its file.
export function ReplaceDialog({ open, onOpenChange, busy, ...rest }: ReplaceProps) {
  // True from the read of the file until the outcome, so Cancel and Escape
  // during the read send nothing.
  const [reading, setReading] = useState(false)
  const locked = busy || reading
  return (
    <Dialog open={open} onOpenChange={(next) => (locked ? undefined : onOpenChange(next))}>
      <DialogContent
        showCloseButton={false}
        className="max-h-[calc(100dvh-2rem)] grid-rows-[auto_minmax(0,1fr)_auto] sm:max-w-lg"
      >
        <ReplaceForm locked={locked} setReading={setReading} onClose={() => onOpenChange(false)} {...rest} />
      </DialogContent>
    </Dialog>
  )
}

function ReplaceForm({
  name,
  locked,
  setReading,
  shown,
  onReplace,
  download,
  onClose,
}: Omit<ReplaceProps, "open" | "onOpenChange" | "busy"> & {
  locked: boolean
  setReading: (reading: boolean) => void
  onClose: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const problemId = `${id}-problem`
  const lineId = `${id}-line`
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<FileError | null>(null)
  const [attempt, setAttempt] = useState(0)
  const working = useRef(false)

  // A refusal moves the focus to the words of the server or to the line.
  useEffect(() => {
    if (shown.count === 0) return
    document.getElementById(shown.problem !== null ? problemId : lineId)?.focus()
  }, [shown.count, shown.problem, problemId, lineId])

  async function submit() {
    if (working.current) return
    // The flag comes before the read of the file.
    working.current = true
    setReading(true)
    try {
      const read = await importText(file)
      if (!read.ok) {
        setFileError(read.error)
        setAttempt((count) => count + 1)
        return
      }
      setFileError(null)
      if (file !== null) await onReplace(read.text, file.name)
    } finally {
      working.current = false
      setReading(false)
    }
  }

  const line =
    shown.line === null ? null : t(shown.line === "stale" ? "zones.replaceStale" : "zones.replaceUnknown", { name })
  return (
    <>
      <DialogHeader>
        <DialogTitle>{t("zones.replaceTitle", { name })}</DialogTitle>
        <DialogDescription>{t("zones.replaceDescription", { name })}</DialogDescription>
      </DialogHeader>
      <div className="-mx-1 flex min-h-0 flex-col gap-4 overflow-y-auto px-1 py-1">
        <ProblemLines problem={shown.problem} id={problemId} />
        {line === null ? null : (
          <p id={lineId} tabIndex={-1} role="alert" className="text-crimson text-sm font-medium outline-none">
            {line}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          {download}
          <span className="text-muted-foreground text-sm">{t("zones.replaceCopy")}</span>
        </div>
        <fieldset disabled={locked}>
          <ZoneFileField
            file={file}
            error={fileError}
            attempt={attempt}
            onChange={(next) => {
              setFile(next)
              setFileError(fileTooLarge(next.size) ? "tooLarge" : null)
            }}
          />
        </fieldset>
      </div>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={locked} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="button" variant="destructive" disabled={locked} aria-busy={locked} onClick={() => void submit()}>
          {t("zones.replaceAction")}
        </Button>
      </DialogFooter>
    </>
  )
}
