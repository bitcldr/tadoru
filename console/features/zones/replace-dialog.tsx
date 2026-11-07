import { type FormEvent, type ReactNode, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FileField } from "@/components/forms/file-field"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { type FileError, fileTooLarge } from "@/lib/file-text"
import type { ReplaceShown } from "@/features/zones/use-zone-change"
import { fileProblem, IMPORT_LIMIT, importText } from "@/features/zones/import"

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

// "Replace records from a file", in the form drawer beside the records
// (ADR-049). The title names what goes, the page's download comes first,
// then the file field and the destructive action. The form lives inside the
// drawer, so closing it drops the file. A chosen file is a change, so the
// first Cancel asks for a second click. While the file is read or sent,
// nothing closes the drawer. A refusal keeps the drawer and its file.
export function ReplaceDialog({ open, onOpenChange, name, ...rest }: ReplaceProps) {
  const { t } = useTranslation()
  return (
    <FormDrawer
      open={open}
      title={t("zones.replaceTitle", { name })}
      description={t("zones.replaceDescription", { name })}
      onClose={() => onOpenChange(false)}
    >
      <ReplaceForm name={name} {...rest} />
    </FormDrawer>
  )
}

function ReplaceForm({ name, busy, shown, onReplace, download }: Omit<ReplaceProps, "open" | "onOpenChange">) {
  const { t, i18n } = useTranslation()
  const id = useId()
  const problemId = `${id}-problem`
  const lineId = `${id}-line`
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<FileError | null>(null)
  const [attempt, setAttempt] = useState(0)
  // True from the read of the file until the outcome, so Cancel and Escape
  // during the read send nothing.
  const [reading, setReading] = useState(false)
  const locked = busy || reading
  const working = useRef(false)

  // A refusal moves the focus to the words of the server or to the line.
  useEffect(() => {
    if (shown.count === 0) return
    document.getElementById(shown.problem !== null ? problemId : lineId)?.focus()
  }, [shown.count, shown.problem, problemId, lineId])

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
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
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <ProblemLines problem={shown.problem} id={problemId} />
        {line === null ? null : (
          <p id={lineId} tabIndex={-1} role="alert" className="text-crimson text-sm outline-none">
            {line}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          {download}
          <span className="text-muted-foreground text-sm">{t("zones.replaceCopy")}</span>
        </div>
        <fieldset disabled={locked}>
          <FileField
            label="zones.file.label"
            help="zones.file.help"
            file={file}
            maxBytes={IMPORT_LIMIT}
            error={fileError === null ? null : fileProblem(fileError, file, i18n.language)}
            attempt={attempt}
            onChange={(next) => {
              setFile(next)
              setFileError(fileTooLarge(next.size, IMPORT_LIMIT) ? "tooLarge" : null)
            }}
          />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={file !== null} sending={locked} destructive>
        <FormDrawerCancel />
        <Button type="submit" variant="destructive" disabled={locked} aria-busy={locked}>
          {t("zones.replaceAction")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}
