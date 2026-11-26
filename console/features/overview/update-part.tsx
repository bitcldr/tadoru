import { RiExternalLinkLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import type { Info } from "@/lib/api/info"
import { updatePart } from "@/lib/update"

// The part of the popup of the status icon about releases, under the problems and above "Running
// since". It shows only while the update check is on. A release is not a problem of the health,
// so the line at its top sets it apart, and it takes no state color. The link to the release notes
// opens in a new tab, as every outside link of the console does, so the page and its unsaved
// changes stay.
export function UpdatePart({ info }: { info: Info }) {
  const { t } = useTranslation()
  const part = updatePart(info)
  if (part === null) return null
  return (
    <div className="flex flex-col gap-1 border-t pt-3">
      <p className="break-words">{t(part.main.key, part.main.values)}</p>
      {part.link ? (
        <a
          href={part.link.href}
          target="_blank"
          rel="noopener noreferrer"
          className="flex w-fit items-center gap-1 underline underline-offset-4"
        >
          {t(part.link.phrase.key, part.link.phrase.values)}
          <span className="sr-only">{` ${t("shell.newTab")}`}</span>
          <RiExternalLinkLine aria-hidden="true" className="size-4" />
        </a>
      ) : null}
      {part.notes.map((note) => (
        <p key={note.key} className="text-muted-foreground break-words tabular-nums">
          {t(note.key, note.values)}
        </p>
      ))}
    </div>
  )
}
