import { RiErrorWarningFill } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import type { FileWarnings } from "@/lib/drafts/check"

// The line of an accepted check that counts what the server warns of. The caller puts it in the live
// region of the check. The warnings are long and can be many, so they stand below the changes
// (CheckWarnings), where a screen reader steps through them as a list.
export function WarningCount({ warnings }: { warnings: FileWarnings }) {
  const { t } = useTranslation()
  const count = warnings.words.length
  if (count === 0) return null
  return (
    <p data-check="warnings" className="flex items-start gap-2 text-sm">
      <RiErrorWarningFill aria-hidden="true" className="text-ochre mt-0.5 size-4 shrink-0" />
      <span>{t("settings.check.warns", { count })}</span>
    </p>
  )
}

// What the server warns of in an accepted check, below the changes of a review: each warning in the
// words of the server, then the line that says that the server cut its list. The caller keeps it out
// of the live region. A warning never locks the save.
export function CheckWarnings({ warnings: { words, cut } }: { warnings: FileWarnings }) {
  const { t } = useTranslation()
  if (words.length === 0 && !cut) return null
  return (
    <section className="flex flex-col gap-1.5 text-sm">
      <h3 className="font-semibold">{t("settings.check.warnings")}</h3>
      {words.length > 0 ? (
        <ul className="divide-y rounded-lg border">
          {words.map((warning, index) => (
            <li key={index} className="px-3 py-2 break-words">
              {warning}
            </li>
          ))}
        </ul>
      ) : null}
      {cut ? <p className="text-muted-foreground">{t("settings.check.warningsCut")}</p> : null}
    </section>
  )
}
