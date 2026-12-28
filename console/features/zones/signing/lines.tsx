import { useTranslation } from "react-i18next"

import type { SigningLine } from "@/features/zones/signing/view"
import { STATE_CLASS } from "@/features/zones/state-class"
import { textOf } from "@/lib/phrase"

// The lines of the tab "Signing", each in the color of its tone.
export function Lines({ lines }: { lines: readonly SigningLine[] }) {
  const { t } = useTranslation()
  return lines.map((line) => (
    <p
      key={line.key}
      className={`max-w-prose text-sm wrap-anywhere ${line.tone === null ? "" : STATE_CLASS[line.tone]}`}
    >
      {textOf(line, t)}
    </p>
  ))
}
