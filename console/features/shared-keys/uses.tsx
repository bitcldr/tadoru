import { Trans } from "react-i18next"

import { useLines } from "@/features/shared-keys/view"
import type { KeyUse } from "@/lib/api/problem"

// The settings that use a key, one plain line each: "Zone home-arpa: transfer.allow[0].key", or
// "DNS settings: zones.transfer.allow[0].key". The id and the setting are in the mono face.
export function UseLines({ uses, className }: { uses: readonly KeyUse[]; className?: string }) {
  return (
    <ul className={className}>
      {useLines(uses).map((line, index) => (
        <li key={index} className="break-words">
          <Trans
            i18nKey={line.key}
            values={line.values}
            components={{ id: <span className="font-mono" />, setting: <span className="font-mono" /> }}
          />
        </li>
      ))}
    </ul>
  )
}
