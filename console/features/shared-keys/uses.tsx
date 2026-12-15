import { Trans } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { lineHref, useLines } from "@/features/shared-keys/view"
import type { KeyUse } from "@/lib/api/problem"

// The settings that use a key, one line each: "Zone home-arpa: transfer.allow[0].key", or
// "DNS settings: zones.transfer.allow[0].key". The id and the setting are in the mono face. With
// `links`, each line that has a place is a link to it, and its name is the whole line. A line with
// no place stays plain text.
export function UseLines({ uses, className, links }: { uses: readonly KeyUse[]; className?: string; links?: boolean }) {
  const lines = useLines(uses)
  return (
    <ul className={className}>
      {uses.map((use, index) => {
        const line = lines[index]
        if (line === undefined) return null
        const text = (
          <Trans
            i18nKey={line.key}
            values={line.values}
            components={{ id: <span className="font-mono" />, setting: <span className="font-mono" /> }}
          />
        )
        const href = links ? lineHref(use) : null
        return (
          <li key={index} className="break-words">
            {href === null ? (
              text
            ) : (
              // The router builds the target from href, the address of lib/places that the search box
              // opens too. The type of a link asks for a to, and the router puts the path of href in
              // its place.
              <NavLink to="/" href={href} className="underline underline-offset-4">
                {text}
              </NavLink>
            )}
          </li>
        )
      })}
    </ul>
  )
}
