import { useId } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import type { HeldName } from "@/lib/held-names"
import { leaveCommand } from "@/lib/held-names"
import { textOf } from "@/lib/phrase"

// The names that give no answer because of their signing, over the list of the zones, because no row of
// the list says it. Each has why and what to do. A name of a zone that is turned off links to that
// zone. A name with no zone has the command of the host, because the console has no button for it.
export function HeldNames({ names }: { names: readonly HeldName[] }) {
  const { t } = useTranslation()
  const titleId = useId()
  if (names.length === 0) return null
  return (
    <section aria-labelledby={titleId} className="border-crimson/40 flex flex-col gap-3 rounded-lg border p-4">
      <div className="flex flex-col gap-1">
        <h2 id={titleId} className="text-crimson font-semibold">
          {t("zones.held.title")}
        </h2>
        <p className="text-muted-foreground max-w-prose text-sm">{t("zones.held.about")}</p>
      </div>
      <ul className="flex flex-col divide-y text-sm">
        {names.map((held) => (
          <li key={held.name} className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0">
            <span className="font-mono wrap-anywhere">
              {held.zone === undefined ? (
                held.name
              ) : (
                <NavLink to="/zones/$id/" params={{ id: held.zone }} className="underline underline-offset-4">
                  {held.name}
                </NavLink>
              )}
            </span>
            <span className="max-w-prose">{textOf(held.why, t)}</span>
            {held.step === "unread" ? null : (
              <span className="text-muted-foreground max-w-prose">{t(`zones.held.step.${held.step}`)}</span>
            )}
            {held.step === "decide" ? (
              <>
                <span className="text-muted-foreground max-w-prose">{t("zones.held.giveUp")}</span>
                <code className="bg-muted mt-1 self-start rounded px-2 py-1 font-mono wrap-anywhere select-all">
                  {leaveCommand(held.name)}
                </code>
              </>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  )
}
