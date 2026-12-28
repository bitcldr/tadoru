import { useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { useUnsaved } from "@/contexts/unsaved"
import type { HeldDecision } from "@/features/zones/signing/decide"
import { DecideDrawer } from "@/features/zones/signing/decide-drawer"
import { type HeldName, isDecidable } from "@/lib/held-names"
import { textOf } from "@/lib/phrase"

// The question before a move away while nobody knows what became of a decision.
const UNKNOWN_WORDS = { title: "unsaved.title", text: "zones.signing.decide.leaveText" }

type HeldNamesProps = {
  names: readonly HeldName[]
  // Whether the account is an administrator, who alone decides about a held name.
  decides: boolean
}

// The names that give no answer because of their signing, over the list of the zones, because no row of
// the list says it. Each has why and what to do. A name of a zone that is turned off links to that
// zone. For a name that no such zone can bring back, an administrator has "Decide".
export function HeldNames({ names, decides }: HeldNamesProps) {
  const { t } = useTranslation()
  const titleId = useId()
  const [asked, setAsked] = useState({ open: false, name: "" })
  // The decisions whose outcome nobody knows, by their name. Such a name keeps its way back to the same request,
  // also where the server lists it no more.
  const [unsure, setUnsure] = useState<ReadonlyMap<string, HeldDecision>>(new Map())
  useUnsaved(unsure.size, UNKNOWN_WORDS)
  const left = [...unsure.keys()].filter((name) => !names.some((held) => held.name === name))

  function hold(name: string, held: HeldDecision | null) {
    setUnsure((old) => {
      const next = new Map(old)
      if (held === null) next.delete(name)
      else next.set(name, held)
      return next
    })
  }

  const decide = (name: string) => (
    <>
      {unsure.has(name) ? (
        <span className="text-crimson max-w-prose">{t("zones.signing.decide.unsureClosed", { name })}</span>
      ) : null}
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="mt-1 self-start"
        aria-label={t("zones.signing.decide.openFor", { name })}
        onClick={() => setAsked({ open: true, name })}
      >
        {t("zones.signing.decide.open")}
      </Button>
    </>
  )

  return (
    <>
      {names.length + left.length === 0 ? null : (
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
                  <span className="text-muted-foreground max-w-prose">{t("zones.held.giveUp")}</span>
                ) : null}
                {(decides && isDecidable(held)) || unsure.has(held.name) ? decide(held.name) : null}
              </li>
            ))}
            {left.map((name) => (
              <li key={name} className="flex flex-col gap-1 py-3 first:pt-0 last:pb-0">
                <span className="font-mono wrap-anywhere">{name}</span>
                {decide(name)}
              </li>
            ))}
          </ul>
        </section>
      )}
      <DecideDrawer
        open={asked.open}
        onClose={() => setAsked((old) => ({ ...old, open: false }))}
        name={asked.name}
        held={unsure.get(asked.name) ?? null}
        onHold={(held) => hold(asked.name, held)}
      />
    </>
  )
}
