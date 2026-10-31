"use client"

import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import type { CacheView } from "@/lib/api/cache"
import { cacheHref, childName } from "@/features/cache/view"

type BelowProps = {
  view: CacheView
  // A read runs, so "Show more" waits.
  busy: boolean
  onMore: () => void
}

// The labels directly below the name, each with the count of names at or
// below it. A click opens that name. "Show more" reads the next page. When
// the privacy settings keep no names, the list says so.
export function Below({ view, busy, onMore }: BelowProps) {
  const { t } = useTranslation()
  if (!view.names_hidden && view.below.length === 0) return null
  return (
    <section className="flex flex-col gap-2">
      <h2 className="font-medium">{t("cache.below")}</h2>
      {view.names_hidden ? (
        <p className="text-muted-foreground text-sm">{t("cache.hidden")}</p>
      ) : (
        <ul className="flex flex-col divide-y rounded-lg border text-sm">
          {view.below.map((entry) => (
            <li key={entry.label}>
              <NavLink
                {...cacheHref(childName(view.name, entry.label), true)}
                resetScroll={false}
                className="hover:bg-muted/50 focus-visible:outline-ring flex h-10 items-center justify-between gap-4 px-3 focus-visible:outline-2 focus-visible:-outline-offset-2"
              >
                <span className="min-w-0 truncate font-mono">{entry.label}</span>
                <span className="text-muted-foreground shrink-0 tabular-nums">
                  {t("cache.belowCount", { count: entry.names })}
                </span>
              </NavLink>
            </li>
          ))}
        </ul>
      )}
      {view.more && !view.names_hidden ? (
        <Button variant="outline" className="self-start" disabled={busy} onClick={onMore}>
          {t("cache.more")}
        </Button>
      ) : null}
    </section>
  )
}
