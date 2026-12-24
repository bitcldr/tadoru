import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { listDiff } from "@/features/zones/list-diff"

type Props<Entry> = {
  old: readonly Entry[]
  next: readonly Entry[]
  draw: (entries: readonly Entry[]) => ReactNode
}

// Two rows under the old and the new value of a list in a review: the entries that the save adds to the
// list that the zone has now, and those that it removes from it. A list replaces the other whole, so
// the user sees here what goes from the change of another user, and what comes back over it.
export function ListDiffRows<Entry>({ old, next, draw }: Props<Entry>) {
  const { t } = useTranslation()
  const { added, removed } = listDiff(old, next)
  return (
    <>
      {added.length > 0 ? (
        <>
          <dt className="text-muted-foreground">{t("zones.listAdded")}</dt>
          <dd className="min-w-0">{draw(added)}</dd>
        </>
      ) : null}
      {removed.length > 0 ? (
        <>
          <dt className="text-muted-foreground">{t("zones.listRemoved")}</dt>
          <dd className="min-w-0">{draw(removed)}</dd>
        </>
      ) : null}
    </>
  )
}
