import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { FlushAll, useFlushes } from "@/features/cache/flush"
import { listOf } from "@/features/cache/list"
import { NamesPane } from "@/features/cache/names-pane"
import { OpenPane } from "@/features/cache/open-pane"
import { cacheQuery } from "@/features/cache/reads"
import { serverName } from "@/features/cache/view"
import { useKept } from "@/hooks/use-kept"
import type { CacheView } from "@/lib/api/cache"
import { keys } from "@/lib/api/keys"
import { ROOT, toAsciiName } from "@/lib/dns-name"
import { formatBytes } from "@/lib/format"

// The open name of the address: with its trailing dot, as the server writes names, and null for a
// text that is no name. A link from a list of the server marks its name with `server=1`, and the
// page reads it as the server wrote it.
function openName(search: { name?: string; server?: string }): string | null {
  if (search.name === undefined) return ROOT
  const read = search.server === "1" ? serverName(search.name) : toAsciiName(search.name)
  if (!read.ok) return null
  return read.name.endsWith(".") ? read.name : `${read.name}.`
}

// The cache page: the title with "Read again" and "Flush all", then the names that the cache holds
// on the left and the open name on the right. The list and the open name are in the address. In a
// narrow page only one of the two shows: the list, or the open name with the way back.
//
// The page does not poll. It reads on open, on "Read again", for a search, and after a flush. The
// read of the root gives the first level of the list and the numbers of the whole cache, so the
// page always holds it.
export function CacheBrowser() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const search = useSearch({ from: "/dashboard/cache" })
  const list = listOf(search)
  const open = openName(search)
  const root = useQuery({ ...cacheQuery(ROOT, list.order), placeholderData: (before: CacheView | undefined) => before })
  const [reading, setReading] = useState(false)
  const names = useRef<HTMLElement>(null)
  const detail = useRef<HTMLElement>(null)
  // A flush drops the view while the page reads it again. The title keeps its buttons and its line.
  const whole = useKept(root.data ?? null)
  const flushes = useFlushes(whole, () => detail.current?.focus())

  // In a narrow page, a click on a name hides the list with the link that had the focus, and "Back
  // to the list" hides the name. The part that shows then takes the focus. In a wide page both
  // parts show, and the focus stays on the link. A link of the open name goes with that name, so the
  // open part takes the focus that the link had.
  const shown = useRef(open)
  useEffect(() => {
    if (shown.current === open) return
    shown.current = open
    const [part, other] = open === ROOT ? [names, detail] : [detail, names]
    if (other.current?.offsetParent === null) part.current?.focus()
    else if (document.activeElement === document.body) detail.current?.focus({ preventScroll: true })
  }, [open])

  const readAgain = async () => {
    setReading(true)
    await client.refetchQueries({ queryKey: keys.cache, type: "active" })
    setReading(false)
  }

  return (
    <div className="@container flex flex-col gap-6 px-4 py-8 md:px-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <h1 className="text-2xl font-semibold">{t("cache.title")}</h1>
          <Size view={whole} failed={root.isError} />
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={reading} onClick={() => void readAgain()}>
            {t("cache.readAgain")}
          </Button>
          {whole ? <FlushAll flushes={flushes} /> : null}
        </div>
      </div>
      {root.data && !reading ? <StaleProblem problem={root.error} /> : null}
      <div className="grid rounded-lg border @4xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <NamesPane
          ref={names}
          list={list}
          open={open}
          root={root}
          className={open === ROOT ? "flex" : "hidden @4xl:flex"}
        />
        <OpenPane
          ref={detail}
          list={list}
          open={open}
          flushes={flushes}
          className={open === ROOT ? "hidden @4xl:flex" : "flex"}
        />
      </div>
      {flushes.question}
    </div>
  )
}

// The line under the title: how much the whole cache holds.
function Size({ view, failed }: { view: CacheView | null; failed: boolean }) {
  const { t, i18n } = useTranslation()
  if (view === null) return failed ? null : <Skeleton className="h-5 w-52" />
  const { names, bytes } = view.totals.answers
  return (
    <p className="text-muted-foreground text-sm tabular-nums">
      {t("cache.size", { count: names, size: formatBytes(bytes, i18n.language) })}
    </p>
  )
}
