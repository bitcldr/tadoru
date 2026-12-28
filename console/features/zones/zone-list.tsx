import { useNavigate, useSearch } from "@tanstack/react-router"
import { useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty } from "@/components/feedback/states"
import { FilterButton } from "@/components/forms/filter-button"
import { SearchField } from "@/components/forms/search-field"
import { Pager } from "@/components/tables/pager"
import { Button } from "@/components/ui/button"
import {
  findZones,
  isFinding,
  kindCounts,
  listHref,
  nextSort,
  sortZones,
  troubledCount,
  viewOf,
  type ZonesView,
} from "@/features/zones/list-find"
import { ZoneTable } from "@/features/zones/table"
import type { ZoneListRow } from "@/features/zones/view"
import { pageMoves, pageOfStart, pagePlace } from "@/lib/pages"
import { textOf } from "@/lib/phrase"
import type { Session } from "@/lib/session/store"

const PAGE_SIZES = [25, 50, 100] as const
type PageSize = (typeof PAGE_SIZES)[number]

type ZoneListProps = {
  rows: ZoneListRow[]
  session: Session | null
  onRemove: (row: ZoneListRow) => void
}

// The zones with their search, a button for each kind and for the zones that need attention, and the
// pages. The page holds every zone, so the list follows the text at once. The search, the filters and
// the sort are in the address, and each move replaces it, so Back leaves the page.
export function ZoneList({ rows, session, onRemove }: ZoneListProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const field = useRef<HTMLInputElement>(null)
  const inAddress = viewOf(useSearch({ from: "/dashboard/zones" }))
  // The field and the list take a change at once, and the address after it. A view that comes from the
  // address, such as with Back, takes both.
  const [view, setView] = useState(inAddress)
  const place = JSON.stringify(inAddress)
  const [seen, setSeen] = useState(place)
  if (place !== seen) {
    setSeen(place)
    setView(inAddress)
  }
  const [index, setIndex] = useState(0)
  const [size, setSize] = useState<PageSize>(PAGE_SIZES[0])
  const move = (next: Partial<ZonesView>) => {
    const target = { ...view, ...next }
    setView(target)
    setIndex(0)
    void navigate({ ...listHref(target), replace: true, resetScroll: false })
  }
  const found = useMemo(() => sortZones(findZones(rows, view), view.sort, view.order), [rows, view])
  const kinds = useMemo(() => kindCounts(rows, view.q), [rows, view.q])
  const troubled = useMemo(() => troubledCount(rows, view.q), [rows, view.q])
  const anyTrouble = useMemo(() => troubledCount(rows, "") > 0, [rows])
  const page = pagePlace(index, found.length, size)
  const { previous, next } = pageMoves(page)
  // The button goes with the filters, so the field takes the focus.
  const showAll = (
    <Button
      variant="outline"
      size="sm"
      onClick={() => {
        move({ q: "", kind: "", troubled: false })
        field.current?.focus()
      }}
    >
      {t("zones.list.showAll")}
    </Button>
  )
  const manyKinds = kinds.length > 1 || view.kind !== ""
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3">
        <SearchField
          value={view.q}
          onChange={(q) => move({ q })}
          inputRef={field}
          mono
          words={{ label: t("zones.list.find"), hint: t("zones.list.find"), clear: t("zones.list.clear") }}
          className="max-w-sm"
        />
        {manyKinds || anyTrouble || view.troubled ? (
          <div role="group" aria-label={t("zones.list.only")} className="flex flex-wrap gap-2">
            {manyKinds
              ? kinds.map(({ kind, word, count }) => (
                  <FilterButton
                    key={kind}
                    label={textOf(word, t)}
                    count={count}
                    on={view.kind === kind}
                    onClick={() => move({ kind: view.kind === kind ? "" : kind })}
                  />
                ))
              : null}
            {anyTrouble || view.troubled ? (
              <FilterButton
                label={t("zones.list.troubled")}
                count={troubled}
                on={view.troubled}
                onClick={() => move({ troubled: !view.troubled })}
              />
            ) : null}
          </div>
        ) : null}
      </div>
      {isFinding(view) && found.length > 0 ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
          <p role="status" className="tabular-nums">
            {t("zones.list.found", { count: found.length })}
          </p>
          {showAll}
        </div>
      ) : null}
      {found.length === 0 ? (
        <Empty title={t("zones.list.none")} action={showAll} />
      ) : (
        <ZoneTable
          rows={found.slice(page.start, page.end)}
          session={session}
          onRemove={onRemove}
          sort={view.sort}
          order={view.order}
          onSort={(sort) => move(nextSort(view, sort))}
        />
      )}
      {found.length > PAGE_SIZES[0] ? (
        <Pager
          words={{ label: t("zones.list.pages"), size: t("zones.pages.size") }}
          sizes={PAGE_SIZES}
          size={size}
          onSize={(chosen) => {
            setSize(chosen)
            setIndex(pageOfStart(page.start, chosen))
          }}
          place={t("zones.list.place", { first: page.start + 1, last: page.end, total: page.total })}
          onNewer={previous === null ? null : () => setIndex(previous)}
          onOlder={next === null ? null : () => setIndex(next)}
        />
      ) : null}
    </div>
  )
}
