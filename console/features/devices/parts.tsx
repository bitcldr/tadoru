import { RiCloseLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { Pager } from "@/components/tables/pager"
import { Button } from "@/components/ui/button"
import { PAGE_SIZES, type PageSize, placePhrase } from "@/features/devices/search"
import { type PagePlace, pageMoves } from "@/lib/pages"
import { textOf } from "@/lib/phrase"

// The group whose devices the table shows, from the link of the groups
// table, as a chip beside the search: "Group: kids", with a cross that shows
// every group again.
export function GroupChip({ group, onClear }: { group: string; onClear: () => void }) {
  const { t } = useTranslation()
  return (
    <Button variant="secondary" size="sm" className="max-w-full" onClick={onClear}>
      <span className="truncate">{t("devices.groupChip", { group })}</span>
      <RiCloseLine aria-hidden="true" data-icon="inline-end" />
      <span className="sr-only">{t("devices.clearGroup")}</span>
    </Button>
  )
}

type PagerProps = {
  place: PagePlace
  size: PageSize
  onSize: (size: PageSize) => void
  onPage: (index: number) => void
}

// The pager of the core under the devices table: the choice of the rows a
// page, the place of the page in the list, "51–100 of 128", and "Previous"
// and "Next".
export function DevicePager({ place, size, onSize, onPage }: PagerProps) {
  const { t } = useTranslation()
  const { previous, next } = pageMoves(place)
  return (
    <Pager
      words={{ label: t("devices.pages.label"), size: t("devices.pages.size") }}
      place={textOf(placePhrase(place), t)}
      sizes={PAGE_SIZES}
      size={size}
      onSize={onSize}
      onNewer={previous === null ? null : () => onPage(previous)}
      onOlder={next === null ? null : () => onPage(next)}
    />
  )
}

// The other pages that hold a change or a refusal, each as a button.
export function ChangedPages({ pages, onPage }: { pages: readonly number[]; onPage: (index: number) => void }) {
  const { t } = useTranslation()
  if (pages.length === 0) return null
  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <span className="text-muted-foreground">{t("devices.pages.changed", { count: pages.length })}</span>
      {pages.map((page) => (
        <Button
          key={page}
          variant="ghost"
          size="xs"
          className="tabular-nums"
          aria-label={t("devices.pages.goTo", { page: page + 1 })}
          onClick={() => onPage(page)}
        >
          {page + 1}
        </Button>
      ))}
    </div>
  )
}

// The line that says how many devices with a change or a refusal the search
// hides, with the button that shows them. It comes and goes as the user
// types, so it is no alert.
export function HiddenLine({ count, onShow }: { count: number; onShow: () => void }) {
  const { t } = useTranslation()
  if (count === 0) return null
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
      <p>{t("devices.hidden", { count })}</p>
      <Button variant="outline" size="sm" onClick={onShow}>
        {t("devices.showHidden", { count })}
      </Button>
    </div>
  )
}
