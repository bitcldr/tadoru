import { RiArrowLeftSLine, RiArrowRightSLine, RiCloseLine, RiSearchLine } from "@remixicon/react"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { PAGE_SIZES, type PagePlace, type PageSize, pageMoves, placePhrase } from "@/features/devices/search"
import { textOf } from "@/lib/phrase"

type SearchProps = {
  value: string
  onChange: (value: string) => void
  // The input, which takes the focus back after a click on the cross.
  inputRef: React.RefObject<HTMLInputElement | null>
}

// The search of the devices table: one field over the name, every address
// and the group, with a button that clears it while it holds text.
export function SearchField({ value, onChange, inputRef }: SearchProps) {
  const { t } = useTranslation()
  return (
    <InputGroup className="max-w-sm">
      <InputGroupAddon align="inline-start">
        <RiSearchLine aria-hidden="true" />
      </InputGroupAddon>
      <InputGroupInput
        ref={inputRef}
        type="search"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={t("devices.findHint")}
        aria-label={t("devices.find")}
        // The browser draws its own clear button in a search field. This
        // field has one that every browser shows the same way.
        className="[&::-webkit-search-cancel-button]:appearance-none"
      />
      {value === "" ? null : (
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-xs"
            aria-label={t("devices.clearSearch")}
            onClick={() => {
              onChange("")
              inputRef.current?.focus()
            }}
          >
            <RiCloseLine aria-hidden="true" />
          </InputGroupButton>
        </InputGroupAddon>
      )}
    </InputGroup>
  )
}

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

// The place of the page in the list, "51–100 of 128", the choice of the rows
// a page, and "Previous" and "Next".
export function Pager({ place, size, onSize, onPage }: PagerProps) {
  const { t } = useTranslation()
  const sizeId = useId()
  const moves = pageMoves(place)
  return (
    <nav aria-label={t("devices.pages.label")} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
      <p aria-live="polite" className="text-muted-foreground text-sm tabular-nums">
        {textOf(placePhrase(place), t)}
      </p>
      {/* The choice of the size and the two buttons wrap as two groups on a
          phone, so "Next" never stands alone on a line. */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <span className="flex items-center gap-2">
          <label htmlFor={sizeId} className="text-muted-foreground text-sm">
            {t("devices.pages.size")}
          </label>
          <NativeSelect
            id={sizeId}
            size="sm"
            value={String(size)}
            onChange={(event) => {
              const next = PAGE_SIZES.find((each) => String(each) === event.target.value)
              if (next !== undefined) onSize(next)
            }}
          >
            {PAGE_SIZES.map((each) => (
              <NativeSelectOption key={each} value={each}>
                {each}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </span>
        <span className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={moves.previous === null}
            onClick={() => moves.previous !== null && onPage(moves.previous)}
          >
            <RiArrowLeftSLine aria-hidden="true" data-icon="inline-start" />
            {t("devices.pages.previous")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={moves.next === null}
            onClick={() => moves.next !== null && onPage(moves.next)}
          >
            {t("devices.pages.next")}
            <RiArrowRightSLine aria-hidden="true" data-icon="inline-end" />
          </Button>
        </span>
      </div>
    </nav>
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
