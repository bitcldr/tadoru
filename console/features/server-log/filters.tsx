import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, type RefObject, useRef } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { FilterChip } from "@/components/forms/filter-chip"
import { SearchField } from "@/components/forms/search-field"
import { RangeControl } from "@/components/polling/range-control"
import { Button } from "@/components/ui/button"
import { activeFilters, withoutFilters } from "@/features/server-log/choices"
import { useSearchText } from "@/hooks/use-search-text"
import { textOf } from "@/lib/phrase"
import {
  SERVER_LOG_LEVELS,
  SERVER_LOG_RANGES,
  type ServerLogFilters,
  serverLogHref,
} from "@/lib/polling/server-log-filters"

type FiltersProps = {
  filters: ServerLogFilters
  // The bar, which takes the focus where a control of it goes with its filter.
  bar: RefObject<HTMLDivElement | null>
  // Gets the place at the end of the row of the range, where the page puts its poll bar.
  pollPlace: (node: HTMLDivElement | null) => void
}

// The filter bar, as the query log has it: the time range with the poll bar at its end, the search
// with the level, and then each filter that is on. The server filters the lines, and the page never
// filters the loaded lines. Each filter lives in the query string, so a pick mounts a new panel.
export function Filters({ filters, bar, pollPlace }: FiltersProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <div ref={bar} tabIndex={-1} className="flex flex-col gap-4 outline-none">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <RangeControl
          label={t("serverLog.range.label")}
          ranges={SERVER_LOG_RANGES}
          current={filters.range}
          target={(range) => serverLogHref({ ...filters, range })}
          text={(range) => t(`serverLog.range.${range}`)}
        />
        {/* The poll bar, in the height of the range, so its buttons line up with the range. */}
        <div ref={pollPlace} className="flex min-h-8 items-center empty:hidden" />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <TextField filters={filters} />
        <ChoiceBox
          aria-label={t("serverLog.level.label")}
          value={filters.level}
          choices={SERVER_LOG_LEVELS.map((level) => ({ value: level, label: t(`serverLog.gives.${level}`) }))}
          onValueChange={(word) => {
            const level = SERVER_LOG_LEVELS.find((each) => each === word)
            if (level !== undefined) void navigate({ ...serverLogHref({ ...filters, level }), resetScroll: false })
          }}
        />
      </div>
      <ActiveFilters filters={filters} onRemoved={() => bar.current?.focus({ preventScroll: true })} />
    </div>
  )
}

// The longest text that the field takes. A longer one finds no line that a person reads.
const MOST_CHARACTERS = 200

// The field of the text. The server matches it in the whole line, its time, its level and its source
// too, so the spaces of the text count. The search starts after a short pause, or at once with Enter,
// and it replaces the address, so Back does not walk through the letters.
function TextField({ filters }: { filters: ServerLogFilters }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const field = useRef<HTMLInputElement>(null)
  const apply = (text: string) =>
    void navigate({ ...serverLogHref({ ...filters, text }), replace: true, resetScroll: false })
  const [text, setText] = useSearchText(filters.text ?? "", "", apply)
  const onSubmit = (event: FormEvent) => {
    event.preventDefault()
    apply(text)
  }
  return (
    <form role="search" onSubmit={onSubmit} className="max-w-sm min-w-56 flex-1">
      <SearchField
        value={text}
        onChange={(next) => setText(next.slice(0, MOST_CHARACTERS))}
        inputRef={field}
        mono
        words={{ label: t("serverLog.find.label"), hint: t("serverLog.find.hint"), clear: t("serverLog.find.clear") }}
      />
    </form>
  )
}

// Each filter that is on with its value, and "Clear filters" after them. A click on one takes it off,
// and its button with it, so `onRemoved` moves the focus.
function ActiveFilters({ filters, onRemoved }: { filters: ServerLogFilters; onRemoved: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const on = activeFilters(filters)
  if (on.length === 0) return null
  return (
    <div role="group" aria-label={t("serverLog.on.label")} className="flex flex-wrap items-center gap-2">
      {on.map(({ key, label, value, without }) => (
        <FilterChip
          key={key}
          text={t("serverLog.on.filter", {
            name: t(label),
            value: typeof value === "string" ? value : textOf(value, t),
          })}
          remove={t("serverLog.on.remove")}
          onRemove={() => {
            void navigate({ ...serverLogHref(without), resetScroll: false })
            onRemoved()
          }}
        />
      ))}
      <ClearFilters filters={filters} onCleared={onRemoved} />
    </div>
  )
}

// "Clear filters": the level goes back to Info, and the source and the text go. The time range stays.
export function ClearFilters({ filters, onCleared }: { filters: ServerLogFilters; onCleared: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <Button
      variant="outline"
      size="sm"
      onClick={() => {
        void navigate({ ...serverLogHref(withoutFilters(filters)), resetScroll: false })
        onCleared()
      }}
    >
      {t("serverLog.on.clear")}
    </Button>
  )
}
