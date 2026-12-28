import { useNavigate } from "@tanstack/react-router"
import type { FormEvent, RefObject } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { FilterButton } from "@/components/forms/filter-button"
import { FilterChip } from "@/components/forms/filter-chip"
import { SearchField } from "@/components/forms/search-field"
import { RangeControl } from "@/components/polling/range-control"
import { Button } from "@/components/ui/button"
import { actionsFor, activeFilters, anyFilter, ledgersFor, withLedger, withoutFilters } from "@/features/audit/choices"
import { actionWords, type Names } from "@/features/audit/rows"
import { useSearchText } from "@/hooks/use-search-text"
import { AUDIT_RANGES, type AuditFilters, auditHref } from "@/lib/audit-filters"

type FiltersProps = {
  filters: AuditFilters
  names: Names
  admin: boolean
  // The field of the name, which takes the focus where another control goes with its filter.
  field: RefObject<HTMLInputElement | null>
}

// The value of a box with no filter. No action of the server is an empty text.
const ANY = ""

// The filter bar: the time range, then the name, the kind, the action and the machines, and then each
// filter that is on. The server filters the rows, and each filter lives in the query string.
export function Filters({ filters, names, admin, field }: FiltersProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const show = (next: AuditFilters) => void navigate({ ...auditHref(next), resetScroll: false })
  // A kind that the account cannot read stays a choice while the address asks for it, so the box shows it.
  const open = ledgersFor(admin)
  const ledgers = filters.ledger === null || open.includes(filters.ledger) ? open : [...open, filters.ledger]
  const actions = actionsFor(admin, filters.ledger)
  // A word of a newer server in the address stays a choice, so the box shows what is on.
  const offered = filters.action === null || actions.includes(filters.action) ? actions : [...actions, filters.action]
  return (
    <div className="flex flex-col gap-4">
      <RangeControl
        label={t("audit.range.label")}
        ranges={AUDIT_RANGES}
        current={filters.range}
        target={(range) => auditHref({ ...filters, range })}
        text={(range) => t(`audit.range.${range}`)}
      />
      <div className="flex flex-wrap items-center gap-2">
        <WhoField filters={filters} field={field} />
        <ChoiceBox
          aria-label={t("audit.filter.ledger")}
          value={filters.ledger ?? ANY}
          choices={[
            { value: ANY, label: t("audit.filter.everyLedger") },
            ...ledgers.map((ledger) => ({ value: ledger, label: t(`audit.ledger.${ledger}`) })),
          ]}
          onValueChange={(word) => show(withLedger(filters, ledgers.find((each) => each === word) ?? null))}
        />
        <ChoiceBox
          aria-label={t("audit.filter.action")}
          value={filters.action ?? ANY}
          choices={[
            { value: ANY, label: t("audit.filter.everyAction") },
            ...offered.map((action) => ({ value: action, label: actionWords(action, t, filters.ledger) })),
          ]}
          onValueChange={(word) => show({ ...filters, action: word === ANY ? null : word })}
        />
        <FilterButton
          label={t("audit.filter.machines")}
          on={filters.machines}
          onClick={() => show({ ...filters, machines: !filters.machines })}
        />
      </div>
      <ActiveFilters
        filters={filters}
        names={names}
        onRemoved={() => field.current?.focus({ preventScroll: true })}
        onShow={show}
      />
    </div>
  )
}

// The field of who did it. The server compares the whole name, so the words of the field say it. The
// search starts after a short pause, or at once with Enter, and replaces the address, so Back does not
// walk through the letters.
function WhoField({ filters, field }: Pick<FiltersProps, "filters" | "field">) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const apply = (text: string) => {
    const who = text.trim()
    void navigate({ ...auditHref({ ...filters, who: who === "" ? null : who }), replace: true, resetScroll: false })
  }
  const [text, setText] = useSearchText(filters.who ?? "", "", apply)
  const onSubmit = (event: FormEvent) => {
    event.preventDefault()
    apply(text)
  }
  return (
    <form role="search" onSubmit={onSubmit} className="max-w-sm min-w-56 flex-1">
      <SearchField
        value={text}
        onChange={setText}
        inputRef={field}
        words={{ label: t("audit.who.label"), hint: t("audit.who.hint"), clear: t("audit.who.clear") }}
      />
    </form>
  )
}

// Each filter that is on with its value, and "Clear filters" after them. A click on one takes it off, and
// its button with it, so `onRemoved` moves the focus.
function ActiveFilters({
  filters,
  names,
  onRemoved,
  onShow,
}: {
  filters: AuditFilters
  names: Names
  onRemoved: () => void
  onShow: (filters: AuditFilters) => void
}) {
  const { t } = useTranslation()
  if (!anyFilter(filters)) return null
  return (
    <div role="group" aria-label={t("audit.filter.active")} className="flex flex-wrap items-center gap-2">
      {activeFilters(filters, names, t).map(({ key, text, without }) => (
        <FilterChip
          key={key}
          text={text}
          remove={t("audit.filter.remove")}
          onRemove={() => {
            onShow(without)
            onRemoved()
          }}
        />
      ))}
      <ClearFilters filters={filters} onCleared={onRemoved} />
    </div>
  )
}

// "Clear filters" takes every filter off. The time range and the size stay.
export function ClearFilters({ filters, onCleared }: { filters: AuditFilters; onCleared: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <Button
      variant="outline"
      size="sm"
      onClick={() => {
        void navigate({ ...auditHref(withoutFilters(filters)), resetScroll: false })
        onCleared()
      }}
    >
      {t("audit.filter.clear")}
    </Button>
  )
}
