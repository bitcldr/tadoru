import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useRef } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { FilterChip } from "@/components/forms/filter-chip"
import { SearchField } from "@/components/forms/search-field"
import { RangeControl } from "@/components/polling/range-control"
import { Button } from "@/components/ui/button"
import { activeFilters, groupNames, POLICY_KEYS, withoutFilters } from "@/features/query-log/choices"
import { useSearchText } from "@/hooks/use-search-text"
import { devicesQuery } from "@/lib/api/devices"
import { nameAt } from "@/lib/device-names"
import type { Translate } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"
import { LOG_POLICIES, LOG_RANGES, type LogFilters, logHref, nameOf } from "@/lib/polling/log-filters"
import { useCan } from "@/hooks/use-can"

type FiltersProps = {
  filters: LogFilters
  // The name is a text that the server does not take. Its error shows in the place of the rows, under
  // the id `nameError`, and so does a refusal of the server.
  nameInvalid: boolean
  nameError: string
  // Gets the place at the end of the row of the range, where the page puts
  // its poll bar.
  pollPlace: (node: HTMLDivElement | null) => void
}

// The filter bar: the time range with the poll bar at its end, as the range
// and the poll bar of the overview do. Under it, the field of the name with the filters that have no
// column, Blocking and Group, and then each filter that is on. The filters of the columns sit in the
// head of the table (heads.tsx). The server filters the rows, and the filters live in
// the query string. On a narrow screen, each row wraps.
export function Filters({ filters, nameInvalid, nameError, pollPlace }: FiltersProps) {
  const { t } = useTranslation()
  const bar = useRef<HTMLDivElement>(null)
  return (
    <div ref={bar} tabIndex={-1} className="flex flex-col gap-4 outline-none">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <RangeControl
          label={t("queries.range.label")}
          ranges={LOG_RANGES}
          current={filters.range}
          target={(range) => logHref({ ...filters, range })}
          text={(range) => t(`queries.range.${range}`)}
        />
        {/* The poll bar, in the height of the range, so its buttons line up
            with the range. It stays empty while a text is refused, because
            the page then reads nothing. */}
        <div ref={pollPlace} className="flex min-h-8 items-center empty:hidden" />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <NameField filters={filters} invalid={nameInvalid} errorId={nameError} />
        <ChoiceFilters filters={filters} />
      </div>
      {/* A filter that goes takes its button with it, so the bar takes the focus. */}
      <ActiveFilters filters={filters} onRemoved={() => bar.current?.focus({ preventScroll: true })} />
    </div>
  )
}

// The field of a part of a name. The server finds each name that holds the text, in any case. The
// search starts after a short pause, or at once with Enter, and it replaces the address, so Back does
// not walk through the letters.
function NameField({ filters, invalid, errorId }: { filters: LogFilters; invalid: boolean; errorId: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const field = useRef<HTMLInputElement>(null)
  const apply = (value: string) =>
    void navigate({ ...logHref({ ...filters, name: nameOf(value) }), replace: true, resetScroll: false })
  const [text, setText] = useSearchText(filters.name ?? "", "", apply)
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
        mono
        words={{ label: t("queries.find.label"), hint: t("queries.find.hint"), clear: t("queries.find.clear") }}
        invalid={invalid}
        describedBy={filters.name === null ? undefined : errorId}
      />
    </form>
  )
}

// The choices of a policy and a group, which have no column. Each one is the
// choice box of the console, with "Any" first, and applies at once.
// The groups come from GET /api/clients, under the key that the devices page
// reads too, in the mono face.
function ChoiceFilters({ filters }: { filters: LogFilters }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { data: policy = null } = useQuery({ ...devicesQuery(), enabled: useCan("clients", "view") })
  const apply = (next: Partial<LogFilters>) =>
    void navigate({ ...logHref({ ...filters, ...next }), resetScroll: false })
  return (
    <>
      <ChoiceBox
        aria-label={t("queries.policyLabel")}
        value={filters.policy ?? ""}
        choices={[
          { value: "", label: t("queries.policyAny") },
          ...LOG_POLICIES.map((each) => ({ value: each, label: t(POLICY_KEYS[each]) })),
        ]}
        onValueChange={(value) => apply({ policy: LOG_POLICIES.find((each) => each === value) ?? null })}
      />
      <ChoiceBox
        aria-label={t("queries.group")}
        value={filters.group ?? ""}
        choices={[
          { value: "", label: t("queries.groupAny") },
          ...groupNames(policy, filters.group).map((group) => ({ value: group, label: group, mono: true })),
        ]}
        onValueChange={(value) => apply({ group: value === "" ? null : value })}
      />
    </>
  )
}

// Each filter that is on with its value, and "Clear filters" after them. A click on one takes it off.
// A device shows its name where clients.toml names the address.
function ActiveFilters({ filters, onRemoved }: { filters: LogFilters; onRemoved: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { data: policy = null } = useQuery({ ...devicesQuery(), enabled: useCan("clients", "view") })
  const deviceName = filters.device === null || policy === null ? null : nameAt(filters.device, policy.clients)
  const on = activeFilters(filters, deviceName)
  if (on.length === 0) return null
  return (
    <div role="group" aria-label={t("queries.on.label")} className="flex flex-wrap items-center gap-2">
      {on.map(({ key, label, value }) => (
        <FilterChip
          key={key}
          text={chipText(label, typeof value === "string" ? value : textOf(value, t), t)}
          remove={t("queries.on.remove")}
          onRemove={() => {
            void navigate({ ...logHref({ ...filters, [key]: null }), resetScroll: false })
            onRemoved()
          }}
        />
      ))}
      <ClearFilters filters={filters} onCleared={onRemoved} />
    </div>
  )
}

function chipText(label: string | null, value: string, t: Translate): string {
  return label === null ? value : t("queries.on.filter", { name: t(label), value })
}

// "Clear filters": takes off each filter and the part of a name. The time range stays.
export function ClearFilters({ filters, onCleared }: { filters: LogFilters; onCleared?: () => void }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    <Button
      variant="outline"
      size="sm"
      onClick={() => {
        void navigate({ ...logHref(withoutFilters(filters)), resetScroll: false })
        onCleared?.()
      }}
    >
      {t("queries.on.clear")}
    </Button>
  )
}
