import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { RangeControl } from "@/components/polling/range-control"
import { Field, FieldLabel } from "@/components/ui/field"
import { groupNames, POLICY_KEYS } from "@/features/query-log/choices"
import { devicesQuery } from "@/lib/api/devices"
import { LOG_POLICIES, LOG_RANGES, type LogFilters, logHref } from "@/lib/polling/log-filters"

type FiltersProps = {
  filters: LogFilters
  // Gets the place at the end of the row of the range, where the page puts
  // its poll bar.
  pollPlace: (node: HTMLDivElement | null) => void
}

// The filter bar: the time range with the poll bar at its end, as the range
// and the poll bar of the overview do, and under it the filters that have no
// column: Blocking and Group. The filters of the columns sit in the head of
// the table (heads.tsx). The server filters the rows, and the filters live in
// the query string. On a narrow screen, each row wraps.
export function Filters({ filters, pollPlace }: FiltersProps) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-4">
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
      <ChoiceFilters filters={filters} />
    </div>
  )
}

// The choices of a policy and a group, which have no column. Each one is the
// choice box of the console (ADR-076), with "Any" first, and applies at once.
// The groups come from GET /api/clients, under the key that the devices page
// reads too, in the mono face.
function ChoiceFilters({ filters }: { filters: LogFilters }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const { data: policy = null } = useQuery(devicesQuery())
  const apply = (next: Partial<LogFilters>) =>
    void navigate({ ...logHref({ ...filters, ...next }), resetScroll: false })
  return (
    <div className="flex flex-wrap items-start gap-3">
      <Field className="w-fit max-w-full">
        <FieldLabel htmlFor={`${id}-policy`}>{t("queries.policyLabel")}</FieldLabel>
        <ChoiceBox
          id={`${id}-policy`}
          value={filters.policy ?? ""}
          choices={[
            { value: "", label: t("queries.policyAny") },
            ...LOG_POLICIES.map((each) => ({ value: each, label: t(POLICY_KEYS[each]) })),
          ]}
          onValueChange={(value) => apply({ policy: LOG_POLICIES.find((each) => each === value) ?? null })}
        />
      </Field>
      <Field className="w-fit max-w-full">
        <FieldLabel htmlFor={`${id}-group`}>{t("queries.group")}</FieldLabel>
        <ChoiceBox
          id={`${id}-group`}
          value={filters.group ?? ""}
          choices={[
            { value: "", label: t("queries.groupAny") },
            ...groupNames(policy, filters.group).map((group) => ({ value: group, label: group, mono: true })),
          ]}
          onValueChange={(value) => apply({ group: value === "" ? null : value })}
        />
      </Field>
    </div>
  )
}
