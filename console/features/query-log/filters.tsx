import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { RangeControl } from "@/components/polling/range-control"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { groupNames, POLICY_KEYS } from "@/features/query-log/choices"
import { devicesQuery } from "@/lib/api/devices"
import { LOG_POLICIES, LOG_RANGES, type LogFilters, logHref, nameOf } from "@/lib/polling/log-filters"

type FiltersProps = {
  filters: LogFilters
  // The id of the error of a refused name, in the place of the rows, or null.
  nameError: string | null
  // Gets the place at the end of the row of the range, where the page puts
  // its poll bar.
  pollPlace: (node: HTMLDivElement | null) => void
}

// The filter bar: the time range with the poll bar at its end, as the range
// and the poll bar of the overview do, the name field, and the filters that
// have no column: Blocking and Group. The other filters of the columns sit in
// the head of the table (heads.tsx). The server filters the rows, and the filters live in
// the query string. On a narrow screen, each row wraps.
export function Filters({ filters, nameError, pollPlace }: FiltersProps) {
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
      <NameFilter key={`${filters.name ?? ""} ${filters.subtree}`} filters={filters} errorId={nameError} />
      <ChoiceFilters filters={filters} />
    </div>
  )
}

// The name field, with "And the names under it", in one form. Enter in the
// field and "Apply" apply both. An empty field gives any name. The form
// mounts again for each new name or box of the query string.
function NameFilter({ filters, errorId }: { filters: LogFilters; errorId: string | null }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const [name, setName] = useState(filters.name ?? "")
  const [subtree, setSubtree] = useState(filters.subtree)

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void navigate({ ...logHref({ ...filters, name: nameOf(name), subtree }), resetScroll: false })
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-wrap items-end gap-3">
      <Field data-invalid={errorId === null ? undefined : true} className="w-64">
        <FieldLabel htmlFor={`${id}-name`}>{t("queries.name")}</FieldLabel>
        <Input
          id={`${id}-name`}
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder={t("queries.nameAny")}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          aria-invalid={errorId === null ? undefined : true}
          aria-describedby={errorId ?? undefined}
        />
      </Field>
      {/* The box has the height of a field, so it lines up with the field. */}
      <Field orientation="horizontal" className="h-8 w-auto">
        <Checkbox id={`${id}-subtree`} checked={subtree} onCheckedChange={(next) => setSubtree(next === true)} />
        <FieldLabel htmlFor={`${id}-subtree`}>{t("queries.subtree")}</FieldLabel>
      </Field>
      <Button type="submit" variant="outline">
        {t("queries.deviceApply")}
      </Button>
    </form>
  )
}

// The choices of a policy and a group, which have no column. Each one applies
// at once, as "Rows per page" does. The groups come from GET /api/clients,
// under the key that the devices page reads too.
function ChoiceFilters({ filters }: { filters: LogFilters }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const { data: policy = null } = useQuery(devicesQuery())
  const apply = (next: Partial<LogFilters>) =>
    void navigate({ ...logHref({ ...filters, ...next }), resetScroll: false })
  return (
    <div className="flex flex-wrap items-start gap-3">
      <Choice
        id={`${id}-policy`}
        label={t("queries.policyLabel")}
        any={t("queries.policyAny")}
        value={filters.policy}
        options={LOG_POLICIES.map((each) => ({ value: each, text: t(POLICY_KEYS[each]) }))}
        onPick={(value) => apply({ policy: chosen(LOG_POLICIES, value) })}
      />
      <Choice
        id={`${id}-group`}
        label={t("queries.group")}
        any={t("queries.groupAny")}
        value={filters.group}
        options={groupNames(policy, filters.group).map((group) => ({ value: group, text: group }))}
        mono
        onPick={(value) => apply({ group: value === "" ? null : value })}
      />
    </div>
  )
}

type ChoiceProps = {
  id: string
  label: string
  // The words of the first option, which gives any value.
  any: string
  value: string | null
  options: readonly { value: string; text: string }[]
  // The values are names, such as a group, so they show in the mono face.
  mono?: boolean
  onPick: (value: string) => void
}

// One choice: a native select with its label, and "Any" first. It is as wide
// as its longest option, up to 12rem.
function Choice({ id, label, any, value, options, mono = false, onPick }: ChoiceProps) {
  return (
    <Field className="w-fit max-w-48">
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <NativeSelect
        id={id}
        value={value ?? ""}
        onChange={(event) => onPick(event.target.value)}
        className={mono && value !== null ? "w-full font-mono" : "w-full"}
      >
        <NativeSelectOption value="" className="font-sans">
          {any}
        </NativeSelectOption>
        {options.map((option) => (
          <NativeSelectOption key={option.value} value={option.value} className={mono ? "font-mono" : undefined}>
            {option.text}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </Field>
  )
}

// The value of a choice, or null for "Any".
function chosen<Value extends string>(values: readonly Value[], text: string): Value | null {
  return values.find((each) => each === text) ?? null
}
