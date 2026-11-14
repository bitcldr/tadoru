import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { RangeControl } from "@/components/polling/range-control"
import { Button } from "@/components/ui/button"
import {
  Combobox,
  ComboboxCollection,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxGroup,
  ComboboxInput,
  ComboboxItem,
  ComboboxLabel,
  ComboboxList,
  ComboboxTrigger,
} from "@/components/ui/combobox"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroupAddon, InputGroupButton } from "@/components/ui/input-group"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import {
  appliedText,
  deviceOf,
  type OfferedDevice,
  offeredDevices,
  offerLines,
  offerMatches,
  offerText,
  takesText,
} from "@/features/query-log/address"
import { offeredQuery } from "@/features/query-log/reads"
import { devicesQuery } from "@/lib/api/devices"
import { recordTypeInfoKey, QUERY_TYPES } from "@/lib/query-rows"
import {
  LOG_RANGES,
  LOG_RESULTS,
  type LogFilters,
  type LogRange,
  type LogResult,
  logHref,
  nameOf,
} from "@/lib/polling/log-filters"

// The texts of the query string that the page refuses: a device that is not
// an address, and a name that is not one in ASCII. The page then reads
// nothing until the user fixes it.
export type Refused = { device: boolean; name: boolean }

type FiltersProps = {
  filters: LogFilters
  refused: Refused
  // Gets the place at the end of the row of the range, where the page puts
  // its poll bar.
  pollPlace: (node: HTMLDivElement | null) => void
}

// The filter bar: the time range with the poll bar at its end, as the range
// and the poll bar of the overview do. Under it, one row with the device and
// the name, which the user types, and one row of the choices of a type and a
// result, which apply at once. The server filters the rows, and the filters
// live in the query string. On a narrow screen, each row wraps.
export function Filters({ filters, refused, pollPlace }: FiltersProps) {
  const { t } = useTranslation()
  const deviceError = useId()
  const nameError = useId()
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
      <div className="flex flex-col gap-2">
        <TextFilters
          key={`${filters.device ?? ""} ${filters.name ?? ""} ${filters.subtree}`}
          filters={filters}
          errorIds={{ device: refused.device ? deviceError : null, name: refused.name ? nameError : null }}
        />
        {/* The errors sit under the whole row, so the fields stay in line. */}
        {refused.device ? <FieldError id={deviceError}>{t("queries.deviceInvalid")}</FieldError> : null}
        {refused.name ? <FieldError id={nameError}>{t("queries.nameInvalid")}</FieldError> : null}
      </div>
      <ChoiceFilters filters={filters} />
    </div>
  )
}

// The ids of the errors under the row, or null where the text is not refused.
type ErrorIds = { device: string | null; name: string | null }

// The fields that the user types, in one form: the device, and the name with
// "And the names under it". Enter in a field, "Apply" and a pick of a device
// apply them together. An empty field gives any device or any name. The form
// mounts again for each new device, name or subtree of the query string, such
// as after "Show queries of this device" in the path panel.
function TextFilters({ filters, errorIds }: { filters: LogFilters; errorIds: ErrorIds }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const offered = useOfferedDevices(filters.range)
  const [device, setDevice] = useState(filters.device ?? "")
  const [name, setName] = useState(filters.name ?? "")
  const [subtree, setSubtree] = useState(filters.subtree)

  function apply(applied: string) {
    const target = logHref({ ...filters, device: deviceOf(applied), name: nameOf(name), subtree })
    void navigate({ ...target, resetScroll: false })
  }

  // A name of one offered device applies its address, and the field shows the
  // address, also where the field does not mount again because the address is
  // already applied.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const applied = appliedText(device, offered)
    setDevice(applied)
    apply(applied)
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-wrap items-end gap-3">
      <DeviceFilter
        id={`${id}-device`}
        text={device}
        onText={setDevice}
        offered={offered}
        errorId={errorIds.device}
        onPick={(address) => {
          setDevice(address)
          apply(address)
        }}
      />
      <Field data-invalid={errorIds.name === null ? undefined : true} className="w-64">
        <FieldLabel htmlFor={`${id}-name`}>{t("queries.name")}</FieldLabel>
        <Input
          id={`${id}-name`}
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder={t("queries.nameAny")}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          aria-invalid={errorIds.name === null ? undefined : true}
          aria-describedby={errorIds.name ?? undefined}
        />
      </Field>
      {/* The box has the height of a field, so it lines up with the fields. */}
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

// The choices of a type and a result. Each one applies at once, as "Rows per
// page" does, and keeps the text that the fields hold. The type has the plain
// description of the type under it. A result is a word of the table, so the
// tip of the column Result says what it means.
function ChoiceFilters({ filters }: { filters: LogFilters }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const apply = (next: Partial<LogFilters>) =>
    void navigate({ ...logHref({ ...filters, ...next }), resetScroll: false })
  const typeInfo = filters.type === null ? null : recordTypeInfoKey(filters.type)
  return (
    <div className="flex flex-wrap items-start gap-3">
      <Field className="w-36 sm:w-48">
        <FieldLabel htmlFor={`${id}-type`}>{t("queries.type")}</FieldLabel>
        <NativeSelect
          id={`${id}-type`}
          value={filters.type ?? ""}
          onChange={(event) => apply({ type: chosen(QUERY_TYPES, event.target.value) })}
          className={filters.type === null ? "w-full" : "w-full font-mono"}
          aria-describedby={typeInfo === null ? undefined : `${id}-type-info`}
        >
          <NativeSelectOption value="" className="font-sans">
            {t("queries.typeAny")}
          </NativeSelectOption>
          {QUERY_TYPES.map((type) => (
            <NativeSelectOption key={type} value={type} className="font-mono">
              {type}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        {typeInfo === null ? null : <FieldDescription id={`${id}-type-info`}>{t(typeInfo)}</FieldDescription>}
      </Field>
      <Field className="w-36 sm:w-48">
        <FieldLabel htmlFor={`${id}-result`}>{t("queries.resultLabel")}</FieldLabel>
        <NativeSelect
          id={`${id}-result`}
          value={filters.result ?? ""}
          onChange={(event) => apply({ result: chosen(LOG_RESULTS, event.target.value) })}
          className="w-full"
        >
          <NativeSelectOption value="">{t("queries.resultAny")}</NativeSelectOption>
          {LOG_RESULTS.map((result) => (
            <NativeSelectOption key={result} value={result}>
              {t(RESULT_KEYS[result])}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
    </div>
  )
}

// The value of a choice, or null for "Any".
function chosen<Value extends string>(values: readonly Value[], text: string): Value | null {
  return values.find((each) => each === text) ?? null
}

// The words of the results. The table says "Failed: SERVFAIL", and the
// filter "Failed", for any code.
const RESULT_KEYS: Readonly<Record<LogResult, string>> = {
  answered: "queries.result.answered",
  cached: "queries.result.cached",
  local: "queries.result.local",
  blocked: "queries.result.blocked",
  failed: "queries.resultFailed",
  stale: "queries.result.stale",
}

// One IP address, in the combobox of shadcn. The list offers the busiest
// devices of the range, each with its name where clients.toml gives one, and
// the user can type any address. The text matches the name or the address
// (offerMatches). The field keeps the text that the user typed (takesText). A
// pick puts the address in the field and applies the form at once
// (offerText). Enter with no device highlighted, and "Apply", put the text in
// the query string, or the address of the one offered device with that name
// (appliedText), and the page checks it before a read. An empty field shows the
// queries of any device. `errorId` names the error under the row, when the
// address is not valid.
type DeviceFilterProps = {
  id: string
  text: string
  onText: (text: string) => void
  offered: OfferedDevice[]
  errorId: string | null
  onPick: (address: string) => void
}

function DeviceFilter({ id, text, onText, offered, errorId, onPick }: DeviceFilterProps) {
  const invalid = errorId !== null
  const { t } = useTranslation()
  const groups = useMemo(() => [{ value: "busiest", items: offered }], [offered])
  return (
    <Field data-invalid={invalid ? true : undefined} className="w-64">
      <FieldLabel htmlFor={id}>{t("queries.device")}</FieldLabel>
      <Combobox
        items={groups}
        value={null}
        itemToStringLabel={offerText}
        filter={offerMatches}
        onValueChange={(device: OfferedDevice | null) => {
          if (device !== null) onPick(offerText(device))
        }}
        inputValue={text}
        onInputValueChange={(value, details) => {
          if (takesText(details.reason)) onText(value)
        }}
      >
        <ComboboxInput
          id={id}
          placeholder={t("queries.deviceAny")}
          autoComplete="off"
          spellCheck={false}
          className="w-full font-mono"
          aria-invalid={invalid ? true : undefined}
          aria-describedby={errorId ?? undefined}
          showTrigger={false}
        >
          {/* The arrow of the shadcn file has no name, so the field puts its own.
                The addon sits next to the empty addon of the shadcn file, so -ml-2
                takes back the gap between the two. */}
          <InputGroupAddon align="inline-end" className="-ml-2">
            <InputGroupButton
              size="icon-xs"
              variant="ghost"
              render={<ComboboxTrigger />}
              aria-label={t("queries.offered.open")}
              className="data-pressed:bg-transparent"
            />
          </InputGroupAddon>
        </ComboboxInput>
        <ComboboxContent>
          <ComboboxEmpty>{t("queries.offered.none")}</ComboboxEmpty>
          <ComboboxList>
            {(group: { value: string; items: OfferedDevice[] }) => (
              <ComboboxGroup key={group.value} items={group.items}>
                <ComboboxLabel>{t("queries.offered.label")}</ComboboxLabel>
                <ComboboxCollection>
                  {(device: OfferedDevice) => <OfferedItem key={device.address} device={device} />}
                </ComboboxCollection>
              </ComboboxGroup>
            )}
          </ComboboxList>
        </ComboboxContent>
      </Combobox>
    </Field>
  )
}

// One offered device: the name, and the address under it as its description,
// both in the mono face, as the device column of the table shows them. A
// device with no name shows its address alone. A long name or IPv6 address
// wraps, and never loses a part, because the address is what a pick applies.
function OfferedItem({ device }: { device: OfferedDevice }) {
  const { label, description } = offerLines(device)
  return (
    <ComboboxItem value={device} className="font-mono">
      <span className="flex min-w-0 flex-col wrap-anywhere">
        <span>{label}</span>
        {description === null ? null : <span className="text-muted-foreground text-xs">{description}</span>}
      </span>
    </ComboboxItem>
  )
}

// The busiest devices of the range, with their names from GET /api/clients
// (devicesQuery, under the key that the devices page reads too). A failed
// read of the top list offers none. A failed read of the devices, or one in
// flight, offers the addresses alone. A new range keeps the offer of the
// range before until its own read comes.
function useOfferedDevices(range: LogRange): OfferedDevice[] {
  const { data: addresses = NO_ADDRESSES } = useQuery(offeredQuery(range))
  const { data: policy = null } = useQuery(devicesQuery())
  return useMemo(() => offeredDevices(addresses, policy), [addresses, policy])
}

const NO_ADDRESSES: string[] = []
