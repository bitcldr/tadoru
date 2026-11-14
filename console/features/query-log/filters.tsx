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
import { Field, FieldError, FieldLabel } from "@/components/ui/field"
import { InputGroupAddon, InputGroupButton } from "@/components/ui/input-group"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useApi } from "@/contexts/api"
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
import { probeView } from "@/lib/api/capabilities"
import { devicesQuery } from "@/lib/api/devices"
import {
  FILTER_PROBES,
  LOG_RANGES,
  type LogFilters,
  type LogRange,
  logHref,
  type WaitingFilter,
} from "@/lib/polling/log-filters"

type FiltersProps = {
  filters: LogFilters
  // The device of the query string is not an address, so the page reads
  // nothing until the user fixes it.
  invalid: boolean
  // Gets the place at the end of the row of the device, where the page puts
  // its poll bar.
  pollPlace: (node: HTMLDivElement | null) => void
}

// The filter bar: the time range and the device, which the server filters
// today, and the name, type and result filters, which wait for the server
// (ADR-015). The filters live in the query string. The device and the chips
// share one row with the poll bar, at the end of the row, as the range and
// the poll bar of the overview do. On a narrow screen, the row wraps.
export function Filters({ filters, invalid, pollPlace }: FiltersProps) {
  const { t } = useTranslation()
  const errorId = useId()
  return (
    <div className="flex flex-col gap-4">
      <RangeControl
        label={t("queries.range.label")}
        ranges={LOG_RANGES}
        current={filters.range}
        target={(range) => logHref({ ...filters, range })}
        text={(range) => t(`queries.range.${range}`)}
      />
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <TextFilters key={filters.device ?? ""} filters={filters} errorId={invalid ? errorId : null} />
            <WaitingChip filter="name" label={t("queries.name")} />
            <WaitingChip filter="type" label={t("queries.type")} />
            <WaitingChip filter="result" label={t("queries.resultLabel")} />
          </div>
          {/* The poll bar, in the height of the field, so its buttons line
              up with the field. It stays empty while the device is not an
              address, because the page then reads nothing. */}
          <div ref={pollPlace} className="flex min-h-8 items-center empty:hidden" />
        </div>
        {/* The error sits under the whole row, so the chips stay in line
            with the field. */}
        {invalid ? <FieldError id={errorId}>{t("queries.deviceInvalid")}</FieldError> : null}
      </div>
    </div>
  )
}

// The fields that the user types, in one form: the device. Enter in the
// field, "Apply" and a pick of a device apply it. The form mounts again for
// each new device of the query string, such as after "Show queries of this
// device" in the path panel.
function TextFilters({ filters, errorId }: { filters: LogFilters; errorId: string | null }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const offered = useOfferedDevices(filters.range)
  const [device, setDevice] = useState(filters.device ?? "")

  function apply(applied: string) {
    void navigate({ ...logHref({ ...filters, device: deviceOf(applied) }), resetScroll: false })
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
    <form onSubmit={onSubmit} className="flex items-end gap-2">
      <DeviceFilter
        id={`${id}-device`}
        text={device}
        onText={setDevice}
        offered={offered}
        errorId={errorId}
        onPick={(address) => {
          setDevice(address)
          apply(address)
        }}
      />
      <Button type="submit" variant="outline">
        {t("queries.deviceApply")}
      </Button>
    </form>
  )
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

// A filter that waits for the server keeps its place in the bar. It is not a
// control. A server with its parameter still shows the chip, because the
// console has no control for the filter yet.
function WaitingChip({ filter, label }: { filter: WaitingFilter; label: string }) {
  const { t } = useTranslation()
  if (probeView(useApi(), FILTER_PROBES[filter]) === "loading") return <Skeleton className="h-8 w-24" />
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <span
            tabIndex={0}
            className="text-muted-foreground focus-visible:ring-ring/50 inline-flex h-8 items-center rounded-lg border border-dashed px-3 text-sm outline-none focus-visible:ring-3"
          />
        }
      >
        {label}
        <span className="sr-only">: {t("queries.waiting")}</span>
      </TooltipTrigger>
      <TooltipContent>{t("queries.waiting")}</TooltipContent>
    </Tooltip>
  )
}
