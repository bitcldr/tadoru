import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useEffect, useId, useMemo, useState } from "react"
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
import { deviceOf, takesText } from "@/features/query-log/address"
import { probeView } from "@/lib/api/capabilities"
import { readTop } from "@/lib/api/stats"
import { topRows } from "@/lib/top-rows"
import {
  FILTER_PROBES,
  LOG_RANGES,
  type LogFilters,
  type LogRange,
  logHref,
  logSpan,
  type WaitingFilter,
} from "@/lib/polling/log-filters"

// The devices that the device field offers: the busiest of the range.
const OFFERED_DEVICES = 10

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
            <DeviceFilter key={filters.device ?? ""} filters={filters} errorId={invalid ? errorId : null} />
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

// One IP address, in the combobox of shadcn. The list offers the busiest
// devices of the range, and the user can type any address. The field keeps
// the text that the user typed (takesText). A pick applies the device at once. Enter with no device highlighted, and "Apply", put the
// text in the query string, and the page checks it before a read. An empty
// field shows the queries of any device. `errorId` names the error under the
// row, when the address is not valid.
function DeviceFilter({ filters, errorId }: { filters: LogFilters; errorId: string | null }) {
  const invalid = errorId !== null
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()
  const offered = useOfferedDevices(filters.range)
  const groups = useMemo(() => [{ value: "busiest", items: offered }], [offered])
  const [text, setText] = useState(filters.device ?? "")

  function apply(text: string) {
    void navigate({ ...logHref({ ...filters, device: deviceOf(text) }), resetScroll: false })
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    apply(text)
  }

  return (
    <form onSubmit={onSubmit} className="flex items-end gap-2">
      <Field data-invalid={invalid ? true : undefined} className="w-64">
        <FieldLabel htmlFor={`${id}-device`}>{t("queries.device")}</FieldLabel>
        <Combobox
          items={groups}
          value={null}
          onValueChange={(device: string | null) => {
            if (device !== null) apply(device)
          }}
          inputValue={text}
          onInputValueChange={(value, details) => {
            if (takesText(details.reason)) setText(value)
          }}
        >
          <ComboboxInput
            id={`${id}-device`}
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
              {(group: { value: string; items: string[] }) => (
                <ComboboxGroup key={group.value} items={group.items}>
                  <ComboboxLabel>{t("queries.offered.label")}</ComboboxLabel>
                  <ComboboxCollection>
                    {(device: string) => (
                      <ComboboxItem key={device} value={device} className="font-mono">
                        {device}
                      </ComboboxItem>
                    )}
                  </ComboboxCollection>
                </ComboboxGroup>
              )}
            </ComboboxList>
          </ComboboxContent>
        </Combobox>
      </Field>
      <Button type="submit" variant="outline">
        {t("queries.deviceApply")}
      </Button>
    </form>
  )
}

// The busiest devices of the range. The list is only an offer, so a failed
// read leaves it empty and the user can still type an address.
function useOfferedDevices(range: LogRange): string[] {
  const [offered, setOffered] = useState<string[]>([])
  useEffect(() => {
    const controller = new AbortController()
    void readTop({ list: "devices", ...logSpan(range, Date.now()), limit: OFFERED_DEVICES }, controller.signal).then(
      (result) => {
        if (controller.signal.aborted) return
        setOffered(result.ok ? topRows(result.data.ranks).map((row) => row.key) : [])
      },
    )
    return () => controller.abort()
  }, [range])
  return offered
}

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
