import type { BaseUIEvent } from "@base-ui/react/types"
import { RiArrowDownSLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, type KeyboardEvent, useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button, buttonVariants } from "@/components/ui/button"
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
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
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
import {
  codeInfoKey,
  type FilterHead,
  type HeadItem,
  headFiltered,
  itemMatches,
  movesFilters,
  RESULT_INFO_KEYS,
  RESULT_KEYS,
} from "@/features/query-log/choices"
import { offeredQuery } from "@/features/query-log/reads"
import { devicesQuery } from "@/lib/api/devices"
import type { Translate } from "@/lib/feedback/problem-message"
import { LOG_CODES, LOG_RESULTS, type LogFilters, type LogRange, logHref, nameOf } from "@/lib/polling/log-filters"
import { QUERY_TYPES, recordTypeInfoKey } from "@/lib/query-rows"
import { cn } from "@/lib/utils"

// The ids of the errors of a refused device and a refused name, or null where
// the text is not refused. The errors show in the place of the rows.
export type Refusals = { device: string | null; name: string | null }

// What each filter of a header needs: the filters of the page, the ids of the
// errors, the head that takes the focus, and the look. In the head of the
// table a filter is the name of its column. On a phone the table has no head,
// so the same filters are small buttons over the rows (`chip`).
type HeadProps = { filters: LogFilters; refusals: Refusals; focus: HeadFocus; chip: boolean }

// The head that takes the focus when the panel mounts. A pick in a head moves
// the page to new filters, and the page keys its panel by them, so the head
// that the user used mounts again. Without this, the focus falls to the body.
// `onMove` names the head before the move, the head of the new panel focuses
// itself once, and `onFocused` ends that, as `sizing` does for "Rows per
// page".
export type HeadFocus = { head: FilterHead | null; onFocused: () => void; onMove: (head: FilterHead) => void }

// The props of the trigger of a head, so it takes the focus once after a move.
function focusProps(head: FilterHead, focus: HeadFocus) {
  return { autoFocus: focus.head === head, onFocus: focus.head === head ? focus.onFocused : undefined }
}

// The filter in the head of a column of the wide table. Time and Time taken
// sort, so they have no filter.
export function ColumnHead({
  column,
  ...props
}: HeadProps & { column: "device" | "name" | "type" | "result" | "code" }) {
  if (column === "device") return <DeviceHead {...props} />
  if (column === "name") return <NameHead {...props} />
  if (column === "type") return <TypeHead {...props} />
  if (column === "result") return <ResultHead {...props} />
  return <CodeHead {...props} />
}

// The filters of the columns on a phone, in one row over the rows, in the
// order of the columns of the wide table.
export function PhoneHeads(props: Omit<HeadProps, "chip">) {
  const { t } = useTranslation()
  return (
    <div role="group" aria-label={t("queries.head.label")} className="flex flex-wrap gap-2">
      <DeviceHead {...props} chip />
      <NameHead {...props} chip />
      <TypeHead {...props} chip />
      <ResultHead {...props} chip />
      <CodeHead {...props} chip />
    </div>
  )
}

// The class of the button of a header filter. In the head it has the look of
// the button of a sort, and a filtered one is in the color of the text, as the
// column that sorts is. On a phone it is a small outline button.
function headClass(chip: boolean, filtered: boolean): string {
  if (chip) return cn(buttonVariants({ variant: "outline", size: "sm" }))
  return `hover:text-foreground focus-visible:outline-ring -mx-1 inline-flex items-center gap-1 rounded-sm px-1 whitespace-nowrap focus-visible:outline-2 ${filtered ? "text-foreground" : ""}`
}

// The words of a header filter, with the dot that marks a filter that holds
// a value. The dot is not a word, so the name of the button says "filtered".
function HeadLabel({ label, filtered }: { label: string; filtered: boolean }) {
  return (
    <>
      {label}
      {filtered ? <span aria-hidden="true" className="bg-foreground size-1.5 shrink-0 rounded-full" /> : null}
    </>
  )
}

// The name of the button of a header filter: the name of the filter, and
// "filtered" where it holds a value.
function headName(t: Translate, name: string, filtered: boolean): string {
  return filtered ? t("queries.head.filtered", { name }) : name
}

type ChoiceHeadProps = {
  head: FilterHead
  focus: HeadFocus
  chip: boolean
  // The words of the button, and the name of the filter where the words are
  // shorter, as "Code" is for "Response code".
  label: string
  name?: string
  // The words of the first item, which gives any value.
  any: string
  value: string | null
  items: readonly HeadItem[]
  // The values are names, such as AAAA, so they show in the mono face.
  mono?: boolean
  onPick: (value: string | null) => void
}

// A header filter that picks one value of a list: the combobox of shadcn,
// with the button of the header as its trigger and its search box inside the
// list, as the pattern "Popup" of the shadcn docs has it and as the choice box
// of the console does, with its words. "Any" comes first. The search
// finds an item by its words or its description (itemMatches), and marks the
// first match, so Enter picks it. A pick applies at once.
function ChoiceHead({
  head,
  focus,
  chip,
  label,
  name = label,
  any,
  value,
  items,
  mono = false,
  onPick,
}: ChoiceHeadProps) {
  const { t } = useTranslation()
  const all = useMemo(() => [{ value: null, text: any, info: null }, ...items], [any, items])
  const picked = all.find((item) => item.value === value) ?? null
  const filtered = value !== null
  return (
    <Combobox
      items={all}
      value={picked}
      onValueChange={(item: HeadItem | null) => {
        if (item !== null) onPick(item.value)
      }}
      itemToStringLabel={(item: HeadItem) => item.text}
      isItemEqualToValue={(item: HeadItem, other: HeadItem) => item.value === other.value}
      filter={itemMatches}
      autoHighlight
    >
      <ComboboxTrigger
        render={<button type="button" className={headClass(chip, filtered)} aria-label={headName(t, name, filtered)} />}
        {...focusProps(head, focus)}
      >
        <HeadLabel label={label} filtered={filtered} />
      </ComboboxTrigger>
      <ComboboxContent align="start" className="w-72">
        <ComboboxInput showTrigger={false} placeholder={t("forms.choice.search")} aria-label={name} />
        <ComboboxEmpty>{t("forms.choice.none")}</ComboboxEmpty>
        <ComboboxList>
          {(item: HeadItem) => (
            <ComboboxItem key={item.value ?? ""} value={item}>
              <span className="flex min-w-0 flex-col">
                <span className={mono && item.value !== null ? "font-mono" : undefined}>{item.text}</span>
                {item.info === null ? null : <span className="text-muted-foreground text-xs">{item.info}</span>}
              </span>
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  )
}

// A move to the filters of the page with one filter changed. It keeps the
// scroll, as every change of a filter does. A move to new filters gives the
// focus to the head of the new panel (HeadFocus). The same filters mount no
// new panel, and the closed list gives the focus back to its head itself.
function useApply(filters: LogFilters, head: FilterHead, focus: HeadFocus): (next: Partial<LogFilters>) => void {
  const navigate = useNavigate()
  return (next) => {
    if (!movesFilters(filters, next)) return
    focus.onMove(head)
    void navigate({ ...logHref({ ...filters, ...next }), resetScroll: false })
  }
}

// "Type": the names of QUERY_TYPES, each with its plain description, such as
// "IPv6 address" under AAAA.
function TypeHead({ filters, focus, chip }: HeadProps) {
  const { t } = useTranslation()
  const apply = useApply(filters, "type", focus)
  const items = useMemo(
    () =>
      QUERY_TYPES.map((type) => {
        const info = recordTypeInfoKey(type)
        return { value: type, text: type, info: info === null ? null : t(info) }
      }),
    [t],
  )
  return (
    <ChoiceHead
      head="type"
      focus={focus}
      chip={chip}
      label={t("queries.type")}
      any={t("queries.typeAny")}
      value={filters.type}
      items={items}
      mono
      onPick={(type) => apply({ type })}
    />
  )
}

// "Result": the words of the table, each with what it means.
function ResultHead({ filters, focus, chip }: HeadProps) {
  const { t } = useTranslation()
  const apply = useApply(filters, "result", focus)
  const items = useMemo(
    () =>
      LOG_RESULTS.map((result) => ({ value: result, text: t(RESULT_KEYS[result]), info: t(RESULT_INFO_KEYS[result]) })),
    [t],
  )
  return (
    <ChoiceHead
      head="result"
      focus={focus}
      chip={chip}
      label={t("queries.resultLabel")}
      any={t("queries.resultAny")}
      value={filters.result}
      items={items}
      onPick={(value) => apply({ result: LOG_RESULTS.find((each) => each === value) ?? null })}
    />
  )
}

// "Response code", with the short words "Code" on its button: the codes of
// LOG_CODES, each with its plain description, such as "The name does not
// exist." under NXDOMAIN.
function CodeHead({ filters, focus, chip }: HeadProps) {
  const { t } = useTranslation()
  const apply = useApply(filters, "code", focus)
  const items = useMemo(
    () =>
      LOG_CODES.map((code) => {
        const info = codeInfoKey(code)
        return { value: code, text: code, info: info === null ? null : t(info) }
      }),
    [t],
  )
  return (
    <ChoiceHead
      head="code"
      focus={focus}
      chip={chip}
      label={t("queries.codeShort")}
      name={t("queries.code")}
      any={t("queries.codeAny")}
      value={filters.code}
      items={items}
      mono
      onPick={(code) => apply({ code })}
    />
  )
}

// "Device": the combobox of shadcn with its field inside the list. The list
// offers the busiest devices of the range, each with its name where
// clients.toml gives one, and the user can type any address. The text matches
// the name or the address (offerMatches). The field keeps the text that the
// user typed (takesText). A pick applies the address at once (offerText).
// Enter with no device highlighted, and "Apply", apply the text, or the
// address of the one offered device with that name (appliedText), and the page
// checks it before a read. An empty field gives any device. A close without a
// pick or an Apply drops the typed text.
function DeviceHead({ filters, refusals, focus, chip }: HeadProps) {
  const { t } = useTranslation()
  const apply = useApply(filters, "device", focus)
  const id = useId()
  const offered = useOfferedDevices(filters.range)
  const groups = useMemo(() => [{ value: "busiest", items: offered }], [offered])
  const shown = filters.device ?? ""
  const [open, setOpen] = useState(false)
  const [text, setText] = useState(shown)
  const filtered = headFiltered("device", filters)
  const name = headName(t, t("queries.device"), filtered)
  const errorId = refusals.device

  function applyText(applied: string) {
    setText(applied)
    setOpen(false)
    apply({ device: deviceOf(applied) })
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    applyText(appliedText(text, offered))
  }

  // Enter with no device highlighted applies the text here. Base UI would close the list first,
  // and the close drops the typed text before the form sends, so its own handler does not run.
  function onEnter(event: BaseUIEvent<KeyboardEvent<HTMLInputElement>>) {
    if (event.key !== "Enter" || event.currentTarget.hasAttribute("aria-activedescendant")) return
    event.preventDefault()
    event.preventBaseUIHandler()
    applyText(appliedText(text, offered))
  }

  return (
    <Combobox
      items={groups}
      value={null}
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) setText(shown)
      }}
      itemToStringLabel={offerText}
      filter={offerMatches}
      onValueChange={(device: OfferedDevice | null) => {
        if (device !== null) applyText(offerText(device))
      }}
      inputValue={text}
      onInputValueChange={(value, details) => {
        if (takesText(details.reason)) setText(value)
      }}
    >
      <ComboboxTrigger
        render={<button type="button" className={headClass(chip, filtered)} aria-label={name} />}
        {...focusProps("device", focus)}
      >
        <HeadLabel label={t("queries.device")} filtered={filtered} />
      </ComboboxTrigger>
      <ComboboxContent align="start" className="w-80">
        {/* The form holds the field and Apply, so Apply sends the text, and
            Enter in the field applies it too (onEnter). The field is not a
            child of the list, so it takes the margins of a search box of the
            list here. */}
        <form onSubmit={onSubmit}>
          <ComboboxInput
            id={`${id}-device`}
            showTrigger={false}
            placeholder={t("queries.deviceAny")}
            aria-label={t("queries.device")}
            autoComplete="off"
            spellCheck={false}
            className="border-input/30 bg-input/30 m-1 mb-0 h-8 w-auto font-mono shadow-none"
            aria-invalid={errorId === null ? undefined : true}
            aria-describedby={errorId ?? undefined}
            onKeyDown={onEnter}
          />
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
          <div className="flex justify-end border-t p-1">
            <Button type="submit" size="sm">
              {t("queries.deviceApply")}
            </Button>
          </div>
        </form>
      </ComboboxContent>
    </Combobox>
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

// "Name": a popup with the field of a part of a name and "Apply". The server
// finds each name that holds the text, in any case. Enter in the field and
// "Apply" apply it. An empty field gives any name. A close without "Apply"
// drops what the popup holds.
function NameHead({ filters, refusals, focus, chip }: HeadProps) {
  const { t } = useTranslation()
  const apply = useApply(filters, "name", focus)
  const id = useId()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState(filters.name ?? "")
  const filtered = headFiltered("name", filters)
  const label = headName(t, t("queries.name"), filtered)
  const errorId = refusals.name

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setOpen(false)
    apply({ name: nameOf(name) })
  }

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) setName(filters.name ?? "")
      }}
    >
      <PopoverTrigger
        render={<button type="button" className={headClass(chip, filtered)} aria-label={label} />}
        {...focusProps("name", focus)}
      >
        <HeadLabel label={t("queries.name")} filtered={filtered} />
        <RiArrowDownSLine aria-hidden="true" className="text-muted-foreground pointer-events-none size-4" />
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 max-w-(--available-width)">
        <form onSubmit={onSubmit} className="flex flex-col gap-3">
          <Field data-invalid={errorId === null ? undefined : true}>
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
              aria-describedby={errorId === null ? `${id}-help` : `${id}-help ${errorId}`}
            />
            <FieldDescription id={`${id}-help`}>{t("queries.nameHelp")}</FieldDescription>
          </Field>
          <Button type="submit" size="sm" className="self-end">
            {t("queries.deviceApply")}
          </Button>
        </form>
      </PopoverContent>
    </Popover>
  )
}
