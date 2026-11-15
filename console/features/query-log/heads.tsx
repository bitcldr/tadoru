import { useNavigate } from "@tanstack/react-router"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { buttonVariants } from "@/components/ui/button"
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
  ComboboxTrigger,
} from "@/components/ui/combobox"
import {
  codeInfoKey,
  type FilterHead,
  type HeadItem,
  itemMatches,
  movesFilters,
  RESULT_INFO_KEYS,
  RESULT_KEYS,
} from "@/features/query-log/choices"
import type { Translate } from "@/lib/feedback/problem-message"
import { LOG_CODES, LOG_RESULTS, type LogFilters, logHref } from "@/lib/polling/log-filters"
import { QUERY_TYPES, recordTypeInfoKey } from "@/lib/query-rows"
import { cn } from "@/lib/utils"

// What each filter of a header needs: the filters of the page, and the look.
// In the head of the table a filter is the name of its column. On a phone the
// table has no head, so the same filters are small buttons over the rows
// (`chip`).
type HeadProps = { filters: LogFilters; focus: HeadFocus; chip: boolean }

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

// The filters in the head of a column of the wide table. Response code sits
// in the head of Result, beside it, because the column Result names the code
// of a failure. Time and Time taken sort, so they have no filter. Device and
// Name are in the bar over the table.
export function ColumnHead({ column, ...props }: HeadProps & { column: "type" | "result" }) {
  if (column === "type") return <TypeHead {...props} />
  return (
    <span className="flex items-center gap-3">
      <ResultHead {...props} />
      <CodeHead {...props} />
    </span>
  )
}

// The filters of the columns on a phone, in one row over the rows, in the
// order of the columns of the wide table.
export function PhoneHeads(props: Omit<HeadProps, "chip">) {
  const { t } = useTranslation()
  return (
    <div role="group" aria-label={t("queries.head.label")} className="flex flex-wrap gap-2">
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
// list, as the pattern "Popup" of the shadcn docs has it. "Any" comes first.
// The search finds an item by its words or its description (itemMatches). A
// pick applies at once.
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
    >
      <ComboboxTrigger
        render={<button type="button" className={headClass(chip, filtered)} aria-label={headName(t, name, filtered)} />}
        {...focusProps(head, focus)}
      >
        <HeadLabel label={label} filtered={filtered} />
      </ComboboxTrigger>
      <ComboboxContent align="start" className="w-72">
        <ComboboxInput showTrigger={false} placeholder={t("queries.head.search")} aria-label={name} />
        <ComboboxEmpty>{t("queries.head.none")}</ComboboxEmpty>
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

// "Result": the words of the table, each with what it means (decision 241).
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
