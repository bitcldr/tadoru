import { RiArrowLeftSLine, RiArrowRightSLine } from "@remixicon/react"
import { useId, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { type DataField, dataView, durationText } from "@/features/zones/data-fields"
import { RecordType } from "@/components/records/labeled-record"
import { RecordActions } from "@/features/zones/record-actions"
import { useIsMobile } from "@/hooks/use-mobile"
import type { RecordLine } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import {
  changedPages,
  PAGE_SIZES,
  pageMoves,
  pageOfRecord,
  pagePlace,
  pagerShows,
  placePhrase,
} from "@/features/zones/record-pages"
import { editedData, editOnto, type RecordEdit, setOfLine } from "@/features/zones/records-draft"
import { rowMark } from "@/features/zones/row-marks"
import { noteLines, notesOfLine } from "@/features/zones/notes"
import { RowNotes } from "@/features/zones/row-notes"
import type { RecordMenuItem } from "@/features/zones/view"
import { splitRecord } from "@/lib/record-line"

type Line = ReturnType<typeof splitRecord> & { off: boolean; source: RecordLine }

// The draft of the page, for a role that can change the records: the menu of
// each record, the change of each row by its line, and what the menu and
// "Undo" do. Without it the table only shows the records.
export type RecordsEditing = {
  menu: (line: RecordLine) => RecordMenuItem[]
  edits: ReadonlyMap<string, RecordEdit>
  // The TTL that each set takes from the draft, by setKey, so each row of the
  // set shows it (draftTtls).
  setTtls: ReadonlyMap<string, number>
  // The lines that a replace of the draft removes (replacedLines).
  replaced: ReadonlySet<string>
  // The lines with a change, for "Changes on pages" (changedLines).
  changed: ReadonlySet<string>
  // The zone takes expiry times, so "Edit comment" is "Edit comment and
  // expiry time".
  recordExpiry: boolean
  onAction: (line: RecordLine, item: RecordMenuItem) => void
  onUndo: (line: RecordLine) => void
  onUndoReplace: (line: RecordLine) => void
}

// The records of a zone in a real table, `size` records a page, with
// "Previous", "Next", the place in the list and the choice of the size under
// it. The table pages over the records that the page loaded, so the draft
// sees every loaded line (record-pages.ts). Names, types, TTLs and data use
// the mono face, and the data shows as labeled fields where its type has
// them (data-fields.ts). On a phone, each record stacks in two lines in one
// cell. With `editing`, a last column holds the change of a row, "Undo" and
// the menu, and a line under the table offers each other page that holds a
// change.
//
// The page starts at the first page on each new read: "Read again" and a
// save give the records a new key, and a read that starts again from the
// first page shows the loading state, so the table mounts again. The size
// lives in the page of the zone, so it stays.
export function RecordsTable({
  records,
  apex,
  more,
  size,
  onSize,
  editing,
  readAt,
}: {
  records: readonly RecordLine[]
  // The time of the read, in seconds since 1970, for an expiry time that has
  // passed.
  readAt: number
  apex: string
  // The server holds more records than the page loaded.
  more: boolean
  // The records a page, one of PAGE_SIZES, and the change of it.
  size: number
  onSize: (size: number) => void
  editing?: RecordsEditing
}) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const box = useRef<HTMLDivElement>(null)
  const table = useRef<HTMLDivElement>(null)
  const sizeId = useId()
  const [page, setPage] = useState(0)
  const place = pagePlace(page, records.length, size)
  const moves = pageMoves(place)
  const lines = useMemo<Line[]>(
    () =>
      records
        .slice(place.start, place.end)
        .map((line) => ({ ...splitRecord(line.record, apex), off: line.off, source: line })),
    [records, apex, place.start, place.end],
  )
  const changed = editing ? changedPages(records, editing.changed, place.index, size) : []
  // The new page starts at the top of the table, where the page had
  // scrolled past it. The focus goes to the table after React draws the
  // page, because the button that moved can be disabled or gone.
  const goTo = (index: number) => {
    setPage(index)
    if ((box.current?.getBoundingClientRect().top ?? 0) < 0) box.current?.scrollIntoView({ block: "start" })
    setTimeout(() => table.current?.focus({ preventScroll: true }), 0)
  }
  return (
    <div ref={box} className="flex scroll-mt-4 flex-col gap-3">
      <Rows ref={table} lines={lines} apex={apex} phone={phone} editing={editing} readAt={readAt} records={records} />
      {pagerShows(records.length, more) ? (
        <nav
          aria-label={t("zones.pages.label")}
          className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2"
        >
          <p aria-live="polite" className="text-muted-foreground text-sm tabular-nums">
            {textOf(placePhrase(place, more), t)}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor={sizeId} className="text-muted-foreground text-sm">
              {t("zones.pages.size")}
            </label>
            <NativeSelect
              id={sizeId}
              size="sm"
              className="mr-2"
              value={String(size)}
              onChange={(event) => {
                const next = Number(event.target.value)
                // The first record of the page stays on screen.
                setPage(pageOfRecord(place.start, next))
                onSize(next)
              }}
            >
              {PAGE_SIZES.map((each) => (
                <NativeSelectOption key={each} value={each}>
                  {each}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Button
              variant="outline"
              size="sm"
              disabled={moves.previous === null}
              onClick={() => moves.previous !== null && goTo(moves.previous)}
            >
              <RiArrowLeftSLine aria-hidden="true" data-icon="inline-start" />
              {t("zones.pages.previous")}
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={moves.next === null}
              onClick={() => moves.next !== null && goTo(moves.next)}
            >
              {t("zones.pages.next")}
              <RiArrowRightSLine aria-hidden="true" data-icon="inline-end" />
            </Button>
          </div>
        </nav>
      ) : null}
      {changed.length > 0 ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">{t("zones.pages.changed", { count: changed.length })}</span>
          {changed.map((page) => (
            <Button
              key={page}
              variant="ghost"
              size="xs"
              className="tabular-nums"
              aria-label={t("zones.pages.goTo", { page: page + 1 })}
              onClick={() => goTo(page)}
            >
              {page + 1}
            </Button>
          ))}
        </div>
      ) : null}
    </div>
  )
}

// The rows of one page. The page scrolls, so the table has no scroll box of
// its own. The box takes the focus after a move to another page.
function Rows({
  ref,
  lines,
  apex,
  phone,
  editing,
  readAt,
  records,
}: {
  ref: React.Ref<HTMLDivElement>
  lines: Line[]
  // Every loaded line, for new data that another record of the zone has.
  records: readonly RecordLine[]
  apex: string
  phone: boolean
  editing?: RecordsEditing
  readAt: number
}) {
  const { t } = useTranslation()
  return (
    <div
      ref={ref}
      role="region"
      tabIndex={-1}
      aria-label={t("zones.records")}
      className="focus-visible:ring-ring overflow-clip rounded-lg border outline-none focus-visible:ring-2"
    >
      <table className="w-full table-fixed text-sm" aria-label={t("zones.records")}>
        {phone ? null : (
          <>
            <colgroup>
              <col className="w-44" />
              <col className="w-24" />
              <col className="w-24" />
              <col />
              {editing ? <col className="w-52" /> : null}
            </colgroup>
            <thead className="bg-background text-muted-foreground sticky top-0 z-10 text-left">
              <tr className="h-10 border-b">
                <th scope="col" className="px-3 font-normal">
                  {t("zones.owner")}
                </th>
                <th scope="col" className="px-3 font-normal">
                  {t("zones.type")}
                </th>
                <th scope="col" className="px-3 text-right font-normal">
                  <CodeTip info={t("zones.ttlInfo")}>{t("zones.ttl")}</CodeTip>
                </th>
                <th scope="col" className="px-3 font-normal">
                  {t("zones.data")}
                </th>
                {editing ? (
                  <th scope="col" className="px-3 font-normal">
                    <span className="sr-only">{t("zones.actions")}</span>
                  </th>
                ) : null}
              </tr>
            </thead>
          </>
        )}
        <tbody>
          {lines.map((line) => {
            const edit = editing?.edits.get(line.source.record)
            const mark = editing ? rowMark(edit, editing.replaced.has(line.source.record)) : null
            const removed = mark?.struck === true
            const muted = line.off || removed ? "text-muted-foreground" : ""
            const struck = removed ? "line-through" : ""
            // An edit shows the old value struck through, and the new one
            // under it.
            const set = editing ? setOfLine(line.source.record) : null
            // A row that leaves with a replace takes no new TTL.
            const setTtl = set === null || mark?.undo === "replace" ? undefined : editing?.setTtls.get(set)
            const next = { data: edit?.kind === "edit" ? editedData(edit) : null, ttl: setTtl ?? null }
            const data = (
              <div className="flex min-w-0 flex-1 flex-col gap-1">
                <DataValue
                  type={line.type}
                  apex={apex}
                  data={line.data}
                  labeled={phone}
                  className={next.data ? "text-muted-foreground line-through" : struck}
                />
                {next.data ? <DataValue type={line.type} apex={apex} data={next.data} /> : null}
                <RowNotes
                  lines={noteLines(notesOfLine(line.source), edit, readAt, removed || editOnto(edit, records))}
                />
              </div>
            )
            const ttl = (
              <span className="flex flex-col gap-1">
                <Seconds value={line.ttl} className={next.ttl != null ? "text-muted-foreground line-through" : ""} />
                {next.ttl != null ? <Seconds value={String(next.ttl)} /> : null}
              </span>
            )
            const off = line.off ? (
              <span className="text-muted-foreground shrink-0 font-sans">{t("zones.off")}</span>
            ) : null
            const actions = editing ? (
              <RecordActions
                line={line.source}
                owner={line.owner}
                type={line.type}
                menu={editing.menu(line.source)}
                mark={mark}
                recordExpiry={editing.recordExpiry}
                onAction={editing.onAction}
                onUndo={editing.onUndo}
                onUndoReplace={editing.onUndoReplace}
              />
            ) : null
            return (
              <tr key={line.source.record} className={`border-b align-top font-mono last:border-b-0 ${muted}`}>
                {phone ? (
                  <td className="flex flex-col gap-0.5 px-3 py-2">
                    <div className="flex items-center gap-3">
                      <span className={`min-w-0 wrap-anywhere ${struck}`}>{line.owner}</span>
                      <span className="text-muted-foreground shrink-0">
                        <PhoneLabel text={t("zones.type")} />
                        <RecordType type={line.type} />
                      </span>
                      {actions ? <div className="ml-auto">{actions}</div> : null}
                    </div>
                    <div className="flex items-baseline gap-3">
                      <span className="flex shrink-0 items-baseline">
                        <PhoneLabel text={t("zones.ttl")} info={t("zones.ttlInfo")} />
                        {ttl}
                      </span>
                      {data}
                      {off}
                    </div>
                  </td>
                ) : (
                  <>
                    <td className={`px-3 py-2 wrap-anywhere ${struck}`}>{line.owner}</td>
                    <td className="px-3 py-2">
                      <RecordType type={line.type} />
                    </td>
                    <td className="px-3 py-2 text-right [&>span]:items-end">{ttl}</td>
                    <td className="px-3 py-2">
                      <div className="flex items-baseline gap-3">
                        {data}
                        {off}
                      </div>
                    </td>
                    {actions ? <td className="px-3 py-1">{actions}</td> : null}
                  </>
                )}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// A count of seconds with its short form under it, such as 3600 and (1h).
function Seconds({ value, className = "" }: { value: string; className?: string }) {
  const { i18n } = useTranslation()
  const short = durationText(Number(value), i18n.language)
  return (
    <span className={`flex flex-col tabular-nums ${className}`}>
      <span>{value}</span>
      {short === null ? null : <span className="text-muted-foreground">({short})</span>}
    </span>
  )
}

// The data of one record: labeled fields where its type has them, or one
// value. The labels use the interface face, and the values the mono face. A
// phone row has no header, so its one value takes the label "Data"
// (`labeled`). The new value of an edit sits under it, with no second label.
function DataValue({
  type,
  apex,
  data,
  labeled = false,
  className = "",
}: {
  type: string
  apex: string
  data: string
  labeled?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  const view = dataView(type, data, apex)
  if (view.kind === "plain") {
    const value = <span className={`wrap-anywhere ${className}`}>{view.value}</span>
    if (!labeled) return value
    return (
      <span className="wrap-anywhere">
        <PhoneLabel text={t("zones.data")} />
        {value}
      </span>
    )
  }
  return (
    <dl className={`grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 ${className}`}>
      {view.fields.map((field) => (
        <Field key={field.label} field={field} />
      ))}
    </dl>
  )
}

function Field({ field }: { field: DataField }) {
  const { t, i18n } = useTranslation()
  const short = field.seconds === undefined ? null : durationText(field.seconds, i18n.language)
  return (
    <>
      <dt className="text-muted-foreground font-sans">{t(field.label)}</dt>
      <dd className="wrap-anywhere tabular-nums">
        {field.value}
        {short === null ? null : <span className="text-muted-foreground"> ({short})</span>}
      </dd>
    </>
  )
}
