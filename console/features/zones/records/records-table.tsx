import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { Pager } from "@/components/tables/pager"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { type DataField, dataView, durationText } from "@/features/zones/records/data-fields"
import { RecordType } from "@/components/records/labeled-record"
import { RecordActions } from "@/features/zones/records/record-actions"
import type { RecordLine } from "@/lib/api/zones"
import { formatHourOfDate } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import { pageMoves, pageOfStart, pagePlace } from "@/lib/pages"
import { changedPages, PAGE_SIZES, type PageSize, pagerShows, placePhrase } from "@/features/zones/records/record-pages"
import { editedData, editOnto, type RecordEdit, setOfLine } from "@/features/zones/records/records-draft"
import { rowMark, type RowMark } from "@/features/zones/records/row-marks"
import { type NoteLine, noteLines, notesOfLine, utcText } from "@/features/zones/records/notes"
import { RowNotes } from "@/features/zones/records/row-notes"
import type { RecordMenuItem } from "@/features/zones/view"
import { splitRecord } from "@/lib/record-line"

type Line = ReturnType<typeof splitRecord> & { off: boolean; source: RecordLine }

// The draft of the page, for an account that can change the records: the menu of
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

// The records of a zone in a real table, `size` records a page, with the
// pager of the core under it: the choice of the size, the place in the list,
// "Previous" and "Next". The table pages over the records that the page loaded, so the draft
// sees every loaded line (record-pages.ts). Names, types, TTLs and data use
// the mono face, and the data shows as labeled fields where its type has
// them (data-fields.ts). On a phone, each record stacks in two lines. With `editing`, a last column holds the change of a row, "Undo" and
// the menu, and a line under the table offers each other page that holds a
// change.
//
// The page starts at the first page on each new read: "Read again" and a
// save give the records a new key, and a read that starts again from the
// first page shows the loading state, so the table mounts again. The size
// lives in the page of the zone, so it stays.
export function RecordsTable({
  records,
  every = records,
  apex,
  more,
  size,
  onSize,
  editing,
  readAt,
}: {
  // The records that the table shows, which a search narrows, and every loaded one.
  records: readonly RecordLine[]
  every?: readonly RecordLine[]
  // The time of the read, in seconds since 1970, for an expiry time that has
  // passed.
  readAt: number
  apex: string
  // The server holds more records than the page loaded.
  more: boolean
  // The records a page, one of PAGE_SIZES, and the change of it.
  size: PageSize
  onSize: (size: PageSize) => void
  editing?: RecordsEditing
}) {
  const { t } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  const table = useRef<HTMLDivElement>(null)
  const [page, setPage] = useState(0)
  const place = pagePlace(page, records.length, size)
  const { previous, next } = pageMoves(place)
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
      <Rows ref={table} lines={lines} apex={apex} editing={editing} readAt={readAt} records={every} />
      {pagerShows(records.length, more) ? (
        <Pager<PageSize>
          words={{ label: t("zones.pages.label"), size: t("zones.pages.size") }}
          place={textOf(placePhrase(place, more), t)}
          sizes={PAGE_SIZES}
          size={size}
          onSize={(chosen) => {
            // The first record of the page stays on screen.
            setPage(pageOfStart(place.start, chosen))
            onSize(chosen)
          }}
          onNewer={previous === null ? null : () => goTo(previous)}
          onOlder={next === null ? null : () => goTo(next)}
        />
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

type ColumnId = "owner" | "type" | "ttl" | "data" | "changed" | "actions"

// What one row draws: the parts of its line, its change in the draft, and the notes under its data.
type RecordRow = Line & {
  edit: RecordEdit | undefined
  mark: RowMark | null
  removed: boolean
  // An edit shows the old value struck through, and the new one under it.
  next: { data: string | null; ttl: number | null }
  notes: NoteLine[]
}

// The class of the header and of the cells of each column. A fixed layout takes the widths of the
// header row. On a phone, the header goes and each row stacks in two lines: the owner, the type
// and the actions, centered on their line, then the TTL and the data. An empty element after the
// actions (the "after" of the row) breaks the line. A long owner breaks inside its line, and long
// data breaks beside the TTL, so each row keeps its two lines. The time of the last change shows from
// the breakpoint `2xl` alone: below it, with the sidebar open, it leaves too little for the data.
const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  owner: {
    head: "w-44",
    cell: "wrap-anywhere max-md:order-1 max-md:min-w-0 max-md:grow max-md:basis-0 max-md:max-w-fit max-md:self-center",
  },
  type: { head: "w-24", cell: "max-md:order-1 max-md:shrink-0 max-md:self-center max-md:text-muted-foreground" },
  ttl: {
    head: "w-36 text-right",
    cell: "text-right [&>span]:items-end max-md:order-3 max-md:mt-0.5 max-md:flex max-md:shrink-0 max-md:items-baseline max-md:text-left max-md:[&>span]:items-start",
  },
  data: { cell: "max-md:order-3 max-md:mt-0.5 max-md:min-w-0 max-md:flex-1" },
  changed: { head: "w-44 max-2xl:hidden", cell: "max-2xl:hidden" },
  actions: { head: "w-52", cell: "py-1 max-md:order-1 max-md:ml-auto max-md:self-center" },
}

const ROW_CLASS =
  "font-mono max-md:flex-wrap max-md:items-baseline max-md:gap-x-3 max-md:after:order-2 max-md:after:h-0 max-md:after:basis-full"

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, RecordRow>()

// What the cells take from the table. The page makes new callbacks at each render, so the cells
// read them here, and the columns stay the same. Each cell then stays mounted, with an open menu.
type RowParts = { apex: string; editing: RecordsEditing | undefined }
const RowPartsOf = createContext<RowParts | null>(null)

function useRowParts(): RowParts {
  const parts = useContext(RowPartsOf)
  if (parts === null) throw new Error("A cell of the records table needs its RecordsTable.")
  return parts
}

// The rows of one page. The page scrolls, so the table has no scroll box of
// its own. The box takes the focus after a move to another page.
function Rows({
  ref,
  lines,
  apex,
  editing,
  readAt,
  records,
}: {
  ref: React.Ref<HTMLDivElement>
  lines: Line[]
  // Every loaded line, for new data that another record of the zone has.
  records: readonly RecordLine[]
  apex: string
  editing?: RecordsEditing
  readAt: number
}) {
  const { t } = useTranslation()
  const writer = editing !== undefined
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("owner", {
          id: "owner" satisfies ColumnId,
          header: t("zones.owner"),
          cell: ({ row }) => <OwnerCell row={row.original} />,
        }),
        helper.display({
          id: "type" satisfies ColumnId,
          header: t("zones.type"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("zones.type")} />
              <RecordType type={row.original.type} />
            </>
          ),
        }),
        helper.display({
          id: "ttl" satisfies ColumnId,
          header: () => <CodeTip info={t("zones.ttlInfo")}>{t("zones.ttl")}</CodeTip>,
          cell: ({ row }) => <TtlCell row={row.original} />,
        }),
        helper.display({
          id: "data" satisfies ColumnId,
          header: t("zones.data"),
          cell: ({ row }) => <DataCell row={row.original} />,
        }),
        helper.display({
          id: "changed" satisfies ColumnId,
          header: () => <CodeTip info={t("zones.changedInfo")}>{t("zones.changed")}</CodeTip>,
          cell: ({ row }) => <ChangedCell at={row.original.source.modified_at} />,
        }),
        ...(writer
          ? [
              helper.display({
                id: "actions" satisfies ColumnId,
                header: () => <span className="sr-only">{t("zones.actions")}</span>,
                cell: ({ row }) => <ActionsCell row={row.original} />,
              }),
            ]
          : []),
      ]),
    [t, writer],
  )
  const data = useMemo<RecordRow[]>(
    () =>
      lines.map((line) => {
        const edit = editing?.edits.get(line.source.record)
        const mark = editing ? rowMark(edit, editing.replaced.has(line.source.record)) : null
        const removed = mark?.struck === true
        const set = editing ? setOfLine(line.source.record) : null
        // A row that leaves with a replace takes no new TTL.
        const setTtl = set === null || mark?.undo === "replace" ? undefined : editing?.setTtls.get(set)
        const next = { data: edit?.kind === "edit" ? editedData(edit) : null, ttl: setTtl ?? null }
        const notes = noteLines(notesOfLine(line.source), edit, readAt, removed || editOnto(edit, records))
        return { ...line, edit, mark, removed, next, notes }
      }),
    [lines, editing, readAt, records],
  )
  const table = useTable({ features, columns, data, getRowId: (row) => row.source.record })
  return (
    <div
      ref={ref}
      role="region"
      tabIndex={-1}
      aria-label={t("zones.records")}
      className="focus-visible:ring-ring overflow-clip rounded-lg border outline-none focus-visible:ring-2"
    >
      <RowPartsOf value={{ apex, editing }}>
        <DataTable
          table={table}
          label={t("zones.records")}
          phone="stack"
          size="wrap"
          columns={COLUMN_CLASS}
          box=""
          tableClass="table-fixed"
          headClass="bg-background sticky top-0 z-10"
          rowClass={ROW_CLASS}
          opens={(row) => openItem(row.original, editing) !== null}
          group={(row) => ({
            className: row.original.source.off || row.original.removed ? "text-muted-foreground" : undefined,
          })}
        />
      </RowPartsOf>
    </div>
  )
}

// What a click on a record opens: its form, or the form of its comment for a record that is off. Null
// for a record that the draft removes, or that the user cannot change.
function openItem(row: RecordRow, editing: RecordsEditing | undefined): RecordMenuItem | null {
  if (editing === undefined || row.removed) return null
  const menu = editing.menu(row.source)
  return menu.includes("edit") ? "edit" : menu.includes("comment") ? "comment" : null
}

function OwnerCell({ row }: { row: RecordRow }) {
  const { t } = useTranslation()
  const { editing } = useRowParts()
  const item = openItem(row, editing)
  if (item === null) return <span className={row.removed ? "line-through" : undefined}>{row.owner}</span>
  return (
    <OpenRow
      label={t("zones.edit.open", { record: `${row.owner} ${row.type}` })}
      onClick={() => editing?.onAction(row.source, item)}
      className="font-mono wrap-anywhere"
    >
      {row.owner}
    </OpenRow>
  )
}

function TtlCell({ row }: { row: RecordRow }) {
  const { t } = useTranslation()
  const { ttl } = row.next
  return (
    <>
      <PhoneLabel text={t("zones.ttl")} info={t("zones.ttlInfo")} />
      <span className="flex flex-col gap-1">
        <Seconds value={row.ttl} className={ttl != null ? "text-muted-foreground line-through" : ""} />
        {ttl != null ? <Seconds value={String(ttl)} /> : null}
      </span>
    </>
  )
}

function DataCell({ row }: { row: RecordRow }) {
  const { t } = useTranslation()
  const { apex } = useRowParts()
  const { data } = row.next
  return (
    <div className="flex items-baseline gap-3">
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <DataValue
          type={row.type}
          apex={apex}
          data={row.data}
          labeled
          className={data ? "text-muted-foreground line-through" : row.removed ? "line-through" : ""}
        />
        {data ? <DataValue type={row.type} apex={apex} data={data} /> : null}
        <RowNotes lines={row.notes} />
      </div>
      {row.source.off ? <span className="text-muted-foreground shrink-0 font-sans">{t("zones.off")}</span> : null}
    </div>
  )
}

// The time of the last change of a record on this server, in seconds since 1970. It is the local time
// of the browser, to the minute, and its tip gives UTC, as an expiry time does. The server leaves the
// time out where it does not know it, and then the cell is empty.
function ChangedCell({ at }: { at: number | undefined }) {
  if (at === undefined) return null
  return (
    <CodeTip info={utcText(at)} className="whitespace-nowrap tabular-nums">
      {formatHourOfDate(at * 1000)}
    </CodeTip>
  )
}

function ActionsCell({ row }: { row: RecordRow }) {
  const { editing } = useRowParts()
  if (editing === undefined) return null
  return (
    <RecordActions
      line={row.source}
      owner={row.owner}
      type={row.type}
      menu={editing.menu(row.source)}
      mark={row.mark}
      recordExpiry={editing.recordExpiry}
      onAction={editing.onAction}
      onUndo={editing.onUndo}
      onUndoReplace={editing.onUndoReplace}
    />
  )
}

// A count of seconds with its short form after it, such as 3600 (1h).
function Seconds({ value, className = "" }: { value: string; className?: string }) {
  const { i18n } = useTranslation()
  const short = durationText(Number(value), i18n.language)
  return (
    <span className={`flex flex-wrap justify-end gap-x-1.5 tabular-nums max-md:justify-start ${className}`}>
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
    // The fields stand one after the other, so most records take one line. A phone has a line for each.
    <dl
      className={`grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 md:flex md:flex-wrap md:gap-x-5 ${className}`}
    >
      {view.fields.map((field) => (
        <div key={field.label} className="contents md:flex md:min-w-0 md:gap-x-2">
          <Field field={field} />
        </div>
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
