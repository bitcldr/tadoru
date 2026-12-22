import { RiAddLine } from "@remixicon/react"
import { useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useEffectEvent, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { SearchField } from "@/components/forms/search-field"
import { Button } from "@/components/ui/button"
import { loadNextRecords, type RecordsView } from "@/features/zones/reads"
import { loadMoreCount } from "@/features/zones/records/paging"
import { findRecords, isFinding, type RecordFind, typeCounts } from "@/features/zones/records/record-find"
import type { PageSize } from "@/features/zones/records/record-pages"
import { RecordsTable, type RecordsEditing } from "@/features/zones/records/records-table"
import { keys } from "@/lib/api/keys"
import type { Problem } from "@/lib/api/problem"
import type { RecordLine } from "@/lib/api/zones"
import { type Phrase, textOf } from "@/lib/phrase"

type PartProps = {
  id: string
  apex: string
  editing?: RecordsEditing
  size: PageSize
  onSize: (size: PageSize) => void
  // Every line loaded, whether the server holds more, and the size of the
  // last page.
  view: RecordsView
  // The problem of the last read, whether a read runs, and the time of the
  // read in seconds since 1970.
  problem: Problem | null
  loading: boolean
  readAt: number
  // Reads the next page.
  fetchNext: Parameters<typeof loadNextRecords>[2]
  // The line after the records moved under a page. The page keeps it, so
  // "Read again" and a save clear it.
  notice: Phrase | null
  onNotice: (notice: Phrase | null) => void
  // "Add record", for a role that can change the records.
  onAdd?: () => void
}

// The records of the zone: the search with "Add record", the types, the table, the line about a
// restart, and the button for the next page. A failed page keeps the lines loaded and names the
// problem above the button. The page of the zone reads the records and passes the read down.
//
// The search runs over the loaded records. A search over a part of the zone looks complete and is
// not, so while a search is on, the part reads each page that is left, and says so until the end.
export function RecordsPart(props: PartProps) {
  const { id, apex, editing, size, onSize, view, problem, loading, readAt, fetchNext, notice, onNotice, onAdd } = props
  const { t } = useTranslation()
  const client = useQueryClient()
  const field = useRef<HTMLInputElement>(null)
  const [find, setFind] = useRecordFind()
  const { records, more, pageSize } = view
  const finding = isFinding(find)
  const found = useMemo(() => findRecords(records, find, apex), [records, find, apex])
  // A failed first page offers the first page again.
  const restart = () => void client.resetQueries({ queryKey: keys.records(id), exact: true })
  // The line about a move goes when the next page loads, and a 409 brings it.
  const loadNext = async () => {
    onNotice(null)
    onNotice(await loadNextRecords(client, id, fetchNext))
  }
  const readRest = useEffectEvent(() => void loadNext())
  const rest = finding && more && !loading && problem === null
  // A fast answer can come within one render, so the count of the records also starts the next read.
  const loaded = records.length
  useEffect(() => {
    if (rest) readRest()
  }, [rest, loaded])
  // The button goes with the search, so the field takes the focus.
  const showAll = () => {
    setFind({ text: "", type: "" })
    field.current?.focus()
  }
  const empty = records.length === 0
  const showAllButton = (
    <Button variant="outline" size="sm" onClick={showAll}>
      {t("zones.find.showAll")}
    </Button>
  )
  return (
    <section className="flex flex-col gap-4">
      <h2 className="sr-only font-semibold">{t("zones.records")}</h2>
      {empty && !loading && onAdd === undefined ? null : (
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            {empty && !loading ? (
              <span />
            ) : (
              <SearchField
                value={find.text}
                onChange={(text) => setFind({ ...find, text })}
                inputRef={field}
                words={{ label: t("zones.find.label"), hint: t("zones.find.hint"), clear: t("zones.find.clear") }}
                className="max-w-sm min-w-48 flex-1"
              />
            )}
            {onAdd === undefined ? null : (
              <Button id="add-record" size="sm" onClick={onAdd}>
                <RiAddLine aria-hidden="true" data-icon="inline-start" />
                {t("zones.edit.add")}
              </Button>
            )}
          </div>
          <TypeButtons records={records} apex={apex} find={find} partial={more} onFind={setFind} />
        </div>
      )}
      {notice ? <p className="text-muted-foreground text-sm">{textOf(notice, t)}</p> : null}
      {finding && !empty && (found.length > 0 || more) ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
          <p role="status" className="tabular-nums">
            {t(more ? "zones.find.reading" : "zones.find.found", { count: found.length })}
          </p>
          {showAllButton}
        </div>
      ) : null}
      <HiddenChanges records={records} found={found} changed={editing?.changed} />
      {empty && loading ? (
        <Loading rows={6} className="h-10" />
      ) : empty && problem ? (
        <Failure problem={problem} onRetry={restart} busy={loading} />
      ) : finding && found.length === 0 ? (
        more ? null : (
          <Empty title={t("zones.find.none")} action={showAllButton} />
        )
      ) : (
        <RecordsTable
          // A new search starts at its first page.
          key={`${find.type} ${find.text}`}
          records={found}
          every={records}
          apex={apex}
          more={more}
          size={size}
          onSize={onSize}
          editing={editing}
          readAt={readAt}
        />
      )}
      {empty ? null : <StaleProblem problem={problem} />}
      {/* A search reads the rest by itself, until a page fails. */}
      {!empty && more && (!finding || problem !== null) ? (
        <div>
          <Button variant="outline" disabled={loading} onClick={() => void loadNext()}>
            {t("zones.loadMore", { count: loadMoreCount(pageSize) })}
          </Button>
        </div>
      ) : null}
    </section>
  )
}

// The text and the type of the search. The list follows the text at once, and the address after it. A
// search that comes from the address, such as with Back, takes the field. Each move replaces the
// address, so Back leaves the page and does not walk through the letters.
function useRecordFind(): [RecordFind, (next: RecordFind) => void] {
  const navigate = useNavigate()
  const text = useSearch({ strict: false, select: (search) => search.q }) ?? ""
  const type = useSearch({ strict: false, select: (search) => search.type }) ?? ""
  const [find, setFind] = useState<RecordFind>({ text, type })
  const [seen, setSeen] = useState<RecordFind>({ text, type })
  if (seen.text !== text || seen.type !== type) {
    setSeen({ text, type })
    setFind({ text, type })
  }
  const move = (next: RecordFind) => {
    setFind(next)
    void navigate({
      to: "./",
      search: (old: Record<string, unknown>) => ({ ...old, q: next.text || undefined, type: next.type || undefined }),
      replace: true,
      resetScroll: false,
    })
  }
  return [find, move]
}

type TypeButtonsProps = {
  records: readonly RecordLine[]
  apex: string
  find: RecordFind
  // The page holds a part of the zone, so a count would say too little.
  partial: boolean
  onFind: (find: RecordFind) => void
}

// "A 12": keeps the records of one type. A second click shows every type again.
function TypeButtons({ records, apex, find, partial, onFind }: TypeButtonsProps) {
  const { t } = useTranslation()
  const types = useMemo(() => typeCounts(records, find.text, apex), [records, find.text, apex])
  if (types.length < 2 && find.type === "") return null
  return (
    <div role="group" aria-label={t("zones.find.types")} className="flex flex-wrap gap-2">
      {types.map(({ type, count }) => {
        const on = find.type === type
        return (
          <Button
            key={type}
            size="sm"
            variant={on ? "default" : "outline"}
            aria-pressed={on}
            onClick={() => onFind({ ...find, type: on ? "" : type })}
          >
            <span className="font-mono">{type}</span>
            {partial ? null : <span className="tabular-nums">{t("zones.find.count", { total: count })}</span>}
          </Button>
        )
      })}
    </div>
  )
}

// A search can hide a record with a change of the draft, so a line says how many it hides.
function HiddenChanges({
  records,
  found,
  changed,
}: {
  records: readonly RecordLine[]
  found: readonly RecordLine[]
  changed: Pick<ReadonlySet<string>, "has"> | undefined
}) {
  const { t } = useTranslation()
  if (changed === undefined || found.length === records.length) return null
  const countOf = (lines: readonly RecordLine[]) => lines.filter((line) => changed.has(line.record)).length
  const count = countOf(records) - countOf(found)
  return count === 0 ? null : <p className="text-ochre text-sm">{t("zones.find.hidden", { count })}</p>
}
