import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { FilterChip } from "@/components/forms/filter-chip"
import { SearchField } from "@/components/forms/search-field"
import { Pager } from "@/components/tables/pager"
import { pageMoves, pageOfStart, pagePlace } from "@/lib/pages"

const PAGE_SIZES = [25, 50, 100] as const
type PageSize = (typeof PAGE_SIZES)[number]

type FoundRowsProps<Row> = {
  rows: readonly Row[]
  // The texts of a row that the search reads.
  texts: (row: Row) => readonly string[]
  // The names of the search and of the pages, and the line that says how many rows match.
  words: { find: string; pages: string; found: (count: number) => string }
  // The rows are names of the DNS, so the text of the search has their font.
  mono?: boolean
  // A filter that the page put on `rows`, with the words of its FilterChip.
  filter?: { text: string; remove: string; onRemove: () => void } | null
  // What stands at the end of the row of the search, such as the button that adds a row.
  end?: React.ReactNode
  // The table of the rows that show.
  children: (rows: readonly Row[]) => React.ReactNode
}

// A list that the console holds whole, with its search and its pages, so it follows the text at once.
// Its page has other lists, so the text stays out of the address.
export function FoundRows<Row>({
  rows,
  texts,
  words,
  mono = false,
  filter = null,
  end,
  children,
}: FoundRowsProps<Row>) {
  const { t } = useTranslation()
  const field = useRef<HTMLInputElement>(null)
  const [text, setText] = useState("")
  const [index, setIndex] = useState(0)
  const [size, setSize] = useState<PageSize>(PAGE_SIZES[0])
  const wanted = text.trim().toLowerCase()
  const found =
    wanted === "" ? rows : rows.filter((row) => texts(row).some((each) => each.toLowerCase().includes(wanted)))
  const page = pagePlace(index, found.length, size)
  const { previous, next } = pageMoves(page)
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <SearchField
          value={text}
          onChange={(next) => {
            setText(next)
            setIndex(0)
          }}
          inputRef={field}
          mono={mono}
          words={{ label: words.find, hint: words.find, clear: t("forms.clearSearch") }}
          className="max-w-sm"
        />
        {filter === null ? null : (
          <FilterChip
            text={filter.text}
            remove={filter.remove}
            onRemove={() => {
              filter.onRemove()
              setIndex(0)
              // The button goes, so the search takes the focus.
              field.current?.focus()
            }}
          />
        )}
        {end === undefined ? null : <div className="ml-auto">{end}</div>}
      </div>
      {wanted === "" && filter === null ? null : (
        <p role="status" className="text-muted-foreground tabular-nums">
          {words.found(found.length)}
        </p>
      )}
      {found.length === 0 ? null : children(found.slice(page.start, page.end))}
      {found.length > PAGE_SIZES[0] ? (
        <Pager
          words={{ label: words.pages, size: t("pages.size") }}
          sizes={PAGE_SIZES}
          size={size}
          onSize={(chosen) => {
            setSize(chosen)
            setIndex(pageOfStart(page.start, chosen))
          }}
          place={t("pages.place", { first: page.start + 1, last: page.end, total: page.total })}
          onNewer={previous === null ? null : () => setIndex(previous)}
          onOlder={next === null ? null : () => setIndex(next)}
        />
      ) : null}
    </div>
  )
}
