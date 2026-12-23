import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { SearchField } from "@/components/forms/search-field"
import { Pager } from "@/components/tables/pager"
import { pageMoves, pageOfStart, pagePlace } from "@/lib/pages"

const PAGE_SIZES = [25, 50, 100] as const
type PageSize = (typeof PAGE_SIZES)[number]

type FoundRowsProps<Row> = {
  rows: readonly Row[]
  // The texts of a row that the search reads.
  texts: (row: Row) => readonly string[]
  // The names of the search and of the pages.
  words: { find: string; pages: string }
  // The table of the rows that show.
  children: (rows: readonly Row[]) => React.ReactNode
}

// A list of the page of a catalog with its search and its pages. The read of the zone holds each
// row, so the list follows the text at once. The page has other lists with a search, so the text
// stays out of the address.
export function FoundRows<Row>({ rows, texts, words, children }: FoundRowsProps<Row>) {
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
      <SearchField
        value={text}
        onChange={(next) => {
          setText(next)
          setIndex(0)
        }}
        inputRef={field}
        mono
        words={{ label: words.find, hint: words.find, clear: t("zones.list.clear") }}
        className="max-w-sm"
      />
      {wanted === "" ? null : (
        <p role="status" className="text-muted-foreground tabular-nums">
          {t("zones.list.found", { count: found.length })}
        </p>
      )}
      {found.length === 0 ? null : children(found.slice(page.start, page.end))}
      {found.length > PAGE_SIZES[0] ? (
        <Pager
          words={{ label: words.pages, size: t("zones.pages.size") }}
          sizes={PAGE_SIZES}
          size={size}
          onSize={(chosen) => {
            setSize(chosen)
            setIndex(pageOfStart(page.start, chosen))
          }}
          place={t("zones.list.place", { first: page.start + 1, last: page.end, total: page.total })}
          onNewer={previous === null ? null : () => setIndex(previous)}
          onOlder={next === null ? null : () => setIndex(next)}
        />
      ) : null}
    </div>
  )
}
