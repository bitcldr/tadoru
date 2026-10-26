"use client"

import { useVirtualizer } from "@tanstack/react-virtual"
import { useEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import { useDomHeight } from "@/hooks/use-dom-height"
import { entryText, type RuleList } from "@/lib/rules/entries"
import { summaryText } from "@/lib/rules/summary"
import type { Row } from "@/lib/settings/lists-draft"
import { spacerHeights } from "@/lib/virtual"

// The height of a row in pixels before the browser measures it. A long name
// or a note wraps, so the list measures each row it draws.
const ROW_HEIGHT = 40

// One list of the Rules page. Only the rows near the view are drawn, and a
// spacer above and one below hold the height of the rest, so a list of
// 10,000 names scrolls as one of ten. A name shows in the mono face with its
// note. A pattern shows in the mono face, with the line that says what it
// does, and its note. A new filter scrolls the list back to its top.
export function RuleRows({
  list,
  rows,
  label,
  filter,
}: {
  list: RuleList
  rows: readonly Row[]
  label: string
  filter: string
}) {
  const { t, i18n } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  // TanStack Virtual gives new values at each scroll, so the React Compiler
  // skips this component, as it should.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => box.current,
    estimateSize: () => ROW_HEIGHT,
    // A row keeps its measured height by its key, so a filter does not give
    // one row the height of another.
    getItemKey: (index) => rows[index]?.key ?? index,
    overscan: 12,
  })
  useEffect(() => {
    if (box.current !== null) box.current.scrollTop = 0
  }, [filter])
  const items = virtualizer.getVirtualItems()
  const { above, below } = spacerHeights(items, virtualizer.getTotalSize())
  const aboveRef = useDomHeight(above)
  const belowRef = useDomHeight(below)
  const text = entryText(list)

  return (
    // The browser does not move the view when rows come in above it.
    <div
      ref={box}
      role="region"
      tabIndex={0}
      aria-label={label}
      className="focus-visible:ring-ring max-h-[70dvh] overflow-auto rounded-lg border outline-none [overflow-anchor:none] focus-visible:ring-2"
    >
      {/* A list with a style can lose its list role in some browsers. */}
      <ul role="list" className="text-sm">
        <li aria-hidden="true" ref={aboveRef} />
        {items.map((item) => {
          const row = rows[item.index]
          if (row === undefined) return null
          const note = typeof row.entry.note === "string" ? row.entry.note : ""
          return (
            <li
              key={item.key}
              ref={virtualizer.measureElement}
              data-index={item.index}
              aria-setsize={rows.length}
              aria-posinset={item.index + 1}
              className={`flex min-h-10 flex-col justify-center gap-0.5 px-3 py-2 md:flex-row md:items-baseline md:justify-start md:gap-6 ${item.index > 0 ? "border-t" : ""}`}
            >
              <span className="flex min-w-0 flex-col gap-0.5 md:w-1/2 md:shrink-0">
                <span className="font-mono font-medium wrap-anywhere">{text(row.entry)}</span>
                {list === "regex" ? (
                  <span className="text-muted-foreground">{summaryText(row.entry, t, i18n.language)}</span>
                ) : null}
              </span>
              {note === "" ? null : <span className="text-muted-foreground min-w-0 wrap-anywhere">{note}</span>}
            </li>
          )
        })}
        <li aria-hidden="true" ref={belowRef} />
      </ul>
    </div>
  )
}
