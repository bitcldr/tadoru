"use client"

import { useVirtualizer } from "@tanstack/react-virtual"
import { useMemo, useRef } from "react"
import { useTranslation } from "react-i18next"

import { useDomHeight } from "@/hooks/use-dom-height"
import { useIsMobile } from "@/hooks/use-mobile"
import type { RecordLine } from "@/lib/api/zones"
import { spacerHeights } from "@/lib/virtual"
import { splitRecord } from "@/lib/zones/view"

// The height of a row in pixels before the browser measures it. A record with
// long data wraps, so the table measures each row it draws.
const ROW_HEIGHT = 40
const PHONE_ROW_HEIGHT = 56

type Line = ReturnType<typeof splitRecord> & { off: boolean }

// The records of a zone in a real table. Only the rows near the view are
// drawn, and a spacer row above and one below hold the height of the rest
// (up to 100,000 records). Names, types, TTLs and data use the mono face. On
// a phone, each record stacks in two lines in one cell.
export function RecordsTable({ records, apex }: { records: readonly RecordLine[]; apex: string }) {
  const phone = useIsMobile()
  const lines = useMemo<Line[]>(
    () => records.map((line) => ({ ...splitRecord(line.record, apex), off: line.off })),
    [records, apex],
  )
  // A new layout counts new row heights, so the table mounts again.
  return <Rows key={phone ? "phone" : "wide"} lines={lines} phone={phone} />
}

// Rows draws the scroll box itself. The virtualizer reads the box in a layout
// effect, and React sets the ref of a box that a parent draws only after that
// effect. Such a box is still empty at the first draw, and no row shows.
function Rows({ lines, phone }: { lines: Line[]; phone: boolean }) {
  const { t } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  const headerHeight = phone ? 0 : ROW_HEIGHT
  // TanStack Virtual gives new values at each scroll, so the React Compiler
  // skips this component, as it should.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: lines.length,
    getScrollElement: () => box.current,
    estimateSize: () => (phone ? PHONE_ROW_HEIGHT : ROW_HEIGHT),
    scrollMargin: headerHeight,
    overscan: 12,
  })
  const items = virtualizer.getVirtualItems()
  const { above, below } = spacerHeights(items, virtualizer.getTotalSize(), headerHeight)
  const aboveRef = useDomHeight(above)
  const belowRef = useDomHeight(below)
  const span = phone ? 1 : 4

  return (
    // The browser does not move the view when rows come in above it.
    <div
      ref={box}
      role="region"
      tabIndex={0}
      aria-label={t("zones.records")}
      className="focus-visible:ring-ring max-h-[70dvh] overflow-auto rounded-lg border outline-none [overflow-anchor:none] focus-visible:ring-2"
    >
      <table className="w-full table-fixed text-sm" aria-label={t("zones.records")}>
        {phone ? null : (
          <>
            <colgroup>
              <col className="w-44" />
              <col className="w-24" />
              <col className="w-20" />
              <col />
            </colgroup>
            <thead className="bg-background text-muted-foreground sticky top-0 z-10 text-left">
              <tr className="h-10 border-b">
                <th scope="col" className="px-3 font-medium">
                  {t("zones.owner")}
                </th>
                <th scope="col" className="px-3 font-medium">
                  {t("zones.type")}
                </th>
                <th scope="col" className="px-3 text-right font-medium">
                  {t("zones.ttl")}
                </th>
                <th scope="col" className="px-3 font-medium">
                  {t("zones.data")}
                </th>
              </tr>
            </thead>
          </>
        )}
        <tbody>
          <tr aria-hidden="true">
            <td ref={aboveRef} colSpan={span} className="p-0" />
          </tr>
          {items.map((item) => {
            const line = lines[item.index]
            if (line === undefined) return null
            const muted = line.off ? "text-muted-foreground" : ""
            const off = line.off ? (
              <span className="text-muted-foreground shrink-0 font-sans font-medium">{t("zones.off")}</span>
            ) : null
            return (
              <tr
                key={item.key}
                ref={virtualizer.measureElement}
                data-index={item.index}
                className={`border-b align-top font-mono ${muted}`}
              >
                {phone ? (
                  <td className="flex flex-col gap-0.5 px-3 py-2">
                    <div className="flex items-baseline gap-3">
                      <span className="min-w-0 font-medium wrap-anywhere">{line.owner}</span>
                      <span className="text-muted-foreground shrink-0">{line.type}</span>
                    </div>
                    <div className="flex items-baseline gap-3">
                      <span className="shrink-0 tabular-nums">{line.ttl}</span>
                      <span className="min-w-0 flex-1 wrap-anywhere">{line.data}</span>
                      {off}
                    </div>
                  </td>
                ) : (
                  <>
                    <td className="px-3 py-2 font-medium wrap-anywhere">{line.owner}</td>
                    <td className="px-3 py-2">{line.type}</td>
                    <td className="px-3 py-2 text-right tabular-nums">{line.ttl}</td>
                    <td className="px-3 py-2">
                      <div className="flex items-baseline gap-3">
                        <span className="min-w-0 flex-1 wrap-anywhere">{line.data}</span>
                        {off}
                      </div>
                    </td>
                  </>
                )}
              </tr>
            )
          })}
          <tr aria-hidden="true">
            <td ref={belowRef} colSpan={span} className="p-0" />
          </tr>
        </tbody>
      </table>
    </div>
  )
}
