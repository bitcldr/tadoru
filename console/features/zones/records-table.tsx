"use client"

import { useVirtualizer } from "@tanstack/react-virtual"
import { useMemo, useRef } from "react"
import { useTranslation } from "react-i18next"

import { RecordActions } from "@/features/zones/record-actions"
import { useDomHeight } from "@/hooks/use-dom-height"
import { useIsMobile } from "@/hooks/use-mobile"
import type { RecordLine } from "@/lib/api/zones"
import { spacerHeights } from "@/lib/virtual"
import { editedData, type RecordEdit, setOfLine } from "@/features/zones/records-draft"
import { type RecordMenuItem, splitRecord } from "@/features/zones/view"

// The height of a row in pixels before the browser measures it. A record with
// long data wraps, so the table measures each row it draws.
const ROW_HEIGHT = 40
const PHONE_ROW_HEIGHT = 56

type Line = ReturnType<typeof splitRecord> & { off: boolean; source: RecordLine }

// The draft of the page, for a role that can change the records: the menu of
// each record, the change of each row by its line, and what the menu and
// "Undo" do. Without it the table only shows the records.
export type RecordsEditing = {
  menu: (line: RecordLine) => RecordMenuItem[]
  edits: ReadonlyMap<string, RecordEdit>
  // The new TTL of each set that the draft changes, by setKey, so each row of
  // the set shows it.
  setTtls: ReadonlyMap<string, number>
  onAction: (line: RecordLine, item: RecordMenuItem) => void
  onUndo: (line: RecordLine) => void
}

// The records of a zone in a real table. Only the rows near the view are
// drawn, and a spacer row above and one below hold the height of the rest
// (up to 100,000 records). Names, types, TTLs and data use the mono face. On
// a phone, each record stacks in two lines in one cell. With `editing`, a
// last column holds the change of a row, "Undo" and the menu.
export function RecordsTable({
  records,
  apex,
  editing,
}: {
  records: readonly RecordLine[]
  apex: string
  editing?: RecordsEditing
}) {
  const phone = useIsMobile()
  const lines = useMemo<Line[]>(
    () => records.map((line) => ({ ...splitRecord(line.record, apex), off: line.off, source: line })),
    [records, apex],
  )
  // A new layout counts new row heights, so the table mounts again.
  return <Rows key={phone ? "phone" : "wide"} lines={lines} phone={phone} editing={editing} />
}

// Rows draws the scroll box itself. The virtualizer reads the box in a layout
// effect, and React sets the ref of a box that a parent draws only after that
// effect. Such a box is still empty at the first draw, and no row shows.
function Rows({ lines, phone, editing }: { lines: Line[]; phone: boolean; editing?: RecordsEditing }) {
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
  const span = phone ? 1 : editing ? 5 : 4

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
              {editing ? <col className="w-52" /> : null}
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
                {editing ? (
                  <th scope="col" className="px-3 font-medium">
                    <span className="sr-only">{t("zones.actions")}</span>
                  </th>
                ) : null}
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
            const edit = editing?.edits.get(line.source.record)
            const removed = edit?.kind === "remove"
            const muted = line.off || removed ? "text-muted-foreground" : ""
            const struck = removed ? "line-through" : ""
            // An edit shows the old value struck through, and the new one
            // under it.
            const set = editing ? setOfLine(line.source.record) : null
            const setTtl = set === null ? undefined : editing?.setTtls.get(set)
            const next = { data: edit?.kind === "edit" ? editedData(edit) : null, ttl: setTtl ?? null }
            const data = (
              <span className="flex min-w-0 flex-1 flex-col">
                <span className={`wrap-anywhere ${struck} ${next?.data ? "text-muted-foreground line-through" : ""}`}>
                  {line.data}
                </span>
                {next?.data ? <span className="wrap-anywhere">{next.data}</span> : null}
              </span>
            )
            const ttl = (
              <span className="flex flex-col tabular-nums">
                <span className={next?.ttl != null ? "text-muted-foreground line-through" : ""}>{line.ttl}</span>
                {next?.ttl != null ? <span>{next.ttl}</span> : null}
              </span>
            )
            const off = line.off ? (
              <span className="text-muted-foreground shrink-0 font-sans font-medium">{t("zones.off")}</span>
            ) : null
            const actions = editing ? (
              <RecordActions
                line={line.source}
                owner={line.owner}
                type={line.type}
                menu={editing.menu(line.source)}
                edit={edit}
                onAction={editing.onAction}
                onUndo={editing.onUndo}
              />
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
                    <div className="flex items-center gap-3">
                      <span className={`min-w-0 font-medium wrap-anywhere ${struck}`}>{line.owner}</span>
                      <span className="text-muted-foreground shrink-0">{line.type}</span>
                      {actions ? <div className="ml-auto">{actions}</div> : null}
                    </div>
                    <div className="flex items-baseline gap-3">
                      <span className="shrink-0">{ttl}</span>
                      {data}
                      {off}
                    </div>
                  </td>
                ) : (
                  <>
                    <td className={`px-3 py-2 font-medium wrap-anywhere ${struck}`}>{line.owner}</td>
                    <td className="px-3 py-2">{line.type}</td>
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
          <tr aria-hidden="true">
            <td ref={belowRef} colSpan={span} className="p-0" />
          </tr>
        </tbody>
      </table>
    </div>
  )
}
