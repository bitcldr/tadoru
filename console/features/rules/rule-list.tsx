import { useVirtualizer } from "@tanstack/react-virtual"
import { type ReactNode, useEffect, useLayoutEffect, useRef } from "react"
import { useTranslation } from "react-i18next"

import { useDomHeight } from "@/hooks/use-dom-height"
import { type FocusTarget, MENU, UNDO } from "@/hooks/use-focus-target"
import { entryText, type RuleList } from "@/features/rules/entries"
import { summaryText } from "@/features/rules/summary"
import type { Problem } from "@/lib/api/problem"
import { problemText } from "@/lib/feedback/problem-message"
import type { Mark, Row } from "@/lib/drafts/lists-draft"
import { spacerHeights } from "@/lib/virtual"

// The height of a row in pixels before the browser measures it. A long name
// or a note wraps, so the list measures each row it draws.
const ROW_HEIGHT = 40

// The mark at the left edge of a changed row, as on the Blocklists page.
const MARK_CLASS: Readonly<Record<Mark, string>> = {
  new: "border-l-primary",
  changed: "border-l-primary",
  moved: "border-l-primary",
  removed: "border-l-muted-foreground",
}

// The row to show: the list scrolls to it and moves the focus to its menu
// button, once. `seq` tells two asks for the same row apart.
export type RowTarget = { key: string; seq: number }

// How a target ended: its row took the focus, its row did not come or has no
// control, or the wait stopped with no focus.
export type TargetOutcome = "focused" | "missing" | "stopped"

// One list of the Rules page. Only the rows near the view are drawn, and a
// spacer above and one below hold the height of the rest, so a list of
// 10,000 names scrolls as one of ten. A name shows in the mono face with its
// note. A pattern shows in the mono face, with the line that says what it
// does, and its note. A new filter scrolls the list back to its top. A
// changed row has a mark at its left edge with its word, and a removed row is
// struck out. The row that `refusal` names shows the words of the server
// under it. `actions` gives the buttons of a row, for an operator and an
// admin only. The box of the buttons of each row gives its element to `focus`
// (useFocusTarget), so the page and the list find the controls of a row by
// its key. A click on a row opens it (`onOpen`). The keyboard reaches the same through the name.
export function RuleRows({
  list,
  rows,
  label,
  filter,
  refusal = null,
  target = null,
  focus,
  onTarget,
  actions,
  onOpen,
}: {
  list: RuleList
  rows: readonly Row[]
  label: string
  filter: string
  refusal?: { problem: Problem; key: string | null } | null
  target?: RowTarget | null
  focus?: FocusTarget
  onTarget?: (outcome: TargetOutcome) => void
  actions?: (row: Row) => ReactNode
  // Opens the form of the row, for an operator and an admin. A removed row has none.
  onOpen?: (row: Row) => void
}) {
  const { t, i18n } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  // TanStack Virtual gives new values at each scroll, which the react-hooks
  // lint warns about. The console builds with no React Compiler
  // (vite.config.ts), so the warning changes nothing here.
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
  // A row far down the list is drawn only after the scroll. The target ends
  // in every case: the row took the focus, the row did not come or has no
  // control, or the wait stopped because the list went or a filter hid the
  // row. A stopped wait moves no focus. `ended` is the last target that ended.
  const ended = useRef<RowTarget | null>(null)
  const index = target === null ? -1 : rows.findIndex((row) => row.key === target.key)
  useEffect(() => {
    if (target === null) return
    if (index === -1) {
      ended.current = target
      onTarget?.("missing")
      return
    }
    virtualizer.scrollToIndex(index, { align: "center" })
    return () => {
      if (ended.current === target) return
      ended.current = target
      onTarget?.("stopped")
    }
    // Only a new target scrolls, not each new row.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target])
  // The render that draws the row moves the focus to its control, with no
  // wait of frames.
  const drawn = index !== -1 && items.some((item) => item.index === index)
  useLayoutEffect(() => {
    if (target === null || !drawn || ended.current === target) return
    ended.current = target
    const control = focus?.control(target.key, [MENU, UNDO]) ?? null
    control?.focus()
    onTarget?.(control === null ? "missing" : "focused")
  }, [target, drawn, focus, onTarget])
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
          const struck = row.mark === "removed" ? "text-muted-foreground line-through" : ""
          const refused = refusal !== null && refusal.key === row.key ? refusal.problem : null
          const opens = onOpen !== undefined && row.mark !== "removed"
          const edge = refused ? "border-l-crimson" : row.mark ? MARK_CLASS[row.mark] : "border-l-transparent"
          return (
            // The keyboard opens the row through the button of its name.
            // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions
            <li
              key={item.key}
              ref={virtualizer.measureElement}
              data-index={item.index}
              aria-setsize={rows.length}
              aria-posinset={item.index + 1}
              // The name is a button, so a click on the rest of the row presses it: the form gives the focus
              // back to it, and a screen reader hears one control.
              onClick={(event) => {
                if (!opens || (event.target as HTMLElement).closest("button, a, [role=menu]")) return
                if (window.getSelection()?.type === "Range") return
                const name = event.currentTarget.querySelector<HTMLElement>("[data-open-rule]")
                name?.focus()
                name?.click()
              }}
              className={`flex min-h-10 items-start gap-3 border-l-2 px-3 py-2 ${edge} ${item.index > 0 ? "border-t" : ""} ${opens ? "hover:bg-muted/50 cursor-pointer" : ""}`}
            >
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <div className="flex flex-col gap-0.5 md:flex-row md:items-baseline md:gap-6">
                  <span className="flex min-w-0 flex-col gap-0.5 md:w-1/2 md:shrink-0">
                    <span className="flex flex-wrap items-baseline gap-x-2">
                      {opens ? (
                        <button
                          type="button"
                          data-open-rule=""
                          aria-label={t("rules.open", { entry: text(row.entry) })}
                          onClick={() => onOpen(row)}
                          className="focus-visible:outline-ring rounded-sm text-left font-mono wrap-anywhere focus-visible:outline-2"
                        >
                          {text(row.entry)}
                        </button>
                      ) : (
                        <span className={`font-mono wrap-anywhere ${struck}`}>{text(row.entry)}</span>
                      )}
                      {row.mark ? (
                        <span className="text-muted-foreground text-xs">{t(`rules.mark.${row.mark}`)}</span>
                      ) : null}
                    </span>
                    {list === "regex" ? (
                      <span className={`text-muted-foreground ${struck}`}>
                        {summaryText(row.entry, t, i18n.language)}
                      </span>
                    ) : null}
                  </span>
                  {note === "" ? null : (
                    <span className="text-muted-foreground min-w-0 wrap-anywhere">
                      <span className="mr-1.5">{t("rules.dialog.note")}</span>
                      <span className={struck}>{note}</span>
                    </span>
                  )}
                </div>
                {refused ? <p className="text-crimson text-xs break-words">{problemText(refused, t)}</p> : null}
              </div>
              {actions ? (
                <div ref={focus?.rowRef(row.key)} className="flex shrink-0 items-center">
                  {actions(row)}
                </div>
              ) : null}
            </li>
          )
        })}
        <li aria-hidden="true" ref={belowRef} />
      </ul>
    </div>
  )
}
