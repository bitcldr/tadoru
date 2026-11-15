import { Popover as PopoverPrimitive } from "@base-ui/react/popover"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"
import { Pie, PieChart, type PieSectorShapeProps, Sector } from "recharts"

import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { Popover, PopoverDescription, PopoverHeader, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { cn } from "@/lib/utils"
import { formatCount } from "@/lib/format"
import {
  type Donut as DonutData,
  donutSummary,
  type GroupRow,
  litPart,
  openedAfter,
  openPart,
  missingPhrase,
  type PartDetail,
  partDetail,
  type PartLook,
} from "@/features/overview/donuts"
import { textOf } from "@/lib/phrase"
import type { Panel } from "@/lib/polling/panel"

type DonutProps<Key extends string> = {
  title: string
  panel: Panel<DonutData<Key>>
  // The words, the meaning and the color of each part, by its key: the parts by source of "How
  // answered" (ADR-059), or the parts of the chart on an older server (ADR-018), and the categories
  // of ADR-058 for the record types and the transports.
  looks: Readonly<Record<Key, PartLook>>
  // The key of the line of the queries that no part counts, `missing` of the donut, under the
  // legend (`missingPhrase`). Where no part has a count, the line takes the place of "No queries
  // in this range".
  missingKey?: string
  // A line under the legend, such as the parts that wait for the server.
  note?: React.ReactNode
  // A link under the note, such as the one to the failed queries in the query log.
  link?: React.ReactNode
  // Reads again after a failed first read.
  retry: Retry
}

// The radii of the ring in its box of 128 px. The part that is lit grows
// outward by LIFT, so it stands out in both themes, and not by its color alone.
const INNER = 40
const OUTER = 57
const LIFT = 6

// The part under the pointer or the finger, and where it is: on the ring,
// which shows its tip, or on its row of the legend, which already holds the
// same words. Both light the part on the ring and its row.
type Active = { key: string; on: "ring" | "legend" } | null

// A donut of parts, with the queries in the hole. The legend
// gives the words, the number and the percent of each part, so a color is
// never alone. Each row is a button that opens a popover with the meaning of
// its part and more facts (decision 216), so a keyboard or a screen reader
// misses nothing that the tip of the ring shows. Recharts writes style attributes, which the
// content security policy refuses in the HTML (ADR-017). So the ring draws
// only in the browser, after its data arrives.
export function Donut<Key extends string>({ title, panel, looks, missingKey, note, link, retry }: DonutProps<Key>) {
  const { t } = useTranslation()
  const missing = panel.data?.missing ?? 0
  const line = missingKey ? missingPhrase(missingKey, missing) : null
  const missingText = line ? t(line.key, line.values) : undefined
  return (
    <PanelSection title={title} className="gap-3">
      <PanelState
        panel={panel}
        retry={retry}
        loadingClass="h-32"
        empty={{ when: (donut) => donut.parts.length === 0, text: missingText ?? t("overview.noQueries") }}
      >
        {(donut) => (
          <>
            <Ring donut={donut} looks={looks} title={title} missing={missing} />
            {missingText ? <p className="text-muted-foreground text-sm">{missingText}</p> : null}
          </>
        )}
      </PanelState>
      {note ? <p className="text-muted-foreground text-sm">{note}</p> : null}
      {link}
    </PanelSection>
  )
}

type RingProps<Key extends string> = {
  donut: DonutData<Key>
  looks: Readonly<Record<Key, PartLook>>
  title: string
  // The queries that no part counts, so the line for a screen reader does not say "in all".
  missing: number
}

function Ring<Key extends string>({ donut, looks, title, missing }: RingProps<Key>) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const { parts, total } = donut
  const [active, setActive] = useState<Active>(null)
  // The part whose popover is open. Its part on the ring stays lit, while it is still a part.
  const [opened, setOpened] = useState<string | null>(null)
  const open = openPart(parts, opened)
  const lit = litPart(parts, active?.key ?? null, opened)
  // The kind of the last pointer on the ring. A tap on a phone also sends
  // mouse events, so the handlers of the mouse act only for a mouse, and a
  // tap acts through the click.
  const pointer = useRef("mouse")
  const ring = useRef<HTMLDivElement>(null)
  const data = parts.map((part) => ({ ...part, fill: looks[part.key].color }))
  const details = parts.map((part) => partDetail(part, looks[part.key], lang))
  // What each part holds, in the order of the parts, where the donut gives it.
  const holds = parts.map((part) => donut.groups?.[part.key])
  // The line for a screen reader: the queries, and the biggest part with its percent.
  const sums = donutSummary(donut, looks, missing, lang)
  const summary = sums
    ? `${t(sums.total.key, sums.total.values)} ${t("overview.donut.biggest", { part: textOf(sums.biggest.label, t), share: sums.biggest.share })}`
    : ""
  const onRing = active?.on === "ring" ? details.find((detail) => detail.key === active.key) : undefined
  const keyAt = (index: number) => parts[index]?.key

  // A press outside the ring, or Escape, closes the tip.
  const tipOpen = active?.on === "ring"
  useEffect(() => {
    if (!tipOpen) return
    const press = (event: PointerEvent) => {
      if (!ring.current?.contains(event.target as Node)) setActive(null)
    }
    const key = (event: KeyboardEvent) => {
      if (event.key === "Escape") setActive(null)
    }
    document.addEventListener("pointerdown", press)
    document.addEventListener("keydown", key)
    return () => {
      document.removeEventListener("pointerdown", press)
      document.removeEventListener("keydown", key)
    }
  }, [tipOpen])

  return (
    // The container query puts the legend beside the ring when both fit, and
    // under it when they do not. The tip then sits under the ring or beside
    // it, so it never covers the legend or the hole.
    <div className="@container">
      <div className="flex flex-col items-start gap-4 @min-[21rem]:flex-row">
        {/* The row of the ring. In a narrow panel, the tip is in this row
            beside the ring, so the row grows to hold a tall tip, and the tip
            never covers the legend under it. */}
        <div className="flex max-w-full items-center gap-3">
          {/* The legend names every part, so the ring itself is hidden from a
            screen reader, and it takes no keyboard focus. */}
          <div
            ref={ring}
            aria-hidden="true"
            className="relative size-32 shrink-0"
            onPointerOver={(event) => {
              pointer.current = event.pointerType
            }}
            onPointerDown={(event) => {
              pointer.current = event.pointerType
            }}
          >
            <PieChart width={128} height={128} accessibilityLayer={false}>
              <Pie
                data={data}
                dataKey="count"
                nameKey="key"
                innerRadius={INNER}
                outerRadius={OUTER}
                startAngle={90}
                endAngle={-270}
                stroke="var(--background)"
                strokeWidth={1}
                isAnimationActive={false}
                rootTabIndex={-1}
                onMouseEnter={(_, index) => {
                  const key = keyAt(index)
                  if (pointer.current === "mouse" && key) setActive({ key, on: "ring" })
                }}
                onMouseLeave={() => {
                  if (pointer.current === "mouse") setActive(null)
                }}
                // A tap shows the tip of its part. A second tap on it closes it.
                onClick={(_, index) => {
                  const key = keyAt(index)
                  if (pointer.current === "mouse" || !key) return
                  setActive((now) => (now?.on === "ring" && now.key === key ? null : { key, on: "ring" }))
                }}
                shape={(props: PieSectorShapeProps) => {
                  const on = lit === keyAt(props.index)
                  return (
                    <Sector
                      {...props}
                      outerRadius={on ? OUTER + LIFT : OUTER}
                      fillOpacity={lit !== null && !on ? 0.45 : 1}
                    />
                  )
                }}
              />
            </PieChart>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-sm font-semibold tabular-nums">{formatCount(total, lang)}</span>
              <span className="text-muted-foreground text-xs">{t("overview.donut.queries", { count: total })}</span>
            </div>
            {onRing ? <Tip detail={onRing} wide /> : null}
          </div>
          {onRing ? <Tip detail={onRing} /> : null}
        </div>
        <p className="sr-only">{summary}</p>
        <ul aria-label={title} className="flex w-full min-w-0 flex-1 flex-col gap-0.5 text-sm">
          {details.map((detail, index) => (
            <li
              key={detail.key}
              onMouseEnter={() => setActive({ key: detail.key, on: "legend" })}
              onMouseLeave={() => setActive(null)}
            >
              <PartInfo
                detail={detail}
                rows={holds[index]}
                lit={lit === detail.key}
                open={open === detail.key}
                onOpenChange={(next) => setOpened((now) => openedAfter(now, detail.key, next))}
              />
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}

type PartInfoProps = {
  detail: PartDetail
  // What the part holds, such as the kinds of answer of Cached, where the donut gives them.
  rows: readonly GroupRow[] | undefined
  // Whether the part is lit, by the pointer or by its open popover.
  lit: boolean
  open: boolean
  onOpenChange: (open: boolean) => void
}

// One row of the legend: the swatch, the words, the number and the percent of
// its part, on a button. A click, a tap, Enter or Space opens its popover. A
// resting pointer only lights the part, as before. Escape and a press outside
// close the popover, and the focus goes back to the row. The popover gives the
// words, the number and the percent with their labels, the meaning, its facts,
// and then what the part holds, so a fact defines a term, such as the time to
// live, before a row uses it (decision 241). It is never wider than the screen, so it fits at
// 360 px.
function PartInfo({ detail, rows, lit, open, onOpenChange }: PartInfoProps) {
  const { t, i18n } = useTranslation()
  const label = textOf(detail.label, t)
  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger
        render={
          <button
            type="button"
            className={cn(
              "focus-visible:ring-ring/50 grid w-full cursor-pointer grid-cols-[auto_1fr_auto_auto] items-center gap-x-1.5 rounded-sm px-1.5 py-1 text-left outline-none focus-visible:ring-3",
              lit && "bg-muted",
            )}
          />
        }
      >
        <span aria-hidden="true" className={`size-3 shrink-0 rounded-sm ${detail.swatch}`} />
        <span>{label}</span>
        <span className="tabular-nums">{detail.count}</span>
        <span className="text-muted-foreground w-14 text-right tabular-nums">{detail.share}</span>
      </PopoverTrigger>
      <PartPopup>
        <PopoverHeader className="gap-1">
          <PopoverTitle className="flex items-center gap-1.5 font-semibold">
            <span aria-hidden="true" className={`size-2.5 shrink-0 rounded-sm ${detail.swatch}`} />
            {label}
          </PopoverTitle>
          <PopoverDescription>{textOf(detail.meaning, t)}</PopoverDescription>
        </PopoverHeader>
        <dl className="grid grid-cols-[1fr_auto] gap-x-3 gap-y-0.5 tabular-nums">
          <dt className="text-muted-foreground">{t("overview.donut.info.queries")}</dt>
          <dd className="text-right">{detail.count}</dd>
          <dt className="text-muted-foreground">{t("overview.donut.info.share")}</dt>
          <dd className="text-right">{detail.share}</dd>
        </dl>
        {detail.facts.map((fact) => (
          <p key={fact.key}>{t(fact.key, fact.values)}</p>
        ))}
        {rows && rows.length > 0 ? (
          <div className="flex flex-col gap-0.5">
            <p className="text-muted-foreground">{t("overview.donut.info.holds")}</p>
            <ul className="flex flex-col gap-0.5">
              {rows.map((row) => (
                <li key={textOf(row.label, t)} className="grid grid-cols-[1fr_auto] gap-x-3">
                  <span className="min-w-0 break-words">
                    {textOf(row.label, t)}
                    {row.info ? <span className="text-muted-foreground block">{textOf(row.info, t)}</span> : null}
                  </span>
                  <span className="text-right tabular-nums">{formatCount(row.count, i18n.language)}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </PartPopup>
    </Popover>
  )
}

// Where a popover does not fit under its row, it moves up only as far as it
// must to fit on the screen, over its row and the rows near it. The default of
// PopoverContent turns it to the top of the row, over the rows above and the
// ring. So the ring stays in view. `sticky` lets it move past the top of its
// row, so it is never cut at the bottom of the screen. The positioner of shadcn
// takes no such option, so the popup is drawn here, with the look of
// PopoverContent. A popover taller than the screen, such as the one of Written
// by this server on a short phone, scrolls inside, so no line is cut off.
const SHIFT = { side: "shift", align: "shift", fallbackAxisSide: "none" } as const

function PartPopup({ children }: { children: React.ReactNode }) {
  return (
    <PopoverPrimitive.Portal>
      <PopoverPrimitive.Positioner
        side="bottom"
        align="start"
        sideOffset={4}
        collisionAvoidance={SHIFT}
        sticky
        className="isolate z-50"
      >
        <PopoverPrimitive.Popup
          data-slot="popover-content"
          className="bg-popover text-popover-foreground ring-foreground/10 data-[side=bottom]:slide-in-from-top-2 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95 z-50 flex max-h-(--available-height) w-96 max-w-(--available-width) origin-(--transform-origin) flex-col gap-3 overflow-y-auto rounded-lg p-3 text-sm shadow-md ring-1 outline-hidden duration-100"
        >
          {children}
        </PopoverPrimitive.Popup>
      </PopoverPrimitive.Positioner>
    </PopoverPrimitive.Portal>
  )
}

// The tip of one part of the ring. It never hides the hole, and the pointer
// never lands on it. Both tips are drawn, and the container query shows one.
// In a narrow panel, the legend is under the ring, and the tip sits in the row
// of the ring, beside it. In a wide panel, the legend is beside the ring, and
// the `wide` tip sits under the ring, as wide as the ring, out of the flow.
function Tip({ detail, wide = false }: { detail: PartDetail; wide?: boolean }) {
  const { t } = useTranslation()
  return (
    <div
      aria-hidden="true"
      className={cn(
        "bg-popover text-popover-foreground pointer-events-none flex-col gap-1 rounded-md border p-2 text-sm shadow-md",
        wide
          ? "absolute top-full left-0 z-10 mt-2 hidden w-32 @min-[21rem]:flex"
          : "flex max-w-40 min-w-0 @min-[21rem]:hidden",
      )}
    >
      <p className="flex items-center gap-1.5 font-semibold">
        <span className={`size-2.5 shrink-0 rounded-sm ${detail.swatch}`} />
        {textOf(detail.label, t)}
      </p>
      <p className="flex justify-between gap-2 tabular-nums">
        <span>{detail.count}</span>
        <span className="text-muted-foreground">{detail.share}</span>
      </p>
      <p className="text-muted-foreground">{textOf(detail.meaning, t)}</p>
    </div>
  )
}
