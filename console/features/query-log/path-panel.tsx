"use client"

import { RiCloseLine } from "@remixicon/react"
import { type RefObject, useEffect, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button, buttonVariants } from "@/components/ui/button"
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { type DevicePolicy, readDevices } from "@/lib/api/devices"
import type { Query } from "@/lib/api/queries"
import { formatDateTime } from "@/lib/format"
import { type LogRange, logHref } from "@/lib/polling/log-filters"
import { markValues, type PathLine, type PathStop, pathOf, splitMarks } from "@/features/query-log/path"
import { HIDDEN_KEY, present, type ResultColor, resultOf, typeName } from "@/lib/query-rows"

// The color of the stop of the decision. A state color marks its state, and
// the word of the stop names it too.
const STOP_CLASS: Readonly<Record<NonNullable<ResultColor>, string>> = {
  crimson: "border-crimson bg-crimson",
  ochre: "border-ochre bg-ochre",
  pine: "border-pine bg-pine",
}

type PathPanelProps = {
  // The row of the open panel, or null when the panel is closed.
  row: Query | null
  range: LogRange
  onClose: () => void
  // The row that opened the panel. Focus goes back to it when the panel
  // closes.
  opener: RefObject<HTMLElement | null>
}

// The path of one answer, at the side of the table. On a phone, it takes the
// whole screen. The stops follow each other on one line: the device, its
// group and policy, the decision, and the answer. Escape closes the panel.
export function PathPanel({ row, range, onClose, opener }: PathPanelProps) {
  const { t } = useTranslation()
  // The panel keeps the last row while it closes, so its text does not
  // go away during the animation.
  const [shown, setShown] = useState<Query | null>(row)
  if (row !== null && row !== shown) setShown(row)
  const devices = useDevices(row !== null)

  return (
    <Sheet open={row !== null} onOpenChange={(open) => (open ? undefined : onClose())}>
      <SheetContent
        side="right"
        showCloseButton={false}
        finalFocus={opener}
        className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-none data-[side=right]:md:w-3/4 data-[side=right]:md:max-w-2xl"
      >
        {shown === null ? null : <PathBody row={shown} range={range} devices={devices} />}
        <SheetClose render={<Button variant="ghost" className="absolute top-3 right-3" size="icon-sm" />}>
          <RiCloseLine />
          <span className="sr-only">{t("queries.path.close")}</span>
        </SheetClose>
      </SheetContent>
    </Sheet>
  )
}

function PathBody({ row, range, devices }: { row: Query; range: LogRange; devices: DevicePolicy | null }) {
  const { t, i18n } = useTranslation()
  const path = pathOf(row, devices, i18n.language)
  const decisionColor = resultOf(row).color
  const name = row.name
  return (
    <>
      <SheetHeader className="pr-12">
        <SheetTitle className="text-lg font-semibold">{t("queries.path.title")}</SheetTitle>
        <SheetDescription className="flex flex-wrap gap-x-3 gap-y-1 wrap-anywhere">
          {present(name) ? <span className="text-foreground font-mono">{name}</span> : <span>{t(HIDDEN_KEY)}</span>}
          <span className="font-mono">{typeName(row.qtype)}</span>
          <span className="tabular-nums">{formatDateTime(row.at)}</span>
        </SheetDescription>
      </SheetHeader>
      <ol className="flex flex-col px-4 md:flex-row">
        <Stop stop={path.device} />
        <Stop stop={path.group} />
        <Stop stop={path.decision} marker={decisionColor === null ? undefined : STOP_CLASS[decisionColor]} />
        <Stop stop={path.answer} last />
      </ol>
      {present(row.client) ? (
        <div className="px-4 pb-4">
          <NavLink
            {...logHref({ range, device: row.client })}
            resetScroll={false}
            className={buttonVariants({ variant: "outline" })}
          >
            {t("queries.path.byDevice")}
          </NavLink>
        </div>
      ) : null}
    </>
  )
}

// One stop: a dot on the line, its text, and the lines under it. On a wide
// screen the line runs from left to right. On a phone it runs down.
function Stop({ stop, marker, last = false }: { stop: PathStop; marker?: string; last?: boolean }) {
  return (
    <li className="flex min-w-0 gap-3 md:flex-1 md:flex-col md:gap-2">
      <div aria-hidden="true" className="flex flex-col items-center md:flex-row">
        <span className={`size-3.5 shrink-0 rounded-full border-2 ${marker ?? "border-foreground bg-background"}`} />
        {last ? null : <span className="bg-foreground w-0.5 flex-1 md:h-0.5 md:w-auto" />}
      </div>
      <div className="flex min-w-0 flex-col gap-1 pb-6 md:pr-4 md:pb-0">
        <p className="font-medium wrap-anywhere">
          <Line line={stop} />
        </p>
        {stop.details.length === 0 ? null : (
          <ul className="text-muted-foreground flex flex-col gap-1 text-sm">
            {stop.details.map((line, index) => (
              // Two extended errors can share a key, so the place is the key.
              <li key={index} className="wrap-anywhere">
                <Line line={line} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </li>
  )
}

// The text of a line, with names and addresses in the mono face.
function Line({ line }: { line: PathLine }) {
  const { t } = useTranslation()
  const parts = splitMarks(t(line.key, markValues(line)), line.values)
  return parts.map((part, index) =>
    part.mono ? (
      <span key={index} className="font-mono">
        {part.text}
      </span>
    ) : (
      part.text
    ),
  )
}

// The devices of GET /api/clients, which name the group of a query that no
// rule blocked. The first open of the panel reads them. A failed read gives
// null, and the path then leaves out the group it cannot know. The next open
// of the panel reads them again, until a read works.
function useDevices(wanted: boolean): DevicePolicy | null {
  const [devices, setDevices] = useState<DevicePolicy | null>(null)
  // The count of reads asked for. Each open of the panel without the devices
  // asks for one more.
  const [attempt, setAttempt] = useState(0)
  const [wasWanted, setWasWanted] = useState(false)
  if (wanted !== wasWanted) {
    setWasWanted(wanted)
    if (wanted && devices === null) setAttempt(attempt + 1)
  }
  useEffect(() => {
    if (attempt === 0) return
    const controller = new AbortController()
    void readDevices(controller.signal).then((result) => {
      if (controller.signal.aborted) return
      setDevices(result.ok ? result.data : null)
    })
    return () => controller.abort()
  }, [attempt])
  return devices
}
