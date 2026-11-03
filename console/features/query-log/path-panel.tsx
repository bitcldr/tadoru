import { RiCloseLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { type RefObject, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button, buttonVariants } from "@/components/ui/button"
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { useSession } from "@/contexts/session"
import { type DevicePolicy, devicesQuery } from "@/lib/api/devices"
import type { Query } from "@/lib/api/queries"
import { useNow } from "@/hooks/use-now"
import { cn } from "@/lib/utils"
import { formatAgo, formatDateTime } from "@/lib/format"
import { type LogFilters, type LogRange, logHref } from "@/lib/polling/log-filters"
import { markValues, type PathLine, type PathStop, pathOf, splitMarks, typeInfoKey } from "@/features/query-log/path"
import { HIDDEN_KEY, present, type ResultColor, resultOf, typeName } from "@/lib/query-rows"
import { ruleActionOf } from "@/features/query-log/rule-add"
import { pathHidden, pathView } from "@/features/query-log/path-view"
import { RuleButton } from "@/features/query-log/rule-button"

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
  // The time of the open, in epoch milliseconds, from the click or the key.
  openedAt: number
  range: LogRange
  // The sort of the page, which "Show queries of this device" keeps.
  sort: Pick<LogFilters, "sort" | "order">
  onClose: () => void
  // The row that opened the panel. Focus goes back to it when the panel
  // closes.
  opener: RefObject<HTMLElement | null>
}

// The path of one answer, in a sheet at the right of the table. On a phone,
// it takes the whole width. At the top, a list of labeled facts says what the
// query was. Under it, the stops follow each other from top to bottom: the
// device, its group and policy, the decision, and the answer. Each stop has a
// label. Escape closes the sheet. The name form of "Allow this name" shows
// alone: the sheet hides while the form is on screen, and comes back, as it
// was, when the form is gone.
export function PathPanel({ row, openedAt, range, sort, onClose, opener }: PathPanelProps) {
  const { t } = useTranslation()
  // The panel keeps the last row while it closes, so its text does not
  // go away during the animation.
  const [shown, setShown] = useState<Query | null>(row)
  if (row !== null && row !== shown) setShown(row)
  // True from the open of the name form until it has slid out.
  const [formShown, setFormShown] = useState(false)
  const hidden = pathHidden(pathView(row !== null, formShown))
  const devices = useDevices(row !== null)
  // The clock of "2 minutes ago". It runs only while the panel is open. Its
  // first tick comes a moment after the open, so until then the time of the
  // open stands in.
  const now = Math.max(useNow(row !== null), openedAt)

  return (
    <Sheet open={row !== null} onOpenChange={(open) => (open ? undefined : onClose())}>
      <SheetContent
        side="right"
        showCloseButton={false}
        finalFocus={opener}
        // The name form shows alone: the sheet stays in place, with its
        // scroll, but out of sight and out of the tab order, until the form
        // is gone.
        className={cn("overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-lg", hidden && "invisible")}
      >
        {shown === null ? null : (
          <PathBody
            row={shown}
            rowOpen={row !== null}
            range={range}
            sort={sort}
            devices={devices}
            now={now}
            onFormShown={setFormShown}
          />
        )}
        <SheetClose render={<Button variant="ghost" className="absolute top-3 right-3" size="icon-sm" />}>
          <RiCloseLine />
          <span className="sr-only">{t("queries.path.close")}</span>
        </SheetClose>
      </SheetContent>
    </Sheet>
  )
}

type PathBodyProps = {
  row: Query
  // False while the panel closes: the focus then goes to its opener.
  rowOpen: boolean
  range: LogRange
  sort: Pick<LogFilters, "sort" | "order">
  devices: DevicePolicy | null
  now: number
  onFormShown: (shown: boolean) => void
}

function PathBody({ row, rowOpen, range, sort, devices, now, onFormShown }: PathBodyProps) {
  const { t, i18n } = useTranslation()
  const path = pathOf(row, devices, i18n.language)
  const decisionColor = resultOf(row).color
  // Only a role that may write sees "Allow this name" or "Block this name"
  // (ADR-007).
  const session = useSession()
  const rule = ruleActionOf(row, session?.identity.role ?? null)
  return (
    <>
      <SheetHeader className="pr-12">
        <SheetTitle className="text-lg font-semibold">{t("queries.path.title")}</SheetTitle>
        <SheetDescription className="sr-only">
          {t("queries.path.description", {
            name: present(row.name) ? row.name : t(HIDDEN_KEY),
            type: typeName(row.qtype),
          })}
        </SheetDescription>
      </SheetHeader>
      <Facts row={row} now={now} />
      <ol className="mx-4 flex flex-col border-t pt-5">
        <Stop label={t("queries.path.stop.device")} stop={path.device} />
        <Stop label={t("queries.path.stop.group")} stop={path.group} />
        <Stop
          label={t("queries.path.stop.decision")}
          stop={path.decision}
          marker={decisionColor === null ? undefined : STOP_CLASS[decisionColor]}
        />
        <Stop label={t("queries.path.stop.answer")} stop={path.answer} last />
      </ol>
      {present(row.client) || rule !== null ? (
        <div className="flex flex-wrap gap-2 px-4 pb-4">
          {rule === null ? null : (
            <RuleButton key={`${rule.list} ${rule.name}`} action={rule} rowOpen={rowOpen} onShown={onFormShown} />
          )}
          {present(row.client) ? (
            <NavLink
              {...logHref({ ...sort, range, device: row.client })}
              resetScroll={false}
              className={buttonVariants({ variant: "outline" })}
            >
              {t("queries.path.byDevice")}
            </NavLink>
          ) : null}
        </div>
      ) : null}
    </>
  )
}

// What the query was: its name, its record type, its time and its result.
// Each value has its label, and a short word has a plain description beside
// it.
function Facts({ row, now }: { row: Query; now: number }) {
  const { t, i18n } = useTranslation()
  const result = resultOf(row)
  const typeInfo = typeInfoKey(row.qtype)
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 px-4 text-sm">
      <dt className="text-muted-foreground">{t("queries.name")}</dt>
      <dd className="wrap-anywhere">
        {present(row.name) ? <span className="font-mono">{row.name}</span> : t(HIDDEN_KEY)}
      </dd>
      <dt className="text-muted-foreground">{t("queries.type")}</dt>
      <dd className="flex flex-wrap gap-x-2">
        <span className="font-mono">{typeName(row.qtype)}</span>
        {typeInfo === null ? null : <span className="text-muted-foreground">{t(typeInfo)}</span>}
      </dd>
      <dt className="text-muted-foreground">{t("queries.time")}</dt>
      <dd className="flex flex-wrap gap-x-2 tabular-nums">
        <time dateTime={new Date(row.at).toISOString()}>{formatDateTime(row.at)}</time>
        <span className="text-muted-foreground">{formatAgo(row.at, now, i18n.language)}</span>
      </dd>
      <dt className="text-muted-foreground">{t("queries.resultLabel")}</dt>
      <dd className="flex items-center gap-2">
        <span
          aria-hidden="true"
          className={`size-2.5 shrink-0 rounded-full border-2 ${result.color === null ? "border-foreground" : STOP_CLASS[result.color]}`}
        />
        {t(result.key, result.values)}
      </dd>
    </dl>
  )
}

type StopProps = { label: string; stop: PathStop; marker?: string; last?: boolean }

// One stop: a dot on the line, its label, its text, and the lines under it.
// The line runs down the left side of the sheet.
function Stop({ label, stop, marker, last = false }: StopProps) {
  return (
    <li className="flex min-w-0 gap-3">
      <div aria-hidden="true" className="flex flex-col items-center pt-1">
        <span className={`size-3.5 shrink-0 rounded-full border-2 ${marker ?? "border-foreground bg-background"}`} />
        {last ? null : <span className="bg-border w-0.5 flex-1" />}
      </div>
      <div className="flex min-w-0 flex-col gap-1 pb-6">
        <p className="text-muted-foreground text-sm">{label}</p>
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
// rule blocked: the query of devicesQuery, which each open of the panel reads.
// While it reads, and after a failed read, the path names no group it cannot
// know, or keeps the devices of the read before.
function useDevices(wanted: boolean): DevicePolicy | null {
  return useQuery({ ...devicesQuery(), enabled: wanted }).data ?? null
}
