import { RiArrowUpSLine, RiCloseLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { type RefObject, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Stop } from "@/components/path/stops"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { useSession } from "@/contexts/session"
import { type DevicePolicy, devicesQuery } from "@/lib/api/devices"
import type { Query } from "@/lib/api/queries"
import { useKept } from "@/hooks/use-kept"
import { useNow } from "@/hooks/use-now"
import { nameDeviceHref, searchHref } from "@/lib/navigation"
import { cn } from "@/lib/utils"
import { formatAgo, formatDateTime } from "@/lib/format"
import { type LogFilters, type LogRange, logHref } from "@/lib/polling/log-filters"
import { pathOf } from "@/features/query-log/path"
import { typeInfoKey } from "@/lib/path-line"
import { HIDDEN_KEY, present, type ResultColor, resultInfoKey, resultOf, typeName } from "@/lib/query-rows"
import { ruleActionOf } from "@/features/query-log/rule-add"
import { pathHidden, pathView } from "@/features/query-log/path-view"
import { RuleForm, type RuleFormHandle } from "@/features/query-log/rule-form"
import { nameTargetOf, searchTargetOf } from "@/features/query-log/search-link"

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
  // The button of the row that opened the panel. Focus goes back to it when
  // the panel closes.
  opener: RefObject<HTMLElement | null>
}

// The path of one answer, in a sheet at the right of the table. On a phone,
// it takes the whole width. At the top, a list of labeled facts says what the
// query was. Under it, the stops follow each other from top to bottom: the
// device, its group and policy, the decision, each server asked, and the
// answer. Each stop has a label. Escape closes the sheet. The name form of "Allow this name" shows
// alone: the sheet hides while the form is on screen, and comes back, as it
// was, when the form is gone.
export function PathPanel({ row, openedAt, range, sort, onClose, opener }: PathPanelProps) {
  const { t } = useTranslation()
  // The panel keeps the last row while it closes, so its text does not
  // go away during the animation.
  const shown = useKept(row)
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
        {/* Each server that forwarding or recursion asked, in the order of the exchanges. Two steps
            can be alike, so the place is the key. */}
        {path.servers.map((server, index) => (
          <Stop key={index} label={t("queries.path.stop.server")} stop={server} />
        ))}
        <Stop label={t("queries.path.stop.answer")} stop={path.answer} last />
      </ol>
      <PathActions row={row} rowOpen={rowOpen} log={{ ...sort, range }} devices={devices} onFormShown={onFormShown} />
    </>
  )
}

type PathActionsProps = Pick<PathBodyProps, "row" | "rowOpen" | "devices" | "onFormShown"> & {
  // The range and the sort of the page, which "Show queries of this device" keeps.
  log: Pick<LogFilters, "range" | "sort" | "order">
}

// The menu "Actions" in a bar that stays at the bottom of the panel, as the buttons of a form do: what the user can do with the name, and then with the device.
// Only a role that may write gets the rule of the name and "Name this device". A name or an address
// that privacy hides gives no item, and a row with no item has no menu.
function PathActions({ row, rowOpen, log, devices, onFormShown }: PathActionsProps) {
  const { t } = useTranslation()
  const role = useSession()?.identity.role ?? null
  const trigger = useRef<HTMLButtonElement>(null)
  const form = useRef<RuleFormHandle>(null)
  const rule = ruleActionOf(row, role)
  const search = searchTargetOf(row, devices)
  const unnamed = nameTargetOf(row, devices, role)
  const { client } = row
  if (rule === null && search === null && !present(client)) return null
  return (
    <div className="bg-popover sticky bottom-0 mt-auto flex justify-end border-t p-4 pb-[max(1rem,env(safe-area-inset-bottom))]">
      <DropdownMenu>
        <DropdownMenuTrigger ref={trigger} render={<Button variant="outline" />}>
          {t("queries.path.actions")}
          <RiArrowUpSLine aria-hidden="true" data-icon="inline-end" />
        </DropdownMenuTrigger>
        <DropdownMenuContent side="top" align="end" className="w-auto">
          {rule === null ? null : (
            <DropdownMenuItem onClick={() => form.current?.open()}>{t(`queries.rule.${rule.list}`)}</DropdownMenuItem>
          )}
          {search === null ? null : (
            <DropdownMenuItem render={<NavLink {...searchHref(search)} />}>
              {t("queries.path.searchLists")}
            </DropdownMenuItem>
          )}
          {(rule !== null || search !== null) && present(client) ? <DropdownMenuSeparator /> : null}
          {unnamed === null ? null : (
            <DropdownMenuItem render={<NavLink {...nameDeviceHref(unnamed)} />}>
              {t("queries.path.nameDevice")}
            </DropdownMenuItem>
          )}
          {present(client) ? (
            <DropdownMenuItem render={<NavLink {...logHref({ ...log, device: client })} resetScroll={false} />}>
              {t("queries.path.byDevice")}
            </DropdownMenuItem>
          ) : null}
        </DropdownMenuContent>
      </DropdownMenu>
      {rule === null ? null : (
        <RuleForm
          key={`${rule.list} ${rule.name}`}
          ref={form}
          trigger={trigger}
          action={rule}
          rowOpen={rowOpen}
          onShown={onFormShown}
        />
      )}
    </div>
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
      {/* What the result means, in plain words. A phone has no column names, so this
          is where it reads what its result means. */}
      <dd className="text-muted-foreground col-start-2">{t(resultInfoKey(result))}</dd>
    </dl>
  )
}

// The devices of GET /api/clients, which name the group of a query that no
// rule blocked: the query of devicesQuery, which each open of the panel reads.
// While it reads, and after a failed read, the path names no group it cannot
// know, or keeps the devices of the read before.
function useDevices(wanted: boolean): DevicePolicy | null {
  return useQuery({ ...devicesQuery(), enabled: wanted }).data ?? null
}
