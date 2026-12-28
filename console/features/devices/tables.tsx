import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, type ReactNode, type RefCallback, useContext, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"
import { PhoneLabel } from "@/components/tables/phone-label"
import type { groupDevicesHref } from "@/features/devices/tabs"
import { type DeviceRow, type GroupRow, groupRowId, type ListsCell } from "@/features/devices/view"
import { problemText } from "@/lib/feedback/problem-message"
import { formatCount } from "@/lib/format"
import type { Mark } from "@/lib/drafts/lists-draft"
import { logHref } from "@/lib/polling/log-filters"

const features = tableFeatures({})
const deviceHelper = createColumnHelper<typeof features, DeviceRow>()
const groupHelper = createColumnHelper<typeof features, GroupRow>()

// The class of the mark at the left edge of a changed row. A
// refusal of the server takes the error mark.
const MARK_CLASS: Readonly<Record<Mark, string>> = {
  new: "border-l-primary",
  changed: "border-l-primary",
  moved: "border-l-primary",
  removed: "border-l-muted-foreground",
}

function markClass(mark: Mark | null, refused: boolean): string {
  if (refused) return "border-l-crimson"
  return mark ? MARK_CLASS[mark] : "border-l-transparent"
}

// The name of an entry, struck out where the draft removed it, and the word
// of its mark after it. `onOpen` opens the form of the entry.
function MarkedName({ name, mark, onOpen }: { name: string; mark: Mark | null; onOpen?: () => void }) {
  const { t } = useTranslation()
  return (
    <span className="flex flex-wrap items-baseline gap-x-2">
      {onOpen ? (
        <OpenRow label={t("devices.open", { name })} onClick={onOpen} className="font-mono break-all">
          {name}
        </OpenRow>
      ) : (
        <span className={`font-mono break-all ${mark === "removed" ? "text-muted-foreground line-through" : ""}`}>
          {name}
        </span>
      )}
      {mark ? <span className="text-muted-foreground text-xs">{t(`devices.mark.${mark}`)}</span> : null}
    </span>
  )
}

type DeviceTableProps = {
  rows: DeviceRow[]
  actions?: (row: DeviceRow) => ReactNode
  // Opens the form of a device, for an operator and an admin. A removed device has none.
  onOpen?: (row: Named) => void
  // The ref of the element of each row, by the id of the row (useFocusTarget).
  rowRef?: (id: string) => RefCallback<HTMLElement>
}

// The actions of the rows of the devices table. The page makes a new function at each render, so
// the cells read it here, and the columns stay the same. Each cell then stays mounted, with an open
// menu and the menu button that opened a form.
const DeviceParts = createContext<Pick<DeviceTableProps, "actions" | "onOpen">>({})

function ActionsCell({ device }: { device: DeviceRow }) {
  return useContext(DeviceParts).actions?.(device) ?? null
}

function DeviceName({ device }: { device: Named }) {
  const { onOpen } = useContext(DeviceParts)
  const opens = onOpen !== undefined && device.mark !== "removed"
  return <MarkedName name={device.name} mark={device.mark} onOpen={opens ? () => onOpen(device) : undefined} />
}

// The devices of one page of the table, in the order of the file, and
// "Every other device" last on the last page (search.ts). A wide screen shows the values that pick a device in a third
// column. On a phone, the two short columns keep their shape, and the values
// take a line of their own under the row, after the words "Picked by". A
// changed row has a mark at its left edge, and the row that a refusal names
// shows the words of the server under it. `actions` gives the menu or the
// "Undo" of a device. An account that can change the devices has the changes, and
// one that can see the lists can search them for it, Every other device too.
export function DeviceTable({ rows, actions, onOpen, rowRef }: DeviceTableProps) {
  const { t } = useTranslation()
  const hasActions = actions !== undefined
  const columns = useMemo(
    () =>
      deviceHelper.columns([
        deviceHelper.display({
          id: "device",
          header: t("devices.device"),
          cell: ({ row }) => {
            const device = row.original
            return device.kind === "named" ? (
              <DeviceName device={device} />
            ) : (
              <span className="text-muted-foreground">{t("devices.everyOther")}</span>
            )
          },
        }),
        deviceHelper.accessor("group", {
          id: "group",
          header: t("devices.group"),
          cell: ({ row }) => <span className="font-mono break-all">{row.original.group}</span>,
        }),
        deviceHelper.display({
          id: "pickedBy",
          header: t("devices.pickedBy"),
          cell: ({ row }) => <Selectors device={row.original} />,
        }),
        ...(hasActions
          ? [
              deviceHelper.display({
                id: "actions",
                header: "",
                cell: ({ row }) => <ActionsCell device={row.original} />,
              }),
            ]
          : []),
      ]),
    [t, hasActions],
  )
  // The key of the draft names the row, so a row keeps its place in React
  // when a device above it goes.
  const table = useTable({
    features,
    columns,
    data: rows,
    getRowId: (device) => (device.kind === "named" ? device.key : "every-other"),
  })
  return (
    <DeviceParts value={{ actions, onOpen }}>
      <DataTable
        table={table}
        label={t("devices.title")}
        phone="keep"
        columns={DEVICE_CLASS}
        opens={(row) => onOpen !== undefined && row.original.kind === "named" && row.original.mark !== "removed"}
        group={(row) => {
          const device = row.original
          const picked = device.kind === "named" && pickedCount(device) > 0
          const refused = device.kind === "named" ? device.refused : null
          const mark = device.kind === "named" ? device.mark : null
          return {
            ref: rowRef?.(row.id),
            className: `border-l-2 ${markClass(mark, refused !== null)}`,
            // On a phone, the line "Picked by" follows the cells closely.
            cellClass: picked ? (id) => (id === "actions" ? undefined : "max-md:pb-1") : undefined,
            after: (
              <>
                {picked ? (
                  <tr className="md:hidden">
                    <td colSpan={columns.length} className="px-3 pb-2.5">
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5">
                        <span className="text-muted-foreground">{t("devices.pickedBy")}</span>
                        <Selectors device={device} />
                      </div>
                    </td>
                  </tr>
                ) : null}
                {refused ? (
                  <tr>
                    <td colSpan={columns.length} className="px-3 pb-2.5">
                      <p className="text-crimson text-sm break-words">{problemText(refused, t)}</p>
                    </td>
                  </tr>
                ) : null}
              </>
            ),
          }
        }}
      />
    </DeviceParts>
  )
}

// The class of the header and of the cells of each column of the devices
// table. The column "Picked by" shows only on a wide screen.
const DEVICE_CLASS: Readonly<Record<string, ColumnClass>> = {
  device: { head: "md:w-1/4 max-md:w-1/2", cell: "md:w-1/4 max-md:w-1/2" },
  group: { head: "md:w-1/6", cell: "md:w-1/6" },
  pickedBy: { head: "max-md:hidden", cell: "max-md:hidden" },
  actions: { head: "w-0 text-right whitespace-nowrap", cell: "w-0 px-2 py-1.5 text-right whitespace-nowrap" },
}

type Named = Extract<DeviceRow, { kind: "named" }>

function pickedCount(device: Named): number {
  return device.addresses.length + device.subnets.length + device.arrivedOn.length
}

// The addresses and the subnets of a device in the order of the entry, then
// its listening addresses after the words "Arrived on". An address that the
// server uses for the device opens its queries on the query log. A subnet
// and a listening address are no link, because the query log filters by one
// address.
function Selectors({ device }: { device: DeviceRow }) {
  const { t } = useTranslation()
  if (device.kind !== "named") return null
  return (
    <div className="flex flex-wrap gap-x-3 gap-y-0.5">
      {device.addresses.map((address, index) =>
        address.link === null ? (
          <span key={`a${index}`} className="font-mono break-all">
            {address.value}
          </span>
        ) : (
          <NavLink
            key={`a${index}`}
            {...logHref({ range: "1h", device: address.link })}
            aria-label={t("devices.queriesOf", { address: address.value })}
            className="focus-visible:outline-ring rounded-sm font-mono break-all underline underline-offset-4 focus-visible:outline-2"
          >
            {address.value}
          </NavLink>
        ),
      )}
      {device.subnets.map((subnet, index) => (
        <span key={`s${index}`} className="font-mono break-all">
          {subnet}
        </span>
      ))}
      {device.arrivedOn.length > 0 ? (
        <span className="flex flex-wrap gap-x-3 gap-y-0.5">
          <span className="text-muted-foreground">{t("devices.arrivedOn")}</span>
          {device.arrivedOn.map((address, index) => (
            <span key={`l${index}`} className="font-mono break-all">
              {address}
            </span>
          ))}
        </span>
      ) : null}
    </div>
  )
}

type GroupColumn = "name" | "devices" | "blocking" | "lists" | "rules" | "answer" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes, the name takes the first line, and the other parts follow it,
// each with its own label.
const COLUMN_CLASS: Readonly<Record<GroupColumn, ColumnClass>> = {
  name: { head: "", cell: "min-w-0 max-md:basis-full md:min-w-40" },
  devices: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:text-left" },
  blocking: { head: "", cell: "whitespace-nowrap" },
  lists: { head: "", cell: "min-w-0 max-md:basis-full" },
  rules: { head: "", cell: "whitespace-nowrap tabular-nums" },
  answer: { head: "", cell: "min-w-0" },
  // On a phone, the menu or "Undo" sits at the top right of the row.
  actions: {
    head: "",
    cell: "w-0 px-2 py-1.5 text-right whitespace-nowrap max-md:absolute max-md:top-1.5 max-md:right-2 max-md:w-auto",
  },
}

type GroupTableProps = {
  rows: GroupRow[]
  actions?: (row: GroupRow) => ReactNode
  // Opens the form of a group, for an operator and an admin. A removed group has none.
  onOpen?: (row: GroupRow) => void
  // The link of the count of devices of a group, and what the page does as
  // the user follows it.
  devicesLink: (group: string) => ReturnType<typeof groupDevicesHref>
  onDevicesLink: (group: string) => void
  // The ref of the element of each row, by the id of the row (useFocusTarget).
  rowRef?: (id: string) => RefCallback<HTMLElement>
}

// What the cells of the groups table take from the page: the actions of a row, and the link of
// the count of devices of a group. The page makes new functions at each render, so the cells read
// them here, and the columns stay the same. Each cell then stays mounted, with an open menu.
type GroupParts = Pick<GroupTableProps, "actions" | "onOpen" | "devicesLink" | "onDevicesLink">
const GroupPartsOf = createContext<GroupParts | null>(null)

function useGroupParts(): GroupParts {
  const parts = useContext(GroupPartsOf)
  if (parts === null) throw new Error("A cell of the groups table needs its GroupTable.")
  return parts
}

function GroupName({ group }: { group: GroupRow }) {
  const { onOpen } = useGroupParts()
  const opens = onOpen !== undefined && group.mark !== "removed"
  return <MarkedName name={group.name} mark={group.mark} onOpen={opens ? () => onOpen(group) : undefined} />
}

function GroupActionsCell({ group }: { group: GroupRow }) {
  const { actions } = useGroupParts()
  return actions ? actions(group) : null
}

// This many names of lists fit in the cell. More of them show as a count.
const NAMED_LISTS = 2

// The lists of a group: one or two by their names, and more as a count, whose popup has the names.
function ListsText({ lists }: { lists: ListsCell }) {
  const { t } = useTranslation()
  const { label, ids } = lists
  if (ids.length === 0) return label ? t(label.key, label.values) : null
  if (label === null && ids.length <= NAMED_LISTS) return <span className="font-mono break-all">{ids.join(", ")}</span>
  return (
    <CodeTip info={ids.join(", ")}>
      {t(label === null ? "devices.listsCount" : "devices.allListsCount", { count: ids.length })}
    </CodeTip>
  )
}

// The count of devices of a group. A count above 0 opens the tab "Devices" with the devices of
// the group alone.
function GroupDevicesCell({ group }: { group: GroupRow }) {
  const { t, i18n } = useTranslation()
  const { devicesLink, onDevicesLink } = useGroupParts()
  const { name, devices } = group
  return (
    <>
      <PhoneLabel text={t("devices.groups.devices")} />
      {devices === 0 ? (
        formatCount(devices, i18n.language)
      ) : (
        <NavLink
          {...devicesLink(name)}
          resetScroll={false}
          onClick={() => onDevicesLink(name)}
          aria-label={t("devices.groups.devicesOf", { count: devices, name })}
          className="focus-visible:outline-ring rounded-sm underline underline-offset-4 focus-visible:outline-2"
        >
          {formatCount(devices, i18n.language)}
        </NavLink>
      )}
    </>
  )
}

// Each group and its policy, in the order of the server, `default` first.
// The "Also" line under a row names the extra parts that the group sets.
// On a phone, the header goes and each row stacks its parts. A changed row
// has a mark at its left edge, and the row that a refusal names shows the
// words of the server under it. `actions` gives the menu or the "Undo" of a
// group, for an operator and an admin only.
export function GroupTable({ rows, actions, onOpen, devicesLink, onDevicesLink, rowRef }: GroupTableProps) {
  // The words follow the language through t, and the counts read it in their cell.
  const { t } = useTranslation()
  const hasActions = actions !== undefined
  const columns = useMemo(
    () =>
      groupHelper.columns([
        groupHelper.accessor("name", {
          id: "name" satisfies GroupColumn,
          header: t("devices.group"),
          cell: ({ row }) => (
            <div className={hasActions ? "max-md:pr-20" : undefined}>
              <GroupName group={row.original} />
            </div>
          ),
        }),
        groupHelper.display({
          id: "devices" satisfies GroupColumn,
          header: t("devices.groups.devices"),
          cell: ({ row }) => <GroupDevicesCell group={row.original} />,
        }),
        groupHelper.display({
          id: "blocking" satisfies GroupColumn,
          header: t("devices.groups.blocking"),
          cell: ({ row }) => {
            const blocking = row.original.blocking
            return (
              <>
                <PhoneLabel text={t("devices.groups.blocking")} />
                <span className={blocking.color === "ochre" ? "text-ochre" : undefined}>
                  {t(blocking.key, blocking.values)}
                </span>
              </>
            )
          },
        }),
        groupHelper.display({
          id: "lists" satisfies GroupColumn,
          header: t("devices.groups.lists"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("devices.groups.lists")} />
              <ListsText lists={row.original.lists} />
            </>
          ),
        }),
        groupHelper.display({
          id: "rules" satisfies GroupColumn,
          header: t("devices.groups.rules"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("devices.groups.rules")} />
              {t(row.original.rules.key, row.original.rules.values)}
            </>
          ),
        }),
        groupHelper.display({
          id: "answer" satisfies GroupColumn,
          header: t("devices.groups.answer"),
          cell: ({ row }) => {
            const { mode, addresses } = row.original.answer
            return (
              <div className="flex flex-col">
                <span className="whitespace-nowrap">
                  <PhoneLabel text={t("devices.groups.answer")} />
                  {t(mode.key, mode.values)}
                </span>
                {addresses.map((address) => (
                  <span key={address} className="font-mono text-xs break-all">
                    {address}
                  </span>
                ))}
              </div>
            )
          },
        }),
        ...(hasActions
          ? [
              groupHelper.display({
                id: "actions" satisfies GroupColumn,
                header: "",
                cell: ({ row }) => <GroupActionsCell group={row.original} />,
              }),
            ]
          : []),
      ]),
    [t, hasActions],
  )
  // The key of the draft names the row. The group default keeps one id, also
  // when the file starts to hold it.
  const table = useTable({ features, columns, data: rows, getRowId: groupRowId })
  return (
    <GroupPartsOf value={{ actions, onOpen, devicesLink, onDevicesLink }}>
      <DataTable
        table={table}
        label={t("devices.groupsTable")}
        phone="stack"
        columns={COLUMN_CLASS}
        opens={(row) => onOpen !== undefined && row.original.mark !== "removed"}
        rowClass="max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1"
        group={(row) => {
          const { also, refused, mark } = row.original
          return {
            ref: rowRef?.(row.id),
            className: `max-md:relative border-l-2 ${markClass(mark, refused !== null)}`,
            under:
              also.length > 0 || refused !== null ? (
                <>
                  {refused ? <p className="text-crimson text-sm break-words">{problemText(refused, t)}</p> : null}
                  {also.length > 0 ? (
                    <p className="text-muted-foreground">
                      <span className="mr-1.5">{t("devices.also")}</span>
                      {also.map((part) => t(part.key, part.values)).join(" ")}
                    </p>
                  ) : null}
                </>
              ) : null,
          }
        }}
      />
    </GroupPartsOf>
  )
}
