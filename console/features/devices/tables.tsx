"use client"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { type DeviceRow, type GroupRow } from "@/features/devices/view"
import { formatCount } from "@/lib/format"

const features = tableFeatures({})
const deviceHelper = createColumnHelper<typeof features, DeviceRow>()
const groupHelper = createColumnHelper<typeof features, GroupRow>()

// The devices that clients.toml names, in the order of the server, and
// "Every other device" last. The table has two short columns, so it keeps
// its shape on a phone.
export function DeviceTable({ rows }: { rows: DeviceRow[] }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      deviceHelper.columns([
        deviceHelper.display({
          id: "device",
          header: t("devices.device"),
          cell: ({ row }) => {
            const device = row.original
            return device.kind === "named" ? (
              <span className="font-mono break-all">{device.name}</span>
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
      ]),
    [t],
  )
  const table = useTable({ features, columns, data: rows })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm" aria-label={t("devices.title")}>
        <thead className="text-muted-foreground text-left">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th key={header.id} scope="col" className="w-1/2 px-3 font-medium whitespace-nowrap">
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id} className="border-b align-top last:border-b-0">
              {row.getAllCells().map((cell) => (
                <td key={cell.id} className="px-3 py-2.5">
                  <table.FlexRender cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

type GroupColumn = "name" | "devices" | "blocking" | "lists" | "rules" | "answer"

// The class of the header and of the cells of each column. On a phone, the
// header goes, the name takes the first line, and the other parts follow it,
// each with its own label.
const COLUMN_CLASS: Readonly<Record<GroupColumn, { head: string; cell: string }>> = {
  name: { head: "", cell: "min-w-0 max-md:basis-full" },
  devices: { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums max-md:text-left" },
  blocking: { head: "", cell: "whitespace-nowrap" },
  lists: { head: "", cell: "min-w-0 max-md:basis-full" },
  rules: { head: "", cell: "whitespace-nowrap tabular-nums" },
  answer: { head: "", cell: "min-w-0" },
}

// The label of a cell on a phone, where the header row is gone.
function PhoneLabel({ text }: { text: string }) {
  return <span className="text-muted-foreground mr-1.5 md:hidden">{text}</span>
}

// Each group and its policy, in the order of the server, `default` first.
// The "Also" line under a row names the extra parts that the group sets.
// On a phone, the header goes and each row stacks its parts.
export function GroupTable({ rows }: { rows: GroupRow[] }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const columns = useMemo(
    () =>
      groupHelper.columns([
        groupHelper.accessor("name", {
          id: "name" satisfies GroupColumn,
          header: t("devices.group"),
          cell: ({ row }) => <span className="font-mono font-medium break-all">{row.original.name}</span>,
        }),
        groupHelper.display({
          id: "devices" satisfies GroupColumn,
          header: t("devices.groups.devices"),
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("devices.groups.devices")} />
              {formatCount(row.original.devices, lang)}
            </>
          ),
        }),
        groupHelper.display({
          id: "blocking" satisfies GroupColumn,
          header: t("devices.groups.blocking"),
          cell: ({ row }) => {
            const blocking = row.original.blocking
            return (
              <>
                <PhoneLabel text={t("devices.groups.blocking")} />
                <span className={blocking.color === "ochre" ? "text-ochre font-medium" : undefined}>
                  {t(blocking.key, blocking.values)}
                </span>
              </>
            )
          },
        }),
        groupHelper.display({
          id: "lists" satisfies GroupColumn,
          header: t("devices.groups.lists"),
          cell: ({ row }) => {
            const { label, ids } = row.original.lists
            return (
              <div className="flex flex-col">
                <span>
                  <PhoneLabel text={t("devices.groups.lists")} />
                  {label ? t(label.key, label.values) : <span className="font-mono break-all">{ids.join(", ")}</span>}
                </span>
                {label && ids.length > 0 ? (
                  <span className="text-muted-foreground font-mono text-xs break-all">{ids.join(", ")}</span>
                ) : null}
              </div>
            )
          },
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
      ]),
    [t, lang],
  )
  // The server names each group once, so the name names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (group) => group.name })
  const span = columns.length
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("devices.groupsTable")}>
        <thead className="text-muted-foreground text-left max-md:hidden">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th
                  key={header.id}
                  scope="col"
                  className={`px-3 font-medium whitespace-nowrap ${COLUMN_CLASS[header.column.id as GroupColumn].head}`}
                >
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        {table.getRowModel().rows.map((row) => {
          const also = row.original.also
          const under = also.length > 0
          return (
            <tbody key={row.id} className="border-b last:border-b-0 max-md:block">
              <tr
                className={`align-top max-md:flex max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1 max-md:px-3 max-md:pt-2.5 ${under ? "" : "max-md:pb-2.5"}`}
              >
                {row.getAllCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={`px-3 pt-2.5 max-md:block max-md:p-0 ${under ? "" : "pb-2.5"} ${COLUMN_CLASS[cell.column.id as GroupColumn].cell}`}
                  >
                    <table.FlexRender cell={cell} />
                  </td>
                ))}
              </tr>
              {under ? (
                <tr className="max-md:block">
                  <td colSpan={span} className="text-muted-foreground px-3 pt-1 pb-2.5 max-md:block">
                    <span className="mr-1.5">{t("devices.also")}</span>
                    {also.map((part) => t(part.key, part.values)).join(" ")}
                  </td>
                </tr>
              ) : null}
            </tbody>
          )
        })}
      </table>
    </div>
  )
}
