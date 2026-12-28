import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import type { UseQueryResult } from "@tanstack/react-query"
import { createContext, useContext, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { SearchField } from "@/components/forms/search-field"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { Button } from "@/components/ui/button"
import { DevicePager } from "@/features/devices/parts"
import { PAGE_SIZES, type PageSize, pagerShows } from "@/features/devices/search"
import type { SeenAddress } from "@/features/devices/seen"
import type { Problem } from "@/lib/api/problem"
import { formatCount } from "@/lib/format"
import { pageOfStart, pagePlace } from "@/lib/pages"
import { logHref } from "@/lib/polling/log-filters"

type SeenPartProps = {
  query: UseQueryResult<SeenAddress[], Problem>
  // The addresses that no device of the draft has, or null before the first read.
  rows: SeenAddress[] | null
  // Opens the form of a new device with the address, for an account that can change the devices.
  onName?: (address: string) => void
}

// The addresses that asked this server and that no device has, busiest first. Each one links to its
// queries, which tell what the device is, and has "Name this device".
export function SeenPart({ query, rows, onName }: SeenPartProps) {
  const { t } = useTranslation()
  const field = useRef<HTMLInputElement>(null)
  const [text, setText] = useState("")
  const [index, setIndex] = useState(0)
  const [size, setSize] = useState<PageSize>(PAGE_SIZES[0])
  if (rows === null) {
    return query.error && !query.isFetching ? (
      <Failure problem={query.error} onRetry={() => void query.refetch()} />
    ) : (
      <Loading rows={4} className="h-10" />
    )
  }
  const wanted = text.trim().toLowerCase()
  const found = rows.filter((row) => row.address.toLowerCase().includes(wanted))
  const place = pagePlace(index, found.length, size)
  return (
    <>
      <StaleProblem problem={query.isFetching ? null : query.error} />
      {rows.length === 0 ? (
        <Empty title={t("devices.seen.none")} />
      ) : (
        <>
          <p className="text-muted-foreground max-w-prose text-sm">{t("devices.seen.about")}</p>
          {pagerShows(rows.length) ? (
            <SearchField
              value={text}
              onChange={(value) => {
                setText(value)
                setIndex(0)
              }}
              inputRef={field}
              mono
              words={{
                label: t("devices.seen.find"),
                hint: t("devices.seen.find"),
                clear: t("devices.clearSearch"),
              }}
              className="max-w-sm"
            />
          ) : null}
          {found.length === 0 ? (
            <Empty title={t("devices.seen.noMatch", { text: text.trim() })} />
          ) : (
            <SeenTable rows={found.slice(place.start, place.end)} onName={onName} />
          )}
          {pagerShows(found.length) ? (
            <DevicePager
              place={place}
              size={size}
              onPage={setIndex}
              onSize={(next) => {
                setSize(next)
                setIndex(pageOfStart(place.start, next))
              }}
            />
          ) : null}
        </>
      )}
    </>
  )
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, SeenAddress>()

const SEEN_CLASS: Readonly<Record<string, ColumnClass>> = {
  address: { cell: "wrap-anywhere" },
  queries: { head: "w-px text-right md:w-28", cell: "text-right tabular-nums" },
  actions: { head: "w-px md:w-44", cell: "py-1 text-right whitespace-nowrap" },
}

// What the button of a row calls. The page makes a new function at each render, so the cells read it
// here, and the columns stay the same. The button that opened the form then stays mounted.
const NameAddress = createContext<((address: string) => void) | undefined>(undefined)

function NameButton({ address }: { address: string }) {
  const { t } = useTranslation()
  const onName = useContext(NameAddress)
  return (
    <Button
      variant="outline"
      size="sm"
      data-name-address=""
      aria-label={`${t("devices.seen.name")} ${address}`}
      onClick={() => onName?.(address)}
    >
      {t("devices.seen.name")}
    </Button>
  )
}

function SeenTable({ rows, onName }: { rows: SeenAddress[]; onName?: (address: string) => void }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const writer = onName !== undefined
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("address", {
          id: "address",
          header: t("devices.seen.address"),
          cell: ({ row: { original } }) => (
            <NavLink
              {...logHref({ range: "7d", device: original.address })}
              aria-label={t("devices.queriesOf", { address: original.address })}
              className="focus-visible:outline-ring rounded-sm font-mono underline underline-offset-4 focus-visible:outline-2"
            >
              {original.address}
            </NavLink>
          ),
        }),
        helper.accessor("queries", {
          id: "queries",
          header: t("devices.seen.queries"),
          cell: ({ row }) => formatCount(row.original.queries, lang),
        }),
        ...(writer
          ? [
              helper.display({
                id: "actions",
                header: "",
                cell: ({ row }) => <NameButton address={row.original.address} />,
              }),
            ]
          : []),
      ]),
    [t, lang, writer],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.address })
  return (
    <NameAddress value={onName}>
      <DataTable table={table} label={t("devices.seen.tab")} phone="keep" columns={SEEN_CLASS} />
    </NameAddress>
  )
}
