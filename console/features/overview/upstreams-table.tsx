import { createColumnHelper, FlexRender, tableFeatures, useTable } from "@tanstack/react-table"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection, PanelState, type Retry } from "@/components/feedback/states"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import { bandParts } from "@/features/overview/card-data"
import type { UpstreamsView, UpstreamView } from "@/features/overview/upstream-rows"
import type { LatencyBand } from "@/lib/api/stats"
import { formatCount, formatHour } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import type { Panel } from "@/lib/polling/panel"

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, UpstreamView>()

// What a cell shows where the row has no such value, as in the table of the zones.
const DASH = "–"

const NUMBER: ColumnClass = { head: "text-right", cell: "text-right whitespace-nowrap tabular-nums" }

// The class of the header and of the cells of each column. On a phone, the header goes and each row
// stacks: the first line holds the server, and the other values wrap under it, each with its label.
const COLUMN_CLASS: Readonly<Record<string, ColumnClass>> = {
  server: { cell: "max-md:basis-full max-md:break-all md:whitespace-nowrap" },
  names: { cell: "max-md:break-all md:whitespace-nowrap" },
  transport: { cell: "whitespace-nowrap" },
  state: { cell: "whitespace-nowrap" },
  p50: NUMBER,
  p95: NUMBER,
  asked: NUMBER,
  answered: NUMBER,
  failed: NUMBER,
  dropped: NUMBER,
  since: NUMBER,
}

// The columns whose header opens a tip, each with its words.
const HEAD_INFO = new Map<string, string>([
  ["p50", "overview.upstreams.p50Info"],
  ["p95", "overview.upstreams.p95Info"],
  ["asked", "overview.upstreams.askedInfo"],
  ["answered", "overview.upstreams.answeredInfo"],
  ["failed", "overview.upstreams.failedInfo"],
  ["dropped", "overview.upstreams.droppedInfo"],
])

// A band as text: the upper edge of the time after "<", as on the card "Response time". A row with
// no answer has no band.
function bandText(band: LatencyBand | null | undefined, lang: string): string {
  if (!band) return DASH
  const { value, unit } = bandParts(band, lang)
  return `${value} ${unit}`
}

// How each server that this one asks did in the last hour. No range of the page changes it, so the
// title row names the time that it covers, where the rows share one.
export function UpstreamsTable({ panel, retry }: { panel: Panel<UpstreamsView>; retry: Retry }) {
  const { t } = useTranslation()
  const covers = panel.data?.covers
  return (
    <PanelSection
      title={t("overview.upstreams.title")}
      className="gap-2"
      aside={
        covers ? (
          <p className="text-muted-foreground text-sm tabular-nums">
            {covers === "hour"
              ? t("overview.upstreams.lastHour")
              : t("overview.upstreams.since", { time: formatHour(covers.since) })}
          </p>
        ) : undefined
      }
    >
      <PanelState
        panel={panel}
        retry={retry}
        loadingRows={3}
        loadingClass="h-8"
        empty={{ when: (view) => view.rows.length === 0, text: t("overview.upstreams.none") }}
      >
        {(view) => (
          <>
            <Rows view={view} />
            {view.shows.dropped ? (
              <p className="text-muted-foreground max-w-prose text-sm">{t("overview.upstreams.droppedNote")}</p>
            ) : null}
          </>
        )}
      </PanelState>
    </PanelSection>
  )
}

function Rows({ view }: { view: UpstreamsView }) {
  const { t, i18n } = useTranslation()
  const lang = i18n.language
  const { names, upstreams, dropped, since } = view.shows
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "server",
          header: t("overview.upstreams.server"),
          cell: ({ row: { original } }) =>
            original.server === null ? (
              <CodeTip info={t("overview.upstreams.walkInfo")}>{t("overview.upstreams.walk")}</CodeTip>
            ) : (
              <span className="font-mono">{original.server}</span>
            ),
        }),
        ...(names
          ? [
              helper.display({
                id: "names",
                header: t("overview.upstreams.names"),
                cell: ({ row: { original } }) => (
                  <>
                    <PhoneLabel text={t("overview.upstreams.names")} />
                    {original.names === null ? (
                      t("overview.upstreams.otherNames")
                    ) : (
                      <span className="font-mono">{original.names}</span>
                    )}
                  </>
                ),
              }),
            ]
          : []),
        ...(upstreams
          ? [
              helper.display({
                id: "transport",
                header: t("overview.upstreams.transport"),
                cell: ({ row: { original } }) => (
                  <>
                    <PhoneLabel text={t("overview.upstreams.transport")} />
                    {original.transport === null ? (
                      DASH
                    ) : (
                      <CodeTip info={t(original.transport.info.key)}>{textOf(original.transport.word, t)}</CodeTip>
                    )}
                  </>
                ),
              }),
              helper.display({
                id: "state",
                header: t("overview.upstreams.state"),
                cell: ({ row: { original } }) => (
                  <>
                    <PhoneLabel text={t("overview.upstreams.state")} />
                    {original.state === null ? (
                      DASH
                    ) : (
                      <CodeTip
                        info={t(original.state.info.key)}
                        className={original.state.ochre ? "text-ochre" : undefined}
                      >
                        {textOf(original.state.word, t)}
                      </CodeTip>
                    )}
                  </>
                ),
              }),
            ]
          : []),
        helper.display({
          id: "p50",
          header: t("overview.upstreams.p50"),
          cell: ({ row: { original } }) => (
            <>
              <PhoneLabel text={t("overview.upstreams.p50")} info={t("overview.upstreams.p50Info")} />
              {bandText(original.attempts.p50, lang)}
            </>
          ),
        }),
        helper.display({
          id: "p95",
          header: t("overview.upstreams.p95"),
          cell: ({ row: { original } }) => (
            <>
              <PhoneLabel text={t("overview.upstreams.p95")} info={t("overview.upstreams.p95Info")} />
              {bandText(original.attempts.p95, lang)}
            </>
          ),
        }),
        helper.display({
          id: "asked",
          header: t("overview.upstreams.asked"),
          cell: ({ row: { original } }) => (
            <>
              <PhoneLabel text={t("overview.upstreams.asked")} info={t("overview.upstreams.askedInfo")} />
              {formatCount(original.attempts.asked, lang)}
            </>
          ),
        }),
        helper.display({
          id: "answered",
          header: t("overview.upstreams.answered"),
          cell: ({ row: { original } }) => (
            <>
              <PhoneLabel text={t("overview.upstreams.answered")} info={t("overview.upstreams.answeredInfo")} />
              {formatCount(original.attempts.answered, lang)}
            </>
          ),
        }),
        helper.display({
          id: "failed",
          header: t("overview.upstreams.failed"),
          cell: ({ row: { original } }) => (
            <>
              <PhoneLabel text={t("overview.upstreams.failed")} info={t("overview.upstreams.failedInfo")} />
              {formatCount(original.attempts.failed, lang)}
            </>
          ),
        }),
        ...(dropped
          ? [
              helper.display({
                id: "dropped",
                header: t("overview.upstreams.dropped"),
                cell: ({ row: { original } }) => (
                  <>
                    <PhoneLabel text={t("overview.upstreams.dropped")} info={t("overview.upstreams.droppedInfo")} />
                    {formatCount(original.attempts.dropped, lang)}
                  </>
                ),
              }),
            ]
          : []),
        ...(since
          ? [
              helper.display({
                id: "since",
                header: t("overview.upstreams.countsSince"),
                cell: ({ row: { original } }) => (
                  <>
                    <PhoneLabel text={t("overview.upstreams.countsSince")} />
                    {formatHour(original.attempts.since)}
                  </>
                ),
              }),
            ]
          : []),
      ]),
    [t, lang, names, upstreams, dropped, since],
  )
  const table = useTable({ features, columns, data: view.rows, getRowId: (row) => row.id })
  return (
    <DataTable
      table={table}
      label={t("overview.upstreams.title")}
      phone="stack"
      heading={(header) => {
        const info = HEAD_INFO.get(header.column.id)
        if (info === undefined) return <FlexRender header={header} />
        return <CodeTip info={t(info)}>{String(header.column.columnDef.header)}</CodeTip>
      }}
      columns={COLUMN_CLASS}
      rowHeader="server"
      box="overflow-x-auto"
      rowClass="max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-0.5 max-md:px-0"
    />
  )
}
