import { type UseQueryResult, useQuery } from "@tanstack/react-query"
import { Trans, useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { Loading, PanelSection } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { useApi } from "@/contexts/api"
import { type ServerSettings, type Settings, settingsQuery } from "@/lib/api/settings"
import type { ZoneRow } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import {
  CHOICE_WORDS,
  dnsView,
  readsDnsSettings,
  ROW_LABELS,
  type TransfersLine,
  transfersLines,
  transfersNote,
  transfersRows,
} from "@/features/zones/transfers"

// The panel "Transfers and NOTIFY" of a primary zone: who can transfer the
// zone, and the servers that it notifies. It shows only the rows that the
// schema gives, and no panel while the OpenAPI document cannot be read
// (ADR-007, ADR-013). The design is in docs/06-serve/04-zone-replication.md.
export function TransfersPanel({ zone }: { zone: ZoneRow }) {
  const api = useApi()
  if (api.kind === "error") return null
  if (api.kind === "loading") return <Loading rows={2} className="h-10" />
  const lines = transfersLines(transfersRows(api.spec), zone.replication)
  if (lines.length === 0) return null
  return <Panel zone={zone} lines={lines} />
}

function Panel({ zone, lines }: { zone: ZoneRow; lines: readonly TransfersLine[] }) {
  const { t } = useTranslation()
  const note = transfersNote(zone)
  // The read of GET /api/server runs only where a row takes the value of
  // [zones]. The DNS page and the panel share its query, so the read is one
  // cache entry.
  const dns = useQuery({ ...settingsQuery("server"), enabled: readsDnsSettings(lines) })
  return (
    <PanelSection
      title={<CodeTip info={t("zones.transfers.titleInfo")}>{t("zones.transfers.title")}</CodeTip>}
      className="gap-4 text-sm"
    >
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        {lines.map((line) => (
          <Row key={line.row} line={line} dns={dns} />
        ))}
      </dl>
      {note ? <p className="text-muted-foreground">{textOf(note, t)}</p> : null}
    </PanelSection>
  )
}

type DnsRead = UseQueryResult<Settings<ServerSettings>>

// One row: its label, the word of its choice, then its entries. On a phone
// the label and the value stack in two lines.
function Row({ line, dns }: { line: TransfersLine; dns: DnsRead }) {
  const { t } = useTranslation()
  return (
    <>
      <dt className="text-muted-foreground">{t(ROW_LABELS[line.row])}</dt>
      <dd className="flex min-w-0 flex-col items-start gap-1">
        <span className="font-medium">{t(CHOICE_WORDS[line.row][line.choice])}</span>
        {line.choice === "these" ? <Entries row={line.row} entries={line.entries} /> : null}
        {line.choice === "dns" ? <DnsEntries row={line.row} dns={dns} /> : null}
      </dd>
    </>
  )
}

// The value of [zones] for a row that takes it, with a link to the DNS page:
// gray while the first read runs, and "Try again" where a read fails. A
// later read that fails keeps the old entries, with the line of the failure
// under them (dnsView).
function DnsEntries({ row, dns }: { row: TransfersLine["row"]; dns: DnsRead }) {
  const { t } = useTranslation()
  const view = dnsView(row, dns)
  const failure = (
    <div role="alert" className="flex flex-col items-start gap-2">
      <p className="text-crimson">{t("zones.transfers.dnsFailed")}</p>
      <Button variant="outline" size="sm" disabled={dns.isFetching} onClick={() => void dns.refetch()}>
        {t("feedback.tryAgain")}
      </Button>
    </div>
  )
  if (view.kind === "failed") return failure
  if (view.kind !== "loading") {
    return (
      <>
        <Entries row={row} entries={view.entries} />
        {view.kind === "stale" ? failure : null}
        <NavLink to="/settings/dns/" search={{ tab: "zones" }} className="underline underline-offset-4">
          {t("zones.transfers.dnsSettings")}
        </NavLink>
      </>
    )
  }
  return (
    <div role="status" aria-live="polite" className="w-full max-w-64">
      <span className="sr-only">{t("feedback.loading")}</span>
      <Skeleton className="h-5" />
    </div>
  )
}

// The rules or the servers, one on each line, with the networks and the
// addresses in the mono face. No entry is "Nobody".
function Entries({ row, entries }: { row: TransfersLine["row"]; entries: readonly string[] }) {
  const { t } = useTranslation()
  if (entries.length === 0) return <span className="text-muted-foreground">{t("zones.transfers.nobody")}</span>
  return (
    <ul className="flex flex-col gap-1">
      {entries.map((entry, index) =>
        row === "transfer" ? (
          <li key={index} className="break-words">
            <Trans
              i18nKey="settings.table.ruleFrom"
              values={{ networks: entry }}
              components={{ networks: <span className="font-mono break-all tabular-nums" /> }}
            />
          </li>
        ) : (
          <li key={index} className="font-mono wrap-anywhere tabular-nums">
            {entry}
          </li>
        ),
      )}
    </ul>
  )
}
