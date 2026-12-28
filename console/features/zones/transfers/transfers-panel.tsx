import { type UseQueryResult, useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { Loading, PanelSection } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { useApi } from "@/contexts/api"
import { useCan } from "@/hooks/use-can"
import { useZoneRights } from "@/hooks/use-zone-rights"
import { type ServerSettings, type Settings, settingsQuery } from "@/lib/api/settings"
import type { ZoneRow } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { noTransferRule, showsCatalogReach } from "@/features/zones/catalog/catalog"
import { QueryFromLine } from "@/features/zones/catalog/query-from-line"
import { Entries, TransfersDrawer } from "@/features/zones/transfers/transfers-form"
import { useThawFocus } from "@/features/zones/use-thaw-focus"
import { useZoneSettingsSave } from "@/features/zones/use-zone-settings-save"
import {
  CHOICE_WORDS,
  dnsView,
  readsDnsSettings,
  ROW_LABELS,
  SERIAL_LABELS,
  type SerialLine,
  serialLines,
  showsPanel,
  type TransfersLimits,
  type TransfersBody,
  type TransfersLine,
  transfersEdit,
  transfersLimits,
  transfersLines,
  transfersNote,
  TRANSFERS_ROWS,
  type TransfersRow,
  type TransfersStep,
  transfersStep,
} from "@/features/zones/transfers/transfers"
import { withoutFinalDot } from "@/lib/record-line"
import { TRANSFERS_PANEL_ID } from "@/features/zones/view"

// The panel "Transfers and NOTIFY" of a primary, a catalog, a secondary zone
// or a secondary catalog (hasTransfers of view.ts): who can transfer the zone,
// the servers that it notifies, and the two serials that the serial witness
// keeps for its apex. The limits of the drawer come from the OpenAPI
// document, so there is no panel while it cannot be read. An account that
// can change the settings gets "Edit", which opens the drawer of transfers-form.tsx. A writer
// of a frozen zone gets the line "Thaw the zone first." in its place, and
// another account gets neither. `tag` is the tag of the read of the zone, for the save.
export function TransfersPanel({ zone, tag }: { zone: ZoneRow; tag: string | undefined }) {
  const api = useApi()
  if (api.kind === "error") return null
  if (api.kind === "loading") return <Loading rows={2} className="h-10" />
  const lines = transfersLines(TRANSFERS_ROWS, zone.replication)
  const serials = serialLines(TRANSFERS_ROWS, zone)
  if (!showsPanel(lines, serials)) return null
  return (
    <Panel
      zone={zone}
      tag={tag}
      rows={TRANSFERS_ROWS}
      lines={lines}
      serials={serials}
      limits={transfersLimits(api.spec)}
    />
  )
}

type PanelProps = {
  zone: ZoneRow
  tag: string | undefined
  rows: readonly TransfersRow[]
  lines: readonly TransfersLine[]
  serials: readonly SerialLine[]
  limits: TransfersLimits
}

function Panel({ zone, tag, rows, lines, serials, limits }: PanelProps) {
  const { t } = useTranslation()
  const note = transfersNote(zone)
  const edit = transfersEdit(zone, useZoneRights(zone.name))
  const [open, setOpen] = useState(false)
  const name = withoutFinalDot(zone.name)
  const save = useZoneSettingsSave<TransfersBody, TransfersStep>({ id: zone.id, name, open, step: transfersStep })
  const { thaw, editButton, focusThaw, finalFocus } = useThawFocus(edit)
  // The read of GET /api/server runs only where a row takes the value of
  // [zones]. The DNS page and the panel share its query, so the read is one
  // cache entry.
  const seesDns = useCan("resolver", "view")
  const dns = useQuery({ ...settingsQuery("server"), enabled: seesDns && readsDnsSettings(lines) })
  return (
    <PanelSection
      id={TRANSFERS_PANEL_ID}
      title={<CodeTip info={t("zones.transfers.titleInfo")}>{t("zones.transfers.title")}</CodeTip>}
      aside={
        edit === "edit" ? (
          <Button ref={editButton} size="sm" variant="outline" onClick={() => setOpen(true)}>
            {t("zones.edit.edit")}
          </Button>
        ) : edit === "thawFirst" ? (
          <p ref={thaw} tabIndex={-1} className="text-muted-foreground outline-none">
            {t("zones.thawFirst")}
          </p>
        ) : null
      }
      className="gap-4 text-sm"
    >
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        {lines.map((line) => (
          <Row key={line.row} line={line} dns={dns} />
        ))}
        {serials.map((line) => (
          <SerialRow key={line.row} line={line} />
        ))}
      </dl>
      {note ? <p className="text-muted-foreground">{textOf(note, t)}</p> : null}
      {showsCatalogReach(zone.kind) ? (
        <div className="flex flex-col gap-1">
          {noTransferRule(lines, dns) ? <p className="text-ochre">{t("zones.catalog.noRule")}</p> : null}
          <QueryFromLine zone={zone} />
        </div>
      ) : null}
      {/* The drawer stays while a read freezes the zone or takes the right away, so it still shows the
          answer of the server to a save. */}
      {zone.replication ? (
        <TransfersDrawer
          open={open}
          onClose={() => setOpen(false)}
          onClosed={() => {
            if (edit === "thawFirst") focusThaw()
          }}
          finalFocus={finalFocus}
          name={name}
          rows={rows}
          replication={zone.replication}
          tag={tag}
          limits={limits}
          saving={save.saving}
          id={zone.id}
          primaries={zone.secondary?.primaries ?? []}
          requests={save.requests}
          onSave={save.save}
        />
      ) : null}
    </PanelSection>
  )
}

const DASH = "–"

type DnsRead = UseQueryResult<Settings<ServerSettings>>

// One row: its label, the word of its choice, then its entries. On a phone
// the label and the value stack in two lines.
function Row({ line, dns }: { line: TransfersLine; dns: DnsRead }) {
  const { t } = useTranslation()
  return (
    <>
      <dt className="text-muted-foreground">{t(ROW_LABELS[line.row])}</dt>
      <dd className="flex min-w-0 flex-col items-start gap-1">
        <span>{t(CHOICE_WORDS[line.row][line.choice])}</span>
        {line.choice === "these" ? <Entries entries={line.entries} /> : null}
        {line.choice === "dns" ? <DnsEntries row={line.row} dns={dns} /> : null}
      </dd>
    </>
  )
}

// One serial: its label with the help of its tooltip, then the serial with
// tabular figures, or a dash where the read carries none.
function SerialRow({ line }: { line: SerialLine }) {
  const { t } = useTranslation()
  const { label, info } = SERIAL_LABELS[line.row]
  return (
    <>
      <dt className="text-muted-foreground">
        <CodeTip info={t(info)}>{t(label)}</CodeTip>
      </dt>
      <dd className="font-mono tabular-nums">{line.serial ?? DASH}</dd>
    </>
  )
}

// The value of [zones] for a row that takes it, with a link to the DNS page:
// gray while the first read runs, and "Try again" where a read fails. A
// later read that fails keeps the old entries, with the line of the failure
// under them (dnsView). An account that cannot see the DNS settings gets a line that says so.
function DnsEntries({ row, dns }: { row: TransfersLine["row"]; dns: DnsRead }) {
  const { t } = useTranslation()
  const seesDns = useCan("resolver", "view")
  const view = dnsView(row, dns)
  const failure = (
    <div role="alert" className="flex flex-col items-start gap-2">
      <p className="text-crimson">{t("zones.transfers.dnsFailed")}</p>
      <Button variant="outline" size="sm" disabled={dns.isFetching} onClick={() => void dns.refetch()}>
        {t("feedback.tryAgain")}
      </Button>
    </div>
  )
  if (!seesDns) return <p className="text-muted-foreground">{t("feedback.closedList")}</p>
  if (view.kind === "failed") return failure
  if (view.kind !== "loading") {
    return (
      <>
        <Entries entries={view.entries} />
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
