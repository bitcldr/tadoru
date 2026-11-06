import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { Loading, PanelSection } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { useApi } from "@/contexts/api"
import type { NsTtlRow, ZoneRow } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { inForceLine, nsTtlRow, nsTtlValue } from "@/features/zones/ns-ttl"

// The panel "NS records" of a primary zone: the lifetime of a new NS set of
// the zone, as `ns_ttl` of its zone.toml or "Not set", with the value in
// force under it. A stub has no panel, and neither has a server whose
// schema lacks the field (ADR-013). The design is in
// docs/06-serve/01-zones.md, under "The NS records of a zone".
export function NsTtlPanel({ zone }: { zone: ZoneRow }) {
  const api = useApi()
  if (api.kind === "error") return null
  if (api.kind === "loading") return <Loading rows={1} className="h-10" />
  const row = nsTtlRow(api.spec, zone)
  if (row === null) return null
  return <Panel row={row} />
}

function Panel({ row }: { row: NsTtlRow }) {
  const { t } = useTranslation()
  return (
    <PanelSection
      title={<CodeTip info={t("zones.nsTtl.titleInfo")}>{t("zones.nsTtl.title")}</CodeTip>}
      className="gap-4 text-sm"
    >
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <dt className="text-muted-foreground">
          <CodeTip info={t("zones.nsTtl.help")} className="text-left">
            {t("zones.nsTtl.label")}
          </CodeTip>
        </dt>
        <dd className="flex min-w-0 flex-col items-start gap-1">
          <span className="tabular-nums">{textOf(nsTtlValue(row.set), t)}</span>
          <span className="text-muted-foreground tabular-nums">{textOf(inForceLine(row), t)}</span>
          {row.set === null ? (
            <NavLink to="/settings/dns/" search={{ tab: "zones" }} className="underline underline-offset-4">
              {t("zones.transfers.dnsSettings")}
            </NavLink>
          ) : null}
        </dd>
      </dl>
    </PanelSection>
  )
}
