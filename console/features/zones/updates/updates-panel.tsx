import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection } from "@/components/feedback/states"
import type { ZoneRow } from "@/lib/api/zones"
import { type UpdatesView, updatesView } from "@/features/zones/updates/updates"
import { AgingDetails, RuleDetails } from "@/features/zones/updates/updates-parts"

// The panel "Dynamic updates" of a primary zone: who can change its records with an update, one
// block for each rule, and its aging. Every role reads it.
export function UpdatesPanel({ zone }: { zone: ZoneRow }) {
  const { t } = useTranslation()
  const view = updatesView(zone)
  if (view === null) return null
  return (
    <PanelSection
      title={<CodeTip info={t("zones.updates.titleInfo")}>{t("zones.updates.title")}</CodeTip>}
      className="gap-4 text-sm"
    >
      {view.kind === "unread" ? (
        <p role="alert" className="text-crimson">
          {t("zones.updates.unread")}
        </p>
      ) : (
        <Rules {...view} />
      )}
    </PanelSection>
  )
}

function Rules({ rules, aging, more }: Extract<UpdatesView, { kind: "read" }>) {
  const { t } = useTranslation()
  return (
    <>
      {more ? <p className="text-ochre">{t("zones.updates.moreParts")}</p> : null}
      {rules.length === 0 ? (
        more ? null : (
          <p>{t("zones.updates.noRule")}</p>
        )
      ) : (
        <ul className="divide-y rounded-lg border">
          {rules.map((rule, index) => (
            <li key={index} className="flex flex-col gap-2 px-3 py-2">
              <h3 className="font-semibold">{t("zones.updates.rule", { number: index + 1 })}</h3>
              <RuleDetails rule={rule} />
            </li>
          ))}
        </ul>
      )}
      <AgingDetails aging={aging} />
    </>
  )
}
