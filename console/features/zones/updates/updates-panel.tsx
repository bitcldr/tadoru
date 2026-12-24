import { Fragment } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { PanelSection } from "@/components/feedback/states"
import { RuleWords } from "@/components/forms/rule-words"
import type { ZoneRow } from "@/lib/api/zones"
import { textOf } from "@/lib/phrase"
import { lineTypeInfoKey } from "@/lib/record-line"
import { PanelItem } from "@/features/zones/panel-parts"
import { type UpdateLine, type UpdatesView, updatesView } from "@/features/zones/updates/updates"

const ROWS = "grid gap-x-6 gap-y-2 sm:grid-cols-[10rem_1fr]"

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
            <Rule key={index} rule={rule} number={index + 1} />
          ))}
        </ul>
      )}
      <dl className={ROWS}>
        <dt className="text-muted-foreground">
          <CodeTip info={t("zones.updates.agingInfo")}>{t("zones.updates.aging")}</CodeTip>
        </dt>
        <dd>{t(aging === null ? "zones.updates.agingOff" : "zones.updates.agingOn")}</dd>
        {aging === null ? null : (
          <>
            <PanelItem label={t("zones.updates.noRefresh")}>{textOf(aging.noRefresh, t)}</PanelItem>
            <PanelItem label={t("zones.updates.refresh")}>{textOf(aging.refresh, t)}</PanelItem>
          </>
        )}
      </dl>
    </>
  )
}

// One rule. Every condition of it stands in its block, each with its label.
function Rule({ rule, number }: { rule: UpdateLine; number: number }) {
  const { t } = useTranslation()
  return (
    <li className="flex flex-col gap-2 px-3 py-2">
      <h3 className="font-semibold">{t("zones.updates.rule", { number })}</h3>
      <dl className={ROWS}>
        <PanelItem label={t("zones.updates.who")}>
          <RuleWords words={rule.who} />
        </PanelItem>
        <dt className="text-muted-foreground">
          <CodeTip info={t("zones.updates.namesInfo")}>{t("zones.updates.names")}</CodeTip>
        </dt>
        <dd className="min-w-0 font-mono wrap-anywhere">{rule.names.join(", ")}</dd>
        <PanelItem label={t("zones.updates.types")} note={rule.apex ? t("zones.updates.apex") : undefined}>
          {rule.everyType ? t("zones.updates.everyType") : <Types types={rule.types} />}
        </PanelItem>
        <PanelItem label={t("zones.updates.udp")}>{textOf(rule.udp, t)}</PanelItem>
      </dl>
      {rule.more ? <p className="text-muted-foreground">{t("zones.updates.more")}</p> : null}
    </li>
  )
}

// The types of a rule in one line, each with its plain description.
function Types({ types }: { types: readonly string[] }) {
  const { t } = useTranslation()
  return types.map((type, index) => {
    const key = lineTypeInfoKey(type.toUpperCase())
    return (
      <Fragment key={index}>
        {index > 0 ? ", " : ""}
        <CodeTip info={key === null ? null : t(key)}>{type}</CodeTip>
      </Fragment>
    )
  })
}
