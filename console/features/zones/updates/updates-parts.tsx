import { Fragment } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { RuleWords } from "@/components/forms/rule-words"
import { textOf } from "@/lib/phrase"
import { lineTypeInfoKey } from "@/lib/record-line"
import { PanelItem, PanelList } from "@/features/zones/panel-parts"
import type { AgingView, UpdateLine } from "@/features/zones/updates/updates"

// The parts that the panel "Dynamic updates", its form and its review share, so a rule reads the same
// before, during and after a change.

export const ROWS = "grid gap-x-6 gap-y-2 sm:grid-cols-[10rem_1fr]"

// Every condition of one rule, each with its label, and the line for a part that the console does not
// know.
export function RuleDetails({ rule }: { rule: UpdateLine }) {
  const { t } = useTranslation()
  return (
    <>
      <dl className={ROWS}>
        <PanelItem label={t("zones.updates.who")}>
          <RuleWords words={rule.who} />
        </PanelItem>
        <dt className="text-muted-foreground">
          <CodeTip info={t("zones.updates.namesInfo")}>{t("zones.updates.names")}</CodeTip>
        </dt>
        <dd className="min-w-0">
          <PanelList items={rule.names} />
        </dd>
        <PanelItem label={t("zones.updates.types")} note={rule.apex ? t("zones.updates.apex") : undefined}>
          {rule.everyType ? t("zones.updates.everyType") : <Types types={rule.types} />}
        </PanelItem>
        <PanelItem label={t("zones.updates.udp")}>{textOf(rule.udp, t)}</PanelItem>
      </dl>
      {rule.more ? <p className="text-muted-foreground">{t("zones.updates.more")}</p> : null}
    </>
  )
}

// The aging: on or off, and its two times where it is on. An aging that the console does not know says
// so, and never that it is off.
export function AgingDetails({ aging }: { aging: AgingView }) {
  const { t } = useTranslation()
  const word = aging === null ? "agingOff" : aging === "unknown" ? "agingUnknown" : "agingOn"
  return (
    <dl className={ROWS}>
      <dt className="text-muted-foreground">
        <CodeTip info={t("zones.updates.agingInfo")}>{t("zones.updates.aging")}</CodeTip>
      </dt>
      <dd>{t(`zones.updates.${word}`)}</dd>
      {aging === null || aging === "unknown" ? null : (
        <>
          <PanelItem label={t("zones.updates.noRefresh")}>{textOf(aging.noRefresh, t)}</PanelItem>
          <PanelItem label={t("zones.updates.refresh")}>{textOf(aging.refresh, t)}</PanelItem>
        </>
      )}
    </dl>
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
