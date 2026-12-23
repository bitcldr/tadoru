import { useTranslation } from "react-i18next"

import { PanelItem, PanelList, PanelWord } from "@/features/zones/panel-parts"
import { type RefreshControl, RefreshNow } from "@/features/zones/refresh-now"
import type { SecondaryPanel as Panel } from "@/features/zones/secondary/copy"

// The panel of a secondary zone: its primaries, where its copy stands, the copy with its serial
// and its deadline, the timers, and the tries of the refresh task. Each role sees the rows. A
// role that can refresh the zone sees "Refresh now" at the end, with the line of its last answer.
// Addresses, serials and times use the mono face with tabular figures.
export function SecondaryPanel({ panel, refresh }: { panel: Panel; refresh?: RefreshControl }) {
  const { t } = useTranslation()
  const { copy } = panel
  return (
    <div className="flex flex-col gap-4 rounded-lg border p-4 text-sm">
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <PanelItem label={t("zones.secondary.primaries")}>
          <PanelList items={panel.primaries} />
        </PanelItem>
        {panel.state === null ? null : (
          <PanelItem label={t("zones.stub.state")}>
            <PanelWord word={panel.state} />
          </PanelItem>
        )}
        <PanelItem label={t("zones.secondary.serial")}>
          {copy === null ? (
            <span className="text-muted-foreground">{t("zones.secondary.noCopy")}</span>
          ) : (
            <span className="font-mono tabular-nums">{copy.serial}</span>
          )}
        </PanelItem>
        {copy === null || copy.from === null ? null : (
          <PanelItem label={t("zones.secondary.from")}>
            <span className="font-mono wrap-anywhere tabular-nums">{copy.from}</span>
          </PanelItem>
        )}
        {copy === null || copy.transferred === null ? null : (
          <PanelItem label={t("zones.secondary.transferred")}>
            <span className="font-mono tabular-nums">{copy.transferred}</span>
          </PanelItem>
        )}
        {copy === null || copy.checked === null ? null : (
          <PanelItem label={t("zones.secondary.checked")} note={t("zones.secondary.checkedHelp")}>
            <span className="font-mono tabular-nums">{copy.checked}</span>
          </PanelItem>
        )}
        {copy === null || copy.expires === null ? null : (
          <PanelItem label={t("zones.secondary.expires")} note={t("zones.secondary.expiresHelp")}>
            <span className="font-mono tabular-nums">{copy.expires}</span>
          </PanelItem>
        )}
        {panel.timers === null ? null : (
          <PanelItem label={t("zones.stub.timers")}>
            <ul className="flex flex-col gap-1">
              {panel.timers.map((timer) => (
                <li key={timer.label}>
                  {t(timer.label)} <span className="font-mono tabular-nums">{timer.span}</span>
                </li>
              ))}
            </ul>
          </PanelItem>
        )}
        {panel.nextCheck === null ? null : (
          <PanelItem
            label={t("zones.secondary.nextCheck")}
            note={panel.nextCheck.passed ? t("zones.secondary.nextCheckPassed") : undefined}
          >
            <span className="font-mono tabular-nums">{panel.nextCheck.at}</span>
          </PanelItem>
        )}
        {panel.lastTry === null ? null : (
          <PanelItem label={t("zones.stub.lastTry")}>
            {panel.lastTry === "notYet" ? (
              <span className="text-muted-foreground">{t("zones.stub.lastTryNotYet")}</span>
            ) : (
              <>
                <span className="font-mono tabular-nums">{panel.lastTry.at}</span>{" "}
                <PanelWord word={panel.lastTry.outcome} />
                <p className="text-muted-foreground mt-1 wrap-anywhere">{panel.lastTry.detail}</p>
              </>
            )}
          </PanelItem>
        )}
        {panel.running ? (
          <PanelItem label={t("zones.stub.running")}>
            <span className="text-ochre">{t("zones.stub.runningNow")}</span>
          </PanelItem>
        ) : null}
        {panel.refreshFrom === null ? null : (
          <PanelItem label={t("zones.stub.refreshFrom")} note={t("zones.secondary.refreshFromHelp")}>
            <span className="font-mono tabular-nums">{panel.refreshFrom}</span>
          </PanelItem>
        )}
      </dl>
      {refresh ? <RefreshNow refresh={refresh} /> : null}
    </div>
  )
}
