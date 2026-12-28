import { useTranslation } from "react-i18next"

import type { LocalRootPanel as Panel } from "@/features/zones/local-root/local-root"
import { PanelItem, PanelList, PanelWord } from "@/features/zones/panel-parts"

// The panel of a local root: where its copy comes from, the serial of the copy of the resolver,
// the withdraw of the copy, and the tries of the refresh task. It is read-only for every account.
// Addresses, serials and times use the mono face with tabular figures.
export function LocalRootPanel({ panel }: { panel: Panel }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-4 rounded-lg border p-4 text-sm">
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <PanelItem label={t("zones.localRoot.sources")}>
          <PanelWord word={panel.sources} />
        </PanelItem>
        {panel.addresses === null ? null : (
          <PanelItem label={t("zones.localRoot.addresses")}>
            <PanelList items={panel.addresses} />
          </PanelItem>
        )}
        <PanelItem label={t("zones.localRoot.serial")} note={t("zones.localRoot.serialHelp")}>
          {panel.serial === null ? (
            <span className="text-muted-foreground">{t("zones.localRoot.unloaded")}</span>
          ) : (
            <span className="font-mono tabular-nums">{panel.serial}</span>
          )}
        </PanelItem>
        {panel.withdrawn === null ? null : (
          <PanelItem label={t("zones.localRoot.withdrawnAt")}>
            <span className="font-mono tabular-nums">{panel.withdrawn.at}</span>
            <p className="text-muted-foreground mt-1 wrap-anywhere">{panel.withdrawn.detail}</p>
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
      </dl>
    </div>
  )
}
