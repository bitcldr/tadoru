import { useTranslation } from "react-i18next"

import { PanelItem, PanelList, PanelWord } from "@/features/zones/panel-parts"
import { type RefreshControl, RefreshNow } from "@/features/zones/refresh-now"
import { STATE_CLASS } from "@/features/zones/state-class"
import type { StubPanel as Panel } from "@/features/zones/stub/stub"
import { textOf } from "@/lib/phrase"

// The panel of a stub zone: where its servers come from, the servers, the
// last refresh, the last try, the state and the timers. Names, addresses and
// times use the mono face with tabular figures. A learned stub that the role
// can refresh ends with "Refresh now" and the line of its last answer.
export function StubPanel({ panel, refresh }: { panel: Panel; refresh?: RefreshControl }) {
  const { t } = useTranslation()
  const { state } = panel
  return (
    <div className="flex flex-col gap-4 rounded-lg border p-4 text-sm">
      <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-[10rem_1fr]">
        <PanelItem label={t("zones.stub.source")}>{textOf(panel.source, t)}</PanelItem>
        {panel.primaries === null ? null : (
          <PanelItem label={t("zones.stub.primaries")}>
            <PanelList items={panel.primaries} />
          </PanelItem>
        )}
        <PanelItem label={t("zones.stub.servers")}>
          {panel.servers.length === 0 ? (
            <span className="text-muted-foreground">{t("zones.stub.noServers")}</span>
          ) : (
            <ul className="flex flex-col gap-1.5">
              {panel.servers.map((server, index) => (
                <li key={index} className="font-mono wrap-anywhere">
                  <span>{server.name}</span>
                  {server.addresses.length === 0 ? null : (
                    <span className="text-muted-foreground tabular-nums">
                      {" "}
                      <span className="font-sans">{t("zones.stub.addresses")}</span> {server.addresses.join(", ")}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </PanelItem>
        {panel.refreshes ? (
          <PanelItem label={t("zones.stub.refreshed")}>
            {panel.refreshed === null ? (
              <span className="text-muted-foreground">{t("zones.stub.notYet")}</span>
            ) : (
              <span className="font-mono tabular-nums">{panel.refreshed}</span>
            )}
          </PanelItem>
        ) : null}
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
          <PanelItem label={t("zones.stub.refreshFrom")} note={t("zones.stub.refreshFromHelp")}>
            <span className="font-mono tabular-nums">{panel.refreshFrom}</span>
          </PanelItem>
        )}
        {state === null ? null : (
          <PanelItem label={t("zones.stub.state")}>
            <span className={state.color === null ? "text-muted-foreground" : STATE_CLASS[state.color]}>
              {textOf(state.word, t)}
            </span>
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
        <PanelItem label={t("zones.stub.dnssec")} note={t("zones.stub.dnssecHelp")}>
          <PanelWord word={panel.dnssec} />
        </PanelItem>
        <PanelItem label={t("zones.stub.rebind")} note={t("zones.stub.rebindHelp")}>
          <PanelWord word={panel.rebind} />
        </PanelItem>
      </dl>
      {refresh ? <RefreshNow refresh={refresh} /> : null}
    </div>
  )
}
