import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { STATE_CLASS } from "@/features/zones/state-class"
import type { RefreshLine } from "@/features/zones/stub/refresh"
import type { StubPanel as Panel } from "@/features/zones/stub/stub"
import type { StateWord } from "@/features/zones/view"
import { problemText } from "@/lib/feedback/problem-message"
import { textOf } from "@/lib/phrase"

// "Refresh now" of the panel, for a role and a stub that can ask: whether an
// ask is in flight, the line of the last answer, and the ask.
export type RefreshControl = { asking: boolean; line: RefreshLine | null; onAsk: () => void }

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
        <Item label={t("zones.stub.source")}>{textOf(panel.source, t)}</Item>
        {panel.primaries === null ? null : (
          <Item label={t("zones.stub.primaries")}>
            <List items={panel.primaries} />
          </Item>
        )}
        <Item label={t("zones.stub.servers")}>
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
        </Item>
        {panel.refreshes ? (
          <Item label={t("zones.stub.refreshed")}>
            {panel.refreshed === null ? (
              <span className="text-muted-foreground">{t("zones.stub.notYet")}</span>
            ) : (
              <span className="font-mono tabular-nums">{panel.refreshed}</span>
            )}
          </Item>
        ) : null}
        {panel.lastTry === null ? null : (
          <Item label={t("zones.stub.lastTry")}>
            {panel.lastTry === "notYet" ? (
              <span className="text-muted-foreground">{t("zones.stub.lastTryNotYet")}</span>
            ) : (
              <>
                <span className="font-mono tabular-nums">{panel.lastTry.at}</span>{" "}
                <Setting word={panel.lastTry.outcome} />
                <p className="text-muted-foreground mt-1 wrap-anywhere">{panel.lastTry.detail}</p>
              </>
            )}
          </Item>
        )}
        {panel.running ? (
          <Item label={t("zones.stub.running")}>
            <span className="text-ochre">{t("zones.stub.runningNow")}</span>
          </Item>
        ) : null}
        {panel.refreshFrom === null ? null : (
          <Item label={t("zones.stub.refreshFrom")} note={t("zones.stub.refreshFromHelp")}>
            <span className="font-mono tabular-nums">{panel.refreshFrom}</span>
          </Item>
        )}
        {state === null ? null : (
          <Item label={t("zones.stub.state")}>
            <span className={state.color === null ? "text-muted-foreground" : STATE_CLASS[state.color]}>
              {textOf(state.word, t)}
            </span>
          </Item>
        )}
        {panel.timers === null ? null : (
          <Item label={t("zones.stub.timers")}>
            <ul className="flex flex-col gap-1">
              {panel.timers.map((timer) => (
                <li key={timer.label}>
                  {t(timer.label)} <span className="font-mono tabular-nums">{timer.span}</span>
                </li>
              ))}
            </ul>
          </Item>
        )}
        <Item label={t("zones.stub.dnssec")} note={t("zones.stub.dnssecHelp")}>
          <Setting word={panel.dnssec} />
        </Item>
        <Item label={t("zones.stub.rebind")} note={t("zones.stub.rebindHelp")}>
          <Setting word={panel.rebind} />
        </Item>
      </dl>
      {refresh ? (
        <div className="flex flex-col items-start gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={refresh.asking}
            aria-busy={refresh.asking}
            onClick={refresh.onAsk}
          >
            {t("zones.stub.refreshNow.action")}
          </Button>
          <RefreshWords line={refresh.line} />
        </div>
      ) : null}
    </div>
  )
}

// The line of the last answer to "Refresh now", in its color, in a live
// region that is there before the answer, so a screen reader reads it.
function RefreshWords({ line }: { line: RefreshLine | null }) {
  const { t } = useTranslation()
  const text = line === null ? null : "problem" in line ? problemText(line.problem, t) : textOf(line.phrase, t)
  return (
    <p role="status" className={`text-sm ${line === null ? "" : STATE_CLASS[line.tone]}`}>
      {text}
    </p>
  )
}

function Setting({ word }: { word: StateWord }) {
  const { t } = useTranslation()
  return <span className={word.color === null ? undefined : STATE_CLASS[word.color]}>{textOf(word.word, t)}</span>
}

function Item({ label, note, children }: { label: string; note?: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">
        {children}
        {note === undefined ? null : <p className="text-muted-foreground mt-1">{note}</p>}
      </dd>
    </>
  )
}

function List({ items }: { items: readonly string[] }) {
  return (
    <ul className="flex flex-col gap-1">
      {items.map((item, index) => (
        <li key={index} className="font-mono wrap-anywhere tabular-nums">
          {item}
        </li>
      ))}
    </ul>
  )
}
