import { useTranslation } from "react-i18next"

import { STATE_CLASS } from "@/features/zones/state-class"
import type { StubPanel as Panel } from "@/features/zones/stub/stub"
import type { StateWord } from "@/features/zones/view"
import { textOf } from "@/lib/phrase"

// The panel of a stub zone: where its servers come from, the servers, the
// last refresh, the state and the timers. Names, addresses and times use the
// mono face with tabular figures.
export function StubPanel({ panel }: { panel: Panel }) {
  const { t } = useTranslation()
  const { state } = panel
  return (
    <dl className="grid gap-x-6 gap-y-4 rounded-lg border p-4 text-sm sm:grid-cols-[10rem_1fr]">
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
