import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useRef } from "react"
import { Trans, useTranslation } from "react-i18next"

import { Empty } from "@/components/feedback/states"
import { PageTab } from "@/components/shell/page-tab"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import type { CacheView } from "@/lib/api/cache"
import { Below } from "@/features/cache/below"
import { Answers, Delegation, ForwardLine } from "@/features/cache/entries"
import { answerCount, belowHidden, type CacheTab, partsOf, type ShownTab } from "@/features/cache/tabs"
import { rootHelp } from "@/features/cache/view"
import { ROOT } from "@/lib/dns-name"

type PartsProps = {
  view: CacheView
  // A read runs, so "Show more" waits.
  busy: boolean
  onMore: () => void
}

// The name and what the cache holds for it, in the tabs "Names below",
// "Answers" and "Zone cut" (decision 482). Only the tabs with something in
// them show. One tab shows as its content under its label, with no tab bar.
// The root gets its name in words and a line that says what it is. It holds
// nothing of its own on most servers, so an empty root shows no empty box.
// Where the privacy settings hide the names below a name other than the
// root, a line under the name says so, and no tab holds only that line.
export function NameParts({ view, busy, onMore }: PartsProps) {
  const { t } = useTranslation()
  const requested = useSearch({ from: "/dashboard/cache", select: (search) => search.tab })
  const layout = partsOf(view, requested)
  const root = view.name === ROOT
  // The line of the forwarder goes with the answers. With no answers, it
  // still shows, because it says where the answers go.
  const answers = answerCount(view) > 0
  const part = (id: CacheTab) => <TabPart id={id} view={view} busy={busy} onMore={onMore} />
  let body: React.ReactNode = null
  if (layout.kind === "tabs") {
    body = <NameTabs tabs={layout.tabs} active={layout.active} part={part} />
  } else if (layout.kind === "one") {
    body = (
      <section className="flex flex-col gap-3">
        <h3 className="flex items-baseline gap-2 font-semibold">
          {t(layout.tab.label)}
          <span className="text-sm font-normal">
            <TabCount tab={layout.tab} />
          </span>
        </h3>
        {part(layout.tab.id)}
      </section>
    )
  } else if (!root) {
    body = <Empty title={t("cache.empty")} description={t("cache.emptyHelp")} />
  }
  return (
    <section className="flex flex-col gap-4">
      {root ? (
        <div className="flex flex-col gap-1">
          <h2 className="text-lg font-semibold">{t("cache.root")}</h2>
          <p className="text-muted-foreground text-sm">
            <Trans
              i18nKey={rootHelp(view)}
              components={{ dot: <code className="bg-muted text-foreground rounded px-1.5 font-mono" /> }}
            />
          </p>
        </div>
      ) : (
        <h2 className="font-mono text-lg font-semibold break-all">{view.name}</h2>
      )}
      {view.forward && !answers ? <ForwardLine forward={view.forward} /> : null}
      {belowHidden(view) ? (
        <p className="text-sm">
          <span className="text-muted-foreground mr-2">{t("cache.namesBelow")}</span>
          {t("cache.hidden")}
        </p>
      ) : null}
      {body}
    </section>
  )
}

function TabPart({ id, view, busy, onMore }: PartsProps & { id: CacheTab }) {
  switch (id) {
    case "below":
      return <Below view={view} busy={busy} onMore={onMore} />
    case "answers":
      return <Answers view={view} />
    case "cut":
      return view.delegation ? <Delegation delegation={view.delegation} namesHidden={view.names_hidden} /> : null
  }
}

// The count of a tab, in gray tabular figures, such as "12" or "100+".
function TabCount({ tab }: { tab: ShownTab }) {
  const { t } = useTranslation()
  if (tab.count === null) return null
  return <span className="text-muted-foreground tabular-nums">{t(tab.count.key, tab.count.values)}</span>
}

type TabsProps = { tabs: readonly ShownTab[]; active: CacheTab; part: (id: CacheTab) => React.ReactNode }

// The tab bar and the active tab. The tab is ?tab= in the address, so Back
// and a link keep it. A click replaces the address, so Back leaves the name
// and does not walk through the tabs. The arrow keys move between the tabs,
// and Enter or Space opens one.
function NameTabs({ tabs, active, part }: TabsProps) {
  const { t } = useTranslation()
  const search = useSearch({ from: "/dashboard/cache" })
  const navigate = useNavigate()
  // On a phone the tab bar can be wider than the screen, so it scrolls
  // sideways in its own box. The active tab comes into view in that box when
  // the page opens and when the tab changes. The page itself does not move.
  const strip = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const box = strip.current
    const tab = box?.querySelector<HTMLElement>("[role=tab][aria-selected=true]")
    if (!box || !tab) return
    const edges = box.getBoundingClientRect()
    const place = tab.getBoundingClientRect()
    if (place.right > edges.right) box.scrollLeft += place.right - edges.right
    else if (place.left < edges.left) box.scrollLeft -= edges.left - place.left
  }, [active])
  const open = (value: unknown) =>
    void navigate({ to: "/cache/", search: { ...search, tab: String(value) }, replace: true, resetScroll: false })
  return (
    <Tabs value={active} onValueChange={open} className="gap-4">
      <div ref={strip} className="-m-1 overflow-x-auto p-1">
        <TabsList aria-label={t("cache.tabs")}>
          {tabs.map((tab) => (
            <PageTab key={tab.id} value={tab.id}>
              {t(tab.label)}
              <TabCount tab={tab} />
            </PageTab>
          ))}
        </TabsList>
      </div>
      {tabs.map((tab) => (
        <TabsContent
          key={tab.id}
          value={tab.id}
          // The open panel is a focus stop after the tabs, so it shows the ring.
          // outline-none of TabsContent sets the style of the outline to none,
          // so the ring names its style.
          className="focus-visible:outline-ring flex flex-col gap-4 rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-solid"
        >
          {part(tab.id)}
        </TabsContent>
      ))}
    </Tabs>
  )
}
