"use client"

import { Suspense, useEffect, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { RuleRows } from "@/components/rules/rule-list"
import { PageTab } from "@/components/shell/page-tab"
import { Input } from "@/components/ui/input"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useAddressTab } from "@/hooks/use-address-tab"
import { useListsEdit } from "@/hooks/use-lists-edit"
import { openTab } from "@/lib/address-tab"
import { formatCount } from "@/lib/format"
import { filterRows, type RuleList } from "@/lib/rules/entries"
import { emptyPhrase, RULE_LISTS, RULE_TABS, ruleTab, totalsOf } from "@/lib/rules/view"
import { draftOf, type ListsState, rowsOf } from "@/lib/settings/lists-draft"

// The Rules page: the names that the operator blocks or allows, and the
// patterns, of blocking.toml. Three tabs, one for each list, with the
// active tab in ?tab= (ADR-024.7). "Find a name" filters the rows of the
// active tab in the browser. The page reads the file on open and keeps the
// draft of the three lists (ADR-040, ADR-043). The design is in
// docs/03-filter/04-rules.md.
export function Rules() {
  const { t } = useTranslation()
  const edit = useListsEdit(RULE_LISTS, "rule")
  const { state } = edit

  let body: React.ReactNode
  if (!state.loaded) {
    body =
      edit.panel.problem && !edit.reading ? (
        <Failure problem={edit.panel.problem} onRetry={edit.readAgain} />
      ) : (
        <Loading rows={6} className="h-10" />
      )
  } else {
    body = (
      // The static export needs a Suspense boundary around useSearchParams.
      <Suspense fallback={<Loading rows={6} className="h-10" />}>
        <RuleTabs state={state} />
      </Suspense>
    )
  }

  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <h1 className="text-2xl font-semibold">{t("rules.title")}</h1>
        {state.loaded ? (
          <p className="text-muted-foreground flex flex-wrap gap-x-3 tabular-nums">
            {totalsOf(state).map((total) => (
              <span key={total.key}>{t(total.key, total.values)}</span>
            ))}
          </p>
        ) : null}
      </header>
      {edit.panel.problem && state.loaded ? <ProblemLines problem={edit.panel.problem} /> : null}
      {body}
    </div>
  )
}

// The three tabs, the filter, and the list of the active tab. The filter
// stays when the tab changes. Only the active list is drawn, because a
// hidden list has no height to measure.
function RuleTabs({ state }: { state: ListsState }) {
  const { t, i18n } = useTranslation()
  const active = useAddressTab(ruleTab)
  const [filter, setFilter] = useState("")
  // On a phone the tabs scroll sideways, so the active tab comes into view
  // when the page opens and when the tab changes.
  const strip = useRef<HTMLDivElement>(null)
  useEffect(() => {
    strip.current
      ?.querySelector<HTMLElement>("[role=tab][aria-selected=true]")
      ?.scrollIntoView({ block: "nearest", inline: "nearest" })
  }, [active])
  return (
    <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-4">
      {/* On a phone the list scrolls sideways in its own box. */}
      <div ref={strip} className="-m-1 overflow-x-auto p-1">
        <TabsList aria-label={t("rules.tabs")}>
          {RULE_TABS.map((tab) => (
            <PageTab key={tab.id} value={tab.id}>
              {t(tab.label)}
              <span className="text-muted-foreground tabular-nums">
                {formatCount(draftOf(state, tab.id).list.length, i18n.language)}
              </span>
            </PageTab>
          ))}
        </TabsList>
      </div>
      <Input
        type="search"
        value={filter}
        onChange={(event) => setFilter(event.target.value)}
        placeholder={t("rules.find")}
        aria-label={t("rules.find")}
        className="max-w-sm"
      />
      {RULE_TABS.map((tab) => (
        <TabsContent key={tab.id} value={tab.id}>
          <ListOf list={tab.id} label={t(tab.label)} state={state} filter={filter} />
        </TabsContent>
      ))}
    </Tabs>
  )
}

function ListOf({ list, label, state, filter }: { list: RuleList; label: string; state: ListsState; filter: string }) {
  const { t } = useTranslation()
  const rows = useMemo(() => filterRows(rowsOf(state, list), list, filter), [state, list, filter])
  if (rows.length === 0) {
    const words = emptyPhrase(list, filter)
    return <Empty title={t(words.key, words.values)} />
  }
  return <RuleRows list={list} rows={rows} label={label} filter={filter} />
}
