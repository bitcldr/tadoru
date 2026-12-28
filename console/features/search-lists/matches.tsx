import { RiArrowRightSLine } from "@remixicon/react"
import { useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Line } from "@/components/path/stops"
import { PageTab } from "@/components/shell/page-tab"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import type { SearchAnswer } from "@/lib/api/search"
import { formatCount } from "@/lib/format"
import { canOpen } from "@/lib/navigation"
import { textOf } from "@/lib/phrase"
import {
  cardLine,
  cardOpen,
  MATCH_TABS,
  type MatchRow,
  type MatchTab,
  matchTabs,
  shownTab,
} from "@/features/search-lists/answer"

// The label of each tab, and the line of a tab with no match.
const TAB_LABEL: Readonly<Record<MatchTab, string>> = {
  rules: "search.matches.rulesTab",
  lists: "search.matches.listsTab",
}
const TAB_EMPTY: Readonly<Record<MatchTab, string>> = {
  rules: "search.matches.noRules",
  lists: "search.matches.noLists",
}

type MatchesProps = {
  answer: SearchAnswer
  // The tab of the address, or undefined where the address has none.
  tab: MatchTab | undefined
  onTab: (tab: MatchTab) => void
}

// "Rules that cover the name": each rule that covers the name, in the order of the test, with
// what it did and a link to the page that changes it. Two tabs split the rules: the rules of the
// blocklists, and every other rule. Each tab gives its count. The tab of the address shows, else
// the first tab with a match. With no match, the section gives one line and no tab. The page
// mounts it again for each answer, so the cards that the user opened close for a new answer.
export function Matches({ answer, tab, onTab }: MatchesProps) {
  const { t, i18n } = useTranslation()
  const tabs = useMemo(() => matchTabs(answer), [answer])
  const shown = shownTab(tab, tabs)
  // The cards that the user turned from their start, by tab and place. A hidden tab keeps them.
  const [turned, setTurned] = useState<ReadonlySet<string>>(new Set())
  const turn = (key: string) => {
    const next = new Set(turned)
    if (!next.delete(key)) next.add(key)
    setTurned(next)
  }
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-base font-semibold">{t("search.matches.title")}</h2>
      <p className="text-muted-foreground text-sm">
        <Line line={{ key: "search.matches.intro", values: { group: answer.group } }} />
      </p>
      {answer.matches.length === 0 ? (
        <p className="rounded-lg border border-dashed p-4 text-sm">
          <Line line={{ key: "search.matches.empty", values: { group: answer.group } }} />
        </p>
      ) : (
        <Tabs value={shown} onValueChange={(value: MatchTab) => onTab(value)} className="mt-2 gap-4">
          <TabsList aria-label={t("search.matches.tabs")}>
            {MATCH_TABS.map((each) => (
              <PageTab key={each} value={each}>
                {t(TAB_LABEL[each])}
                <span className="text-muted-foreground tabular-nums">
                  {formatCount(tabs[each].length, i18n.language)}
                </span>
              </PageTab>
            ))}
          </TabsList>
          {MATCH_TABS.map((each) => (
            <TabsContent key={each} value={each}>
              {tabs[each].length === 0 ? (
                <p className="rounded-lg border border-dashed p-4 text-sm">
                  <Line line={{ key: TAB_EMPTY[each], values: { group: answer.group } }} />
                </p>
              ) : (
                <ul className="flex flex-col gap-2">
                  {tabs[each].map((row, index) => {
                    // A rule can cover the name twice, as a block and as an allow, so the place
                    // is the key.
                    const key = `${each}-${index}`
                    return (
                      <MatchCard
                        key={key}
                        row={row}
                        tab={each}
                        open={cardOpen(tabs[each].length, turned.has(key))}
                        onTurn={() => turn(key)}
                      />
                    )
                  })}
                </ul>
              )}
            </TabsContent>
          ))}
        </Tabs>
      )}
    </section>
  )
}

type MatchCardProps = { row: MatchRow; tab: MatchTab; open: boolean; onTurn: () => void }

// One rule as a card. Its button is one line: the list or the rule, what the rule does to the
// name, and the key fact. Each value that does not name itself has a short gray label, with the
// words of the open card. A click, Enter or Space opens the details under it, and the focus stays
// on the button. The card of the rule that decides has a mark at its left edge, with a word for a
// screen reader. The card has no state color, because the stop of the decision has it.
function MatchCard({ row, tab, open, onTurn }: MatchCardProps) {
  const { t } = useTranslation()
  const id = useId()
  const { lead, fact, factLabel } = cardLine(row, tab)
  const { link, ...where } = row.where
  const session = useSession()
  return (
    <li className={`rounded-lg border text-sm ${row.decides ? "shadow-[inset_3px_0_0_var(--color-foreground)]" : ""}`}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={onTurn}
        className="hover:bg-muted/50 focus-visible:ring-ring/50 flex w-full items-start gap-2 rounded-lg px-3 py-2.5 text-left outline-none focus-visible:ring-3"
      >
        <RiArrowRightSLine
          aria-hidden="true"
          className={`mt-0.5 size-4 shrink-0 transition-transform motion-reduce:transition-none ${open ? "rotate-90" : ""}`}
        />
        <span className="flex min-w-0 flex-1 flex-wrap gap-x-4 gap-y-1">
          <span className="wrap-anywhere max-md:basis-full">
            {row.decides ? <span className="sr-only">{t("search.matches.decides")}: </span> : null}
            <Line line={lead} />
          </span>
          <span>
            <ValueLabel text={t("search.matches.action")} />
            {textOf(row.action, t)}
          </span>
          <span>
            <ValueLabel text={t("search.matches.effect")} />
            {textOf(row.effect, t)}
          </span>
          <span className="wrap-anywhere">
            {factLabel === null ? null : <ValueLabel text={t(factLabel)} />}
            <Line line={fact} />
          </span>
        </span>
      </button>
      <div id={id} hidden={!open} className="border-t px-3 py-3 md:pl-9">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2">
          <dt className="text-muted-foreground">{t("search.matches.effect")}</dt>
          <dd>{textOf(row.effect, t)}</dd>
          <dt className="text-muted-foreground">{t("search.matches.action")}</dt>
          <dd>{textOf(row.action, t)}</dd>
          {/* A built-in name has no rule, and "Kind of rule" names it. */}
          {row.rule.kind === "rule" ? (
            <>
              <dt className="text-muted-foreground">{t("search.matches.rule")}</dt>
              <dd className="font-mono wrap-anywhere">{row.rule.rule}</dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">{t("search.matches.kind")}</dt>
          <dd>{textOf(row.origin, t)}</dd>
          <dt className="text-muted-foreground">{t("search.matches.where")}</dt>
          <dd className="wrap-anywhere">
            {link === null || !canOpen(session, link.to) ? (
              <Line line={where} />
            ) : (
              <NavLink {...link} className="underline underline-offset-4">
                <Line line={where} />
              </NavLink>
            )}
          </dd>
        </dl>
      </div>
    </li>
  )
}

// The label of a value of the closed line of a card, in small gray text. It ends with a space, so
// a copy or a screen reader keeps the label apart from the value. The line has no header at any
// width, so the label shows on a wide screen too, where PhoneLabel hides.
function ValueLabel({ text }: { text: string }) {
  return <span className="text-muted-foreground mr-1">{text} </span>
}
