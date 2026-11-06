import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { devicesQuery } from "@/lib/api/devices"
import { keys } from "@/lib/api/keys"
import type { Problem } from "@/lib/api/problem"
import type { SearchAsk } from "@/lib/api/search"
import type { Translate } from "@/lib/feedback/problem-message"
import { searchHref, type SearchTarget } from "@/lib/navigation"
import type { MatchTab } from "@/features/search-lists/answer"
import { askOf, type FieldErrors, searchMove } from "@/features/search-lists/ask"
import { SearchForm } from "@/features/search-lists/form"
import { Matches } from "@/features/search-lists/matches"
import { SearchedPath } from "@/features/search-lists/path"
import { searchFailure, searchQuery } from "@/features/search-lists/reads"

// The ask of a disabled query, while the address holds no search. It never goes to the server.
const NO_ASK: SearchAsk = { name: "", client: "" }

// Search lists: what the blocking test does with one name for one device (docs/07-parity/
// 04-tools.md). The view is in the query string. When it holds a name and a device, the page
// searches at once, so a link or a reload shows the answer. The page writes nothing, and it does
// not poll, because the server runs one search at a time (ADR-009).
export function SearchLists() {
  const { t } = useTranslation()
  // The tab is a view of the answer, so the form and the search do not read it.
  const { tab, ...fields } = useSearch({ from: "/dashboard/tools/search-lists" })
  const names = useDeviceNames()
  const wanted = fields.name !== undefined && (fields.device !== undefined || fields.client !== undefined)
  const check = wanted ? askOf(fields, names) : null
  const ask = check?.ok ? check.ask : null
  const query = useQuery({ ...searchQuery(ask ?? NO_ASK), enabled: ask !== null })
  const failure = ask === null || query.error === null ? null : searchFailure(query.error)
  const go = useGo()
  const openTab = useOpenTab()
  const id = useId()
  const answer = useRef<HTMLElement>(null)
  // The time of a search that the user started. When its answer lands, the focus moves to it.
  const asked = useRef<number | null>(null)

  // The device left clients.toml, so the list of the field reads again and loses it.
  const client = useQueryClient()
  useEffect(() => {
    if (failure === "no-client") void client.invalidateQueries({ queryKey: keys.settings("clients") })
  }, [failure, client])

  // The answer of a search that the user started takes the focus, so a keyboard and a screen
  // reader go on from it. A refusal moves the focus to its words.
  const landed = Math.max(query.dataUpdatedAt, query.errorUpdatedAt)
  useEffect(() => {
    const at = asked.current
    if (at === null || query.isFetching || landed < at) return
    asked.current = null
    const target =
      failure === "no-client"
        ? document.getElementById(`${id}-device`)
        : failure === "refused"
          ? document.getElementById(`${id}-refusal`)
          : answer.current
    target?.focus()
  }, [query.isFetching, landed, failure, id])

  const errors: FieldErrors =
    check !== null && !check.ok
      ? check.errors
      : failure === "no-client" && ask?.client !== undefined
        ? { device: { key: "search.noClient", values: { client: ask.client } } }
        : {}

  // "Search" with the same fields searches again, because a list can change between two searches.
  // It drops the tab in place, so the new answer opens on the tab of its own rule.
  function onSearch(next: SearchAsk, typed: string) {
    asked.current = Date.now()
    const move = searchMove({ ...fields, tab }, targetOf(next, typed))
    if (move.kind === "again" && ask !== null) {
      if (move.dropTab) go(next, typed, true)
      void query.refetch()
    } else go(next, typed)
  }

  // "Try again" gives its place to the answer, so the focus stays on the answer while it reads.
  function retry() {
    asked.current = Date.now()
    answer.current?.focus()
    void query.refetch()
  }

  const shown = ask !== null && failure !== "refused" && failure !== "no-client"
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold">{t("search.title")}</h1>
        <p className="text-muted-foreground max-w-prose">{t("search.intro")}</p>
      </header>
      <SearchForm id={id} fields={fields} errors={errors} busy={query.isFetching} onSearch={onSearch} />
      {check === null ? <p className="text-muted-foreground">{t("search.before")}</p> : null}
      {failure === "refused" ? <ProblemLines id={`${id}-refusal`} problem={query.error} /> : null}
      {shown ? (
        <section
          ref={answer}
          tabIndex={-1}
          aria-label={t("search.answer")}
          aria-live="polite"
          aria-busy={query.isFetching}
          className="focus-visible:ring-ring/50 rounded-lg border p-4 outline-none focus-visible:ring-3 md:p-6"
        >
          {query.isFetching ? (
            <Loading rows={6} className="h-6" />
          ) : query.error !== null ? (
            <Failure problem={shownProblem(query.error, t)} onRetry={retry} />
          ) : query.data === undefined ? null : (
            <SearchedPath answer={query.data} ask={ask} />
          )}
        </section>
      ) : null}
      {shown && !query.isFetching && query.error === null && query.data !== undefined ? (
        // A new answer closes the cards that the user opened.
        <Matches key={query.dataUpdatedAt} answer={query.data} tab={tab} onTab={openTab} />
      ) : null}
    </div>
  )
}

// The problem as the page shows it. Another search gets the words of the page. A server that
// cannot search gets the words of the page, with the words of the server under them.
function shownProblem(problem: Problem, t: Translate): Problem {
  switch (searchFailure(problem)) {
    case "busy":
      return { ...problem, title: t("search.busy"), detail: undefined }
    case "unavailable":
      return { ...problem, title: t("search.unavailable"), detail: problem.detail ?? problem.title }
    default:
      return problem
  }
}

// The address of a search: the name as the user typed it, the device or the client of the ask,
// and the type.
function targetOf(ask: SearchAsk, typed: string): SearchTarget {
  const device = ask.device === undefined ? { client: ask.client } : { device: ask.device }
  return { name: typed, ...device, type: ask.type }
}

// Writes the search into the address, so Back goes to the search before. `replace` writes it in
// place of the address, for a search of the same fields.
function useGo() {
  const navigate = useNavigate()
  return (ask: SearchAsk, typed: string, replace = false) =>
    void navigate({ ...searchHref(targetOf(ask, typed)), replace, resetScroll: false })
}

// Opens a tab of the rules. It replaces the address and keeps the search, so Back leaves the
// search and does not walk through the tabs, as on the other pages with tabs.
function useOpenTab() {
  const navigate = useNavigate()
  return (tab: MatchTab) =>
    void navigate({
      to: "/tools/search-lists/",
      search: (search) => ({ ...search, tab }),
      replace: true,
      resetScroll: false,
    })
}

// The names of the devices of GET /api/clients, which the check of a typed device reads, or null
// while they read and after a failed read.
function useDeviceNames(): string[] | null {
  const { data } = useQuery(devicesQuery())
  return data === undefined ? null : data.clients.map((client) => client.name)
}
