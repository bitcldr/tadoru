import { RiArrowRightSLine } from "@remixicon/react"
import {
  keepPreviousData,
  useInfiniteQuery,
  type UseInfiniteQueryResult,
  useQuery,
  type UseQueryResult,
} from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading } from "@/components/feedback/states"
import { ChoiceBox } from "@/components/forms/choice-box"
import { SearchField } from "@/components/forms/search-field"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import {
  type CacheList,
  domainOf,
  exactName,
  isFolder,
  LABEL_ORDERS,
  listHref,
  rowMarks,
  searchText,
  topOf,
  wholeHref,
} from "@/features/cache/list"
import { Marks } from "@/features/cache/marks"
import { cacheQuery, searchQuery } from "@/features/cache/reads"
import { childName } from "@/features/cache/view"
import type { BelowEntry, CachedName, CachedNames, CacheView, TroubleState } from "@/lib/api/cache"
import type { Problem } from "@/lib/api/problem"
import { isBusy } from "@/lib/busy-retry"
import { ROOT } from "@/lib/dns-name"
import { failed } from "@/lib/feedback/toast"
import type { Translate } from "@/lib/feedback/problem-message"
import { withoutFinalDot } from "@/lib/record-line"
import { cn } from "@/lib/utils"

// How long the field waits after the last key before the server searches. Each search walks the
// whole cache, so the page does not start one for each letter.
const SEARCH_WAIT_MS = 300

type PaneProps = {
  ref: React.Ref<HTMLElement>
  list: CacheList
  // The open name, or null where the address holds a text that is no name.
  open: string | null
  root: UseQueryResult<CacheView, Problem>
  className: string
}

// The names that the cache holds: the search, the filters, and the list. With no search and no
// filter, the list is a tree of two levels: the last label of the names, and the domains under it.
// The names below a domain show with the domain, on the other side of the page. A search or a
// filter gives a flat list of whole names, from the whole cache.
export function NamesPane({ ref, list, open, root, className }: PaneProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const errorId = useId()
  const field = useRef<HTMLInputElement>(null)
  const name = open ?? ROOT
  const move = (next: Partial<CacheList>) =>
    void navigate({ ...listHref({ ...list, ...next }, name, true), replace: true, resetScroll: false })
  const [text, setText] = useSearchField(list.text, name, (value) => move({ text: value }))

  const hidden = root.data?.names_hidden ?? false
  const find = searchText(list.text)
  const flat = !hidden && (list.text.trim() !== "" || list.state !== null)
  const found = useInfiniteQuery({
    ...searchQuery(find ?? "", list.state),
    enabled: flat && find !== null,
    placeholderData: keepPreviousData,
  })
  // The counts of the filters are those of the names that the text finds.
  const counts = flat && find !== null && find !== "" && found.data ? found.data : root.data?.totals.answers
  const exact = exactName(text, hidden)
  const invalid = find === null && text === list.text

  // Back to the start: no open name, no search and no filter. The field drops a text that still waits.
  const showWhole = () => {
    setText("")
    void navigate({ ...wholeHref(list), resetScroll: false })
  }

  // The button goes with the search, so the field takes the focus.
  const showAll = () => {
    showWhole()
    field.current?.focus()
  }

  const openExact = (event: FormEvent) => {
    event.preventDefault()
    if (exact !== null) void navigate({ ...listHref({ ...list, text }, exact), resetScroll: false })
  }

  return (
    <section
      ref={ref}
      tabIndex={-1}
      aria-label={t("cache.names")}
      className={cn("min-w-0 flex-col outline-none @4xl:border-r", className)}
    >
      <form role="search" onSubmit={openExact} className="flex flex-col gap-3 border-b p-3">
        <SearchField
          value={text}
          onChange={setText}
          inputRef={field}
          mono
          words={{ label: t("cache.find"), hint: t("cache.find"), clear: t("cache.clearSearch") }}
          invalid={invalid}
          describedBy={invalid ? errorId : undefined}
        />
        {invalid ? (
          <p id={errorId} className="text-crimson text-sm">
            {t("cache.findInvalid")}
          </p>
        ) : null}
        {hidden ? null : (
          <div className="flex min-h-7 flex-wrap items-center justify-between gap-2">
            <div role="group" aria-label={t("cache.showOnly")} className="flex gap-2">
              {(["failed", "stale"] as const).map((state) => (
                <StateFilter
                  key={state}
                  state={state}
                  on={list.state === state}
                  count={counts?.[state]}
                  onClick={() => move({ state: list.state === state ? null : state })}
                />
              ))}
            </div>
            {flat ? null : (
              <ChoiceBox
                size="sm"
                aria-label={t("cache.order")}
                value={list.order}
                choices={LABEL_ORDERS.map((order) => ({ value: order, label: t(`cache.orders.${order}`) }))}
                onValueChange={(value) => {
                  const order = LABEL_ORDERS.find((each) => each === value)
                  if (order) move({ order })
                }}
              />
            )}
          </div>
        )}
        {exact === null ? null : (
          <Button type="submit" variant="outline" className="min-w-0 justify-start">
            <span className="min-w-0 truncate">
              {t("cache.openExact")} <span className="font-mono">{withoutFinalDot(exact)}</span>
            </span>
          </Button>
        )}
      </form>
      {/* A narrow page shows the list only while no name is open, so there the row has nothing to do. */}
      <div className="hidden border-b p-1.5 @4xl:block">
        <button
          type="button"
          aria-current={open === ROOT ? "true" : undefined}
          onClick={showWhole}
          className={cn(ROW_LINK, "w-full")}
        >
          <span>{t("cache.whole")}</span>
          {root.data ? <NameCount count={root.data.totals.answers.names} /> : null}
        </button>
      </div>
      {/* In a wide page the list scrolls in its own box, which is as high as the open name beside it. */}
      <div className="p-1.5 @4xl:h-0 @4xl:min-h-[36rem] @4xl:grow @4xl:overflow-y-auto">
        {flat ? (
          find === null ? null : (
            <Found query={found} list={list} open={name} onAll={showAll} />
          )
        ) : (
          <Tree root={root} list={list} open={name} />
        )}
      </div>
    </section>
  )
}

// The text of the field, and the text of the address after a pause. The address takes the last text
// alone. A text that comes from the address, such as with Back, takes the field. So does the text of
// the address when another name opens: a text that still waits belongs to the place before.
function useSearchField(value: string, place: string, onSettled: (text: string) => void) {
  const [text, setText] = useState(value)
  const [seen, setSeen] = useState(value)
  const [sent, setSent] = useState(value)
  const [at, setAt] = useState(place)
  if (place !== at) {
    setAt(place)
    setSeen(value)
    setSent(value)
    setText(value)
  } else if (value !== seen) {
    setSeen(value)
    if (value !== sent) {
      setSent(value)
      setText(value)
    }
  }
  const settle = useRef(onSettled)
  useEffect(() => {
    settle.current = onSettled
  })
  useEffect(() => {
    if (text === sent) return
    const timer = setTimeout(() => {
      setSent(text)
      settle.current(text)
    }, SEARCH_WAIT_MS)
    return () => clearTimeout(timer)
  }, [text, sent])
  return [text, setText] as const
}

type StateFilterProps = { state: TroubleState; on: boolean; count: number | undefined; onClick: () => void }

// "Failed 24": keeps the names with a type in the state. A second click shows every name again.
function StateFilter({ state, on, count, onClick }: StateFilterProps) {
  const { t } = useTranslation()
  return (
    <Button type="button" size="sm" variant={on ? "default" : "outline"} aria-pressed={on} onClick={onClick}>
      {t(`cache.states.${state}`)}
      {count === undefined ? null : <span className="tabular-nums">{t("cache.count", { total: count })}</span>}
    </Button>
  )
}

const ROW = "flex min-h-9 min-w-0 flex-1 items-center justify-between gap-3 rounded-md px-2 py-1 text-left text-sm"
const ROW_LINK = `${ROW} cursor-pointer hover:bg-muted/50 aria-[current=true]:bg-muted focus-visible:outline-ring focus-visible:outline-2 focus-visible:-outline-offset-2`

type RowProps = {
  list: CacheList
  // The whole name that the row opens, and the words that the row shows.
  name: string
  text: string
  entry: Pick<CachedName, "types" | "does_not_exist"> & { names?: number }
  current: boolean
  className?: string
}

// A row of the list: the name, its states, and how many names the cache holds at it and below it.
function NameRow({ list, name, text, entry, current, className }: RowProps) {
  return (
    <NavLink
      {...listHref(list, name, true)}
      resetScroll={false}
      aria-current={current ? "true" : undefined}
      className={cn(ROW_LINK, className)}
    >
      <span className="min-w-0 truncate font-mono">{text}</span>
      <span className="flex shrink-0 gap-3">
        <Marks marks={rowMarks(entry, list.state)} />
        {entry.names === undefined ? null : <NameCount count={entry.names} />}
      </span>
    </NavLink>
  )
}

// The number alone for the eye, and "7 names" for a screen reader.
function NameCount({ count }: { count: number }) {
  const { t } = useTranslation()
  return (
    <span className="text-muted-foreground tabular-nums">
      <span aria-hidden="true">{t("cache.count", { total: count })}</span>
      <span className="sr-only">{t("cache.belowCount", { count })}</span>
    </span>
  )
}

function busyProblem(problem: Problem, t: Translate): Problem {
  return isBusy(problem) ? { ...problem, detail: t("cache.busy") } : problem
}

// The states of a read of the list: gray rows, or its problem with "Try again".
function Waiting({
  query,
  rows,
}: {
  query: Pick<UseQueryResult<unknown, Problem>, "error" | "isFetching" | "refetch">
  rows: number
}) {
  const { t } = useTranslation()
  if (query.error && !query.isFetching) {
    return <Failure problem={busyProblem(query.error, t)} onRetry={() => void query.refetch()} />
  }
  return <Loading rows={rows} className="h-8" />
}

type TreeProps = { root: UseQueryResult<CacheView, Problem>; list: CacheList; open: string }

// The labels under the root. A label with names below it is a folder. The folder of the open name
// opens with it.
function Tree({ root, list, open }: TreeProps) {
  const { t } = useTranslation()
  const top = topOf(open)?.toLowerCase() ?? null
  const [unfolded, setUnfolded] = useState<ReadonlySet<string>>(() => new Set(top === null ? [] : [top]))
  const [seen, setSeen] = useState(top)
  if (top !== seen) {
    setSeen(top)
    if (top !== null) setUnfolded((now) => new Set(now).add(top))
  }
  const toggle = (label: string) =>
    setUnfolded((now) => {
      const next = new Set(now)
      if (!next.delete(label)) next.add(label)
      return next
    })
  if (root.data === undefined) return <Waiting query={root} rows={12} />
  if (root.data.names_hidden) return <p className="text-muted-foreground p-2 text-sm">{t("cache.hiddenHelp")}</p>
  if (root.data.below.length === 0) return <p className="text-muted-foreground p-2 text-sm">{t("cache.none")}</p>
  return (
    <ul className="flex flex-col">
      {root.data.below.map((entry) =>
        isFolder(entry) ? (
          <Folder
            key={entry.label}
            entry={entry}
            list={list}
            open={open}
            unfolded={unfolded.has(entry.label)}
            onToggle={() => toggle(entry.label)}
          />
        ) : (
          <li key={entry.label} className="flex">
            <NameRow
              list={list}
              name={childName(ROOT, entry.label)}
              text={entry.label}
              entry={entry}
              current={childName(ROOT, entry.label) === open}
              className="pl-8"
            />
          </li>
        ),
      )}
      <Cut view={root.data} />
    </ul>
  )
}

type FolderProps = { entry: BelowEntry; list: CacheList; open: string; unfolded: boolean; onToggle: () => void }

function Folder({ entry, list, open, unfolded, onToggle }: FolderProps) {
  const domainsId = useId()
  return (
    <li>
      <button
        type="button"
        aria-expanded={unfolded}
        aria-controls={unfolded ? domainsId : undefined}
        onClick={onToggle}
        className={cn(ROW_LINK, "w-full")}
      >
        <span className="flex min-w-0 items-center gap-2">
          <RiArrowRightSLine
            aria-hidden="true"
            className={cn(
              "text-muted-foreground size-4 shrink-0 transition-transform motion-reduce:transition-none",
              unfolded && "rotate-90",
            )}
          />
          <span className="min-w-0 truncate font-mono">{entry.label}</span>
        </span>
        <NameCount count={entry.names} />
      </button>
      {unfolded ? <Domains id={domainsId} top={childName(ROOT, entry.label)} list={list} open={open} /> : null}
    </li>
  )
}

// The domains of a folder. The row of the open name's domain is marked, also while a name below the
// domain is open.
function Domains({ id, top, list, open }: { id: string; top: string; list: CacheList; open: string }) {
  const { t } = useTranslation()
  const query = useQuery({ ...cacheQuery(top, list.order), placeholderData: keepPreviousData })
  if (query.data === undefined) {
    return (
      <div id={id} className="py-1 pl-8">
        <Waiting query={query} rows={3} />
      </div>
    )
  }
  const openDomain = domainOf(open)
  return (
    <ul id={id} className="flex flex-col">
      {query.data.below.map((entry) => {
        const name = childName(top, entry.label)
        return (
          <li key={entry.label} className="flex">
            <NameRow
              list={list}
              name={name}
              text={entry.label}
              entry={entry}
              current={name === openDomain}
              className="pl-12"
            />
          </li>
        )
      })}
      {query.data.below.length === 0 ? (
        <li className="text-muted-foreground py-1 pl-12 text-sm">{t("cache.noDomains")}</li>
      ) : null}
      <Cut view={query.data} />
    </ul>
  )
}

// A list that is longer than one read says so, and points at the search.
function Cut({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  if (view.below.length >= view.below_total) return null
  return (
    <li className="text-muted-foreground p-2 text-sm">
      {t("cache.listCut", { shown: view.below.length, total: view.below_total })}
    </li>
  )
}

type FoundProps = {
  query: UseInfiniteQueryResult<CachedNames, Problem>
  list: CacheList
  open: string
  onAll: () => void
}

// The names that the search and the filter find, with their count. A wide page has the row "Whole
// cache" above them in place of "Show all names".
function Found({ query, list, open, onAll }: FoundProps) {
  const { t } = useTranslation()
  const { data } = query
  if (data === undefined) return <Waiting query={query} rows={8} />
  if (data.names_hidden) return <p className="text-muted-foreground p-2 text-sm">{t("cache.hiddenHelp")}</p>
  const showMore = async () => {
    const result = await query.fetchNextPage()
    if (result.isFetchNextPageError) failed(busyProblem(result.error, t), t)
  }
  const words = list.state === null ? "cache.found" : `cache.foundState.${list.state}`
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center justify-between gap-x-3 px-2 py-1 text-sm">
        <p role="status" className="tabular-nums">
          {t(data.total === 0 ? "cache.foundNone" : words, { count: data.total })}
        </p>
        <Button type="button" variant="link" size="sm" className="px-0 @4xl:hidden" onClick={onAll}>
          {t("cache.showAll")}
        </Button>
      </div>
      {query.isRefetchError ? <Waiting query={query} rows={1} /> : null}
      <ul className="flex flex-col">
        {data.names.map((entry) => (
          <li key={entry.name} className="flex">
            <NameRow
              list={list}
              name={entry.name}
              text={withoutFinalDot(entry.name)}
              entry={entry}
              current={entry.name === open}
            />
          </li>
        ))}
      </ul>
      {query.hasNextPage ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="m-2 self-start"
          disabled={query.isFetching}
          onClick={() => void showMore()}
        >
          {t("cache.more")}
        </Button>
      ) : null}
    </div>
  )
}
