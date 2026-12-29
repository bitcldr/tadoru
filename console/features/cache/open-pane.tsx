import { RiArrowLeftSLine, RiArrowRightSLine, RiCloseLine } from "@remixicon/react"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useQuery } from "@tanstack/react-query"
import { Fragment, useId, useMemo, useState } from "react"
import { Trans, useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { Pager } from "@/components/tables/pager"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button, buttonVariants } from "@/components/ui/button"
import { Answers, Delegation, ForwardLine } from "@/features/cache/entries"
import { type Flushes, NameFlushes } from "@/features/cache/flush"
import { type CacheList, listHref, marksOf, noteOf, wholeHref } from "@/features/cache/list"
import { Marks } from "@/features/cache/marks"
import { cacheQuery } from "@/features/cache/reads"
import { answerCount, childName, crumbsAbove, nameFlushes } from "@/features/cache/view"
import type { BelowEntry, CacheView } from "@/lib/api/cache"
import { isBusy } from "@/lib/busy-retry"
import { ROOT } from "@/lib/dns-name"
import { pageMoves, pageOfStart, pagePlace } from "@/lib/pages"
import { cn } from "@/lib/utils"

type PaneProps = {
  ref: React.Ref<HTMLElement>
  list: CacheList
  open: string | null
  flushes: Flushes
  className: string
}

// The open name: the way up, its flushes, what the cache holds at it, the names below it and the
// servers of its zone. With no open name, the numbers of the whole cache.
export function OpenPane({ ref, list, open, flushes, className }: PaneProps) {
  const { t } = useTranslation()
  return (
    <section
      ref={ref}
      tabIndex={-1}
      aria-label={t("cache.openName")}
      className={cn(
        "fit:min-h-0 fit:overflow-y-auto fit:*:shrink-0 relative min-w-0 flex-col gap-6 p-4 outline-none @4xl:p-5",
        className,
      )}
    >
      {open === ROOT ? null : (
        <NavLink
          {...listHref(list, ROOT)}
          resetScroll={false}
          className={cn(buttonVariants({ variant: "outline" }), "self-start @4xl:hidden")}
        >
          <RiArrowLeftSLine aria-hidden="true" data-icon="inline-start" />
          {t("cache.back")}
        </NavLink>
      )}
      {open === null ? (
        <p role="alert" className="text-crimson text-sm">
          {t("cache.nameInvalid")}
        </p>
      ) : (
        // A new name mounts a new part, so nothing of the old name stays: not its folded parts, not
        // the page of its table.
        <Name key={open} list={list} name={open} flushes={flushes} />
      )}
    </section>
  )
}

function Name({ list, name, flushes }: { list: CacheList; name: string; flushes: Flushes }) {
  const { t } = useTranslation()
  const query = useQuery(cacheQuery(name, list.order))
  const { data: view, error } = query
  const problem = error && isBusy(error) ? { ...error, detail: t("cache.busy") } : error
  return (
    <>
      {name === ROOT ? null : <NameHeading list={list} name={name} view={view} flushes={flushes} />}
      {view ? (
        <>
          <StaleProblem problem={query.isFetching ? null : problem} />
          {name === ROOT ? <WholeCache view={view} flushes={flushes} /> : <Parts list={list} view={view} />}
        </>
      ) : problem && !query.isFetching ? (
        <Failure problem={problem} onRetry={() => void query.refetch()} />
      ) : (
        <Loading rows={5} className="h-9" />
      )}
    </>
  )
}

type HeadingProps = { list: CacheList; name: string; view: CacheView | undefined; flushes: Flushes }

function NameHeading({ list, name, view, flushes }: HeadingProps) {
  const { t } = useTranslation()
  const note = view ? noteOf(view) : null
  return (
    <div className="flex flex-col items-start gap-3">
      <div className="flex w-full items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <Crumbs list={list} name={name} />
          <h2 className="font-mono text-lg font-semibold break-all">{view?.name ?? name}</h2>
          {note ? <p className="text-muted-foreground text-sm tabular-nums">{t(note.key, note.values)}</p> : null}
        </div>
        {/* A narrow page has "Back to the list" in its place. */}
        <NavLink
          {...listHref(list, ROOT)}
          resetScroll={false}
          aria-label={t("cache.close")}
          title={t("cache.close")}
          className={cn(buttonVariants({ variant: "ghost", size: "icon-sm" }), "hidden @4xl:inline-flex")}
        >
          <RiCloseLine aria-hidden="true" />
        </NavLink>
      </div>
      {view ? <NameFlushes flushes={flushes} name={view.name} kinds={nameFlushes(view)} /> : null}
    </div>
  )
}

// The names above the open name, from the root down, as links: the way up. The heading under them
// names the name itself. The root shows as "Whole cache", not as its dot, and its link also clears the
// search and the filter, as the row of that name in the list does.
function Crumbs({ list, name }: { list: CacheList; name: string }) {
  const { t } = useTranslation()
  return (
    <Breadcrumb aria-label={t("cache.crumbs")} className="min-w-0">
      <BreadcrumbList className="font-mono">
        {crumbsAbove(name).map((crumb, index) => (
          <Fragment key={crumb.name}>
            {index > 0 ? <BreadcrumbSeparator /> : null}
            <BreadcrumbItem>
              <BreadcrumbLink
                className={index === 0 ? "font-sans" : undefined}
                render={
                  <NavLink
                    {...(crumb.name === ROOT ? wholeHref(list) : listHref(list, crumb.name, true))}
                    resetScroll={false}
                  />
                }
              >
                {crumb.name === ROOT ? t("cache.whole") : crumb.label}
              </BreadcrumbLink>
            </BreadcrumbItem>
          </Fragment>
        ))}
      </BreadcrumbList>
    </Breadcrumb>
  )
}

// What the cache holds at the name, each part only where there is something in it.
function Parts({ list, view }: { list: CacheList; view: CacheView }) {
  const { t } = useTranslation()
  const answers = answerCount(view) > 0
  // The domains of a name of one label are in the list beside it, except while the list shows what a
  // search found, and in a narrow page, which hides the list.
  const inList = crumbsAbove(view.name).length === 1 && list.text === "" && list.state === null
  const below = view.below.length > 0
  return (
    <>
      {view.forward && !answers ? <ForwardLine forward={view.forward} /> : null}
      {view.names_hidden ? (
        <p className="text-sm">
          <span className="text-muted-foreground mr-2">{t("cache.namesBelow")}</span>
          {t("cache.hidden")}
        </p>
      ) : null}
      {answers ? (
        <section className="flex flex-col gap-3">
          <h3 className="font-semibold">{t("cache.answers")}</h3>
          <Answers view={view} />
        </section>
      ) : null}
      {below && inList ? (
        <p className="text-muted-foreground hidden text-sm @4xl:block">{t("cache.domainsInList")}</p>
      ) : null}
      {below ? (
        <div className={inList ? "@4xl:hidden" : undefined}>
          <NamesBelow list={list} view={view} />
        </div>
      ) : null}
      {view.delegation ? <Servers delegation={view.delegation} namesHidden={view.names_hidden} /> : null}
      {!answers && !below && !view.delegation ? (
        <Empty title={t("cache.empty")} description={t("cache.emptyHelp")} />
      ) : null}
    </>
  )
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, BelowEntry>()

const BELOW_CLASS: Readonly<Record<string, ColumnClass>> = {
  name: { cell: "wrap-anywhere" },
  types: { cell: "font-mono" },
  state: { cell: "" },
}

const PAGE_SIZES = [10, 25, 50] as const
type PageSize = (typeof PAGE_SIZES)[number]

// The names directly below the open name, each with its types and states. A click opens one.
function NamesBelow({ list, view }: { list: CacheList; view: CacheView }) {
  const { t } = useTranslation()
  const headingId = useId()
  const [size, setSize] = useState<PageSize>(PAGE_SIZES[0])
  const [index, setIndex] = useState(0)
  const place = pagePlace(index, view.below.length, size)
  const moves = pageMoves(place)
  const rows = useMemo(() => view.below.slice(place.start, place.end), [view.below, place.start, place.end])
  // The parts of the list that a link carries, so the columns change only with them.
  const { text, state, order } = list
  const columns = useMemo(
    () =>
      helper.columns([
        helper.display({
          id: "name",
          header: t("cache.name"),
          cell: ({ row: { original: entry } }) => (
            <span className="flex flex-wrap items-baseline gap-x-3">
              <NavLink
                {...listHref({ text, state, order }, childName(view.name, entry.label), true)}
                resetScroll={false}
                className="decoration-muted-foreground/50 hover:decoration-foreground font-mono underline underline-offset-4"
              >
                {entry.label}
              </NavLink>
              {entry.names > 1 ? (
                <span className="text-muted-foreground tabular-nums">
                  {t("cache.belowCount", { count: entry.names })}
                </span>
              ) : null}
            </span>
          ),
        }),
        helper.display({
          id: "types",
          header: t("cache.types"),
          cell: ({ row }) => row.original.types.map((each) => each.type).join(", "),
        }),
        helper.display({
          id: "state",
          header: t("cache.state"),
          cell: ({ row }) => <BelowState entry={row.original} />,
        }),
      ]),
    [t, view.name, text, state, order],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (entry) => entry.label })
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <h3 id={headingId} className="font-semibold">
        {t("cache.namesBelow")}
      </h3>
      <DataTable table={table} label={t("cache.namesBelow")} phone="keep" columns={BELOW_CLASS} rowHeader="name" />
      {view.below.length > PAGE_SIZES[0] ? (
        <Pager
          words={{ label: t("cache.pages.label"), size: t("cache.pages.size") }}
          sizes={PAGE_SIZES}
          size={size}
          onSize={(next) => {
            setSize(next)
            setIndex(pageOfStart(place.start, next))
          }}
          place={t("cache.pages.place", { first: place.start + 1, last: place.end, total: place.total })}
          onNewer={moves.previous === null ? null : () => setIndex(moves.previous ?? 0)}
          onOlder={moves.next === null ? null : () => setIndex(moves.next ?? 0)}
        />
      ) : null}
      {view.below.length < view.below_total ? (
        <p className="text-muted-foreground text-sm">
          {t("cache.listCut", { shown: view.below.length, total: view.below_total })}
        </p>
      ) : null}
    </section>
  )
}

// The states of a name below, "Live" where every type is, and nothing where the name holds nothing
// itself.
function BelowState({ entry }: { entry: BelowEntry }) {
  const { t } = useTranslation()
  const marks = marksOf(entry)
  if (marks.length > 0) {
    return (
      <span className="flex flex-wrap gap-x-3">
        <Marks marks={marks} />
      </span>
    )
  }
  return entry.types.length > 0 ? <span className="text-muted-foreground">{t("cache.live")}</span> : null
}

type ServersProps = { delegation: NonNullable<CacheView["delegation"]>; namesHidden: boolean }

// The servers of the zone at the name, folded, because most users never need them. A zone whose
// servers all fail starts open, because that is why its names fail.
function Servers({ delegation, namesHidden }: ServersProps) {
  const { t } = useTranslation()
  const id = useId()
  const [opened, setOpened] = useState(delegation.failing)
  return (
    <section className="flex flex-col gap-3">
      <h3 className="font-semibold">
        <Button
          type="button"
          variant="ghost"
          className="-ml-2.5"
          aria-expanded={opened}
          aria-controls={id}
          onClick={() => setOpened((now) => !now)}
        >
          <RiArrowRightSLine
            aria-hidden="true"
            className={`transition-transform motion-reduce:transition-none ${opened ? "rotate-90" : ""}`}
          />
          {t("cache.delegation")}
          {namesHidden ? null : (
            <span className="text-muted-foreground tabular-nums">
              {t("cache.count", { total: delegation.servers.length })}
            </span>
          )}
        </Button>
      </h3>
      <div id={id} hidden={!opened}>
        <Delegation delegation={delegation} namesHidden={namesHidden} />
      </div>
    </section>
  )
}

// The numbers of the whole cache, and what it holds at the root itself, which few servers have.
function WholeCache({ view, flushes }: { view: CacheView; flushes: Flushes }) {
  const { t } = useTranslation()
  const { answers, tailored, delegations, spans } = view.totals
  const facts = [
    { key: "cache.facts.failed", total: answers.failed },
    { key: "cache.facts.stale", total: answers.stale },
    { key: "cache.facts.tailored", total: tailored.answers },
    { key: "cache.facts.cuts", total: delegations.cuts },
    { key: "cache.facts.spans", total: spans.zones },
  ]
  return (
    <>
      <section className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-lg font-semibold">{t("cache.whole")}</h2>
          <p className="text-muted-foreground text-sm">{t("cache.pick")}</p>
        </div>
        <dl className="divide-y rounded-lg border text-sm">
          {facts.map(({ key, total }) => (
            <div key={key} className="flex items-baseline justify-between gap-4 px-3 py-2.5">
              <dt>{t(key)}</dt>
              <dd className="tabular-nums">{t("cache.count", { total })}</dd>
            </div>
          ))}
        </dl>
      </section>
      {answerCount(view) > 0 || view.delegation ? (
        <section className="flex flex-col gap-4">
          <div className="flex flex-col gap-1">
            <h2 className="font-semibold">{t("cache.rootTitle")}</h2>
            <p className="text-muted-foreground text-sm">
              <Trans
                i18nKey="cache.rootHelp"
                components={{ dot: <code className="bg-muted text-foreground rounded px-1.5 font-mono" /> }}
              />
            </p>
          </div>
          <NameFlushes flushes={flushes} name={ROOT} kinds={nameFlushes(view)} />
          {answerCount(view) > 0 ? <Answers view={view} /> : null}
          {view.delegation ? <Servers delegation={view.delegation} namesHidden={view.names_hidden} /> : null}
        </section>
      ) : null}
    </>
  )
}
