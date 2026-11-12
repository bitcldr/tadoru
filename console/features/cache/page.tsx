import { useInfiniteQuery } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { type FormEvent, useId } from "react"
import { Trans, useTranslation } from "react-i18next"

import { FlushAll, type Flushes, NameFlushes, useFlushes } from "@/features/cache/flush"
import { NameParts } from "@/features/cache/parts"
import { Loading, PanelSection, ProblemLines } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import { Field, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import type { CacheView } from "@/lib/api/cache"
import type { Problem } from "@/lib/api/problem"
import { cacheQuery } from "@/features/cache/reads"
import { alertProblem, cacheHref, crumbsAbove, nameFlushes, rootHelp, serverName } from "@/features/cache/view"
import { isBusy } from "@/lib/busy-retry"
import { ROOT, toAsciiName } from "@/lib/dns-name"
import { problemMessage, type Translate } from "@/lib/feedback/problem-message"
import { failed } from "@/lib/feedback/toast"
import { formatBytes } from "@/lib/format"

// The cache page, in the layout of decision 502: the title with "Read
// again" and "Flush all", the numbers of the whole cache, then "Browse" with
// the name field, the breadcrumb, the name with its two flushes, and the
// tabs of the name. The design is a draft in docs/02-monitor/04-cache.md.
// The page does not poll. It reads on open, on "Read again", for "Show
// more", and after a flush. The read is the query of features/cache/reads.ts.
export function CacheBrowser() {
  const { t } = useTranslation()
  const search = useSearch({ from: "/dashboard/cache" })
  const typed = search.name ?? null
  // A link from a list of the server marks its name with `server=1`, and the
  // page reads it as the server wrote it.
  const ascii = search.server === "1" && typed !== null ? serverName(typed) : toAsciiName(typed ?? ROOT)
  // The field holds the name of the address, so a name can be changed in
  // place (decision 505), and a name that is not valid can be fixed.
  const field = <LookUp key={`field ${typed ?? ""}`} typed={typed ?? ""} invalid={!ascii.ok} />
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      {ascii.ok ? (
        // A new name mounts a new reader, so the answer of the old name
        // never fills the new one.
        <CacheName key={`view ${ascii.name}`} name={ascii.name} field={field} />
      ) : (
        // A name that is not valid gets no read: the field names the error.
        <>
          <h1 className="text-2xl font-semibold">{t("cache.title")}</h1>
          <section className="flex flex-col gap-4">
            <h2 className="font-semibold">{t("cache.browse")}</h2>
            {field}
          </section>
        </>
      )}
    </div>
  )
}

// The name field. "Look up" puts the A-label of the name in the query
// string. An empty field opens the root. A name that is not valid goes to the
// query string as it is, and the page shows the error under the field.
function LookUp({ typed, invalid }: { typed: string; invalid: boolean }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const id = useId()

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const text = String(new FormData(event.currentTarget).get("name") ?? "").trim()
    if (text === "") {
      void navigate({ ...cacheHref(ROOT), resetScroll: false })
      return
    }
    const ascii = toAsciiName(text)
    void navigate({ ...cacheHref(ascii.ok ? ascii.name : text), resetScroll: false })
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-2">
      <div className="flex flex-wrap items-end gap-2">
        <Field data-invalid={invalid ? true : undefined} className="w-full max-w-md">
          <FieldLabel htmlFor={`${id}-name`}>{t("cache.lookUp")}</FieldLabel>
          <Input
            id={`${id}-name`}
            name="name"
            defaultValue={typed}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            aria-invalid={invalid ? true : undefined}
            aria-describedby={invalid ? `${id}-error` : undefined}
          />
        </Field>
        <Button type="submit" variant="outline">
          {t("cache.lookUpButton")}
        </Button>
      </div>
      {invalid ? <FieldError id={`${id}-error`}>{t("cache.nameInvalid")}</FieldError> : null}
    </form>
  )
}

// The server refuses a second browse while one runs, so the buttons wait for
// each read. A new name mounts a new query, and the read of the old name
// stops. A failed read keeps the view that the page had, with its problem.
// The one read gives both the numbers of the whole cache and the name, so
// the box "Whole cache" shows the loading and the error of the first read.
function CacheName({ name, field }: { name: string; field: React.ReactNode }) {
  const { t } = useTranslation()
  const query = useInfiniteQuery(cacheQuery(name))
  const busy = query.isFetching
  const view = query.data
  const flushes = useFlushes(view)
  const browseId = useId()

  // "Read again" reads the name and each page of "Show more" again, and
  // keeps the view on the screen while it reads.
  const readAgain = () => void query.refetch()

  // A failed page of "Show more" keeps the view, and its toast names the
  // problem.
  const showMore = async () => {
    const result = await query.fetchNextPage()
    if (result.isFetchNextPageError) failed(busyProblem(result.error, t), t)
  }

  const shown = view?.name ?? name
  const failedFirst = view === undefined && query.isError && !busy
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">{t("cache.title")}</h1>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={busy} onClick={readAgain}>
            {t("cache.readAgain")}
          </Button>
          {view ? <FlushAll flushes={flushes} busy={busy} /> : null}
        </div>
      </div>
      <WholeCache view={view} problem={alertProblem(query)} busy={busy} onRetry={readAgain} />
      <section aria-labelledby={browseId} className="flex flex-col gap-4">
        <h2 id={browseId} className="font-semibold">
          {t("cache.browse")}
        </h2>
        {field}
        {/* After a failed first read, "Whole cache" names the problem, and
            "Browse" holds only the field. */}
        {failedFirst ? null : (
          <>
            <Crumbs name={shown} />
            <NameHeading view={view} name={shown} flushes={flushes} busy={busy} />
            {view ? (
              <NameParts view={view} busy={busy} onMore={() => void showMore()} />
            ) : (
              <Loading rows={4} className="h-10" />
            )}
          </>
        )}
      </section>
      {flushes.question}
    </>
  )
}

type HeadingProps = { view: CacheView | undefined; name: string; flushes: Flushes; busy: boolean }

// The name that is open, with "Flush this name" and "Flush with below"
// beside it. At the root, "Flush with below" does not show, because there
// it is "Flush all" (decision 504). The root shows as "All names", with one
// short line that says what it is. The heading is at the size of the body,
// so it is not drawn larger than "Browse" above it.
function NameHeading({ view, name, flushes, busy }: HeadingProps) {
  const { t } = useTranslation()
  const root = name === ROOT
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        {root ? (
          <h3 className="font-semibold">{t("cache.root")}</h3>
        ) : (
          <h3 className="min-w-0 font-mono font-semibold break-all">{name}</h3>
        )}
        {view ? <NameFlushes flushes={flushes} busy={busy} name={view.name} kinds={nameFlushes(view.name)} /> : null}
      </div>
      {root && view ? (
        <p className="text-muted-foreground text-sm">
          <Trans
            i18nKey={rootHelp(view)}
            components={{ dot: <code className="bg-muted text-foreground rounded px-1.5 font-mono" /> }}
          />
        </p>
      ) : null}
    </div>
  )
}

// A 429 of a browse gets the words that say that another browse runs.
function busyProblem(problem: Problem, t: Translate): Problem {
  return isBusy(problem) ? { ...problem, detail: t("cache.busy") } : problem
}

// The names above the name, from the root down, as links: the way up. The
// heading under the breadcrumb names the name itself. The root shows as "All
// names", not as its dot. The root has nothing above it, so it shows no
// breadcrumb.
function Crumbs({ name }: { name: string }) {
  const { t } = useTranslation()
  const crumbs = crumbsAbove(name)
  if (crumbs.length === 0) return null
  return (
    <Breadcrumb aria-label={t("cache.crumbs")} className="min-w-0">
      <BreadcrumbList className="font-mono">
        {crumbs.map((crumb, index) => (
          <BreadcrumbItem key={crumb.name}>
            {index > 0 ? <BreadcrumbSeparator /> : null}
            <BreadcrumbLink
              className={index === 0 ? "font-sans" : undefined}
              render={<NavLink {...cacheHref(crumb.name, true)} resetScroll={false} />}
            >
              {crumbLabel(crumb, t)}
            </BreadcrumbLink>
          </BreadcrumbItem>
        ))}
      </BreadcrumbList>
    </Breadcrumb>
  )
}

function crumbLabel(crumb: { label: string; name: string }, t: Translate): string {
  return crumb.name === ROOT ? t("cache.root") : crumb.label
}

type WholeProps = {
  view: CacheView | undefined
  problem: Problem | null
  busy: boolean
  onRetry: () => void
}

// The numbers of the whole cache, in a box with its label, so they never
// read as the numbers of the name: the names and the size of the answer
// cache, and the other three stores as small text under them. Before the
// first read the box shows gray rows, and if that read failed, its problem
// with "Try again". A later failure keeps the numbers, with its problem
// above them.
function WholeCache({ view, problem, busy, onRetry }: WholeProps) {
  const { t, i18n } = useTranslation()
  let body: React.ReactNode
  if (view === undefined) {
    body =
      problem && !busy ? (
        <div className="flex flex-col items-start gap-3">
          <ProblemLines problem={busyProblem(problem, t)} />
          <Button variant="outline" size="sm" onClick={onRetry}>
            {t("feedback.tryAgain")}
          </Button>
        </div>
      ) : (
        <Loading rows={2} className="h-5" />
      )
  } else {
    const { answers, tailored, delegations, spans } = view.totals
    body = (
      <>
        {problem ? (
          <p role="alert" className="text-crimson text-sm">
            {isBusy(problem) ? t("cache.busy") : problemMessage(problem, t).title}
          </p>
        ) : null}
        <p className="flex flex-wrap gap-x-3 tabular-nums">
          <span>{t("cache.totals", { count: answers.names })}</span>
          <span className="text-muted-foreground">
            {t("cache.totalSize", { size: formatBytes(answers.bytes, i18n.language) })}
          </span>
        </p>
        <ul className="text-muted-foreground flex flex-wrap gap-x-4 text-sm tabular-nums">
          <li>{t("cache.storeTailored", { count: tailored.answers })}</li>
          <li>{t("cache.storeCuts", { count: delegations.cuts })}</li>
          <li>{t("cache.storeSpans", { count: spans.zones })}</li>
        </ul>
      </>
    )
  }
  return (
    <PanelSection title={t("cache.whole")} className="gap-2">
      {body}
    </PanelSection>
  )
}
