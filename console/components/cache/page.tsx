"use client"

import { type FormEvent, Suspense, useCallback, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Below } from "@/components/cache/below"
import { Entries } from "@/components/cache/entries"
import { Flush } from "@/components/cache/flush"
import { Failure, Loading } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import { Field, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { useNav, useNavSearch } from "@/hooks/use-nav"
import { browseCache, type CacheView } from "@/lib/api/cache"
import type { Problem } from "@/lib/api/problem"
import { appendBelow, busyRetryMs, cacheHref, crumbsOf, isBusy, ROOT, serverName, toAsciiName } from "@/lib/cache/view"
import { problemMessage, type Translate } from "@/lib/feedback/problem-message"
import { failed } from "@/lib/feedback/toast"
import { formatBytes } from "@/lib/format"
import { EMPTY_PANEL, nextPanel, type Panel } from "@/lib/polling/panel"

// The cache page: the name field, the breadcrumb, the totals, the entries of
// the name and the names below it. The design is a draft in
// docs/02-monitor/04-cache.md. The page does not poll. It reads on open, on
// "Read again", for "Show more", and after a flush.
export function CacheBrowser() {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <h1 className="text-2xl font-semibold">{t("cache.title")}</h1>
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-10" />}>
        <NamedCache />
      </Suspense>
    </div>
  )
}

// Reads the name from the query string. A name that is not valid gets no
// read: the field names the error. A link from a list of the server marks
// its name with `server=1`, and the page reads it as the server wrote it. A
// new name mounts a new reader, so the answer of the old name never fills the
// new one.
function NamedCache() {
  const params = useNavSearch()
  const typed = params.get("name")
  const ascii = params.get("server") === "1" && typed !== null ? serverName(typed) : toAsciiName(typed ?? ROOT)
  // The two keys differ, because siblings with one key break the list.
  return (
    <>
      <LookUp key={`field ${typed ?? ""}`} typed={typed ?? ""} invalid={!ascii.ok} />
      {ascii.ok ? <CacheName key={`view ${ascii.name}`} name={ascii.name} /> : null}
    </>
  )
}

// The name field. "Look up" puts the A-label of the name in the query
// string. An empty field opens the root. A name that is not valid goes to the
// query string as it is, and the page shows the error under the field.
function LookUp({ typed, invalid }: { typed: string; invalid: boolean }) {
  const { t } = useTranslation()
  const nav = useNav()
  const id = useId()

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const text = String(new FormData(event.currentTarget).get("name") ?? "").trim()
    if (text === "") {
      nav.push(cacheHref(ROOT))
      return
    }
    const ascii = toAsciiName(text)
    nav.push(cacheHref(ascii.ok ? ascii.name : text))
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

// The read that runs now: the name itself, or the next page of the names
// below.
type Reading = "name" | "more" | null

function CacheName({ name }: { name: string }) {
  const { t } = useTranslation()
  // A failed read keeps the view that the page had, with its problem.
  const [panel, setPanel] = useState<Panel<CacheView>>(EMPTY_PANEL)
  const [reading, setReading] = useState<Reading>("name")

  // One read at a time, because the server refuses a second browse while
  // one runs. A new read and an unmount stop the read before.
  const flight = useRef<AbortController | null>(null)
  const start = useCallback(() => {
    flight.current?.abort()
    const controller = new AbortController()
    flight.current = controller
    return controller.signal
  }, [])

  // "Read again" counts up, and each count reads the name once. A browse
  // that the page stopped still runs on the server, so a 429 gets one more
  // read after a second (busyRetryMs).
  const [round, setRound] = useState(0)
  useEffect(() => {
    const signal = start()
    let timer: ReturnType<typeof setTimeout> | undefined
    const browse = (tries: number) => {
      void browseCache({ name }, signal).then((result) => {
        if (signal.aborted) return
        const waitMs = result.ok ? null : busyRetryMs(result.problem, tries)
        if (waitMs !== null) {
          timer = setTimeout(() => browse(tries + 1), waitMs)
          return
        }
        setPanel((old) => nextPanel(old, result))
        setReading(null)
      })
    }
    browse(0)
    return () => {
      clearTimeout(timer)
      flight.current?.abort()
    }
  }, [name, round, start])

  const readAgain = () => {
    setReading("name")
    setRound((count) => count + 1)
  }

  const showMore = async (view: CacheView) => {
    if (!view.more) return
    const signal = start()
    setReading("more")
    const result = await browseCache({ name, after: view.more }, signal)
    if (signal.aborted) return
    setPanel((old) => (result.ok && old.data ? { ...old, data: appendBelow(old.data, result.data) } : old))
    setReading(null)
    if (!result.ok) failed(busyProblem(result.problem, t), t)
  }

  const { data: view, problem } = panel
  let body: React.ReactNode
  if (view === null) {
    body =
      problem && reading === null ? (
        <Failure problem={busyProblem(problem, t)} onRetry={readAgain} />
      ) : (
        <Loading rows={6} className="h-10" />
      )
  } else {
    body = (
      <>
        {problem ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {isBusy(problem) ? t("cache.busy") : problemMessage(problem, t).title}
          </p>
        ) : null}
        <Totals view={view} />
        <Entries view={view} />
        <Below view={view} busy={reading !== null} onMore={() => void showMore(view)} />
      </>
    )
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Crumbs name={view?.name ?? name} />
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={reading !== null} onClick={readAgain}>
            {t("cache.readAgain")}
          </Button>
          {view ? <Flush view={view} busy={reading !== null} onFlushed={readAgain} /> : null}
        </div>
      </div>
      {body}
    </>
  )
}

// A 429 of a browse gets the words that say that another browse runs.
function busyProblem(problem: Problem, t: Translate): Problem {
  return isBusy(problem) ? { ...problem, detail: t("cache.busy") } : problem
}

// The labels of the name from the root down. Each label but the last opens
// its own name. The root shows as "All names", not as its dot.
function Crumbs({ name }: { name: string }) {
  const { t } = useTranslation()
  const crumbs = crumbsOf(name)
  return (
    <Breadcrumb aria-label={t("cache.crumbs")} className="min-w-0">
      <BreadcrumbList className="font-mono">
        {crumbs.map((crumb, index) => (
          <BreadcrumbItem key={crumb.name}>
            {index > 0 ? <BreadcrumbSeparator /> : null}
            {index === crumbs.length - 1 ? (
              <BreadcrumbPage className={index === 0 ? "font-sans" : undefined}>{crumbLabel(crumb, t)}</BreadcrumbPage>
            ) : (
              <BreadcrumbLink
                className={index === 0 ? "font-sans" : undefined}
                render={<NavLink href={cacheHref(crumb.name, true)} />}
              >
                {crumbLabel(crumb, t)}
              </BreadcrumbLink>
            )}
          </BreadcrumbItem>
        ))}
      </BreadcrumbList>
    </Breadcrumb>
  )
}

function crumbLabel(crumb: { label: string; name: string }, t: Translate): string {
  return crumb.name === ROOT ? t("cache.root") : crumb.label
}

// The names and the size of the answer cache, and the other three stores as
// small text under them.
function Totals({ view }: { view: CacheView }) {
  const { t, i18n } = useTranslation()
  const { answers, tailored, delegations, spans } = view.totals
  return (
    <div className="flex flex-col gap-1">
      <p className="flex flex-wrap gap-x-3 font-medium tabular-nums">
        <span>{t("cache.totals", { count: answers.names })}</span>
        <span className="text-muted-foreground">{formatBytes(answers.bytes, i18n.language)}</span>
      </p>
      <ul className="text-muted-foreground flex flex-wrap gap-x-4 text-sm tabular-nums">
        <li>{t("cache.storeTailored", { count: tailored.answers })}</li>
        <li>{t("cache.storeCuts", { count: delegations.cuts })}</li>
        <li>{t("cache.storeSpans", { count: spans.zones })}</li>
      </ul>
    </div>
  )
}
