import { useEffect, useId, useMemo, useRef } from "react"
import { useTranslation } from "react-i18next"

import { Failure, Loading, ProblemLines } from "@/components/feedback/states"
import { EmptyPage } from "@/components/shell/empty-page"
import { useSession } from "@/contexts/session"
import type { DnsClientQuery } from "@/lib/api/dns-client"
import { canOpen, DNS_CLIENT_PATH } from "@/lib/navigation"
import { AskForm, fieldId } from "@/features/dns-client/form"
import { AskedMessage } from "@/features/dns-client/message"
import { AskedPath } from "@/features/dns-client/path"
import { placeOf, refusalOf, shownProblem } from "@/features/dns-client/states"
import { useAsk } from "@/features/dns-client/use-ask"

// The sidebar shows the DNS client to an operator and an administrator alone, because the route
// takes those two roles. A viewer who opens the address anyway sees that the page is closed, and
// the page asks nothing.
export function DnsClientPage() {
  const session = useSession()
  // The dashboard layout shows no page without a session. The check on null is there for the type.
  const allowed = session ? canOpen(session.identity.role, DNS_CLIENT_PATH) : false
  if (!allowed) return <EmptyPage title="nav.dnsClient" emptyTitle="dnsClient.closed" />
  return <DnsClient />
}

// The DNS client: the form, and the result of the last ask (docs/07-parity/04-tools.md, "DNS
// client"). The form and the result live in the state of the page alone, because the answer shows
// parts of the server text that can hold a token. The page has no query string, makes no toast and
// does not poll.
function DnsClient() {
  const { t } = useTranslation()
  const id = useId()
  const ask = useAsk()
  const result = useRef<HTMLElement>(null)
  // The query of the last ask, which "Try again" sends again.
  const last = useRef<DnsClientQuery | null>(null)
  const problem = ask.error
  const place = placeOf(problem)
  // A new object for each refusal, so the form drops its own errors as the refusal lands.
  const refusal = useMemo(() => refusalOf(problem), [problem])

  // When an ask ends, the focus goes to the place of its end, so a keyboard and a screen reader go
  // on from it: the field of a refusal, the words of a refusal under the form, or the result. The
  // effect runs after React shows the end, so the target is in the page, and a field of Options
  // is open. The time of the ask tells two asks that end in the same place apart.
  const settled = ask.isSuccess || ask.isError
  const target = !settled
    ? null
    : place.at === "field"
      ? fieldId(id, place.field)
      : place.at === "form"
        ? `${id}-refusal`
        : "result"
  const askedAt = ask.submittedAt
  useEffect(() => {
    if (target === null || askedAt === 0) return
    const element = target === "result" ? result.current : document.getElementById(target)
    element?.focus()
  }, [target, askedAt])

  function send(query: DnsClientQuery) {
    last.current = query
    ask.mutate(query)
  }

  // "Try again" gives its place to the result, so the focus goes to the result before the ask,
  // and stays there while the result loads.
  function retry() {
    if (last.current === null) return
    result.current?.focus()
    send(last.current)
  }

  const underForm = place.at === "form"
  const shown = ask.isPending || (settled && place.at === "result")
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold">{t("dnsClient.title")}</h1>
        <p className="text-muted-foreground max-w-prose">{t("dnsClient.intro")}</p>
      </header>
      <AskForm id={id} refusal={refusal} busy={ask.isPending} onAsk={send} />
      {ask.isIdle ? <p className="text-muted-foreground">{t("dnsClient.before")}</p> : null}
      {underForm ? <ProblemLines id={`${id}-refusal`} problem={problem} /> : null}
      {shown ? (
        <section
          ref={result}
          tabIndex={-1}
          aria-label={t("dnsClient.result")}
          aria-live="polite"
          aria-busy={ask.isPending}
          className="focus-visible:ring-ring/50 rounded-lg border p-4 outline-none focus-visible:ring-3 md:p-6"
        >
          {ask.isPending ? (
            <div className="flex flex-col gap-3">
              <p className="text-muted-foreground text-sm">{t("dnsClient.loading")}</p>
              <Loading rows={5} className="h-6" />
            </div>
          ) : problem !== null ? (
            <Failure problem={shownProblem(problem, t)} onRetry={retry} />
          ) : ask.data === undefined ? null : (
            <div className="flex flex-col gap-5">
              <AskedPath reply={ask.data} />
              {ask.data.message === undefined || ask.data.message === null ? null : (
                <AskedMessage reply={ask.data} message={ask.data.message} />
              )}
            </div>
          )}
        </section>
      ) : null}
    </div>
  )
}
