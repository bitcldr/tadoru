import { useMutation, useQuery } from "@tanstack/react-query"
import { type RefObject, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { PanelState, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { sessionsEnd, sessionsQuery } from "@/features/accounts/reads"
import { sessionRows } from "@/features/accounts/session-view"
import { SessionTable, useEndSession } from "@/features/accounts/sessions"
import { useQuestion } from "@/features/accounts/use-question"
import { failed, saved } from "@/lib/feedback/toast"

// The tab "Sessions" of Your account: where the user is logged in, "End session" for each other
// session, and "End all other sessions". Another browser can log in at any time, so the tab has
// "Read again". It reads on open and after each change, and does not poll. The list always holds the
// session of this page, so it is never empty. `tab` is its tab, which takes the focus after an end.
export function OwnSessions({ id, tab }: { id: string; tab: RefObject<HTMLElement | null> }) {
  const { t } = useTranslation()
  const { data: list, error, isFetching: reading, refetch } = useQuery(sessionsQuery("own"))
  const readAgain = () => void refetch()
  // The account of each session is the user, so the rows need no names.
  const rows = useMemo(() => (list ? sessionRows(list, []) : null), [list])
  const others = rows?.filter((row) => !row.current).length ?? 0
  const endOne = useEndSession(tab)
  const { mutateAsync: sendAll } = useMutation(sessionsEnd())
  // The question holds the count of its open, so the words stay though the list reads again.
  const endOthers = useQuestion<number>({
    tab,
    send: async () => {
      const answer = await sendAll({ account: id, keepThis: true })
      if (answer.ok) saved(t("sessions.endedOthers"))
      else failed(answer.problem, t)
      return answer
    },
  })
  const busy = endOne.busy || endOthers.busy

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <p className="text-muted-foreground text-sm">{t("sessions.about")}</p>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={reading || busy} onClick={readAgain}>
            {t("sessions.readAgain")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={reading || busy || others === 0}
            onClick={() => endOthers.ask(others)}
          >
            {t("sessions.endOthers")}
          </Button>
        </div>
      </div>
      {/* A read that failed after an earlier one worked keeps the list. */}
      <StaleProblem problem={rows ? error : null} />
      <PanelState
        panel={{ data: rows, problem: error }}
        retry={{ onRetry: readAgain, busy: reading }}
        loadingRows={2}
        loadingClass="h-10"
      >
        {(shown) => <SessionTable rows={shown} onEnd={endOne.ask} waiting={reading || busy} />}
      </PanelState>
      {endOne.dialog}
      <Ask
        {...endOthers.question}
        question={t("sessions.endOthersTitle")}
        description={t("sessions.endOthersDescription", { count: endOthers.asked ?? 0 })}
        action={t("sessions.endOthersAction")}
      />
    </div>
  )
}
