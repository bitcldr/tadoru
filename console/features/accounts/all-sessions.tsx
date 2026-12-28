import { useQuery } from "@tanstack/react-query"
import { type RefObject, useMemo } from "react"
import { useTranslation } from "react-i18next"

import { PanelState, StaleProblem } from "@/components/feedback/states"
import { FoundRows } from "@/components/tables/found-rows"
import { sessionsQuery } from "@/features/accounts/reads"
import { sessionRows } from "@/features/accounts/session-view"
import { SessionTable, useEndSession } from "@/features/accounts/sessions"
import type { AccountRow } from "@/lib/api/accounts"
import { textOf } from "@/lib/phrase"

type AllSessionsProps = {
  // The accounts that name the sessions. Until they arrive, a session shows the id of its account.
  accounts: readonly AccountRow[]
  // The account whose sessions show, or null for those of every account.
  only: string | null
  onShowAll: () => void
  // It changes at each "Show sessions", so the list starts with no search and at its first page.
  start: number
  // The tab of the list, which takes the focus after an end.
  tab: RefObject<HTMLElement | null>
  // A read or a change of the page runs, so "End session" waits for it.
  waiting: boolean
}

// The tab "Sessions" of the Accounts page: where every account is logged in, with a search, the filter
// of one account and "End session". The title row has "Read again". The list always holds the session
// of the admin who reads it, so it is never empty.
export function AllSessions({ accounts, only, onShowAll, start, tab, waiting }: AllSessionsProps) {
  const { t } = useTranslation()
  const { data: list, error, isFetching: reading, refetch } = useQuery(sessionsQuery("all"))
  const rows = useMemo(() => (list ? sessionRows(list, accounts) : null), [list, accounts])
  const end = useEndSession(tab, true)
  const name = accounts.find((account) => account.id === only)?.name ?? only
  return (
    <div className="flex flex-col gap-3">
      <p className="text-muted-foreground text-sm">{t("sessions.aboutAll")}</p>
      {/* A read that failed after an earlier one worked keeps the list. */}
      <StaleProblem problem={rows ? error : null} />
      <PanelState
        panel={{ data: rows, problem: error }}
        retry={{ onRetry: () => void refetch(), busy: reading }}
        loadingRows={4}
        loadingClass="h-10"
      >
        {(every) => (
          <FoundRows
            key={start}
            rows={only === null ? every : every.filter((row) => row.accountId === only)}
            texts={(row) => [row.account, textOf(row.address, t), textOf(row.browser, t), row.agent ?? ""]}
            words={{
              find: t("sessions.find"),
              pages: t("sessions.pages"),
              found: (count) => t("sessions.found", { count }),
            }}
            filter={
              only === null
                ? null
                : { text: t("sessions.only", { name }), remove: t("sessions.showAll"), onRemove: onShowAll }
            }
          >
            {(shown) => <SessionTable rows={shown} onEnd={end.ask} waiting={waiting || end.busy} withAccount />}
          </FoundRows>
        )}
      </PanelState>
      {end.dialog}
    </div>
  )
}
