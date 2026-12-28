import { useQuery } from "@tanstack/react-query"
import { type RefObject, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { NewTokenDialog } from "@/features/accounts/new-token"
import { TokenTable, useRevoke } from "@/features/accounts/tokens"
import { PanelState, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { tokensQuery } from "@/features/accounts/reads"
import { ownTokens, tokenRows } from "@/features/accounts/view"

// The tab "Tokens" of Your account: the tokens of the user, "New token" and
// "Revoke". The tab names the panel, so the part has no heading of its own.
// The server gives an admin the tokens of every account, so the list keeps
// only those of the user. The page reads the tokens on open and after each
// change, and does not poll. `tab` is its tab, which takes the focus after a revoke.
export function OwnTokens({ id, tab }: { id: string; tab: RefObject<HTMLElement | null> }) {
  const { t } = useTranslation()
  const { data: list, error, isFetching: reading, refetch, dataUpdatedAt } = useQuery(tokensQuery())
  const readAgain = () => void refetch()
  // The account of each token is the user, so the rows need no names.
  const rows = useMemo(
    () => (list ? tokenRows(ownTokens(list, id), [], dataUpdatedAt) : null),
    [list, id, dataUpdatedAt],
  )
  const [making, setMaking] = useState(false)
  const revoke = useRevoke(tab)

  return (
    <div className="flex flex-col gap-3">
      <div className="flex justify-end">
        <Button size="sm" onClick={() => setMaking(true)}>
          {t("yourAccount.newToken")}
        </Button>
      </div>
      {/* A read that failed after an earlier one worked keeps the list. */}
      <StaleProblem problem={rows ? error : null} />
      <PanelState
        panel={{ data: rows, problem: error }}
        retry={{ onRetry: readAgain, busy: reading }}
        loadingRows={2}
        loadingClass="h-10"
        empty={{ when: (shown) => shown.length === 0, text: t("yourAccount.noTokens") }}
      >
        {(shown) => (
          <TokenTable rows={shown} onRevoke={revoke.ask} waiting={reading || revoke.busy} withAccount={false} />
        )}
      </PanelState>
      <NewTokenDialog open={making} onOpenChange={setMaking} />
      {revoke.dialog}
    </div>
  )
}
