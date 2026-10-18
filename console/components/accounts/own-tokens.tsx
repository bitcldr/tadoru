"use client"

import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { NewTokenDialog } from "@/components/accounts/new-token"
import { TokenTable, useRevoke } from "@/components/accounts/tokens"
import { PanelState, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useRead } from "@/hooks/use-read"
import { ownTokens, tokenRows } from "@/lib/accounts/view"
import { readTokens } from "@/lib/api/tokens"

// The tokens part of Your account: the tokens of the user, "New token" and
// "Revoke". The server gives an admin the tokens of every account, so the
// list keeps only those of the user. The page reads the tokens on open and
// after each change, and does not poll (ADR-009).
export function OwnTokens({ id }: { id: string }) {
  const { t } = useTranslation()
  const { panel, reading, readAgain } = useRead(readTokens)
  const list = panel.data
  // The account of each token is the user, so the rows need no names.
  const rows = useMemo(() => (list ? tokenRows(ownTokens(list, id), []) : null), [list, id])
  const [making, setMaking] = useState(false)
  const revoke = useRevoke(readAgain)

  return (
    <section className="flex flex-col gap-3" aria-labelledby="your-account-tokens">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="your-account-tokens" className="font-medium">
          {t("yourAccount.tokens")}
        </h2>
        <Button size="sm" onClick={() => setMaking(true)}>
          {t("yourAccount.newToken")}
        </Button>
      </div>
      {/* A read that failed after an earlier one worked keeps the list. */}
      <StaleProblem problem={rows ? panel.problem : null} />
      <PanelState
        panel={{ ...panel, data: rows }}
        retry={{ onRetry: readAgain, busy: reading }}
        loadingRows={2}
        loadingClass="h-10"
        empty={{ when: (shown) => shown.length === 0, text: t("yourAccount.noTokens") }}
      >
        {(shown) => (
          <TokenTable rows={shown} onRevoke={revoke.ask} waiting={reading || revoke.busy} withAccount={false} />
        )}
      </PanelState>
      <NewTokenDialog open={making} onOpenChange={setMaking} onDone={readAgain} />
      {revoke.dialog}
    </section>
  )
}
