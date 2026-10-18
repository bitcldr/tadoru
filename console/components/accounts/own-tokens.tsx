"use client"

import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { NewTokenDialog } from "@/components/accounts/new-token"
import { TokenTable } from "@/components/accounts/tokens"
import { Ask } from "@/components/feedback/ask"
import { PanelState } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { useRead } from "@/hooks/use-read"
import { ownTokens, tokenRows, type TokenViewRow } from "@/lib/accounts/view"
import { problemMessage } from "@/lib/feedback/problem-message"
import { readTokens, revokeToken } from "@/lib/api/tokens"
import { failed, saved } from "@/lib/feedback/toast"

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
  const [revoking, setRevoking] = useState<TokenViewRow | null>(null)
  const [asking, setAsking] = useState(false)
  const [busy, setBusy] = useState(false)
  const askRevoke = (row: TokenViewRow) => {
    setRevoking(row)
    setAsking(true)
  }

  // The server answers 204, and 404 for a token that is already gone.
  const revoke = async (token: string) => {
    setBusy(true)
    const answer = await revokeToken(token)
    setBusy(false)
    if (answer.ok) saved(t("tokens.revoked", { id: token }))
    else failed(answer.problem, t)
    readAgain()
  }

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
      {rows && panel.problem ? (
        <p role="alert" className="text-crimson text-sm font-medium">
          {problemMessage(panel.problem, t).title}
        </p>
      ) : null}
      <PanelState
        panel={{ ...panel, data: rows }}
        retry={{ onRetry: readAgain, busy: reading }}
        loadingRows={2}
        loadingClass="h-10"
        empty={{ when: (shown) => shown.length === 0, text: t("yourAccount.noTokens") }}
      >
        {(shown) => <TokenTable rows={shown} onRevoke={askRevoke} waiting={reading || busy} withAccount={false} />}
      </PanelState>
      <NewTokenDialog open={making} onOpenChange={setMaking} onDone={readAgain} />
      {revoking ? (
        <Ask
          open={asking}
          onOpenChange={setAsking}
          question={t("tokens.revokeTitle", { id: revoking.id })}
          action={t("tokens.revokeAction")}
          onConfirm={() => void revoke(revoking.id)}
        />
      ) : null}
    </section>
  )
}
