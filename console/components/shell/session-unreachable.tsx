"use client"

import { useQueryClient } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { Failure } from "@/components/feedback/states"
import { ContractLine } from "@/components/shell/contract-line"
import type { Problem } from "@/lib/api/problem"
import { readSession } from "@/lib/api/session"

// The read of the session did not reach the server (ADR-030). The session of
// the cookie can still be open, so the page offers to read again and does not
// open the login page. "Try again" reads the session again.
export function SessionUnreachable({ problem }: { problem: Problem }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  return (
    <div className="flex min-h-svh flex-col">
      <ContractLine />
      <main className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center gap-4 px-4 py-8">
        <h1 className="text-2xl font-semibold">{t("shell.unreachable")}</h1>
        <p className="text-muted-foreground text-sm">{t("shell.unreachableHelp")}</p>
        <Failure problem={problem} onRetry={() => void readSession(client)} />
      </main>
    </div>
  )
}
