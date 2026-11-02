import { useMutation } from "@tanstack/react-query"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { type ReactNode, useId, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { PhoneLabel } from "@/components/tables/phone-label"
import { Button } from "@/components/ui/button"
import { tokenRevoke } from "@/features/accounts/reads"
import type { TokenViewRow } from "@/features/accounts/view"
import { failed, saved } from "@/lib/feedback/toast"

type ColumnId = "token" | "label" | "account" | "made" | "actions"

// The class of the header and of the cells of each column. On a phone, the
// header goes, and each row holds two cells: the token, with the other parts
// on a second line under it, and "Revoke" at the end of the first line.
const COLUMN_CLASS: Readonly<Record<ColumnId, string>> = {
  token: "min-w-0 max-md:flex-1 md:whitespace-nowrap",
  label: "w-full min-w-0 break-words max-md:hidden",
  account: "whitespace-nowrap max-md:hidden",
  made: "whitespace-nowrap tabular-nums max-md:hidden",
  actions: "text-right whitespace-nowrap",
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, TokenViewRow>()

type TokenTableProps = {
  rows: TokenViewRow[]
  onRevoke: (row: TokenViewRow) => void
  // A read or a change runs, so "Revoke" waits for it.
  waiting: boolean
  // Your account shows the tokens of the user only, so it leaves out the
  // account. The Accounts page shows it.
  withAccount?: boolean
}

// The tokens of every account, newest first, in the order of the server. The
// table shows the public half of each token only: the server never gives the
// secret half again. Each row offers "Revoke", which the page asks about
// first.
export function TokenTable({ rows, onRevoke, waiting, withAccount = true }: TokenTableProps) {
  const { t } = useTranslation()
  // The id of the token cell of each row, which its "Revoke" points to.
  const tokenId = useId()
  // Your account leaves out the column of the account.
  const columns = useMemo(
    () =>
      helper
        .columns([
          helper.accessor("id", {
            id: "token" satisfies ColumnId,
            header: t("tokens.token"),
            cell: ({ row }) => {
              const token = row.original
              return (
                <div className="flex min-w-0 flex-col">
                  <span id={`${tokenId}-${token.id}`} className="font-mono font-medium max-md:break-all">
                    {token.id}
                  </span>
                  {/* On a phone, the other columns follow on a second line. */}
                  <span className="text-muted-foreground flex flex-wrap gap-x-3 text-sm md:hidden">
                    {token.label !== null ? (
                      <span className="break-words">
                        <PhoneLabel text={t("tokens.label")} />
                        {token.label}
                      </span>
                    ) : null}
                    {withAccount ? (
                      <span className="font-mono">
                        <PhoneLabel text={t("tokens.account")} />
                        {token.account}
                      </span>
                    ) : null}
                    <span className="tabular-nums">
                      <PhoneLabel text={t("tokens.made")} />
                      {token.made}
                    </span>
                  </span>
                </div>
              )
            },
          }),
          helper.display({
            id: "label" satisfies ColumnId,
            header: t("tokens.label"),
            cell: ({ row }) => row.original.label ?? "",
          }),
          helper.accessor("account", {
            id: "account" satisfies ColumnId,
            header: t("tokens.account"),
            cell: ({ row }) => <span className="font-mono">{row.original.account}</span>,
          }),
          helper.accessor("made", {
            id: "made" satisfies ColumnId,
            header: t("tokens.made"),
            cell: ({ row }) => row.original.made,
          }),
          helper.display({
            id: "actions" satisfies ColumnId,
            header: "",
            cell: ({ row }) => (
              <Button
                variant="outline"
                size="sm"
                disabled={waiting}
                aria-describedby={`${tokenId}-${row.original.id}`}
                onClick={() => onRevoke(row.original)}
              >
                {t("tokens.revoke")}
              </Button>
            ),
          }),
        ])
        .filter((column) => withAccount || column.id !== ("account" satisfies ColumnId)),
    [t, tokenId, onRevoke, waiting, withAccount],
  )
  // The server gives each token once, so its public id names the row.
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <div className="rounded-lg border">
      <table className="w-full text-sm max-md:block" aria-label={t("tokens.title")}>
        <thead className="text-muted-foreground text-left max-md:hidden">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th key={header.id} scope="col" className="px-3 font-medium whitespace-nowrap">
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody className="max-md:block">
          {table.getRowModel().rows.map((row) => (
            <tr
              key={row.id}
              className="border-b align-middle last:border-b-0 max-md:flex max-md:items-start max-md:gap-x-3 max-md:px-3 max-md:py-2.5"
            >
              {row.getAllCells().map((cell) => (
                <td
                  key={cell.id}
                  className={`px-3 py-2.5 max-md:block max-md:p-0 ${COLUMN_CLASS[cell.column.id as ColumnId]}`}
                >
                  <table.FlexRender cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export type Revoke = {
  // Opens the question for the token of the row.
  ask: (row: TokenViewRow) => void
  // True while the revoke runs.
  busy: boolean
  // The question "Revoke token …?", for the page to place.
  dialog: ReactNode
}

// "Revoke" of the Accounts page and of Your account: the question first,
// then DELETE /api/tokens/{id} and a toast. The change marks the lists stale. The server answers 204, and 404 for a token that is already gone.
// The row stays after the question closes, so its words do not go blank
// during the close animation.
export function useRevoke(): Revoke {
  const { t } = useTranslation()
  const [revoking, setRevoking] = useState<TokenViewRow | null>(null)
  const [asking, setAsking] = useState(false)
  const { mutateAsync: send, isPending: busy } = useMutation(tokenRevoke())

  const revoke = async (id: string) => {
    const answer = await send(id)
    if (answer.ok) saved(t("tokens.revoked", { id }))
    else failed(answer.problem, t)
  }

  const ask = (row: TokenViewRow) => {
    setRevoking(row)
    setAsking(true)
  }

  const dialog = revoking ? (
    <Ask
      open={asking}
      onOpenChange={setAsking}
      question={t("tokens.revokeTitle", { id: revoking.id })}
      action={t("tokens.revokeAction")}
      onConfirm={() => void revoke(revoking.id)}
    />
  ) : null

  return { ask, busy, dialog }
}
