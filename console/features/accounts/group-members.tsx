import { useMutation } from "@tanstack/react-query"
import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { createContext, useContext, useEffect, useId, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { FoundRows } from "@/components/tables/found-rows"
import { Button } from "@/components/ui/button"
import { MemberDialog } from "@/features/accounts/member-form"
import { memberRemove } from "@/features/accounts/reads"
import { useQuestion } from "@/features/accounts/use-question"
import { useFocusBack } from "@/hooks/use-focus-back"
import type { AccountGroup } from "@/lib/api/account-groups"
import { failed, info, saved } from "@/lib/feedback/toast"

type MemberRow = AccountGroup["members"][number]
type ColumnId = "account" | "actions"

const COLUMN_CLASS: Readonly<Record<ColumnId, ColumnClass>> = {
  account: { cell: "w-full min-w-0 py-1.5 font-mono wrap-anywhere" },
  actions: { cell: "text-right whitespace-nowrap" },
}
// A longer list has a search and pages.
const SHORT_LIST = 25

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, MemberRow>()

type GroupMembersProps = {
  group: AccountGroup
  // False while the panel closes.
  open: boolean
  // A read or a change of the page runs, so "Take out" waits for it.
  waiting: boolean
  // The form of "Add member" shows, from its open until it has slid out.
  onFormShown: (shown: boolean) => void
}

// The members of the group of the panel, with "Add member" and "Take out".
export function GroupMembers({ group, open, waiting, onFormShown }: GroupMembersProps) {
  const { t } = useTranslation()
  const add = useRef<HTMLButtonElement>(null)
  const [adding, setAdding] = useState(false)
  const focusBack = useFocusBack(add)
  // A form that goes away while it is on screen leaves the panel shown.
  useEffect(() => () => onFormShown(false), [onFormShown])

  const { mutateAsync } = useMutation(memberRemove())
  // "Add member" takes the focus where the row is gone.
  const { asked, ask, busy, question } = useQuestion<MemberRow>({
    tab: add,
    send: async ({ id, name: account }) => {
      const answer = await mutateAsync({ group: group.id, account: id })
      if (answer.ok) saved(t("groups.takenOut", { account, name: group.name }))
      else if (answer.problem.status === 404) info(t("groups.notMember"))
      else failed(answer.problem, t)
      return answer
    },
  })

  const off = waiting || busy
  const { members } = group
  // The search stays while the panel is open once it was there, so the last member that a person takes
  // out of a long list does not take the text of the search away.
  const [searched, setSearched] = useState(members.length > SHORT_LIST)
  if (!searched && members.length > SHORT_LIST) setSearched(true)
  return (
    <>
      <div>
        <Button
          ref={add}
          variant="outline"
          size="sm"
          onClick={() => {
            onFormShown(true)
            setAdding(true)
          }}
        >
          {t("groups.addMember")}
        </Button>
      </div>
      {members.length === 0 ? (
        <p className="text-muted-foreground text-sm">{t("groups.noMembers")}</p>
      ) : !searched ? (
        <MemberTable rows={members} onTakeOut={ask} waiting={off} />
      ) : (
        <FoundRows
          rows={members}
          texts={({ name }) => [name]}
          words={{
            find: t("groups.findMember"),
            pages: t("groups.memberPages"),
            found: (count) => t("groups.membersFound", { count }),
          }}
        >
          {(rows) => <MemberTable rows={rows} onTakeOut={ask} waiting={off} />}
        </FoundRows>
      )}
      <MemberDialog
        group={group}
        open={adding}
        onClose={() => setAdding(false)}
        onClosed={() => {
          onFormShown(false)
          if (open) focusBack()
        }}
      />
      {asked ? (
        <Ask
          {...question}
          question={t("groups.takeOutTitle", { account: asked.name, name: group.name })}
          description={t("groups.takeOutText")}
          action={t("groups.takeOut")}
        />
      ) : null}
    </>
  )
}

type MemberTableProps = { rows: readonly MemberRow[]; onTakeOut: (row: MemberRow) => void; waiting: boolean }

// What "Take out" takes from the panel, so the columns stay the same and each button stays mounted while a
// read or a change runs.
const TakeOutParts = createContext<Pick<MemberTableProps, "onTakeOut" | "waiting"> | null>(null)

function TakeOut({ row, describedBy }: { row: MemberRow; describedBy: string }) {
  const { t } = useTranslation()
  const parts = useContext(TakeOutParts)
  if (parts === null) throw new Error("A Take out of the members needs its MemberTable.")
  return (
    <Button
      variant="outline"
      size="sm"
      disabled={parts.waiting}
      aria-describedby={describedBy}
      onClick={() => parts.onTakeOut(row)}
    >
      {t("groups.takeOut")}
    </Button>
  )
}

function MemberTable({ rows, onTakeOut, waiting }: MemberTableProps) {
  const { t } = useTranslation()
  // The id of the name of each row, which its "Take out" points to.
  const nameId = useId()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("name", {
          id: "account" satisfies ColumnId,
          header: t("groups.account"),
          cell: ({ row }) => <span id={`${nameId}-${row.original.id}`}>{row.original.name}</span>,
        }),
        helper.display({
          id: "actions" satisfies ColumnId,
          header: "",
          cell: ({ row }) => <TakeOut row={row.original} describedBy={`${nameId}-${row.original.id}`} />,
        }),
      ]),
    [t, nameId],
  )
  const table = useTable({ features, columns, data: rows, getRowId: (row) => row.id })
  return (
    <TakeOutParts value={{ onTakeOut, waiting }}>
      <DataTable
        table={table}
        label={t("groups.members")}
        phone="keep"
        size="line"
        columns={COLUMN_CLASS}
        rowClass="align-middle h-10"
      />
    </TakeOutParts>
  )
}
