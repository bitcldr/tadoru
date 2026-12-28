import { useMutation, useQuery } from "@tanstack/react-query"
import { type RefObject, useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { FoundRows } from "@/components/tables/found-rows"
import { Button } from "@/components/ui/button"
import { GroupDialog } from "@/features/accounts/group-form"
import { GroupPanel } from "@/features/accounts/group-panel"
import { groupMenuId, GroupTable } from "@/features/accounts/group-table"
import { deletePhrase, groupRows } from "@/features/accounts/group-view"
import { groupRemove, groupsQuery } from "@/features/accounts/reads"
import { useQuestion } from "@/features/accounts/use-question"
import type { AccountGroup } from "@/lib/api/account-groups"
import { failed, info, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"

type AccountGroupsProps = {
  // The tab of the list, which takes the focus where a group is gone.
  tab: RefObject<HTMLElement | null>
  // A read or a change of the page runs, so the menus wait for it.
  waiting: boolean
}

const menuOf = (id: string) => document.getElementById(groupMenuId(id)) ?? true

// The tab "Groups" of the Accounts page: the groups of accounts, with a search, "Add group", the panel of
// one group with its members, "Edit" and "Delete group". The title row has "Read again".
export function AccountGroups({ tab, waiting }: AccountGroupsProps) {
  const { t } = useTranslation()
  const { data: groups, error, isFetching: reading, refetch } = useQuery(groupsQuery())
  const rows = useMemo(() => (groups ? groupRows(groups) : null), [groups])
  const byId = (id: string | null) => groups?.find((group) => group.id === id) ?? null
  // The group of the panel, and the one of the form or "new", by its id.
  const [opened, setOpened] = useState<string | null>(null)
  const [editing, setEditing] = useState<AccountGroup | "new" | null>(null)
  // Where the focus goes as the form closes: to the menu of the row, also where the menu of the panel opened
  // the form, to the tab where the first group takes the empty state away with its button, or back to
  // "Add group".
  const [back, setBack] = useState<{ menu: string } | "tab" | "button">("button")

  const { mutateAsync } = useMutation(groupRemove())
  const { asked, ask, busy, question } = useQuestion<AccountGroup>({
    tab,
    opener: ({ id }) => menuOf(id),
    send: async ({ id, name }) => {
      const answer = await mutateAsync(id)
      if (answer.ok) saved(t("groups.deleted", { name }))
      else if (answer.problem.status === 404) info(t("groups.gone"))
      else failed(answer.problem, t)
      return answer
    },
  })

  const edit = (group: AccountGroup | "new" | null) => {
    setOpened(null)
    setEditing(group)
    if (group === "new") setBack(rows?.length === 0 ? "tab" : "button")
    else if (group) setBack({ menu: group.id })
  }
  const remove = (id: string) => {
    const group = byId(id)
    setOpened(null)
    if (group) ask(group)
  }
  const add = (
    <Button size="sm" onClick={() => edit("new")}>
      {t("groups.add")}
    </Button>
  )

  let body: React.ReactNode
  if (rows === null) {
    body =
      error && !reading ? (
        <Failure problem={error} onRetry={() => void refetch()} busy={reading} />
      ) : (
        <Loading rows={3} className="h-10" />
      )
  } else if (rows.length === 0) {
    body = <Empty title={t("groups.empty")} description={t("groups.emptyAbout")} action={add} />
  } else {
    body = (
      <FoundRows
        rows={rows}
        texts={(row) => [row.name, textOf(row.role, t), ...row.rights.map((part) => textOf(part, t))]}
        words={{
          find: t("groups.find"),
          pages: t("groups.pages"),
          found: (count) => t("groups.found", { count }),
        }}
        end={add}
      >
        {(shown) => (
          <GroupTable
            rows={shown}
            actions={{
              onOpen: setOpened,
              onEdit: (id) => edit(byId(id)),
              onDelete: remove,
              waiting: waiting || reading || busy,
            }}
          />
        )}
      </FoundRows>
    )
  }

  return (
    <div className="flex flex-col gap-3">
      <p className="text-muted-foreground text-sm">{t("groups.about")}</p>
      {/* A read that failed after an earlier one worked keeps the list. */}
      <StaleProblem problem={rows ? error : null} />
      {body}
      <GroupPanel
        group={byId(opened)}
        onEdit={(id) => edit(byId(id))}
        onDelete={remove}
        waiting={waiting || reading || busy}
        onClose={() => setOpened(null)}
        tab={tab}
        gone={opened !== null && byId(opened) === null}
      />
      <GroupDialog
        group={editing}
        onClose={() => setEditing(null)}
        finalFocus={() => (back === "button" ? true : back === "tab" ? (tab.current ?? true) : menuOf(back.menu))}
      />
      {asked ? (
        <Ask
          {...question}
          question={t("groups.deleteTitle", { name: asked.name })}
          description={textOf(deletePhrase(asked.members.length), t)}
          action={t("groups.delete")}
        />
      ) : null}
    </div>
  )
}
