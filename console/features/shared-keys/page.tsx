import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { EmptyPage } from "@/components/shell/empty-page"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { NewKeyDrawer } from "@/features/shared-keys/new-key"
import { tsigKeysQuery } from "@/features/shared-keys/reads"
import { NotRemovedBox, useRemoveKey } from "@/features/shared-keys/remove"
import { KeyTable } from "@/features/shared-keys/table"
import { beforeOf, faultLines } from "@/features/shared-keys/view"
import { keys } from "@/lib/api/keys"
import type { TsigKeys } from "@/lib/api/tsig-keys"
import { canOpen, SHARED_KEYS_PATH } from "@/lib/navigation"

// The sidebar shows Shared keys to an operator and an administrator alone, because the name of a
// key says who can change a zone. A viewer who opens the address anyway sees that the page is
// closed, and the page reads nothing.
export function SharedKeysPage() {
  const session = useSession()
  // The dashboard layout shows no page without a session. The check on null is there for the type.
  const allowed = session ? canOpen(session.identity.role, SHARED_KEYS_PATH) : false
  if (!allowed) return <EmptyPage title="nav.sharedKeys" emptyTitle="sharedKeys.closed" />
  return <SharedKeys admin={session?.identity.role === "admin"} />
}

// The page: the title and its intro, and the keys of the server. It reads on open and on "Read
// again", and does not poll. An admin gets "New key", also during a fault, because the next change
// of a key reads the file again first.
function SharedKeys({ admin }: { admin: boolean }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const read = useQuery(tsigKeysQuery())
  const [adding, setAdding] = useState(false)
  const title = useRef<HTMLHeadingElement>(null)
  const remove = useRemoveKey(title)
  const readAgain = () => {
    remove.dropKept()
    void read.refetch()
  }
  // The names that the page holds at the send: a sure list alone, never a failed read or a fault.
  const before = () =>
    beforeOf(client.getQueryState(keys.tsigKeys)?.status, client.getQueryData<TsigKeys>(keys.tsigKeys))
  const newKey = admin ? (
    <Button size="sm" onClick={() => setAdding(true)}>
      {t("sharedKeys.new")}
    </Button>
  ) : null
  const reading = read.isFetching
  const list = read.data
  let body: React.ReactNode
  if (list === undefined) {
    body =
      read.error && !reading ? (
        <Failure problem={read.error} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={3} className="h-10" />
      )
  } else if (list.fault !== null) {
    body = <FaultBox word={list.fault} />
  } else if (list.keys.length === 0) {
    body = <Empty title={t("sharedKeys.emptyTitle")} description={t("sharedKeys.emptyText")} action={newKey} />
  } else {
    body = <KeyTable rows={list.keys} actions={admin ? remove.actions : null} />
  }
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-2">
          <h1 ref={title} tabIndex={-1} className="text-2xl font-semibold outline-none">
            {t("sharedKeys.title")}
          </h1>
          <p className="text-muted-foreground max-w-prose">{t("sharedKeys.intro")}</p>
          {admin ? null : <p className="text-muted-foreground max-w-prose text-sm">{t("sharedKeys.adminOnly")}</p>}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("sharedKeys.readAgain")}
          </Button>
          {newKey}
        </div>
      </header>
      {list === undefined ? null : <StaleProblem problem={read.error} />}
      {remove.kept ? <NotRemovedBox kept={remove.kept} onClose={remove.dropKept} /> : null}
      {body}
      {admin ? (
        <>
          <NewKeyDrawer open={adding} onClose={() => setAdding(false)} before={before} />
          {remove.ask}
        </>
      ) : null}
    </div>
  )
}

// The key file does not read, so the server holds no key. The box takes the place of the table, and
// says what does not read, how to fix it, and what that means.
function FaultBox({ word }: { word: string }) {
  const { t } = useTranslation()
  const lines = faultLines(word)
  return (
    <section
      aria-labelledby="shared-keys-fault"
      className="border-ochre flex max-w-prose flex-col gap-2 rounded-lg border p-4"
    >
      <h2 id="shared-keys-fault" className="text-ochre font-semibold">
        {t("sharedKeys.cannotRead")}
      </h2>
      <p>{t(lines.what.key, lines.what.values)}</p>
      <p className="text-sm">{t(lines.fix.key, lines.fix.values)}</p>
      <p className="text-sm">{t(lines.noKey.key, lines.noKey.values)}</p>
    </section>
  )
}
